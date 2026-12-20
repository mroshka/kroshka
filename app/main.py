"""Точка сборки приложения."""
from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import PlainTextResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .admin_shield import AdminShieldMiddleware
from .config import APP_DIR, settings
from .db import init_db
from .headers import SecurityHeadersMiddleware
from .limits import BodyLimitMiddleware
from .perf import PerfMiddleware
from .routers import account, admin, api, auth, public
from .routers import passkeys as passkey_routes
from .templating import render

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
log = logging.getLogger("bakery")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    log.info("db ready: %s", settings.database_url.split("://", 1)[0])
    yield


app = FastAPI(
    title="Bakery",
    docs_url=None,      # /docs и /redoc выключены: лишняя карта API для атакующего
    redoc_url=None,
    openapi_url=None,   # и схема тоже
    debug=False,
    lifespan=lifespan,
)
app.state.admin_base = settings.admin_base

# Порядок: последний добавленный middleware — самый внешний.
# BodyLimit находится снаружи роутинга и отбрасывает тело до разбора форм,
# чтобы «залил 50 МБ» не съедало память даже на этапе парсинга. При этом
# SecurityHeaders стоит снаружи BodyLimit: даже ранний ответ 413 получает CSP,
# nosniff и HSTS. Admin Shield — внутренним: сначала лимит тела и Host, затем
# honeypot/бан/замок; его ответы тоже проходят через заголовки безопасности.
app.add_middleware(AdminShieldMiddleware)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=settings.trusted_hosts)
app.add_middleware(BodyLimitMiddleware, max_bytes=settings.max_body_bytes)
app.add_middleware(SecurityHeadersMiddleware)
# Сжатие текста и кэш статики — самым внешним: тогда сжимаются и ответы
# щита (404 на чужой адрес), и страницы, и CSS.
app.add_middleware(PerfMiddleware)

app.mount("/static", StaticFiles(directory=str(APP_DIR / "static")), name="static")



# ---------------------------------------------------------------------------
# Обработка ошибок: клиенту — чистый текст, детали — только в серверный лог
# ---------------------------------------------------------------------------
@app.exception_handler(HTTPException)
async def http_exception_handler(request: Request, exc: HTTPException) -> Response:
    # Редиректы (303 c Location) отдаём как есть — это часть нормального флоу.
    if exc.status_code in (301, 302, 303, 307, 308) and exc.headers and "location" in {
        k.lower() for k in exc.headers
    }:
        return RedirectResponse(exc.headers["Location"], status_code=exc.status_code)

    if exc.status_code == 403:
        message = "Запрос отклонён проверкой безопасности. Обновите страницу и попробуйте снова."
    elif exc.status_code == 404:
        message = "Страница не найдена."
    elif exc.status_code == 429:
        message = "Слишком много попыток. Попробуйте позже."
    else:
        message = "Запрос не может быть обработан."

    if request.headers.get("accept", "").startswith("application/json"):
        response: Response = Response(
            content='{"error": "request_failed"}',
            status_code=exc.status_code,
            media_type="application/json",
        )
    else:
        response = render(
            request, "errors/error.html", status_code=exc.status_code, code=exc.status_code, message=message
        )

    # Заголовки из исключения не выбрасываем: без Retry-After клиент не знает,
    # когда повторять (а 429 без него — половина ответа).
    for name, value in (exc.headers or {}).items():
        if name.lower() not in {"content-length", "content-type"}:
            response.headers[name] = value
    return response


@app.exception_handler(RequestValidationError)
async def validation_handler(request: Request, exc: RequestValidationError) -> Response:
    # Никаких pydantic-простыней наружу: они раскрывают структуру внутренних моделей.
    log.info("validation error on %s: %s", request.url.path, exc.errors()[:3])
    return render(
        request, "errors/error.html", status_code=400, code=400, message="Некорректные данные в запросе."
    )


@app.exception_handler(Exception)
async def unhandled_handler(request: Request, exc: Exception) -> Response:
    # stack trace, текст SQL и версии библиотек остаются в логе сервера
    log.exception("unhandled error on %s (rid=%s)", request.url.path, getattr(request.state, "request_id", ""))
    return render(
        request,
        "errors/error.html",
        status_code=500,
        code=500,
        message="Внутренняя ошибка сервиса. Мы уже записали её в журнал.",
    )


@app.get("/healthz", include_in_schema=False)
def healthz() -> PlainTextResponse:
    return PlainTextResponse("ok")


@app.get("/.well-known/cyberpassport-verification.txt", include_in_schema=False)
def cyberpassport_verification() -> PlainTextResponse:
    """Подтверждение владения доменом для VERIX «КиберПаспорт».

    Токен публичный по замыслу: сканер VERIX читает его по HTTPS без
    редиректов. Пока переменная окружения не задана, адрес отвечает 404.
    """
    token = settings.cyberpassport_verification
    if not token:
        raise HTTPException(status_code=404)
    return PlainTextResponse(token + "\n", headers={"Cache-Control": "no-store"})


@app.get("/robots.txt", include_in_schema=False)
def robots() -> PlainTextResponse:
    """Закрываем весь сайт от индексации.

    Причины: на страницах есть персональные данные и CSRF-токены, а главное —
    в robots.txt нельзя перечислять закрытые пути. Классическая ошибка —
    `Disallow: /admin` — это фактически карта для сканера: он сразу узнаёт,
    где панель. Поэтому здесь один общий запрет и ни одного конкретного пути.
    """
    return PlainTextResponse("User-agent: *\nDisallow: /\n", headers={"Cache-Control": "public, max-age=3600"})


@app.get("/favicon.ico", include_in_schema=False)
def favicon() -> RedirectResponse:
    """Браузеры спрашивают /favicon.ico даже при наличии <link rel="icon">.

    Отдаём редирект на SVG вместо 404: без этого в логах копится шум,
    а во вкладке остаётся пустой лист.
    """
    return RedirectResponse("/static/favicon.svg", status_code=308)


app.include_router(api.router)          # JSON API, только чтение каталога
app.include_router(public.router)
app.include_router(auth.router)
app.include_router(passkey_routes.router)  # /login/passkey/* и /account/passkeys/*
app.include_router(account.router)
app.include_router(admin.router, prefix=settings.admin_base)
