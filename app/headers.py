"""HTTP-заголовки безопасности, request-id и «второй эшелон» CSRF.

Почему middleware, а не только Depends: если разработчик забудет повесить
зависимость на новый роут, Origin-проверка всё равно сработает.
"""
from __future__ import annotations

import uuid

from fastapi import Request
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import Response

from .config import settings

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "TRACE"})


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        request.state.request_id = uuid.uuid4().hex
        request.state.csp_nonce = uuid.uuid4().hex

        # --- эшелон №2 против CSRF: проверяем метаданные запроса до тела ---
        if request.method not in SAFE_METHODS:
            site = (request.headers.get("sec-fetch-site") or "").lower()
            origin = request.headers.get("origin")
            bad = False
            if site and site not in ("same-origin", "none"):
                bad = True
            if origin:
                from .deps import same_origin

                if not same_origin(request, origin):
                    bad = True
            if bad:
                return Response("CSRF check failed", status_code=403, media_type="text/plain")

        response: Response = await call_next(request)

        # --- заголовки ---
        # JavaScript в проекте почти нет: единственный скрипт — кнопки
        # «Скопировать ключ» и «Скачать коды» на страницах 2FA. Он подписан
        # одноразовым nonce, который генерируется на каждый ответ и непредсказуем.
        # Внедрённый в страницу скрипт nonce не знает, поэтому CSP его заблокирует;
        # 'strict-dynamic' не включаем — сторонних скриптов у нас нет вообще.
        csp = (
            "default-src 'self'; "
            f"script-src 'nonce-{request.state.csp_nonce}'; "
            "style-src 'self'; "
            "img-src 'self' data:; "
            "font-src 'self'; "
            "connect-src 'self'; "
            "object-src 'none'; "
            "media-src 'none'; "
            "frame-ancestors 'none'; "
            "base-uri 'none'; "
            "form-action 'self'"
        )
        if settings.is_prod:
            csp += "; upgrade-insecure-requests"

        response.headers["Content-Security-Policy"] = csp
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=(), payment=(), usb=()"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        response.headers["X-Permitted-Cross-Domain-Policies"] = "none"
        # HTML не кэшируем: страницы содержат CSRF-токены и персональные данные.
        if response.headers.get("content-type", "").startswith("text/html") and "cache-control" not in response.headers:
            response.headers["Cache-Control"] = "no-store, must-revalidate"
        response.headers["X-Request-ID"] = request.state.request_id
        # Скрываем версию/имя сервера: меньше информации для фингерпринтинга.
        response.headers["Server"] = "bakery"

        # Закрытые разделы не индексируются даже если на них когда-нибудь
        # появится внешняя ссылка. robots.txt для этого недостаточно: он
        # только просит, а заголовок — прямой запрет для поисковика.
        # noai/noimageai — вежливая просьба к ИИ-краулерам не использовать
        # содержимое; тем, кто её игнорирует, адресованы ловушки Admin Shield.
        path = request.url.path
        if (
            path == settings.admin_base
            or path.startswith(settings.admin_base + "/")
            or path.startswith("/account")
            or path.startswith("/login/2fa")
        ):
            response.headers["X-Robots-Tag"] = "noindex, nofollow, noarchive, noai, noimageai"
        else:
            response.headers["X-Robots-Tag"] = "noai, noimageai"

        if settings.is_prod:
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"

        return response
