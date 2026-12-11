"""Публичный JSON API: каталог только для чтения.

Зачем отдельный роутер, если есть HTML-витрина: нужен серверный API и его
описание в `openapi.json`. Здесь намеренно **только чтение** — ни одной
операции, меняющей БД. Поэтому API не требует ни сессии, ни CSRF-токена и не
добавляет новых путей для атаки: любое изменение данных по-прежнему возможно
только через HTML-форму с CSRF-токеном и проверкой роли.

Ответы:
    200 — данные;
    400 — некорректные параметры запроса (текстом, без внутренних деталей);
    404 — товара нет или он снят с продажи.

Параметры разбираются вручную, а не через `Query(...)`: иначе FastAPI вернул бы
422 с простынёй pydantic, которая раскрывает внутренние модели.
"""
from __future__ import annotations

import re
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from sqlalchemy import func, select

from ..config import settings
from ..deps import DbDep
from ..models import Product, UserSession
from ..security import token_fingerprint
from ..templating import product_image

router = APIRouter(prefix="/api/v1", tags=["catalog"])

SLUG_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
DEFAULT_LIMIT = 50
MAX_LIMIT = 100
CACHE_CONTROL = "public, max-age=60"


def _json(payload: Any, status_code: int = 200) -> JSONResponse:
    return JSONResponse(payload, status_code=status_code, headers={"Cache-Control": CACHE_CONTROL})


def _error(status_code: int, code: str, detail: str) -> JSONResponse:
    return JSONResponse(
        {"error": code, "detail": detail},
        status_code=status_code,
        headers={"Cache-Control": "no-store"},
    )


def _int_param(request: Request, name: str, default: int, lo: int, hi: int) -> tuple[int | None, str]:
    """Целочисленный query-параметр. Возвращает (значение, текст ошибки)."""
    raw = request.query_params.get(name)
    if raw is None or raw == "":
        return default, ""
    if len(raw) > 9 or not raw.lstrip("-").isdigit():
        return None, f"Параметр «{name}» должен быть целым числом"
    value = int(raw)
    if value < lo or value > hi:
        return None, f"Параметр «{name}» должен быть в диапазоне {lo}…{hi}"
    return value, ""


def _serialize(product: Product) -> dict[str, Any]:
    return {
        "slug": product.slug,
        "name": product.name,
        "description": product.description,
        "price_cents": product.price_cents,
        "price_byn": f"{product.price_cents / 100:.2f}",
        "currency": "BYN",
        "stock": product.stock,
        "in_stock": product.stock > 0,
        "image_url": product_image(product.slug),
    }


def _pending_2fa(request: Request, db: DbDep) -> bool:
    """Проверяет, что запрос идёт с полусессией `pending_2fa`.

    Такая cookie означает «пароль верный, второй фактор ещё не введён».
    Она не должна давать вообще никаких прав, кроме `/login/2fa`, поэтому API
    её отклоняет. Каталог и так публичный, так что это защита в глубину,
    а не функциональная необходимость.

    Смотрим только колонку `verified` — без загрузки сессии целиком и без
    побочных эффектов вроде продления idle-таймаута.
    """
    token = request.cookies.get(settings.cookie_name)
    if not token or len(token) > 200:
        return False
    verified = db.scalar(
        select(UserSession.verified).where(UserSession.token_hash == token_fingerprint(token))
    )
    return verified is False


@router.get("/products")
def list_products(request: Request, db: DbDep) -> JSONResponse:
    """Каталог: активные товары с постраничной выдачей."""
    if _pending_2fa(request, db):
        return _error(403, "2fa_required", "Завершите вход: введите код второго фактора")

    limit, err = _int_param(request, "limit", DEFAULT_LIMIT, 1, MAX_LIMIT)
    if err:
        return _error(400, "invalid_parameter", err)
    offset, err = _int_param(request, "offset", 0, 0, 100_000)
    if err:
        return _error(400, "invalid_parameter", err)
    assert limit is not None and offset is not None

    active = Product.is_active.is_(True)
    total = db.scalar(select(func.count()).select_from(Product).where(active)) or 0
    products = db.scalars(
        select(Product).where(active).order_by(Product.id).limit(limit).offset(offset)
    ).all()

    return _json(
        {
            "items": [_serialize(p) for p in products],
            "total": total,
            "limit": limit,
            "offset": offset,
        }
    )


@router.get("/products/{slug}")
def get_product(request: Request, slug: str, db: DbDep) -> JSONResponse:
    """Один товар по slug. Снятые с продажи не отдаются — как и на витрине."""
    if _pending_2fa(request, db):
        return _error(403, "2fa_required", "Завершите вход: введите код второго фактора")
    if len(slug) > 80 or not SLUG_RE.match(slug):
        return _error(400, "invalid_slug", "Slug: только a-z, 0-9 и дефис")
    product = db.scalar(
        select(Product).where(Product.slug == slug, Product.is_active.is_(True))
    )
    if product is None:
        return _error(404, "not_found", "Товар не найден")
    return _json(_serialize(product))
