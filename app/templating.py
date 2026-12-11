"""Рендеринг шаблонов. Jinja2 с autoescape=True — базовая защита от XSS.

ВАЖНО про архитектуру: render() НЕ обращается к БД и не трогает ORM-объекты.
Контекст (пользователь, CSRF-токен, flash) снимается в `deps.load_context` как
неизменяемый снимок. Причина: обработчики ошибок выполняются ПОСЛЕ закрытия
сессии SQLAlchemy, и любое обращение к ORM там падает с DetachedInstanceError.
"""
from __future__ import annotations

from typing import Any

from fastapi import Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates

from .config import APP_DIR, settings
from .models import ORDER_STATUSES


def _money(cents: int) -> str:
    """Белорусский формат суммы: «1 234,56» — пробел между тысячами, запятая в дробной части."""
    return f"{cents / 100:,.2f}".replace(",", "\u00a0").replace(".", ",")


STATUS_LABELS = {
    "new": "Новый",
    "confirmed": "Подтверждён",
    "baking": "Готовится",
    "ready": "Готов к выдаче",
    "done": "Выдан",
    "cancelled": "Отменён",
}

IMG_DIR = APP_DIR / "static" / "img"


def product_image(slug: str) -> str | None:
    """Картинка товара по slug. Если файла нет — шаблон покажет заглушку."""
    if not slug or "/" in slug or ".." in slug:
        return None
    path = IMG_DIR / f"{slug}.jpg"
    return f"/static/img/{slug}.jpg" if path.is_file() else None


templates = Jinja2Templates(directory=str(APP_DIR / "templates"))
templates.env.autoescape = True  # по умолчанию и так True, фиксируем явно
templates.env.globals.update(
    money=_money,
    product_image=product_image,
    status_labels=STATUS_LABELS,
    statuses=ORDER_STATUSES,
    admin_base=settings.admin_base,
    site_name="Пекарня «Крошка»",
)


def render(request: Request, name: str, status_code: int = 200, **ctx: Any) -> HTMLResponse:
    ctx.setdefault("user", getattr(request.state, "view_user", None))
    ctx.setdefault("csrf_token", getattr(request.state, "csrf_token", ""))
    ctx.setdefault("flash", getattr(request.state, "flash", None))
    ctx.setdefault("request_id", getattr(request.state, "request_id", ""))
    ctx.setdefault("csp_nonce", getattr(request.state, "csp_nonce", ""))
    return templates.TemplateResponse(request, name, ctx, status_code=status_code)
