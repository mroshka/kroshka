"""Рендеринг шаблонов. Jinja2 с autoescape=True — базовая защита от XSS.

ВАЖНО про архитектуру: render() НЕ обращается к БД и не трогает ORM-объекты.
Контекст (пользователь, CSRF-токен, flash) снимается в `deps.load_context` как
неизменяемый снимок. Причина: обработчики ошибок выполняются ПОСЛЕ закрытия
сессии SQLAlchemy, и любое обращение к ORM там падает с DetachedInstanceError.
"""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import quote
from markupsafe import escape

from fastapi import Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates

from . import passkeys as passkeys_engine
from .config import APP_DIR, settings
from .models import ORDER_STATUSES


def _money(cents: int) -> str:
    """Белорусский формат суммы: «1 234,56» — пробел между тысячами, запятая в дробной части."""
    return f"{cents / 100:,.2f}".replace(",", "\u00a0").replace(".", ",")


RESERVATION_LABELS = {
    "new": "Новая",
    "confirmed": "Подтверждена",
    "cancelled": "Отменена",
    "done": "Пришёл",
}

STATUS_LABELS = {
    "new": "Новый",
    "confirmed": "Подтверждён",
    "baking": "Готовится",
    "ready": "Готов к выдаче",
    "done": "Выдан",
    "cancelled": "Отменён",
}

IMG_DIR = APP_DIR / "static" / "img"

SITE_NAME = "Крошка"
SITE_TAGLINE = "кофейня-пекарня"

# Контакты в подвале. Держим одним словарём, а не в трёх шаблонах: адрес
# и телефон меняются в одном месте, ссылка tel: собирается из того же числа.
CONTACTS = {
    "address": "ул. Сурганова, 13",
    "city": "Минск",
    "phone_display": "+375 25 777-77-77",
    "phone_href": "+375257777777",
    "hours_week": "Пн–Пт 8:00–21:00",
    "hours_weekend": "Сб–Вс 9:00–21:00",
}

# Разделы витрины. Ключ — slug товара, значение — раздел. Товара нет в словаре
# (например, его добавили через админку) — попадёт в «Сдобу», это безопасный
# дефолт. Так витрина группируется без изменения схемы БД и без миграций.
PRODUCT_SECTIONS: dict[str, str] = {
    "sdobnaya-shokolad": "sdoba",
    "plushka-tvorog": "sdoba",
    "bulochka-mak": "sdoba",
    "sloenaya-bulochka": "sdoba",
    "sinnabon-koritsa": "sdoba",
    "plushka-chernika": "sdoba",
    "pirog-griby": "torty",
    "medovik": "torty",
    "tort-orehovyy": "torty",
    "kofe-kapuchino": "napitki",
    "kofe-latte": "napitki",
    "kakao": "napitki",
}

# Порядок разделов на главной: ключ, заголовок, подпись под заголовком.
SECTION_ORDER: list[tuple[str, str, str]] = [
    ("sdoba", "Сдоба из печи", "Достаём противень каждые два часа — с 7 утра до закрытия."),
    ("torty", "Торты и пироги", "Режем по куску. Целиком — под заказ за день."),
    ("napitki", "Напитки", "Кофе на зерне местной обжарки, молоко на выбор."),
]


def group_products(products: list) -> list[tuple[str, str, str, list]]:
    """Разложить товары по разделам, сохранив порядок внутри раздела.

    Пустые разделы не возвращаются: заголовок без товаров выглядит как поломка.
    """
    buckets: dict[str, list] = {key: [] for key, _, _ in SECTION_ORDER}
    for p in products:
        buckets[PRODUCT_SECTIONS.get(getattr(p, "slug", ""), "sdoba")].append(p)
    return [
        (key, title, note, buckets[key])
        for key, title, note in SECTION_ORDER
        if buckets[key]
    ]


def section_title(slug: str) -> str:
    """Название раздела для страницы товара (надзаголовок над названием)."""
    key = PRODUCT_SECTIONS.get(slug or "", "sdoba")
    for section_key, title, _note in SECTION_ORDER:
        if section_key == key:
            return title
    return SECTION_ORDER[0][1]


_IMAGE_SLUG_RE = re.compile(r"^[a-z0-9-]{1,80}$")


def product_image(slug: str) -> str | None:
    """Картинка товара по slug. Если файла нет — шаблон покажет заглушку.

    Slug приходит из БД, но проверяем его как недоверенный: только строчная
    латиница, цифры и дефис; путь нормализуем и убеждаемся, что он остался
    внутри каталога картинок (никакого выхода через `..`).
    """
    if not slug or not _IMAGE_SLUG_RE.fullmatch(slug):
        return None
    base = IMG_DIR.resolve()
    path = (base / f"{slug}.jpg").resolve()
    if not path.is_relative_to(base) or not path.is_file():
        return None
    return f"/static/img/{escape(slug)}.jpg"


templates = Jinja2Templates(directory=str(APP_DIR / "templates"))
templates.env.autoescape = True  # по умолчанию и так True, фиксируем явно
templates.env.globals.update(
    money=_money,
    product_image=product_image,
    group_products=group_products,
    section_title=section_title,
    status_labels=STATUS_LABELS,
    reservation_labels=RESERVATION_LABELS,
    reservation_statuses=tuple(RESERVATION_LABELS),
    statuses=ORDER_STATUSES,
    admin_base=settings.admin_base,
    # Кнопка «Войти с passkey» показывается только если фича включена
    # и библиотека WebAuthn реально установлена.
    passkey_enabled=settings.passkey_enabled and passkeys_engine.AVAILABLE,
    site_name=SITE_NAME,
    site_tagline=SITE_TAGLINE,
    contacts=CONTACTS,
)


def render(request: Request, name: str, status_code: int = 200, **ctx: Any) -> HTMLResponse:
    ctx.setdefault("user", getattr(request.state, "view_user", None))
    ctx.setdefault("csrf_token", getattr(request.state, "csrf_token", ""))
    ctx.setdefault("flash", getattr(request.state, "flash", None))
    ctx.setdefault("request_id", getattr(request.state, "request_id", ""))
    ctx.setdefault("csp_nonce", getattr(request.state, "csp_nonce", ""))
    ctx.setdefault("permissions", getattr(request.state, "permissions", frozenset()))
    ctx.setdefault("staff_role_label", getattr(request.state, "staff_role_label", ""))
    return templates.TemplateResponse(request, name, ctx, status_code=status_code)
