"""Наполнение БД: администратор и демо-меню.

Админ создаётся ТОЛЬКО из CLI/переменных окружения. В приложении нет ни одного
пути, позволяющего получить роль admin через HTTP (регистрация всегда role='user').

Запуск:
    ADMIN_EMAIL=admin@bakery.local ADMIN_PASSWORD='...' .venv/bin/python -m scripts.seed
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sqlalchemy import select  # noqa: E402

from app.auth import find_user_by_email  # noqa: E402
from app.db import SessionLocal, init_db  # noqa: E402
from app.models import Product, User  # noqa: E402
from app.security import hash_password, normalize_email, password_problems, valid_email  # noqa: E402

DEMO_PRODUCTS = [
    # Меню кофейни-пекарни «Крошка». Цены в копейках, ориентированы на
    # белорусский рынок. Порядок задаёт вид витрины внутри раздела
    # (разделы — в app/templating.py: PRODUCT_SECTIONS).
    #
    # сдоба
    ("sdobnaya-shokolad", "Сдобная булочка с шоколадом", "Мягкое дрожжевое тесто, кусочки тёмного шоколада. 110 г.", 320, 40),
    ("plushka-tvorog", "Плюшка с творогом", "Завиток из сдобы, в середине нежный творожный крем. 130 г.", 360, 36),
    ("bulochka-mak", "Булочка с маком", "Маковая спираль и сахарная корочка. 120 г.", 340, 30),
    ("sloenaya-bulochka", "Слоёная булочка", "Тонкие слои, карамельная корочка, сахарная пудра. 95 г.", 390, 24),
    ("sinnabon-koritsa", "Синнабон с корицей", "Большой завиток с корицей и белой глазурью. 160 г.", 420, 28),
    ("plushka-chernika", "Плюшка с черникой", "Черника внутри спирали, немного сахара сверху. 140 г.", 460, 18),
    # торты и пироги
    ("pirog-griby", "Пирог с грибами и сливками", "Шампиньоны, сливочный соус, зелень. 750 г.", 740, 8),
    ("medovik", "Медовик", "Восемь тонких коржей и сметанный крем. Кусок 150 г.", 580, 20),
    ("tort-orehovyy", "Торт с ореховой крошкой", "Светлый бисквит, крем, обсыпка из грецкого ореха. Кусок 140 г.", 640, 16),
    # напитки
    ("kofe-kapuchino", "Капучино", "Двойной эспрессо и молочная пенка. 250 мл.", 420, 99),
    ("kofe-latte", "Латте", "Мягкий кофе с молоком, без сахара. 350 мл.", 480, 99),
    ("kakao", "Какао с маршмеллоу", "На молоке, с маршмеллоу сверху. 300 мл.", 440, 60),
]

# Товары прошлых версий меню: не удаляем (на них ссылаются старые заказы),
# а прячем с витрины.
LEGACY_SLUGS = (
    "hleb-borodinskiy",
    "baget-fransuzskiy",
    "kruassan-slivochnyy",
    "pirog-vishnya",
    "vatrushka-tvorog",
    "ekler-shokolad",
)


def upsert_admin(db, email: str, password: str, *, reset_password: bool = True) -> User:
    """Создаёт админа или обновляет существующего: роль, активность, пароль.

    Вынесено из `main`, чтобы этим пользовался и `scripts.demo_setup`
    (демо-стенд одной командой), и не приходилось дублировать логику.

    reset_password=False — пароль существующего админа не трогаем. Это нужно
    демо-стенду: он перезапускается при каждом деплое, и если бы пароль
    переустанавливался на каждом старте, то опубликованный в README пароль
    снова становился бы действующим после любого рестарта. Тогда смена
    пароля на стенде не имела бы смысла.
    """
    user = find_user_by_email(db, email)
    if user is None:
        user = User.build(
            email=email,
            password_hash=hash_password(password),
            display_name="Администратор",
            role="admin",
            is_active=True,
        )
        db.add(user)
        print(f"создан админ {email}")
        return user

    user.role = "admin"
    if not user.staff_role:
        user.staff_role = "superadmin"
    user.is_active = True
    if reset_password:
        user.password_hash = hash_password(password)
    else:
        print(f"админ {email} уже есть — пароль оставлен как есть")
    # Блокировка могла остаться от чужого перебора — иначе «свежий» пароль
    # не поможет, а причина будет непонятна.
    user.failed_logins = 0
    user.locked_until = None
    print(f"обновлён админ {email} (роль admin, пароль переустановлен)")
    return user


def upsert_menu(db) -> None:
    """Меню: новые позиции добавляет, старые обновляет, прежние прячет.

    Склад не трогаем: повторный запуск не должен «наполнять» остатки заново.
    """
    for slug in LEGACY_SLUGS:
        old = db.scalar(select(Product).where(Product.slug == slug))
        if old is not None and old.is_active:
            old.is_active = False
            print(f"снят с витрины: {old.name}")

    for slug, name, desc, price, stock in DEMO_PRODUCTS:
        exists = db.scalar(select(Product).where(Product.slug == slug))
        if exists is None:
            db.add(
                Product(slug=slug, name=name, description=desc, price_cents=price, stock=stock, is_active=True)
            )
        else:
            # Меню могло поменяться: обновляем текст и цену, склад не трогаем.
            exists.name = name
            exists.description = desc
            exists.price_cents = price
            exists.is_active = True


def main() -> int:
    init_db()
    email = normalize_email(os.getenv("ADMIN_EMAIL", "admin@bakery.local"))
    password = os.getenv("ADMIN_PASSWORD", "")

    if not valid_email(email):
        print("ADMIN_EMAIL некорректен", file=sys.stderr)
        return 2
    problems = password_problems(password, email)
    if problems:
        print("Пароль администратора не проходит политику:", file=sys.stderr)
        for p in problems:
            print("  -", p, file=sys.stderr)
        print("Задайте сильный пароль: ADMIN_PASSWORD='...' (>=10 символов, не из словаря)", file=sys.stderr)
        return 2

    with SessionLocal() as db:
        upsert_admin(db, email, password)
        upsert_menu(db)
        db.commit()
        print("меню готово")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
