"""Тестовые данные для проверки: посетитель и несколько заявок в разных статусах.

Зачем: чтобы преподаватель, открыв админ-панель, сразу увидел заявки и смог
проверить смену статуса, а не создавал всё вручную.

Пароль не зашит в код: он берётся из переменной окружения DEMO_PASSWORD, а если
она не задана — генерируется случайным и записывается в `ДОСТУП-ГОСТЯ.txt`
(права 600, файл в .gitignore). Так же поступает `setup.sh` с админом.

Скрипт идемпотентен: повторный запуск не дублирует заявки, но переустанавливает
пароль посетителя на актуальный — чтобы вход всегда был предсказуемым.

**В продакшене не запускать.**

Запуск:
    .venv/bin/python -m scripts.demo_data
"""
from __future__ import annotations

import os
import secrets
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from sqlalchemy import select  # noqa: E402

from app.auth import find_user_by_email  # noqa: E402
from app.db import SessionLocal, init_db  # noqa: E402
from app.models import Order, OrderItem, Product, User  # noqa: E402
from app.security import hash_password, normalize_email  # noqa: E402

DEMO_EMAIL = "guest@bakery.local"
CREDENTIALS_FILE = ROOT / "ДОСТУП-ГОСТЯ.txt"

# (статус, комментарий, [(slug, количество), …])
# Слаги — только из текущего меню (scripts/seed.py, DEMO_PRODUCTS). Старое
# меню лежит в LEGACY_SLUGS и выключено: если сослаться на него, на чистой
# установке заявки молча не создадутся (сумма = 0 и строка пропускается).
DEMO_ORDERS: list[tuple[str, str, list[tuple[str, int]]]] = [
    ("new", "Нужно к 9:00, пожалуйста.", [("sdobnaya-shokolad", 2), ("bulochka-mak", 1)]),
    ("confirmed", "Самовывоз после 18:00.", [("pirog-griby", 1)]),
    ("ready", "День рождения, заверните красиво.", [("plushka-tvorog", 6), ("medovik", 4)]),
    ("done", "Спасибо, всё было вкусно!", [("sloenaya-bulochka", 3)]),
]


def demo_password() -> str:
    """Пароль из окружения либо случайный. В коде паролей не держим."""
    return os.getenv("DEMO_PASSWORD", "").strip() or f"Guest-{secrets.token_hex(6)}"


def write_credentials(password: str) -> None:
    CREDENTIALS_FILE.write_text(
        "Вход тестового посетителя\n"
        "  адрес:  http://127.0.0.1:8000/login\n"
        f"  e-mail: {DEMO_EMAIL}\n"
        f"  пароль: {password}\n"
        "\n"
        "Создан скриптом scripts/demo_data.py вместе с демонстрационными заявками.\n"
        "В продакшене такого пользователя быть не должно.\n",
        encoding="utf-8",
    )
    CREDENTIALS_FILE.chmod(0o600)


def main() -> int:
    init_db()
    email = normalize_email(DEMO_EMAIL)
    password = demo_password()

    with SessionLocal() as db:
        user = find_user_by_email(db, email)
        if user is None:
            user = User.build(
                email=email,
                password_hash=hash_password(password),
                display_name="Тестовый посетитель",
                role="user",
                is_active=True,
            )
            db.add(user)
            db.flush()
            print(f"создан посетитель {email}")
        else:
            # Пароль переустанавливаем: хеш необратим, иначе вход был бы неизвестен.
            user.password_hash = hash_password(password)
            user.is_active = True
            print(f"посетитель {email} уже есть — пароль обновлён")

        products = {p.slug: p for p in db.scalars(select(Product)).all()}
        if not products:
            print("нет товаров: сначала выполните  python -m scripts.seed", file=sys.stderr)
            return 2

        created = 0
        for status, comment, lines in DEMO_ORDERS:
            missing = [slug for slug, _ in lines if slug not in products]
            if missing:
                print(f"пропущена заявка: нет товаров {', '.join(missing)}", file=sys.stderr)
                continue
            total = sum(products[slug].price_cents * qty for slug, qty in lines)

            # Заявку с таким же набором позиций уже создавали — не дублируем.
            # Искать по комментарию больше нельзя: он зашифрован (у каждого
            # шифрования свой nonce), поэтому признак — сумма заказа.
            exists = db.scalar(
                select(Order).where(Order.user_id == user.id, Order.total_cents == total)
            )
            if exists is not None:
                continue

            order = Order(
                public_id="BK-" + secrets.token_hex(4).upper(),
                user_id=user.id,
                status=status,
                total_cents=total,
            )
            order.set_comment(comment)
            db.add(order)
            db.flush()

            for slug, qty in lines:
                product = products.get(slug)
                if product is None:
                    continue
                db.add(
                    OrderItem(
                        order_id=order.id,
                        product_id=product.id,
                        product_name=product.name,
                        unit_price_cents=product.price_cents,
                        qty=qty,
                    )
                )
            created += 1
            print(f"  заявка {order.public_id}: {status}, {total / 100:.2f} Br")

        db.commit()

    write_credentials(password)

    print()
    print(f"готово, добавлено заявок: {created}")
    print(f"вход посетителя: {DEMO_EMAIL}, пароль — в файле {CREDENTIALS_FILE.name}")
    print("заявки видны в админке: http://127.0.0.1:8000/admin/orders")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
