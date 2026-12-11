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

from app.db import SessionLocal, init_db  # noqa: E402
from app.models import Product, User  # noqa: E402
from app.security import hash_password, normalize_email, password_problems, valid_email  # noqa: E402

DEMO_PRODUCTS = [
    # цены в копейках, ориентированы на белорусский рынок
    ("hleb-borodinskiy", "Хлеб бородинский", "Ржаной, на закваске, с кориандром. 700 г.", 245, 40),
    ("baget-fransuzskiy", "Багет французский", "Хрустящая корочка, нежная середина. 250 г.", 195, 60),
    ("kruassan-slivochnyy", "Круассан сливочный", "32 слоя, французское масло. 90 г.", 320, 30),
    ("pirog-vishnya", "Пирог с вишней", "Песочное тесто, вишня без косточки. 900 г.", 1490, 10),
    ("vatrushka-tvorog", "Ватрушка с творогом", "Дрожжевое тесто, нежный творог. 120 г.", 215, 50),
    ("ekler-shokolad", "Эклер шоколадный", "Заварное тесто, ганаш. 75 г.", 360, 25),
]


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
        user = db.scalar(select(User).where(User.email == email))
        if user is None:
            user = User(
                email=email,
                password_hash=hash_password(password),
                display_name="Администратор",
                role="admin",
                is_active=True,
            )
            db.add(user)
            print(f"создан админ {email}")
        else:
            user.role = "admin"
            user.is_active = True
            user.password_hash = hash_password(password)
            print(f"обновлён админ {email} (роль admin, пароль переустановлен)")

        for slug, name, desc, price, stock in DEMO_PRODUCTS:
            exists = db.scalar(select(Product).where(Product.slug == slug))
            if exists is None:
                db.add(
                    Product(slug=slug, name=name, description=desc, price_cents=price, stock=stock, is_active=True)
                )
        db.commit()
        print("меню готово")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
