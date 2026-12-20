"""Общая обвязка тестов.

ВАЖНО: переменные окружения выставляются ДО импорта приложения —
конфиг читается один раз при импорте.
"""
from __future__ import annotations

import os
import re
import tempfile
from pathlib import Path

_TMP = Path(tempfile.mkdtemp(prefix="bakery-test-"))
os.environ.update(
    {
        "APP_ENV": "dev",
        "SECRET_KEY": "test-secret-key-0123456789abcdefghijklmnopqrstuv",
        "DATABASE_URL": f"sqlite:///{_TMP / 'test.db'}",
        # как в .env: localhost + домены туннелей (wildcard поддержан Starlette).
        # LAN-адрес в тестах не нужен — он у каждой машины свой, его проверяет
        # отдельный тест по файлу .env.
        "TRUSTED_HOSTS": "testserver,localhost,127.0.0.1,*.trycloudflare.com,*.lhr.life",
        "ALLOW_REGISTER": "true",
        "LOGIN_MAX_PER_ACCOUNT": "3",
        "LOGIN_MAX_PER_IP": "6",
        "LOGIN_WINDOW_MINUTES": "15",
        "REGISTER_MAX_PER_IP": "100",
        # тестовые параметры Argon2: в проде используются значения по умолчанию
        "ARGON2_TIME_COST": "1",
        "ARGON2_MEMORY_KIB": "8192",
        "ARGON2_PARALLELISM": "1",
        # резервные коды хешируются тем же Argon2id, но с отдельными параметрами:
        # при входе проверяется до 10 хешей подряд, поэтому в тестах — минимум
        "BACKUP_CODE_TIME_COST": "1",
        "BACKUP_CODE_MEMORY_KIB": "8192",
        "BACKUP_CODE_PARALLELISM": "1",
        # боевые значения 2FA: 5 минут на полусессию, 5 попыток, блок на 15 минут
        "TOTP_PENDING_MINUTES": "5",
        "TOTP_MAX_ATTEMPTS": "5",
        "TOTP_BLOCK_MINUTES": "15",
        # Требование второго фактора для админки выключено по умолчанию: иначе
        # тесты зависели бы от локального .env (у разработчика флаг включён,
        # у CI — нет). Сам флаг проверяют отдельные тесты, включая его точечно.
        "REQUIRE_ADMIN_2FA": "false",
    }
)

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import select  # noqa: E402

from app.db import Base, SessionLocal, engine, init_db  # noqa: E402
from app.main import app  # noqa: E402
from app.models import Product, User  # noqa: E402
from app.security import hash_password  # noqa: E402

CSRF_RE = re.compile(r'name="csrf_token" value="([^"]+)"')

# Пароли тестовых фикстур, не секреты: база тестов живёт в памяти и умирает
# вместе с прогоном. Помечены явно, чтобы сканер секретов не давал ложных тревог.
ADMIN_EMAIL = "admin@bakery.test"
ADMIN_PASSWORD = "Admin-Str0ng-Passphrase-42"  # noqa: secret
USER_PASSWORD = "User-Str0ng-Passphrase-42"  # noqa: secret


@pytest.fixture(scope="session")
def client():
    init_db()
    with TestClient(app, base_url="https://testserver") as c:
        yield c


@pytest.fixture(autouse=True)
def clean_db():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    yield


@pytest.fixture
def db():
    with SessionLocal() as session:
        yield session


def csrf(client: TestClient, path: str = "/login") -> str:
    html = client.get(path).text
    match = CSRF_RE.search(html)
    assert match, f"csrf token not found on {path}"
    return match.group(1)


def make_user(email: str, password: str = USER_PASSWORD, role: str = "user") -> int:
    with SessionLocal() as session:
        # Через User.build: он шифрует e-mail и имя и считает слепой индекс.
        user = User.build(
            email=email,
            password_hash=hash_password(password),
            display_name="Тест",
            role=role,
            is_active=True,
        )
        session.add(user)
        session.commit()
        return user.id


def make_admin() -> int:
    return make_user(ADMIN_EMAIL, ADMIN_PASSWORD, role="admin")


def make_product(slug: str = "hleb", name: str = "Хлеб", price_cents: int = 10000, stock: int = 50) -> int:
    with SessionLocal() as session:
        product = Product(slug=slug, name=name, description="тест", price_cents=price_cents, stock=stock)
        session.add(product)
        session.commit()
        return product.id


def sudo(client: TestClient, password: str = ADMIN_PASSWORD, code: str | None = None) -> None:
    """Step-up: пароль (+ код 2FA, если у владельца включён TOTP)."""
    from app import crypto, twofa
    from app.auth import find_user_by_email

    if code is None:
        with SessionLocal() as session:
            admin = find_user_by_email(session, ADMIN_EMAIL)
            if admin is not None and admin.totp_enabled:
                secret = crypto.decrypt_secret(admin.totp_secret, str(admin.id))
                code = twofa_code(secret)
    token = csrf(client, "/admin/confirm")
    data = {"password": password, "csrf_token": token, "next": "/admin/"}
    if code is not None:
        data["code"] = code
    r = client.post("/admin/confirm", data=data, follow_redirects=False)
    assert r.status_code == 303, r.text


def twofa_code(secret: str, *, step_offset: int = 0) -> str:
    """Код TOTP на текущий (или сдвинутый) шаг — для тестов повторного входа."""
    import pyotp
    from datetime import datetime, timezone

    step = int(datetime.now(timezone.utc).timestamp()) // 30 + step_offset
    return pyotp.TOTP(secret, interval=30).generate_otp(step)


def login(
    client: TestClient,
    email: str,
    password: str,
    next_url: str = "/account",
    headers: dict[str, str] | None = None,
):
    token = csrf(client, "/login")
    return client.post(
        "/login",
        data={"email": email, "password": password, "csrf_token": token, "next": next_url},
        headers=headers or {},
        follow_redirects=False,
    )
