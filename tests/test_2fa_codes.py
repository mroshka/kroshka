"""Второй фактор без приложения: вход по списку одноразовых кодов.

Проверяем и удобство (ничего скачивать не нужно), и безопасность:
код одноразовый, отключение требует пароля и кода, TOTP-секрет не создаётся.
"""
from __future__ import annotations

import re

from sqlalchemy import select

from app.db import SessionLocal
from app.models import BackupCode, User

from .conftest import USER_PASSWORD, csrf, login, make_user

CODES_RE = re.compile(r"<code>([A-F0-9]{4}-[A-F0-9]{4})</code>")


def _user(email: str) -> User:
    with SessionLocal() as session:
        user = session.scalar(select(User).where(User.email == email))
        assert user is not None
        session.expunge(user)
        return user


def _logout(client) -> None:
    token = csrf(client, "/account")
    client.post("/logout", data={"csrf_token": token}, follow_redirects=False)


def _enable_by_codes(client, email: str, password: str = USER_PASSWORD) -> list[str]:
    """Включает второй фактор способом «список кодов». Возвращает коды."""
    login(client, email, password)
    token = csrf(client, "/account/2fa/setup")
    response = client.post(
        "/account/2fa/enable-codes",
        data={"password": password, "csrf_token": token},
        follow_redirects=False,
    )
    assert response.status_code == 200, response.text
    codes = CODES_RE.findall(response.text)
    assert len(codes) == 10
    return codes


def _submit_code(client, code: str, next_url: str = "/account"):
    token = csrf(client, "/login/2fa")
    return client.post(
        "/login/2fa",
        data={"code": code, "csrf_token": token, "next": next_url},
        follow_redirects=False,
    )


# ---------------------------------------------------------------------------
# Подключение
# ---------------------------------------------------------------------------
def test_setup_page_offers_both_methods(client):
    """На странице должны быть оба способа: иначе выбор — не выбор."""
    make_user("c1@bakery.test")
    login(client, "c1@bakery.test", USER_PASSWORD)

    page = client.get("/account/2fa/setup").text

    assert "Список кодов" in page
    assert "Приложение-аутентификатор" in page
    assert "/account/2fa/enable-codes" in page
    assert "/account/2fa/enable" in page


def test_enable_by_codes_gives_ten_codes_and_stores_hashes(client):
    make_user("c2@bakery.test")

    codes = _enable_by_codes(client, "c2@bakery.test")

    user = _user("c2@bakery.test")
    assert user.totp_enabled is True
    assert user.twofa_kind == "codes"
    # TOTP-секрет для этого способа не нужен
    assert user.totp_secret is None

    with SessionLocal() as session:
        rows = session.scalars(select(BackupCode).where(BackupCode.user_id == user.id)).all()
        stored = {row.code_hash for row in rows}
    assert len(stored) == 10
    # В базе только хеши: сами коды не сохраняются
    for code in codes:
        assert code not in stored


def test_enable_by_codes_requires_password(client):
    """Одной угнанной сессии недостаточно, чтобы включить 2FA и запереть владельца."""
    make_user("c3@bakery.test")
    login(client, "c3@bakery.test", USER_PASSWORD)

    token = csrf(client, "/account/2fa/setup")
    response = client.post(
        "/account/2fa/enable-codes",
        data={"password": "not-the-password", "csrf_token": token},
        follow_redirects=False,
    )

    assert response.status_code == 303
    assert _user("c3@bakery.test").totp_enabled is False


# ---------------------------------------------------------------------------
# Вход
# ---------------------------------------------------------------------------
def test_login_needs_a_code(client):
    make_user("c4@bakery.test")
    _enable_by_codes(client, "c4@bakery.test")
    _logout(client)

    response = login(client, "c4@bakery.test", USER_PASSWORD)

    assert response.status_code == 303
    assert response.headers["location"].startswith("/login/2fa")
    # Пароля мало: кабинет по-прежнему закрыт
    assert client.get("/account", follow_redirects=False).status_code == 303
    # И страница объясняет, что делать, без упоминания приложения
    page = client.get("/login/2fa").text
    assert "код из списка" in page.lower()
    assert "Google Authenticator" not in page


def test_login_with_listed_code_succeeds(client):
    make_user("c5@bakery.test")
    codes = _enable_by_codes(client, "c5@bakery.test")
    _logout(client)

    login(client, "c5@bakery.test", USER_PASSWORD)
    response = _submit_code(client, codes[0])

    assert response.status_code == 303
    assert response.headers["location"] == "/account"
    assert client.get("/account").status_code == 200


def test_code_is_one_time(client):
    """Повторно предъявить тот же код нельзя — иначе это не второй фактор."""
    make_user("c6@bakery.test")
    codes = _enable_by_codes(client, "c6@bakery.test")
    _logout(client)

    login(client, "c6@bakery.test", USER_PASSWORD)
    assert _submit_code(client, codes[0]).status_code == 303
    _logout(client)

    login(client, "c6@bakery.test", USER_PASSWORD)
    response = _submit_code(client, codes[0])

    assert response.status_code == 200
    assert "Неверный код" in response.text
    assert client.get("/account", follow_redirects=False).status_code == 303


def test_wrong_code_is_rejected(client):
    make_user("c7@bakery.test")
    _enable_by_codes(client, "c7@bakery.test")
    _logout(client)

    login(client, "c7@bakery.test", USER_PASSWORD)
    response = _submit_code(client, "ZZZZ-ZZZZ")

    assert response.status_code == 200
    assert "Неверный код" in response.text


def test_codes_left_counter_drops(client):
    make_user("c8@bakery.test")
    codes = _enable_by_codes(client, "c8@bakery.test")

    assert "Осталось неиспользованных: 10" in client.get("/account").text

    _logout(client)
    login(client, "c8@bakery.test", USER_PASSWORD)
    _submit_code(client, codes[0])

    assert "Осталось неиспользованных: 9" in client.get("/account").text


# ---------------------------------------------------------------------------
# Отключение и перевыпуск
# ---------------------------------------------------------------------------
def test_disable_requires_password_and_unused_code(client):
    make_user("c9@bakery.test")
    codes = _enable_by_codes(client, "c9@bakery.test")

    token = csrf(client, "/account")
    # только пароль — мало
    client.post("/account/2fa/disable", data={"password": USER_PASSWORD, "code": "", "csrf_token": token})
    assert _user("c9@bakery.test").totp_enabled is True

    # пароль + неверный код — тоже мало
    client.post(
        "/account/2fa/disable",
        data={"password": USER_PASSWORD, "code": "AAAA-BBBB", "csrf_token": token},
    )
    assert _user("c9@bakery.test").totp_enabled is True

    # пароль + настоящий код из списка — отключается
    client.post(
        "/account/2fa/disable",
        data={"password": USER_PASSWORD, "code": codes[3], "csrf_token": token},
    )
    user = _user("c9@bakery.test")
    assert user.totp_enabled is False
    assert user.twofa_kind == ""

    with SessionLocal() as session:
        left = session.scalars(select(BackupCode).where(BackupCode.user_id == user.id)).all()
    assert left == [], "коды должны удаляться вместе с отключением"


def test_regenerate_replaces_codes(client):
    make_user("c10@bakery.test")
    old_codes = _enable_by_codes(client, "c10@bakery.test")

    token = csrf(client, "/account")
    response = client.post(
        "/account/2fa/backup-codes",
        data={"password": USER_PASSWORD, "csrf_token": token},
    )
    assert response.status_code == 200
    new_codes = CODES_RE.findall(response.text)
    assert len(new_codes) == 10
    assert not set(old_codes) & set(new_codes)

    _logout(client)
    login(client, "c10@bakery.test", USER_PASSWORD)
    # старый код больше не действует
    assert "Неверный код" in _submit_code(client, old_codes[0]).text
    # новый — действует
    assert _submit_code(client, new_codes[0]).status_code == 303
