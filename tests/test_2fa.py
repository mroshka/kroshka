"""Тесты двухфакторной аутентификации (TOTP + резервные коды)."""
from __future__ import annotations

import re

import pyotp
from sqlalchemy import select

from app.db import SessionLocal
from app.models import BackupCode, User

from .conftest import USER_PASSWORD, csrf, login, make_user

CODES_RE = re.compile(r"<code>([A-F0-9]{4}-[A-F0-9]{4})</code>")


def _secret(email: str) -> str:
    with SessionLocal() as session:
        user = session.scalar(select(User).where(User.email == email))
        assert user is not None and user.totp_secret
        return user.totp_secret


def _user(email: str) -> User:
    with SessionLocal() as session:
        user = session.scalar(select(User).where(User.email == email))
        assert user is not None
        session.expunge(user)
        return user


def _code(email: str) -> str:
    return pyotp.TOTP(_secret(email)).now()


def _enable_2fa(client, email: str) -> list[str]:
    """Полный цикл подключения. Возвращает резервные коды."""
    login(client, email, USER_PASSWORD)
    assert client.get("/account/2fa/setup").status_code == 200
    token = csrf(client, "/account")
    r = client.post("/account/2fa/enable", data={"code": _code(email), "csrf_token": token})
    assert r.status_code == 200
    codes = CODES_RE.findall(r.text)
    assert len(codes) == 10
    return codes


def _logout(client) -> None:
    token = csrf(client, "/account")
    client.post("/logout", data={"csrf_token": token}, follow_redirects=False)


# ---------------------------------------------------------------------------
# Подключение
# ---------------------------------------------------------------------------
def test_setup_page_shows_secret_and_qr(client):
    make_user("totp1@bakery.test")
    login(client, "totp1@bakery.test", USER_PASSWORD)

    r = client.get("/account/2fa/setup")
    assert r.status_code == 200
    assert _secret("totp1@bakery.test") in r.text

    qr = client.get("/account/2fa/qr.png")
    assert qr.status_code == 200
    assert qr.headers["content-type"] == "image/png"
    assert qr.content[:8] == b"\x89PNG\r\n\x1a\n"


def test_enable_2fa_stores_hashes_not_plaintext(client):
    make_user("totp2@bakery.test")
    codes = _enable_2fa(client, "totp2@bakery.test")

    user = _user("totp2@bakery.test")
    assert user.totp_enabled is True
    assert user.totp_confirmed_at is not None

    with SessionLocal() as session:
        stored = session.scalars(select(BackupCode).where(BackupCode.user_id == user.id)).all()
        assert len(stored) == 10
        hashes = {row.code_hash for row in stored}
        # ни один код не лежит в открытом виде
        for code in codes:
            assert code not in hashes
            assert len(code) != len(next(iter(hashes)))


def test_enable_2fa_rejects_wrong_code(client):
    make_user("totp3@bakery.test")
    login(client, "totp3@bakery.test", USER_PASSWORD)
    client.get("/account/2fa/setup")
    token = csrf(client, "/account")

    r = client.post("/account/2fa/enable", data={"code": "000000", "csrf_token": token})
    assert r.status_code == 200
    assert "Код не подошёл" in r.text
    assert _user("totp3@bakery.test").totp_enabled is False


# ---------------------------------------------------------------------------
# Вход
# ---------------------------------------------------------------------------
def test_login_without_code_gives_only_pending_session(client):
    make_user("totp4@bakery.test")
    _enable_2fa(client, "totp4@bakery.test")
    _logout(client)

    r = login(client, "totp4@bakery.test", USER_PASSWORD)
    assert r.status_code == 303
    assert r.headers["location"].startswith("/login/2fa")

    # полусессия не даёт доступа к личному кабинету
    assert client.get("/account", follow_redirects=False).status_code == 303


def test_login_with_valid_code_succeeds(client):
    make_user("totp5@bakery.test")
    _enable_2fa(client, "totp5@bakery.test")
    _logout(client)

    login(client, "totp5@bakery.test", USER_PASSWORD)
    token = csrf(client, "/login/2fa")
    r = client.post(
        "/login/2fa",
        data={"code": _code("totp5@bakery.test"), "csrf_token": token, "next": "/account"},
        follow_redirects=False,
    )
    assert r.status_code == 303
    assert r.headers["location"] == "/account"
    assert client.get("/account").status_code == 200


def test_login_with_wrong_code_stays_on_step_two(client):
    make_user("totp6@bakery.test")
    _enable_2fa(client, "totp6@bakery.test")
    _logout(client)

    login(client, "totp6@bakery.test", USER_PASSWORD)
    token = csrf(client, "/login/2fa")
    r = client.post("/login/2fa", data={"code": "111111", "csrf_token": token})
    assert r.status_code == 200
    assert "Неверный код" in r.text
    assert client.get("/account", follow_redirects=False).status_code == 303


def test_used_code_cannot_be_replayed(client):
    """Перехваченный код нельзя предъявить второй раз в том же окне."""
    make_user("totp7@bakery.test")
    _enable_2fa(client, "totp7@bakery.test")
    _logout(client)

    code = _code("totp7@bakery.test")

    login(client, "totp7@bakery.test", USER_PASSWORD)
    token = csrf(client, "/login/2fa")
    ok = client.post("/login/2fa", data={"code": code, "csrf_token": token, "next": "/account"},
                     follow_redirects=False)
    assert ok.status_code == 303 and ok.headers["location"] == "/account"

    _logout(client)
    login(client, "totp7@bakery.test", USER_PASSWORD)
    token = csrf(client, "/login/2fa")
    replay = client.post("/login/2fa", data={"code": code, "csrf_token": token})
    assert replay.status_code == 200
    assert "Неверный код" in replay.text
    assert client.get("/account", follow_redirects=False).status_code == 303


def test_backup_code_works_once(client):
    make_user("totp8@bakery.test")
    codes = _enable_2fa(client, "totp8@bakery.test")
    _logout(client)

    backup = codes[0]

    login(client, "totp8@bakery.test", USER_PASSWORD)
    token = csrf(client, "/login/2fa")
    first = client.post("/login/2fa", data={"code": backup, "csrf_token": token, "next": "/account"},
                        follow_redirects=False)
    assert first.status_code == 303 and first.headers["location"] == "/account"

    _logout(client)
    login(client, "totp8@bakery.test", USER_PASSWORD)
    token = csrf(client, "/login/2fa")
    second = client.post("/login/2fa", data={"code": backup, "csrf_token": token})
    assert second.status_code == 200
    assert "Неверный код" in second.text


def test_too_many_wrong_codes_kill_pending_session(client):
    make_user("totp9@bakery.test")
    _enable_2fa(client, "totp9@bakery.test")
    _logout(client)

    login(client, "totp9@bakery.test", USER_PASSWORD)
    last = None
    for _ in range(6):
        token = csrf(client, "/login/2fa") if client.get("/login/2fa", follow_redirects=False).status_code == 200 else None
        if token is None:
            break
        last = client.post("/login/2fa", data={"code": "222222", "csrf_token": token},
                           follow_redirects=False)

    # после исчерпания попыток пользователя отправляют на вход заново
    assert client.get("/login/2fa", follow_redirects=False).status_code == 303
    assert client.get("/account", follow_redirects=False).status_code == 303


def test_pending_session_expires_fast(client):
    make_user("totp10@bakery.test")
    _enable_2fa(client, "totp10@bakery.test")
    _logout(client)
    login(client, "totp10@bakery.test", USER_PASSWORD)

    from app.db import SessionLocal as SL
    from app.models import UserSession
    from app.models import utcnow

    with SL() as session:
        sess = session.scalar(select(UserSession).where(UserSession.verified.is_(False)))
        assert sess is not None
        # живёт минуты, а не часы
        assert (sess.expires_at - utcnow()).total_seconds() <= 6 * 60


# ---------------------------------------------------------------------------
# Отключение
# ---------------------------------------------------------------------------
def test_disable_requires_password_and_code(client):
    make_user("totp11@bakery.test")
    _enable_2fa(client, "totp11@bakery.test")

    token = csrf(client, "/account")
    # только пароль — отказ
    r1 = client.post("/account/2fa/disable", data={"password": USER_PASSWORD, "code": "000000", "csrf_token": token},
                     follow_redirects=False)
    assert r1.status_code == 303
    assert _user("totp11@bakery.test").totp_enabled is True

    # пароль + верный код — отключено
    client.post(
        "/account/2fa/disable",
        data={"password": USER_PASSWORD, "code": _code("totp11@bakery.test"), "csrf_token": token},
        follow_redirects=False,
    )
    user = _user("totp11@bakery.test")
    assert user.totp_enabled is False
    assert user.totp_secret is None

    with SessionLocal() as session:
        assert session.scalars(select(BackupCode).where(BackupCode.user_id == user.id)).all() == []


def test_qr_not_available_after_enable(client):
    make_user("totp12@bakery.test")
    _enable_2fa(client, "totp12@bakery.test")
    assert client.get("/account/2fa/qr.png").status_code == 404
