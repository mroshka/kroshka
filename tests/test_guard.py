"""Тесты «Крошка Guard»: доверенные устройства поверх TOTP.

Что здесь защищается:
  * без галочки «запомнить» код спрашивается при каждом входе;
  * с галочкой — только на этом браузере и только для этого пользователя;
  * подмена/просрочка/отзыв токена возвращают экран кода;
  * чужой device_id даёт 404 (IDOR), а не «отказано»;
  * смена пароля и отключение Guard снимают доверие со всех устройств;
  * в БД нет ни токена, ни открытого названия устройства.
"""
from __future__ import annotations

import re
from datetime import timedelta

import pyotp
import pytest
from sqlalchemy import select

from app import guard
from app.auth import find_user_by_email
from app.config import settings
from app.db import SessionLocal
from app.models import AuditLog, SecurityLog, TrustedDevice, utcnow

from .conftest import USER_PASSWORD, csrf, login, make_user

EMAIL = "guard@bakery.test"
OTHER = "guard-other@bakery.test"
SECRET_RE = re.compile(r'id="totp-secret">([A-Z2-7]+)</code>')

CHROME_MAC = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
)


@pytest.fixture(autouse=True)
def _clean_cookies(client):
    """TestClient живёт всю сессию, cookie между тестами переносить нельзя."""
    client.cookies.clear()
    yield
    client.cookies.clear()


# ---------------------------------------------------------------------------
# Обвязка
# ---------------------------------------------------------------------------
def _logout(client) -> None:
    token = csrf(client, "/account")
    client.post("/logout", data={"csrf_token": token}, follow_redirects=False)


def _reset_step(email: str = EMAIL) -> None:
    """Снимает защиту от повтора кода: в тестах мы входим чаще, чем раз в 30 с."""
    with SessionLocal() as session:
        user = find_user_by_email(session, email)
        assert user is not None
        user.totp_last_step = None
        session.commit()


def _enable_2fa(client, email: str = EMAIL, password: str = USER_PASSWORD) -> str:
    login(client, email, password)
    token = csrf(client, "/account")
    r = client.post("/account/2fa/start", data={"password": password, "csrf_token": token})
    assert r.status_code == 200, r.text
    secret = SECRET_RE.search(r.text).group(1)

    token = csrf(client, "/account")
    r = client.post("/account/2fa/enable", data={"code": pyotp.TOTP(secret).now(), "csrf_token": token})
    assert r.status_code == 200, r.text
    _logout(client)
    return secret


def _submit_code(client, secret: str, *, remember: bool = False, headers: dict | None = None):
    _reset_step()
    token = csrf(client, "/login/2fa")
    data = {"code": pyotp.TOTP(secret).now(), "csrf_token": token, "next": "/account"}
    if remember:
        data["remember"] = "1"
    return client.post("/login/2fa", data=data, follow_redirects=False, headers=headers or {})


def _trust_device(client, secret: str, *, headers: dict | None = None) -> None:
    """Вход + верный код + галочка «запомнить». После — сессия и cookie доверия."""
    login(client, EMAIL, USER_PASSWORD)
    r = _submit_code(client, secret, remember=True, headers=headers)
    assert r.status_code == 303, r.text
    _logout(client)


def _devices(email: str = EMAIL) -> list[TrustedDevice]:
    with SessionLocal() as session:
        user = find_user_by_email(session, email)
        assert user is not None
        rows = session.scalars(
            select(TrustedDevice).where(TrustedDevice.user_id == user.id).order_by(TrustedDevice.id)
        ).all()
        for row in rows:
            session.expunge(row)
        return rows


def _guard_cookie(client) -> str:
    return client.cookies.get(guard.COOKIE_NAME) or ""


# ---------------------------------------------------------------------------
# 1. Основной сценарий
# ---------------------------------------------------------------------------
def test_trusted_device_skips_second_factor(client):
    make_user(EMAIL)
    secret = _enable_2fa(client)

    _trust_device(client, secret)
    assert _guard_cookie(client), "cookie доверия не выдана"

    # Повторный вход: пароль — и сразу кабинет, без экрана кода.
    r = login(client, EMAIL, USER_PASSWORD)
    assert r.status_code == 303
    assert r.headers["location"] == "/account"
    assert client.get("/account").status_code == 200


def test_without_remember_code_is_asked_every_time(client):
    make_user(EMAIL)
    secret = _enable_2fa(client)

    login(client, EMAIL, USER_PASSWORD)
    r = _submit_code(client, secret, remember=False)
    assert r.status_code == 303
    assert not _guard_cookie(client)
    _logout(client)

    r = login(client, EMAIL, USER_PASSWORD)
    assert r.headers["location"].startswith("/login/2fa")


def test_guard_cookie_flags(client):
    make_user(EMAIL)
    secret = _enable_2fa(client)
    _trust_device(client, secret)

    cookie = next(c for c in client.cookies.jar if c.name == guard.COOKIE_NAME)
    assert cookie.has_nonstandard_attr("HttpOnly")
    assert cookie._rest.get("SameSite", "").lower() == "lax"
    # Флаг Secure ставится всегда: браузер не отдаст cookie по http
    # (исключение — localhost, где разработка и идёт).
    assert cookie.secure is True


def test_trusted_device_records_label_and_audit(client):
    make_user(EMAIL)
    secret = _enable_2fa(client)
    _trust_device(client, secret, headers={"user-agent": CHROME_MAC})

    devices = _devices()
    assert len(devices) == 1
    assert devices[0].label_plain == "Chrome · macOS"

    # Вход с того же отпечатка — отдельное событие в обоих журналах.
    token = csrf(client, "/login")
    client.post(
        "/login",
        data={"email": EMAIL, "password": USER_PASSWORD, "csrf_token": token},
        headers={"user-agent": CHROME_MAC},
        follow_redirects=False,
    )

    with SessionLocal() as session:
        audit_events = [row.event for row in session.scalars(select(AuditLog)).all()]
        security_events = [row.event_type for row in session.scalars(select(SecurityLog)).all()]

    assert "2fa.device_trusted" in audit_events
    assert "login.2fa.trusted" in audit_events
    assert "login_trusted_device" in security_events


# ---------------------------------------------------------------------------
# 2. Чужая cookie и подделка
# ---------------------------------------------------------------------------
def test_guard_cookie_does_not_work_for_another_user(client):
    make_user(EMAIL)
    make_user(OTHER)
    # У второго аккаунта тоже включён Guard: иначе он вошёл бы по паролю
    # и тест ничего не проверил.
    _enable_2fa(client, OTHER)
    secret = _enable_2fa(client)
    _trust_device(client, secret)

    # Cookie доверия осталась, но входим под другим аккаунтом.
    r = login(client, OTHER, USER_PASSWORD)
    assert r.status_code == 303
    assert r.headers["location"].startswith("/login/2fa")


def test_tampered_token_is_rejected(client):
    make_user(EMAIL)
    secret = _enable_2fa(client)
    _trust_device(client, secret)

    device_id = _devices()[0].id
    client.cookies.set(guard.COOKIE_NAME, f"{device_id}.{'A' * 43}")

    r = login(client, EMAIL, USER_PASSWORD)
    assert r.headers["location"].startswith("/login/2fa")


def test_trusted_cookie_does_not_bypass_2fa_on_another_browser(client):
    """Украденная cookie без того же отпечатка браузера не пропускает второй фактор."""
    make_user(EMAIL)
    secret = _enable_2fa(client)
    _trust_device(client, secret, headers={"user-agent": CHROME_MAC, "accept-language": "ru-RU"})
    assert _guard_cookie(client)

    token = csrf(client, "/login")
    r = client.post(
        "/login",
        data={"email": EMAIL, "password": USER_PASSWORD, "csrf_token": token},
        headers={"user-agent": "Another browser", "accept-language": "en-US"},
        follow_redirects=False,
    )
    assert r.status_code == 303
    assert r.headers["location"].startswith("/login/2fa")


def test_unknown_device_id_is_rejected(client):
    make_user(EMAIL)
    _enable_2fa(client)
    client.cookies.set(guard.COOKIE_NAME, f"{'0' * 32}.{'A' * 43}")

    r = login(client, EMAIL, USER_PASSWORD)
    assert r.headers["location"].startswith("/login/2fa")


def test_expired_device_asks_code_again(client):
    make_user(EMAIL)
    secret = _enable_2fa(client)
    _trust_device(client, secret)

    with SessionLocal() as session:
        row = session.scalar(select(TrustedDevice))
        row.expires_at = utcnow() - timedelta(minutes=1)
        session.commit()

    r = login(client, EMAIL, USER_PASSWORD)
    assert r.headers["location"].startswith("/login/2fa")


# ---------------------------------------------------------------------------
# 3. Управление устройствами
# ---------------------------------------------------------------------------
def test_guard_page_requires_login(client):
    r = client.get("/account/guard", follow_redirects=False)
    assert r.status_code == 303
    assert r.headers["location"].startswith("/login")


def test_guard_page_lists_devices(client):
    make_user(EMAIL)
    secret = _enable_2fa(client)
    _trust_device(client, secret, headers={"user-agent": CHROME_MAC})

    login(client, EMAIL, USER_PASSWORD, headers={"user-agent": CHROME_MAC})  # тот же браузер: без кода
    html = client.get("/account/guard").text

    assert "Chrome · macOS" in html
    assert "Снять доверие" in html


def test_revoke_device_makes_code_required(client):
    make_user(EMAIL)
    secret = _enable_2fa(client)
    _trust_device(client, secret)
    device_id = _devices()[0].id

    login(client, EMAIL, USER_PASSWORD)
    token = csrf(client, "/account/guard")
    r = client.post(
        f"/account/guard/devices/{device_id}/revoke",
        data={"csrf_token": token},
        follow_redirects=False,
    )
    assert r.status_code == 303
    _logout(client)

    r = login(client, EMAIL, USER_PASSWORD)
    assert r.headers["location"].startswith("/login/2fa")


def test_revoke_someone_elses_device_is_404(client):
    make_user(EMAIL)
    make_user(OTHER)
    secret = _enable_2fa(client)
    _trust_device(client, secret)
    device_id = _devices()[0].id

    login(client, OTHER, USER_PASSWORD)  # у OTHER Guard выключен — сессия полная
    token = csrf(client, "/account")
    r = client.post(
        f"/account/guard/devices/{device_id}/revoke",
        data={"csrf_token": token},
        follow_redirects=False,
    )
    assert r.status_code == 404

    # Устройство первого пользователя осталось действующим.
    with SessionLocal() as session:
        assert session.get(TrustedDevice, device_id).revoked_at is None


def test_revoke_all_keeps_current_browser(client):
    make_user(EMAIL)
    secret = _enable_2fa(client)
    _trust_device(client, secret)

    # Второе устройство появляется «из прошлого» — например, старый ноутбук.
    with SessionLocal() as session:
        user = find_user_by_email(session, EMAIL)
        assert user is not None
        stale = TrustedDevice(
            id="f" * 32,
            user_id=user.id,
            token_hash="0" * 64,
            device_key="stale",
            expires_at=utcnow() + timedelta(days=10),
        )
        stale.set_label("Firefox · Windows")
        session.add(stale)
        session.commit()

    login(client, EMAIL, USER_PASSWORD)  # текущий браузер доверенный
    token = csrf(client, "/account/guard")
    r = client.post("/account/guard/devices/revoke-all", data={"csrf_token": token}, follow_redirects=False)
    assert r.status_code == 303

    with SessionLocal() as session:
        stale = session.get(TrustedDevice, "f" * 32)
        assert stale.revoked_at is not None
        current = session.scalar(select(TrustedDevice).where(TrustedDevice.id != "f" * 32))
        assert current is not None and current.revoked_at is None

    # Текущий браузер по-прежнему входит без кода.
    _logout(client)
    r = login(client, EMAIL, USER_PASSWORD)
    assert r.headers["location"] == "/account"


# ---------------------------------------------------------------------------
# 4. Доверие снимается вместе с изменением способа входа
# ---------------------------------------------------------------------------
def test_password_change_untrusts_all_devices(client):
    make_user(EMAIL)
    secret = _enable_2fa(client)
    _trust_device(client, secret)

    login(client, EMAIL, USER_PASSWORD)
    token = csrf(client, "/account")
    r = client.post(
        "/account/password",
        data={
            "current_password": USER_PASSWORD,
            "new_password": "Brand-New-Passphrase-77",
            "new_password2": "Brand-New-Passphrase-77",
            "csrf_token": token,
        },
        follow_redirects=False,
    )
    assert r.status_code == 303
    assert all(d.revoked_at is not None for d in _devices())

    _logout(client)
    r = login(client, EMAIL, "Brand-New-Passphrase-77")
    assert r.headers["location"].startswith("/login/2fa")


def test_disable_guard_untrusts_all_devices(client):
    make_user(EMAIL)
    secret = _enable_2fa(client)
    _trust_device(client, secret)

    login(client, EMAIL, USER_PASSWORD)
    _reset_step()
    token = csrf(client, "/account")
    r = client.post(
        "/account/2fa/disable",
        data={
            "password": USER_PASSWORD,
            "code": pyotp.TOTP(secret).now(),
            "csrf_token": token,
        },
        follow_redirects=False,
    )
    assert r.status_code == 303
    assert all(d.revoked_at is not None for d in _devices())


# ---------------------------------------------------------------------------
# 5. В базе нет ни токена, ни названия устройства
# ---------------------------------------------------------------------------
def test_no_plaintext_device_secrets_in_database(client):
    make_user(EMAIL)
    secret = _enable_2fa(client)
    _trust_device(client, secret, headers={"user-agent": CHROME_MAC})

    raw_token = _guard_cookie(client).split(".", 1)[1]
    from app.db import engine

    raw = b""
    for suffix in ("", "-wal"):
        try:
            with open(engine.url.database + suffix, "rb") as fh:
                raw += fh.read()
        except FileNotFoundError:
            pass

    assert raw_token.encode() not in raw
    assert b"Chrome" not in raw
    assert "Неизвестное устройство".encode() not in raw

    with SessionLocal() as session:
        device = session.scalar(select(TrustedDevice))
        assert device is not None
        assert device.label.startswith("p1.")
        assert device.token_hash != raw_token
        assert len(device.token_hash) == 64


def test_cookie_is_not_a_session_token(client):
    """Cookie доверия не должна приниматься как сессионная и наоборот."""
    make_user(EMAIL)
    secret = _enable_2fa(client)
    _trust_device(client, secret)
    guard_value = _guard_cookie(client)

    client.cookies.set("sid", guard_value)
    r = client.get("/account", follow_redirects=False)
    assert r.status_code == 303
