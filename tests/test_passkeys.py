"""Passkeys: настоящие церемонии WebAuthn против виртуального аутентификатора.

Проверяем не «вызвался ли обработчик», а криптографию: подпись, origin,
challenge, счётчик. Виртуальный ключ (tests/webauthn_emulator.py) собирает
ответы по формату WebAuthn, поэтому ошибка в обвязке ловится так же, как
в браузере.
"""
from __future__ import annotations

import base64
import json
import re

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.config import settings
from app.db import SessionLocal
from app.models import Passkey, SecurityLog

from .conftest import ADMIN_EMAIL, ADMIN_PASSWORD, USER_PASSWORD, login, make_admin, make_user
from .webauthn_emulator import VirtualAuthenticator, b64d, b64e

META_RE = re.compile(r'<meta name="csrf-token" content="([^"]+)">')
ORIGIN = "https://testserver"
RP_ID = "testserver"


def meta_csrf(client: TestClient, path: str) -> str:
    html = client.get(path).text
    match = META_RE.search(html)
    assert match, f"meta csrf-token не найден на {path}"
    return match.group(1)


def begin_registration(client: TestClient, password: str = USER_PASSWORD):
    token = meta_csrf(client, "/account/passkeys")
    return client.post(
        "/account/passkeys/begin",
        json={"password": password},
        headers={"X-CSRF-Token": token},
    )


def complete_registration(client: TestClient, credential: dict):
    token = meta_csrf(client, "/account/passkeys")
    return client.post(
        "/account/passkeys/complete",
        json={"credential": credential},
        headers={"X-CSRF-Token": token},
    )


def begin_login(client: TestClient, email: str | None = None):
    token = meta_csrf(client, "/login")
    payload = {"email": email} if email else {}
    return client.post(
        "/login/passkey/begin",
        json=payload,
        headers={"X-CSRF-Token": token},
    )


def complete_login(client: TestClient, credential: dict, next_url: str = "/account"):
    token = meta_csrf(client, "/login")
    return client.post(
        "/login/passkey/complete",
        json={"credential": credential, "next": next_url},
        headers={"X-CSRF-Token": token},
    )


def register_key(client: TestClient, password: str = USER_PASSWORD) -> VirtualAuthenticator:
    """Полный цикл привязки. Возвращает «устройство» с приватным ключом."""
    response = begin_registration(client, password)
    assert response.status_code == 200, response.text
    options = response.json()["publicKey"]

    device = VirtualAuthenticator(
        rp_id=options["rp"]["id"],
        origin=ORIGIN,
        user_handle=b64d(options["user"]["id"]),
    )
    done = complete_registration(client, device.attestation(options))
    assert done.status_code == 200, done.text
    return device


# ---------------------------------------------------------------------------
# Страница и доступ
# ---------------------------------------------------------------------------
def test_page_requires_login(client: TestClient) -> None:
    response = client.get("/account/passkeys", follow_redirects=False)
    assert response.status_code == 303
    assert response.headers["location"].startswith("/login")


def test_page_lists_nothing_initially(client: TestClient) -> None:
    make_user("pk-page@bakery.test")
    login(client, "pk-page@bakery.test", USER_PASSWORD)
    response = client.get("/account/passkeys")
    assert response.status_code == 200
    assert "ни одного ключа" in response.text
    assert "Добавить passkey" in response.text


def test_begin_requires_session(client: TestClient) -> None:
    token = meta_csrf(client, "/login")
    response = client.post(
        "/account/passkeys/begin",
        json={"password": USER_PASSWORD},
        headers={"X-CSRF-Token": token},
    )
    assert response.status_code == 401
    assert response.json()["ok"] is False


def test_begin_rejects_wrong_password(client: TestClient) -> None:
    make_user("pk-wrong@bakery.test")
    login(client, "pk-wrong@bakery.test", USER_PASSWORD)
    response = begin_registration(client, "not-the-password")
    assert response.status_code == 403
    assert response.json()["error"] == "password"


def test_begin_returns_options_and_challenge_cookie(client: TestClient) -> None:
    make_user("pk-begin@bakery.test")
    login(client, "pk-begin@bakery.test", USER_PASSWORD)
    response = begin_registration(client)
    assert response.status_code == 200

    public_key = response.json()["publicKey"]
    assert public_key["rp"]["id"] == RP_ID
    assert public_key["challenge"]
    assert "pk" in client.cookies
    # Challenge — случайные байты от CSPRNG, а не предсказуемое число.
    assert len(b64d(public_key["challenge"])) >= 32


# ---------------------------------------------------------------------------
# Полный цикл
# ---------------------------------------------------------------------------
def test_registration_and_login(client: TestClient) -> None:
    user_id = make_user("pk-full@bakery.test")
    login(client, "pk-full@bakery.test", USER_PASSWORD)
    device = register_key(client)

    with SessionLocal() as db:
        stored = db.scalar(select(Passkey).where(Passkey.user_id == user_id))
        assert stored is not None
        # В базе только публичный ключ и публичный credential_id.
        assert isinstance(stored.public_key, bytes) and len(stored.public_key) > 40
        assert stored.credential_id == b64e(device.credential_id)
        # Название ключа — PII, значит шифротекст, а не User-Agent открытым текстом.
        assert not stored.label.startswith("Mozilla")

    client.cookies.clear()
    options = begin_login(client).json()["publicKey"]
    response = complete_login(client, device.assertion(options))
    assert response.status_code == 200, response.text
    assert response.json()["ok"] is True

    account = client.get("/account", follow_redirects=False)
    assert account.status_code == 200

    with SessionLocal() as db:
        events = {row.event_type for row in db.scalars(select(SecurityLog)).all()}
    assert "passkey_added" in events
    assert "login_passkey" in events


def test_login_does_not_disclose_registered_keys(client: TestClient) -> None:
    make_user("pk-email@bakery.test")
    login(client, "pk-email@bakery.test", USER_PASSWORD)
    device = register_key(client)
    client.cookies.clear()

    options = begin_login(client).json()["publicKey"]
    # Список ключей пуст даже у аккаунта с ключом: иначе по нему можно было бы
    # перечислять, у кого passkey включён.
    assert not options.get("allowCredentials")
    assert complete_login(client, device.assertion(options)).status_code == 200


def test_admin_passkey_login_is_admin_session(client: TestClient) -> None:
    make_admin()
    login(client, ADMIN_EMAIL, ADMIN_PASSWORD)
    device = register_key(client, ADMIN_PASSWORD)
    client.cookies.clear()

    options = begin_login(client).json()["publicKey"]
    assert complete_login(client, device.assertion(options), next_url="/admin/").status_code == 200

    dashboard = client.get("/admin/", follow_redirects=False)
    assert dashboard.status_code == 200
    assert "Безопасность панели" in dashboard.text


def test_passkey_login_stays_open_after_password_bruteforce(client, monkeypatch):
    """Защищённый путь входа не зависит от ошибок ввода пароля.

    Аноним перебирает пароль админа, но не должен лишить владельца возможности
    войти по passkey — это и есть независимый путь восстановления доступа.
    """
    make_admin()
    login(client, ADMIN_EMAIL, ADMIN_PASSWORD)
    device = register_key(client, ADMIN_PASSWORD)
    client.cookies.clear()

    monkeypatch.setattr("app.routers.auth.client_ip", lambda request: "203.0.113.77")
    for _ in range(settings.admin_login_max_per_account):
        login(client, ADMIN_EMAIL, "wrong-password")
    client.cookies.clear()

    options = begin_login(client).json()["publicKey"]
    response = complete_login(client, device.assertion(options), next_url="/admin/")
    assert response.status_code == 200, response.text
    assert client.get("/admin/", follow_redirects=False).status_code == 200


# ---------------------------------------------------------------------------
# Отказы
# ---------------------------------------------------------------------------
def test_wrong_origin_is_rejected(client: TestClient) -> None:
    make_user("pk-origin@bakery.test")
    login(client, "pk-origin@bakery.test", USER_PASSWORD)
    options = begin_registration(client).json()["publicKey"]

    # Фишинговая копия сайта: та же форма, но другой домен.
    evil = VirtualAuthenticator(rp_id=RP_ID, origin="https://evil.example")
    response = complete_registration(client, evil.attestation(options))
    assert response.status_code == 400

    with SessionLocal() as db:
        assert db.scalar(select(Passkey)) is None


def test_tampered_signature_is_rejected(client: TestClient) -> None:
    make_user("pk-sig@bakery.test")
    login(client, "pk-sig@bakery.test", USER_PASSWORD)
    device = register_key(client)
    client.cookies.clear()

    options = begin_login(client).json()["publicKey"]
    assertion = device.assertion(options)
    raw = bytearray(b64d(assertion["response"]["signature"]))
    raw[-1] ^= 0x01
    assertion["response"]["signature"] = b64e(bytes(raw))

    response = complete_login(client, assertion)
    assert response.status_code == 401
    assert client.get("/account", follow_redirects=False).status_code == 303


def test_replayed_assertion_is_rejected(client: TestClient) -> None:
    make_user("pk-replay@bakery.test")
    login(client, "pk-replay@bakery.test", USER_PASSWORD)
    device = register_key(client)
    client.cookies.clear()

    options = begin_login(client).json()["publicKey"]
    assertion = device.assertion(options)
    assert complete_login(client, assertion).status_code == 200

    client.cookies.clear()
    # Тот же ответ ещё раз: challenge уже израсходован.
    replay = complete_login(client, assertion)
    assert replay.status_code == 400
    assert replay.json()["error"] == "challenge"


def test_unknown_credential_is_rejected(client: TestClient) -> None:
    make_user("pk-unknown@bakery.test")
    login(client, "pk-unknown@bakery.test", USER_PASSWORD)
    register_key(client)
    client.cookies.clear()

    options = begin_login(client).json()["publicKey"]
    stranger = VirtualAuthenticator(rp_id=RP_ID, origin=ORIGIN)
    response = complete_login(client, stranger.assertion(options))
    assert response.status_code == 401


def test_login_begin_does_not_reveal_accounts(client: TestClient) -> None:
    """Неизвестный e-mail и существующий аккаунт получают одинаковый ответ."""
    make_user("pk-known@bakery.test")
    unknown = begin_login(client, "nobody@bakery.test")
    known = begin_login(client, "pk-known@bakery.test")
    assert unknown.status_code == known.status_code == 200
    assert not unknown.json()["publicKey"].get("allowCredentials")
    assert not known.json()["publicKey"].get("allowCredentials")


def test_delete_foreign_passkey_is_404(client: TestClient) -> None:
    make_user("pk-owner@bakery.test")
    login(client, "pk-owner@bakery.test", USER_PASSWORD)
    register_key(client)
    with SessionLocal() as db:
        key_id = db.scalar(select(Passkey.id))

    client.cookies.clear()
    make_user("pk-thief@bakery.test")
    login(client, "pk-thief@bakery.test", USER_PASSWORD)
    token = meta_csrf(client, "/account/passkeys")
    response = client.post(
        f"/account/passkeys/{key_id}/delete",
        data={"csrf_token": token, "password": USER_PASSWORD},
        follow_redirects=False,
    )
    assert response.status_code == 404

    with SessionLocal() as db:
        assert db.scalar(select(Passkey).where(Passkey.id == key_id)) is not None


def test_delete_own_passkey(client: TestClient) -> None:
    user_id = make_user("pk-remove@bakery.test")
    login(client, "pk-remove@bakery.test", USER_PASSWORD)
    register_key(client)
    with SessionLocal() as db:
        key_id = db.scalar(select(Passkey.id).where(Passkey.user_id == user_id))

    token = meta_csrf(client, "/account/passkeys")
    response = client.post(
        f"/account/passkeys/{key_id}/delete",
        data={"csrf_token": token, "password": USER_PASSWORD},
        follow_redirects=False,
    )
    assert response.status_code == 303

    with SessionLocal() as db:
        assert db.scalar(select(Passkey).where(Passkey.id == key_id)) is None


def test_delete_without_password_is_rejected(client: TestClient) -> None:
    user_id = make_user("pk-nopw@bakery.test")
    login(client, "pk-nopw@bakery.test", USER_PASSWORD)
    register_key(client)
    with SessionLocal() as db:
        key_id = db.scalar(select(Passkey.id).where(Passkey.user_id == user_id))

    token = meta_csrf(client, "/account/passkeys")
    response = client.post(
        f"/account/passkeys/{key_id}/delete",
        data={"csrf_token": token},
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert "error=password" in response.headers["location"]

    with SessionLocal() as db:
        assert db.scalar(select(Passkey).where(Passkey.id == key_id)) is not None


# ---------------------------------------------------------------------------
# Режим «только passkey»
# ---------------------------------------------------------------------------
def test_passkey_only_blocks_password_login(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    make_admin()
    login(client, ADMIN_EMAIL, ADMIN_PASSWORD)
    register_key(client, ADMIN_PASSWORD)
    client.cookies.clear()

    monkeypatch.setattr(settings, "admin_passkey_only", True)
    response = login(client, ADMIN_EMAIL, ADMIN_PASSWORD)
    assert response.status_code == 200
    assert "только по passkey" in response.text
    assert client.get("/admin/", follow_redirects=False).status_code in (303, 404)


def test_passkey_only_ignores_admins_without_keys(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    make_admin()
    monkeypatch.setattr(settings, "admin_passkey_only", True)
    # Ключей нет — иначе админ остался бы без входа вообще.
    response = login(client, ADMIN_EMAIL, ADMIN_PASSWORD)
    assert response.status_code == 303
    assert client.get("/admin/", follow_redirects=False).status_code == 200


# ---------------------------------------------------------------------------
# Мелочи протокола
# ---------------------------------------------------------------------------
def test_complete_without_challenge_cookie(client: TestClient) -> None:
    make_user("pk-nochal@bakery.test")
    login(client, "pk-nochal@bakery.test", USER_PASSWORD)
    options = begin_registration(client).json()["publicKey"]
    device = VirtualAuthenticator(RP_ID, ORIGIN)
    credential = device.attestation(options)

    client.cookies.delete("pk")
    response = complete_registration(client, credential)
    assert response.status_code == 400
    assert response.json()["error"] == "challenge"


def test_challenge_cookie_is_httponly(client: TestClient) -> None:
    make_user("pk-cookie@bakery.test")
    login(client, "pk-cookie@bakery.test", USER_PASSWORD)
    response = begin_registration(client)
    assert response.status_code == 200
    raw = response.headers.get_list("set-cookie")
    assert any(cookie.startswith("pk=") and "HttpOnly" in cookie for cookie in raw)


# ---------------------------------------------------------------------------
# Passkey как второй фактор для админки
# ---------------------------------------------------------------------------
def test_admin_with_passkey_opens_panel(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    """Требование «второй фактор» закрывает ключ, а не только TOTP."""
    make_admin()
    login(client, ADMIN_EMAIL, ADMIN_PASSWORD)
    device = register_key(client, ADMIN_PASSWORD)

    monkeypatch.setattr(settings, "require_admin_2fa", True)
    # Пароль больше не даёт админскую сессию: ключ есть, TOTP нет — нужен WebAuthn.
    client.cookies.clear()
    options = begin_login(client).json()["publicKey"]
    assert complete_login(client, device.assertion(options), next_url="/admin/").status_code == 200
    response = client.get("/admin/", follow_redirects=False)
    assert response.status_code == 200, response.text


def test_admin_with_passkey_and_no_totp_cannot_login_with_password_alone(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Наличие passkey не должно разрешать вход по одному паролю."""
    make_admin()
    login(client, ADMIN_EMAIL, ADMIN_PASSWORD)
    register_key(client, ADMIN_PASSWORD)
    client.cookies.clear()

    monkeypatch.setattr(settings, "require_admin_2fa", True)
    response = login(client, ADMIN_EMAIL, ADMIN_PASSWORD)
    assert response.status_code == 200
    assert "только по passkey" in response.text
    assert client.get("/admin/", follow_redirects=False).status_code in (303, 404)


def test_admin_without_second_factor_sent_to_passkeys(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    make_admin()
    login(client, ADMIN_EMAIL, ADMIN_PASSWORD)

    monkeypatch.setattr(settings, "require_admin_2fa", True)
    response = client.get("/admin/", follow_redirects=False)
    assert response.status_code == 303
    assert response.headers["location"] == "/account/passkeys?required=1"

    page = client.get("/account/passkeys?required=1")
    assert page.status_code == 200
    assert "Второй фактор обязателен" in page.text


def test_regular_user_gets_404_not_2fa_redirect(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Требование 2FA не должно выдавать существование админки покупателю.

    Раньше проверка второго фактора шла ДО проверки роли: обычный человек без
    2FA получал редирект на настройку вместо 404 — то есть узнавал, что раздел
    есть. Теперь сначала роль, потом второй фактор.
    """
    make_user("plain-user@bakery.test")
    login(client, "plain-user@bakery.test", USER_PASSWORD)

    monkeypatch.setattr(settings, "require_admin_2fa", True)
    response = client.get("/admin/", follow_redirects=False)
    assert response.status_code == 404
    assert "location" not in response.headers
