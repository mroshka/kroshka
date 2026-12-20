"""Один администратор: владелец ровно один, повышение прав через веб невозможно."""
from __future__ import annotations

import re

import pyotp
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from app import crypto, twofa
from app.auth import find_user_by_email
from app.db import SessionLocal
from app.main import app
from app.models import ALL_PERMISSIONS, AuditLog, Product, User, UserSession, permissions_for
from app.security import hash_password

from .conftest import ADMIN_EMAIL, ADMIN_PASSWORD, USER_PASSWORD, csrf, login, make_admin, make_product, make_user, sudo

CSRF_RE = re.compile(r'name="csrf_token" value="([^"]+)"')


def test_admin_is_single_owner_with_all_permissions(client):
    admin_id = make_admin()
    with SessionLocal() as db:
        admin = db.get(User, admin_id)
        assert admin.role == "admin"
        # Должность владельца всегда superadmin, даже если её пытались задать иную.
        assert admin.staff_role == "superadmin"
        assert permissions_for(admin) == ALL_PERMISSIONS
        assert permissions_for(User.build(
            email="buyer@bakery.test",
            password_hash=hash_password(USER_PASSWORD),
            display_name="Покупатель",
        )) == frozenset()


def test_database_forbids_second_admin(client):
    """Частичный уникальный индекс не даёт вставить второго админа даже в обход кода."""
    make_admin()
    with SessionLocal() as db:
        second = User.build(
            email="second-admin@bakery.test",
            password_hash=hash_password(ADMIN_PASSWORD),
            display_name="Второй",
            role="admin",
        )
        db.add(second)
        with pytest.raises(IntegrityError):
            db.commit()
        db.rollback()


def test_users_page_has_no_role_controls(client):
    make_admin()
    make_user("buyer-page@bakery.test")
    login(client, ADMIN_EMAIL, ADMIN_PASSWORD, next_url="/admin/")
    html = client.get("/admin/users").text
    assert 'name="role"' not in html
    assert 'name="staff_role"' not in html
    assert "владелец" in html
    assert "единственный администратор" in html
    assert "Заблокировать" in html


def test_promotion_attempt_is_denied_and_audited(client):
    """Дописанные в POST role=admin / staff_role не работают: отказ + запись в журнал."""
    make_admin()
    target_id = make_user("promote-me@bakery.test")
    login(client, ADMIN_EMAIL, ADMIN_PASSWORD, next_url="/admin/")
    sudo(client, ADMIN_PASSWORD)
    token = csrf(client, "/admin/users")

    r = client.post(
        f"/admin/users/{target_id}",
        data={
            "role": "admin",
            "staff_role": "content_editor",
            "is_active": "on",
            "csrf_token": token,
        },
        follow_redirects=False,
    )
    assert r.status_code == 303

    with SessionLocal() as db:
        target = db.get(User, target_id)
        assert target.role == "user"
        assert target.staff_role is None
        denied = db.scalar(
            select(AuditLog).where(
                AuditLog.event == "admin.user.escalation_denied", AuditLog.outcome == "deny"
            )
        )
        assert denied is not None
        assert "single-admin policy" in denied.detail
        # Второго администратора в базе нет.
        assert db.query(User).filter(User.role == "admin").count() == 1


def test_admin_can_block_and_unblock_customer(client):
    admin_id = make_admin()
    target_id = make_user("block-me@bakery.test")

    other = TestClient(app, base_url="https://testserver")
    try:
        assert login(other, "block-me@bakery.test", USER_PASSWORD).status_code == 303
        assert other.get("/account").status_code == 200
    finally:
        other.close()

    login(client, ADMIN_EMAIL, ADMIN_PASSWORD, next_url="/admin/")
    sudo(client, ADMIN_PASSWORD)
    token = csrf(client, "/admin/users")

    r = client.post(
        f"/admin/users/{target_id}",
        data={"is_active": "off", "csrf_token": token},
        follow_redirects=False,
    )
    assert r.status_code == 303
    with SessionLocal() as db:
        target = db.get(User, target_id)
        assert target.is_active is False
        active = db.scalars(
            select(UserSession).where(
                UserSession.user_id == target_id, UserSession.revoked_at.is_(None)
            )
        ).all()
        assert active == []

    token = csrf(client, "/admin/users")
    r = client.post(
        f"/admin/users/{target_id}",
        data={"is_active": "on", "csrf_token": token},
        follow_redirects=False,
    )
    assert r.status_code == 303
    with SessionLocal() as db:
        assert db.get(User, target_id).is_active is True
        # Владелец не пострадал.
        assert db.get(User, admin_id).role == "admin"


def test_owner_account_cannot_be_blocked_or_demoted(client):
    admin_id = make_admin()
    login(client, ADMIN_EMAIL, ADMIN_PASSWORD, next_url="/admin/")
    sudo(client, ADMIN_PASSWORD)
    token = csrf(client, "/admin/users")

    for payload in (
        {"role": "user", "csrf_token": token},
        {"is_active": "off", "csrf_token": token},
    ):
        r = client.post(f"/admin/users/{admin_id}", data=payload, follow_redirects=False)
        assert r.status_code == 303

    with SessionLocal() as db:
        admin = db.get(User, admin_id)
        assert admin.role == "admin"
        assert admin.is_active is True
        denied = db.scalars(
            select(AuditLog).where(
                AuditLog.event == "admin.user.update", AuditLog.outcome == "deny"
            )
        ).all()
        assert any(row.detail == "owner protected" for row in denied)


def test_mandatory_admin_cannot_disable_last_second_factor(client, monkeypatch):
    monkeypatch.setattr("app.routers.account.settings.require_admin_2fa", True)
    make_admin()
    client.cookies.clear()
    login(client, ADMIN_EMAIL, ADMIN_PASSWORD)

    secret = twofa.new_secret()
    with SessionLocal() as db:
        user = find_user_by_email(db, ADMIN_EMAIL)
        user.totp_secret = crypto.encrypt_secret(secret, str(user.id))
        user.totp_enabled = True
        user.totp_last_step = None
        db.commit()

    token = csrf(client, "/account")
    r = client.post(
        "/account/2fa/disable",
        data={
            "password": ADMIN_PASSWORD,
            "code": pyotp.TOTP(secret).now(),
            "csrf_token": token,
        },
        follow_redirects=False,
    )
    assert r.status_code == 303
    with SessionLocal() as db:
        assert find_user_by_email(db, ADMIN_EMAIL).totp_enabled is True
        denied = db.scalar(
            select(AuditLog).where(
                AuditLog.event == "2fa.disable", AuditLog.outcome == "deny"
            )
        )
        assert denied is not None
        assert denied.detail == "admin requires second factor"


# ---------------------------------------------------------------------------
# Step-up: пароль + TOTP, окно 5 минут, повтор кода запрещён
# ---------------------------------------------------------------------------
def _enable_totp_for_admin() -> str:
    secret = twofa.new_secret()
    with SessionLocal() as db:
        user = find_user_by_email(db, ADMIN_EMAIL)
        user.totp_secret = crypto.encrypt_secret(secret, str(user.id))
        user.totp_enabled = True
        user.totp_last_step = None
        db.commit()
    return secret


def _sudo_until(admin_id: int):
    with SessionLocal() as db:
        rows = db.scalars(select(UserSession).where(UserSession.user_id == admin_id)).all()
        return max((r.sudo_until for r in rows if r.sudo_until is not None), default=None)


def test_sudo_requires_totp_when_enabled(client):
    admin_id = make_admin()
    login(client, ADMIN_EMAIL, ADMIN_PASSWORD)
    secret = _enable_totp_for_admin()

    page = client.get("/admin/confirm")
    assert page.status_code == 200
    assert 'name="code"' in page.text

    # Только пароль — недостаточно: окно step-up не открывается.
    token = csrf(client, "/admin/confirm")
    r = client.post(
        "/admin/confirm",
        data={"password": ADMIN_PASSWORD, "csrf_token": token, "next": "/admin/"},
        follow_redirects=False,
    )
    assert r.status_code == 200
    assert "Код 2FA неверен" in r.text
    assert _sudo_until(admin_id) is None

    # Неверный код — тоже отказ и запись в аудит.
    token = csrf(client, "/admin/confirm")
    r = client.post(
        "/admin/confirm",
        data={"password": ADMIN_PASSWORD, "code": "000000", "csrf_token": token, "next": "/admin/"},
        follow_redirects=False,
    )
    assert r.status_code == 200
    assert _sudo_until(admin_id) is None
    with SessionLocal() as db:
        fails = db.scalars(
            select(AuditLog).where(AuditLog.event == "admin.sudo", AuditLog.outcome == "fail")
        ).all()
        assert any(row.detail == "bad totp" for row in fails)

    # Пароль + верный код — окно открыто на 5 минут.
    code = pyotp.TOTP(secret).now()
    token = csrf(client, "/admin/confirm")
    r = client.post(
        "/admin/confirm",
        data={"password": ADMIN_PASSWORD, "code": code, "csrf_token": token, "next": "/admin/"},
        follow_redirects=False,
    )
    assert r.status_code == 303
    until = _sudo_until(admin_id)
    assert until is not None
    with SessionLocal() as db:
        row = db.scalar(
            select(AuditLog).where(AuditLog.event == "admin.sudo", AuditLog.outcome == "ok").order_by(AuditLog.id.desc())
        )
        assert row is not None and row.detail == "password+totp"

    # Тот же код повторно (в том же 30-секундном шаге) не принимается.
    token = csrf(client, "/admin/confirm")
    r = client.post(
        "/admin/confirm",
        data={"password": ADMIN_PASSWORD, "code": code, "csrf_token": token, "next": "/admin/"},
        follow_redirects=False,
    )
    assert r.status_code == 200
    assert "Код 2FA неверен" in r.text


def test_sudo_window_is_five_minutes():
    from app.config import settings

    assert settings.sudo_minutes == 5


# ---------------------------------------------------------------------------
# Оптимистичная блокировка товара: устаревшая форма получает 409
# ---------------------------------------------------------------------------
def test_product_edit_uses_optimistic_locking(client):
    make_admin()
    pid = make_product()
    login(client, ADMIN_EMAIL, ADMIN_PASSWORD)
    sudo(client)

    page = client.get(f"/admin/products/{pid}/edit")
    assert 'name="version" value="0"' in page.text

    base = {
        "name": "Хлеб",
        "slug": "hleb",
        "description": "тест",
        "price": "100,00",
        "stock": "50",
        "is_active": "on",
        "version": "0",
    }
    token = csrf(client, f"/admin/products/{pid}/edit")
    r = client.post(f"/admin/products/{pid}/edit", data={**base, "csrf_token": token}, follow_redirects=False)
    assert r.status_code == 303
    with SessionLocal() as db:
        assert db.get(Product, pid).version == 1

    # Вторая вкладка прислала старую версию — 409, данные не перезаписаны.
    stale = {**base, "name": "Затёрто", "csrf_token": csrf(client, f"/admin/products/{pid}/edit")}
    r = client.post(f"/admin/products/{pid}/edit", data=stale, follow_redirects=False)
    assert r.status_code == 409
    with SessionLocal() as db:
        product = db.get(Product, pid)
        assert product.name == "Хлеб" and product.version == 1
        denied = db.scalar(
            select(AuditLog).where(
                AuditLog.event == "admin.product.update", AuditLog.outcome == "deny"
            )
        )
        assert denied is not None and "stale version" in denied.detail

    # Свежая версия — сохраняется и версия растёт.
    fresh = {**base, "name": "Хлеб новый", "version": "1", "csrf_token": csrf(client, f"/admin/products/{pid}/edit")}
    r = client.post(f"/admin/products/{pid}/edit", data=fresh, follow_redirects=False)
    assert r.status_code == 303
    with SessionLocal() as db:
        product = db.get(Product, pid)
        assert product.name == "Хлеб новый" and product.version == 2
