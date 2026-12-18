"""Роли сотрудников с минимальными правами и обязательный второй фактор."""
from __future__ import annotations

import re

import pyotp
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app import crypto, twofa
from app.auth import find_user_by_email
from app.db import SessionLocal
from app.main import app
from app.models import AuditLog, User, UserSession

from .conftest import ADMIN_EMAIL, ADMIN_PASSWORD, USER_PASSWORD, csrf, login, make_admin, make_user, sudo

CSRF_RE = re.compile(r'name="csrf_token" value="([^"]+)"')


def _staff(email: str, staff_role: str) -> int:
    user_id = make_user(email, password=ADMIN_PASSWORD, role="admin")
    with SessionLocal() as db:
        user = db.get(User, user_id)
        user.staff_role = staff_role
        db.commit()
    return user_id


@pytest.mark.parametrize(
    ("staff_role", "allowed", "denied"),
    [
        (
            "content_editor",
            ["/admin/", "/admin/products", "/admin/products/new"],
            ["/admin/orders", "/admin/reservations", "/admin/users", "/admin/audit"],
        ),
        (
            "order_manager",
            ["/admin/", "/admin/orders", "/admin/reservations"],
            ["/admin/products", "/admin/products/new", "/admin/users", "/admin/audit"],
        ),
        (
            "support",
            ["/admin/", "/admin/orders", "/admin/reservations"],
            ["/admin/products/new", "/admin/users", "/admin/audit"],
        ),
        (
            "finance",
            ["/admin/"],
            ["/admin/orders", "/admin/products", "/admin/users", "/admin/audit"],
        ),
    ],
)
def test_staff_role_can_only_open_permitted_sections(client, staff_role, allowed, denied):
    email = f"{staff_role}@bakery.test"
    _staff(email, staff_role)
    client.cookies.clear()
    assert login(client, email, ADMIN_PASSWORD).status_code == 303

    for path in allowed:
        assert client.get(path).status_code == 200, (staff_role, path)
    for path in denied:
        assert client.get(path).status_code == 404, (staff_role, path)


def test_finance_dashboard_does_not_expose_orders_or_customer_email(client):
    make_user("private-customer@bakery.test")
    _staff("finance-view@bakery.test", "finance")
    client.cookies.clear()
    login(client, "finance-view@bakery.test", ADMIN_PASSWORD)

    page = client.get("/admin/")
    assert page.status_code == 200
    assert "в работе и выдано" in page.text
    assert "private-customer@bakery.test" not in page.text
    assert "/admin/orders" not in page.text
    assert "/admin/users" not in page.text


def test_superadmin_keeps_full_panel_access(client):
    make_admin()
    client.cookies.clear()
    login(client, ADMIN_EMAIL, ADMIN_PASSWORD)
    for path in (
        "/admin/",
        "/admin/products",
        "/admin/orders",
        "/admin/reservations",
        "/admin/users",
        "/admin/audit",
    ):
        assert client.get(path).status_code == 200, path


def test_support_cannot_post_product_even_with_csrf(client):
    """Скрытая кнопка — не защита: POST без права получает 404 до step-up."""
    _staff("support-post@bakery.test", "support")
    client.cookies.clear()
    login(client, "support-post@bakery.test", ADMIN_PASSWORD)
    token = CSRF_RE.search(client.get("/admin/").text).group(1)

    r = client.post(
        "/admin/products/new",
        data={
            "name": "Чужое",
            "slug": "chuzhoe",
            "description": "",
            "price": "10.00",
            "stock": "1",
            "is_active": "on",
            "csrf_token": token,
        },
        follow_redirects=False,
    )
    assert r.status_code == 404

    with SessionLocal() as db:
        row = db.scalar(select(AuditLog).where(AuditLog.event == "admin.permission"))
        assert row is not None
        assert "products.manage" in row.detail


def test_promotion_without_second_factor_is_rejected(client):
    _staff("root-promote@bakery.test", "superadmin")
    target_id = make_user("promote-no2fa@bakery.test")
    client.cookies.clear()
    login(client, "root-promote@bakery.test", ADMIN_PASSWORD)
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
        follow_redirects=True,
    )
    assert r.status_code == 200
    assert "включить TOTP или passkey" in r.text

    with SessionLocal() as db:
        target = db.get(User, target_id)
        assert target.role == "user"
        assert target.staff_role is None
        denied = db.scalar(
            select(AuditLog).where(
                AuditLog.event == "admin.user.update", AuditLog.outcome == "deny"
            )
        )
        assert denied is not None
        assert denied.detail == "second factor required"


def test_promotion_with_second_factor_sets_staff_role(client):
    _staff("root-promote2@bakery.test", "superadmin")
    target_id = make_user("promote-ok@bakery.test")
    with SessionLocal() as db:
        db.get(User, target_id).totp_enabled = True
        db.commit()

    client.cookies.clear()
    login(client, "root-promote2@bakery.test", ADMIN_PASSWORD)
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
        assert target.role == "admin"
        assert target.staff_role == "content_editor"
        row = db.scalar(
            select(AuditLog).where(
                AuditLog.event == "admin.user.update", AuditLog.outcome == "ok"
            )
        )
        assert row is not None
        assert "content_editor" in row.detail


def test_staff_role_change_revokes_target_sessions(client):
    _staff("root-revoke@bakery.test", "superadmin")
    target_id = _staff("editor-revoke@bakery.test", "order_manager")

    other = TestClient(app)
    try:
        assert login(other, "editor-revoke@bakery.test", ADMIN_PASSWORD).status_code == 303
        assert other.get("/account").status_code == 200
    finally:
        other.close()

    # Должность меняется только у сотрудника с включённым вторым фактором.
    with SessionLocal() as db:
        db.get(User, target_id).totp_enabled = True
        db.commit()

    client.cookies.clear()
    login(client, "root-revoke@bakery.test", ADMIN_PASSWORD)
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
        active = db.scalars(
            select(UserSession).where(
                UserSession.user_id == target_id, UserSession.revoked_at.is_(None)
            )
        ).all()
        assert active == [], [(s.id, s.user_id, s.revoked_at) for s in active]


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
