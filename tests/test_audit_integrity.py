"""Целостность журнала аудита и внешние оповещения о критичных событиях."""
from __future__ import annotations

import hashlib
import hmac

from sqlalchemy import delete, select

from app import auth
from app.auth import verify_audit_chain
from app.config import settings
from app.db import SessionLocal
from app.models import AppSetting, AuditLog

from .conftest import (
    ADMIN_EMAIL,
    ADMIN_PASSWORD,
    USER_PASSWORD,
    csrf,
    login,
    make_admin,
    make_user,
    sudo,
)


def _fail_login(client, email: str) -> None:
    login(client, email, "wrong-password")


def test_audit_entries_are_sealed_and_chain_verifies(client):
    make_user("audit-a@bakery.test")
    _fail_login(client, "audit-a@bakery.test")
    _fail_login(client, "audit-a@bakery.test")

    with SessionLocal() as db:
        rows = db.scalars(
            select(AuditLog).where(AuditLog.entry_hash.is_not(None)).order_by(AuditLog.id)
        ).all()
        assert len(rows) >= 2
        assert all(row.prev_hash and row.entry_hash for row in rows)
        ok, checked, bad_id = verify_audit_chain(db)
        assert ok is True
        assert checked == len(rows)
        assert bad_id is None


def test_tampered_audit_entry_is_detected(client):
    make_user("audit-tamper@bakery.test")
    _fail_login(client, "audit-tamper@bakery.test")

    with SessionLocal() as db:
        row = db.scalar(select(AuditLog).where(AuditLog.entry_hash.is_not(None)))
        assert row is not None
        row_id = row.id
        row.detail = "подделанные детали"
        db.commit()

    with SessionLocal() as db:
        ok, _checked, bad_id = verify_audit_chain(db)
        assert ok is False
        assert bad_id == row_id


def test_deleted_audit_entry_breaks_chain(client):
    make_user("audit-del@bakery.test")
    _fail_login(client, "audit-del@bakery.test")
    _fail_login(client, "audit-del@bakery.test")

    with SessionLocal() as db:
        rows = db.scalars(
            select(AuditLog).where(AuditLog.entry_hash.is_not(None)).order_by(AuditLog.id)
        ).all()
        assert len(rows) >= 2
        first_id = rows[0].id
        db.execute(delete(AuditLog).where(AuditLog.id == first_id))
        db.commit()

    with SessionLocal() as db:
        ok, _checked, bad_id = verify_audit_chain(db)
        assert ok is False
        assert bad_id is not None and bad_id != first_id


def test_critical_event_queues_signed_webhook_payload(client, monkeypatch):
    """Смена ролей/вход админа уходят во внешний webhook после commit, без PII."""
    make_admin()
    captured: list[dict] = []

    class InlineThread:
        def __init__(self, target, args=(), daemon=None):
            self.target = target
            self.args = args

        def start(self):
            self.target(*self.args)

    monkeypatch.setattr(auth, "threading", type("T", (), {"Thread": InlineThread}))
    monkeypatch.setattr(auth, "_deliver_security_alert", lambda payload: captured.append(payload))
    monkeypatch.setattr(settings, "security_alert_webhook", "https://alerts.example/hook")

    assert login(client, ADMIN_EMAIL, ADMIN_PASSWORD).status_code == 303
    assert captured, "критичное событие не попало в webhook"
    event = next(p for p in captured if p["event"] == "login.admin_ok")
    assert event["outcome"] == "ok"
    assert len(event["entry_hash"]) == 64
    assert set(event) == {
        "source",
        "event",
        "outcome",
        "actor_user_id",
        "target",
        "detail",
        "ts",
        "request_id",
        "entry_hash",
    }
    assert ADMIN_EMAIL not in str(event)
    assert "https://alerts.example" not in str(event)


def test_webhook_signature_is_hmac_sha256():
    body = b'{"event":"admin.user.update"}'
    expected = "sha256=" + hmac.new(b"secret", body, hashlib.sha256).hexdigest()
    assert auth.alert_signature(body, "secret") == expected


def test_webhook_settings_are_encrypted_saved_and_cleared(client):
    make_admin()
    login(client, ADMIN_EMAIL, ADMIN_PASSWORD)
    sudo(client, ADMIN_PASSWORD)
    token = csrf(client, "/admin/security")

    url = "https://ntfy.sh/kroshka-test-topic-not-real"
    r = client.post(
        "/admin/security",
        data={"action": "save", "url": url, "secret": "hook-secret-value", "csrf_token": token},
        follow_redirects=False,
    )
    assert r.status_code == 303

    with SessionLocal() as db:
        row = db.get(AppSetting, auth.ALERT_SETTING_KEY)
        assert row is not None
        assert row.value.startswith("p1.")
        assert "ntfy.sh" not in row.value and "hook-secret-value" not in row.value
        resolved_url, resolved_secret, source = auth.load_security_alert_config(db)
        assert source == "db"
        assert resolved_url == url
        assert resolved_secret == "hook-secret-value"
        assert auth._resolved_alert_config() == (url, "hook-secret-value")

    token = csrf(client, "/admin/security")
    r = client.post(
        "/admin/security",
        data={"action": "clear", "url": "", "secret": "", "csrf_token": token},
        follow_redirects=False,
    )
    assert r.status_code == 303
    with SessionLocal() as db:
        assert db.get(AppSetting, auth.ALERT_SETTING_KEY) is None
        _url, _secret, source = auth.load_security_alert_config(db)
        assert source == "none"


def test_webhook_settings_reject_insecure_url(client):
    make_admin()
    login(client, ADMIN_EMAIL, ADMIN_PASSWORD)
    sudo(client, ADMIN_PASSWORD)
    token = csrf(client, "/admin/security")

    r = client.post(
        "/admin/security",
        data={"action": "save", "url": "http://example.org/hook", "secret": "", "csrf_token": token},
        follow_redirects=False,
    )
    assert r.status_code == 303
    with SessionLocal() as db:
        assert db.get(AppSetting, auth.ALERT_SETTING_KEY) is None


def test_only_audit_permission_can_open_webhook_settings(client):
    make_user("content-alerts@bakery.test", password=USER_PASSWORD, role="admin")
    with SessionLocal() as db:
        from app.auth import find_user_by_email

        user = find_user_by_email(db, "content-alerts@bakery.test")
        user.staff_role = "content_editor"
        db.commit()
    client.cookies.clear()
    login(client, "content-alerts@bakery.test", USER_PASSWORD)
    assert client.get("/admin/security").status_code == 404


def test_audit_ui_states_the_integrity_limit(client):
    """Панель не обещает неизменяемость: она проверяет наличные записи."""
    make_admin()
    login(client, ADMIN_EMAIL, ADMIN_PASSWORD)
    html = client.get("/admin/audit").text
    assert "целостность сохранившихся записей проверена" in html
    assert "Удаление хвоста" in html


def test_webhook_test_button_records_delivery_status(client, monkeypatch):
    """Кнопка «Отправить тестовое» показывает ответ приёмника и пишет статус."""
    make_admin()
    login(client, ADMIN_EMAIL, ADMIN_PASSWORD)
    sudo(client, ADMIN_PASSWORD)

    calls: list[tuple[str, str, dict]] = []

    def fake_post(url: str, secret: str, payload: dict):
        calls.append((url, secret, payload))
        return True, 200, None

    monkeypatch.setattr(auth, "_post_alert", fake_post)

    token = csrf(client, "/admin/security")
    r = client.post(
        "/admin/security",
        data={
            "action": "save",
            "url": "https://ntfy.sh/kroshka-test-topic-not-real",
            "secret": "hook-secret-value",
            "csrf_token": token,
        },
        follow_redirects=False,
    )
    assert r.status_code == 303

    token = csrf(client, "/admin/security")
    r = client.post(
        "/admin/security",
        data={"action": "test", "url": "", "secret": "", "csrf_token": token},
        follow_redirects=True,
    )
    assert r.status_code == 200
    assert "Тестовое оповещение доставлено" in r.text
    assert "Последняя доставка" in r.text
    assert "HTTP 200" in r.text and "alert.test" in r.text
    assert any(c[2]["event"] == "alert.test" for c in calls)

    with SessionLocal() as db:
        row = db.get(AppSetting, auth.ALERT_STATUS_KEY)
        assert row is not None and row.value.startswith("p1.")
        assert "ntfy.sh" not in row.value
        status = auth.load_alert_delivery_status(db)
        assert status is not None
        assert status["ok"] is True and status["status"] == 200 and status["kind"] == "test"


def test_webhook_test_button_reports_failure(client, monkeypatch):
    make_admin()
    login(client, ADMIN_EMAIL, ADMIN_PASSWORD)
    sudo(client, ADMIN_PASSWORD)

    monkeypatch.setattr(auth, "_post_alert", lambda url, secret, payload: (False, 502, "HTTP 502"))
    token = csrf(client, "/admin/security")
    client.post(
        "/admin/security",
        data={
            "action": "save",
            "url": "https://ntfy.sh/kroshka-test-topic-not-real",
            "secret": "",
            "csrf_token": token,
        },
        follow_redirects=False,
    )

    token = csrf(client, "/admin/security")
    r = client.post(
        "/admin/security",
        data={"action": "test", "url": "", "secret": "", "csrf_token": token},
        follow_redirects=True,
    )
    assert r.status_code == 200
    assert "не доставлено" in r.text
    with SessionLocal() as db:
        status = auth.load_alert_delivery_status(db)
        assert status is not None and status["ok"] is False and status["status"] == 502


def test_webhook_settings_use_optimistic_locking(client):
    """Устаревшая форма настроек webhook не затирает свежее сохранение."""
    make_admin()
    login(client, ADMIN_EMAIL, ADMIN_PASSWORD)
    sudo(client, ADMIN_PASSWORD)

    page = client.get("/admin/security")
    assert 'name="version" value="0"' in page.text

    url = "https://ntfy.sh/kroshka-lock-topic-not-real"
    token = csrf(client, "/admin/security")
    r = client.post(
        "/admin/security",
        data={"action": "save", "url": url, "secret": "s1", "version": "0", "csrf_token": token},
        follow_redirects=False,
    )
    assert r.status_code == 303
    with SessionLocal() as db:
        assert db.get(AppSetting, auth.ALERT_SETTING_KEY).version == 1

    # Вторая вкладка со старой версией — отказ, URL не меняется.
    token = csrf(client, "/admin/security")
    r = client.post(
        "/admin/security",
        data={
            "action": "save",
            "url": "https://ntfy.sh/other-topic-not-real",
            "secret": "s2",
            "version": "0",
            "csrf_token": token,
        },
        follow_redirects=False,
    )
    assert r.status_code == 303
    with SessionLocal() as db:
        row = db.get(AppSetting, auth.ALERT_SETTING_KEY)
        assert row.version == 1
        assert auth.load_security_alert_config(db)[0] == url
        denied = db.scalar(
            select(AuditLog).where(
                AuditLog.event == "admin.security.alert_settings", AuditLog.outcome == "deny"
            )
        )
        assert denied is not None and "stale version" in denied.detail

    # Свежая версия из формы — сохраняется, версия растёт.
    page = client.get("/admin/security")
    assert 'name="version" value="1"' in page.text
    token = csrf(client, "/admin/security")
    r = client.post(
        "/admin/security",
        data={
            "action": "save",
            "url": "https://ntfy.sh/other-topic-not-real",
            "secret": "s2",
            "version": "1",
            "csrf_token": token,
        },
        follow_redirects=False,
    )
    assert r.status_code == 303
    with SessionLocal() as db:
        assert db.get(AppSetting, auth.ALERT_SETTING_KEY).version == 2
        assert auth.load_security_alert_config(db)[0] == "https://ntfy.sh/other-topic-not-real"
