"""Тесты Admin Shield: то, что защищает именно админ-панель.

Проверяем не «есть ли роль», а поведение под атакой:
  * админская сессия короткая и умирает при смене браузера;
  * любое изменение данных требует пароль заново (step-up);
  * перебор админского пароля закрывает аккаунт после 3 попыток;
  * сканер, бьющий по /wp-admin и /.env, получает бан после 5 попаданий;
  * аварийный замок закрывает панель, но не витрину;
  * дашборд показывает состояние защиты.
"""
from __future__ import annotations

from datetime import timedelta

from sqlalchemy import select

from app import admin_shield
from app.config import settings
from app.db import SessionLocal
from app.models import AuditLog, BlockedIP, IntrusionStrike, Product, UserSession, utcnow

from .conftest import ADMIN_EMAIL, ADMIN_PASSWORD, USER_PASSWORD, csrf, login, make_admin, make_user, sudo

HONEYPOT = "/wp-admin"


def _session(email_user_id: int | None = None) -> UserSession:
    with SessionLocal() as db:
        rows = db.scalars(select(UserSession).order_by(UserSession.created_at.desc())).all()
        assert rows, "сессий нет"
        return rows[0]


# ---------------------------------------------------------------------------
# 1. Сессия администратора
# ---------------------------------------------------------------------------
def test_admin_session_is_short_and_marked(client):
    make_admin()
    login(client, ADMIN_EMAIL, ADMIN_PASSWORD)

    sess = _session()
    assert sess.is_admin is True
    assert sess.ua_hash, "нет привязки к браузеру"

    ttl = sess.expires_at - sess.created_at
    assert ttl <= timedelta(minutes=settings.admin_session_minutes + 1)
    # И заметно короче обычной сессии (12 часов).
    assert ttl < timedelta(hours=settings.session_abs_hours)


def test_regular_user_session_is_not_admin(client):
    make_user("plain@bakery.test")
    login(client, "plain@bakery.test", USER_PASSWORD)

    sess = _session()
    assert sess.is_admin is False
    assert sess.ua_hash == ""


def test_admin_session_dies_when_browser_changes(client):
    make_admin()
    login(client, ADMIN_EMAIL, ADMIN_PASSWORD)
    assert client.get("/admin/").status_code == 200

    # Тот же токен, но другой User-Agent: cookie угнали и предъявили из
    # другого браузера. Сессия должна умереть, а не открыть панель.
    r = client.get("/admin/", headers={"user-agent": "Mozilla/5.0 (evil)"})
    assert r.status_code == 404

    with SessionLocal() as db:
        sess = db.scalar(select(UserSession))
        assert sess.revoked_at is not None


def test_admin_session_idle_timeout_is_shorter(client):
    make_admin()
    login(client, ADMIN_EMAIL, ADMIN_PASSWORD)

    with SessionLocal() as db:
        sess = db.scalar(select(UserSession))
        sess.last_seen_at = utcnow() - timedelta(minutes=settings.admin_idle_minutes + 5)
        db.commit()

    assert client.get("/admin/").status_code == 404


def test_admin_login_writes_audit_event(client):
    make_admin()
    login(client, ADMIN_EMAIL, ADMIN_PASSWORD)

    with SessionLocal() as db:
        events = [row.event for row in db.scalars(select(AuditLog)).all()]
    assert "login.admin_ok" in events


# ---------------------------------------------------------------------------
# 2. Step-up на изменения
# ---------------------------------------------------------------------------
def test_price_change_requires_password_again(client):
    make_admin()
    login(client, ADMIN_EMAIL, ADMIN_PASSWORD)

    token = csrf(client, "/admin/products/new")
    r = client.post(
        "/admin/products/new",
        data={
            "name": "Подмена",
            "slug": "podmena",
            "description": "цена 1 копейка",
            "price": "0.01",
            "stock": "10",
            "is_active": "on",
            "csrf_token": token,
        },
        follow_redirects=False,
    )
    # Без step-up — редирект на подтверждение пароля, товар не создан.
    assert r.status_code == 303
    assert r.headers["location"].startswith("/admin/confirm")
    with SessionLocal() as db:
        assert db.scalar(select(Product).where(Product.slug == "podmena")) is None

    sudo(client)
    token = csrf(client, "/admin/products/new")
    r = client.post(
        "/admin/products/new",
        data={
            "name": "Нормальный товар",
            "slug": "norma",
            "description": "после подтверждения",
            "price": "10.00",
            "stock": "10",
            "is_active": "on",
            "csrf_token": token,
        },
        follow_redirects=False,
    )
    assert r.status_code == 303
    with SessionLocal() as db:
        assert db.scalar(select(Product).where(Product.slug == "norma")) is not None


# ---------------------------------------------------------------------------
# 3. Перебор админского пароля
# ---------------------------------------------------------------------------
def test_admin_account_locks_after_three_failures(client):
    make_admin()
    for _ in range(settings.admin_login_max_per_account):
        login(client, ADMIN_EMAIL, "wrong-password")

    with SessionLocal() as db:
        from app.auth import find_user_by_email

        user = find_user_by_email(db, ADMIN_EMAIL)
        assert user is not None
        assert user.locked_until is not None
        left = user.locked_until - utcnow()
        assert left > timedelta(minutes=settings.admin_lockout_minutes - 2)

    # Четвёртая попытка — уже отказ по лимиту, а не проверка пароля.
    r = login(client, ADMIN_EMAIL, ADMIN_PASSWORD)
    assert r.status_code == 429


# ---------------------------------------------------------------------------
# 4. Honeypot и автобан
# ---------------------------------------------------------------------------
def test_honeypot_bans_scanner_after_five_hits(client):
    for _ in range(settings.admin_honeypot_strikes - 1):
        assert client.get(HONEYPOT).status_code == 404

    # Пятое попадание — бан.
    assert client.get(HONEYPOT).status_code == 403

    # Забаненный не получает даже форму входа.
    assert client.get("/login").status_code == 403

    with SessionLocal() as db:
        assert db.scalar(select(BlockedIP)) is not None
        assert db.query(IntrusionStrike).count() >= settings.admin_honeypot_strikes


def test_ordinary_404_does_not_ban(client):
    for _ in range(10):
        assert client.get("/net-takogo").status_code == 404

    with SessionLocal() as db:
        assert db.scalar(select(BlockedIP)) is None
        assert db.query(IntrusionStrike).count() == 0

    assert client.get("/login").status_code == 200


def test_expired_ban_is_lifted(client):
    with SessionLocal() as db:
        db.add(
            BlockedIP(
                ip_hash=admin_shield._hash_ip("testclient"),
                reason="honeypot",
                hits=9,
                until=utcnow() - timedelta(minutes=1),
            )
        )
        db.commit()

    assert client.get("/login").status_code == 200
    with SessionLocal() as db:
        assert db.scalar(select(BlockedIP)) is None


# ---------------------------------------------------------------------------
# 5. Аварийный замок
# ---------------------------------------------------------------------------
def test_lockdown_closes_admin_but_not_shop(client):
    make_admin()
    login(client, ADMIN_EMAIL, ADMIN_PASSWORD)
    assert client.get("/admin/").status_code == 200

    try:
        admin_shield.set_lock(True)
        assert client.get("/admin/").status_code == 404
        assert client.get("/admin/products").status_code == 404
        # Витрина продолжает работать.
        assert client.get("/").status_code == 200
    finally:
        admin_shield.set_lock(False)

    assert client.get("/admin/").status_code == 200


# ---------------------------------------------------------------------------
# 6. Дашборд
# ---------------------------------------------------------------------------
def test_dashboard_shows_security_panel(client):
    make_admin()
    login(client, ADMIN_EMAIL, ADMIN_PASSWORD)

    html = client.get("/admin/").text
    assert "Безопасность панели" in html
    assert "активных админ-сессий" in html
    assert "IP в бане" in html


def test_old_style_admin_session_is_sent_to_login(client):
    """Сессия без флага is_admin (старая или обычный вход) в панель не пускает."""
    make_admin()
    login(client, ADMIN_EMAIL, ADMIN_PASSWORD)

    with SessionLocal() as db:
        sess = db.scalar(select(UserSession))
        sess.is_admin = False
        sess.ua_hash = ""
        db.commit()

    r = client.get("/admin/", follow_redirects=False)
    assert r.status_code == 303
    assert r.headers["location"].startswith("/login")

    with SessionLocal() as db:
        assert db.scalar(select(UserSession)).revoked_at is not None
