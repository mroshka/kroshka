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

import ipaddress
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


# ---------------------------------------------------------------------------
# 7. Сетевой периметр: панель не существует вне доверенной сети
# ---------------------------------------------------------------------------
def test_admin_is_404_from_foreign_network(client, monkeypatch):
    make_admin()
    login(client, ADMIN_EMAIL, ADMIN_PASSWORD)
    assert client.get("/admin/").status_code == 200

    monkeypatch.setattr(settings, "admin_allowed_networks", (ipaddress.ip_network("10.8.0.0/24"),))
    monkeypatch.setattr(admin_shield, "client_ip", lambda request: "203.0.113.9")

    # С чужого адреса панели будто нет — и витрина при этом работает.
    assert client.get("/admin/").status_code == 404
    assert client.get("/admin/products").status_code == 404
    assert client.get("/").status_code == 200

    with SessionLocal() as db:
        events = [row.event for row in db.scalars(select(AuditLog)).all()]
    assert "admin.perimeter.network" in events


def test_admin_works_from_allowed_network(client, monkeypatch):
    make_admin()
    login(client, ADMIN_EMAIL, ADMIN_PASSWORD)

    monkeypatch.setattr(settings, "admin_allowed_networks", (ipaddress.ip_network("10.8.0.0/24"),))
    monkeypatch.setattr(admin_shield, "client_ip", lambda request: "10.8.0.5")
    assert client.get("/admin/").status_code == 200


def test_admin_host_isolation(client, monkeypatch):
    make_admin()
    login(client, ADMIN_EMAIL, ADMIN_PASSWORD)

    monkeypatch.setattr(settings, "admin_host", "admin.kroshka.test")
    # Основной домен панель не обслуживает вовсе.
    assert client.get("/admin/").status_code == 404
    assert client.get("/").status_code == 200


def test_legacy_admin_path_becomes_decoy_when_panel_moved(monkeypatch):
    monkeypatch.setattr(settings, "admin_base", "/panel")
    assert admin_shield.is_decoy("/admin")
    assert admin_shield.is_decoy("/admin/login")

    monkeypatch.setattr(settings, "admin_base", "/admin")
    # Если панель и есть /admin, приманкой он быть не может.
    assert not admin_shield.is_decoy("/admin")


def test_ip_allowed_handles_cidr_and_garbage():
    from app import netutil

    nets = (ipaddress.ip_network("10.8.0.0/24"),)
    assert netutil.ip_allowed("10.8.0.7", nets) is True
    assert netutil.ip_allowed("10.9.0.7", nets) is False
    assert netutil.ip_allowed("not-an-ip", nets) is False
    # Пустой список = периметр не настроен (локальная разработка).
    assert netutil.ip_allowed("1.2.3.4", ()) is True


def test_xff_is_trusted_only_behind_proxy(monkeypatch):
    """Адрес берётся с конца заголовка: начало подделывает сам клиент.

    Проверено на живом Render: он дописывает настоящий IP в конец
    X-Forwarded-For, сохраняя присланное клиентом. Если читать начало,
    любой может выбрать себе IP и обойти лимиты и периметр админки.
    """
    from types import SimpleNamespace

    from app import netutil

    # Клиент прислал 203.0.113.9, прокси дописал настоящий адрес.
    request = SimpleNamespace(
        headers={"x-forwarded-for": "203.0.113.9, 154.47.19.38"},
        client=SimpleNamespace(host="10.0.0.1"),
    )

    monkeypatch.setattr(settings, "trust_proxy", False)
    # Без прокси заголовок — это то, что прислал клиент. Верить нельзя.
    assert netutil.client_ip(request) == "10.0.0.1"

    monkeypatch.setattr(settings, "trust_proxy", True)
    monkeypatch.setattr(settings, "trust_proxy_hops", 1)
    assert netutil.client_ip(request) == "154.47.19.38"

    # Один прокси, который перезаписывает заголовок (наш nginx): элемент один.
    rewritten = SimpleNamespace(
        headers={"x-forwarded-for": "154.47.19.38"},
        client=SimpleNamespace(host="127.0.0.1"),
    )
    assert netutil.client_ip(rewritten) == "154.47.19.38"

    # Два прокси: «спуф, клиент, прокси1» — клиент предпоследний.
    two_hops = SimpleNamespace(
        headers={"x-forwarded-for": "203.0.113.9, 154.47.19.38, 10.0.0.5"},
        client=SimpleNamespace(host="10.0.0.1"),
    )
    monkeypatch.setattr(settings, "trust_proxy_hops", 2)
    assert netutil.client_ip(two_hops) == "154.47.19.38"

    # Мусор в заголовке не должен ронять запрос.
    monkeypatch.setattr(settings, "trust_proxy_hops", 1)
    broken = SimpleNamespace(
        headers={"x-forwarded-for": " , ,"},
        client=SimpleNamespace(host="10.0.0.1"),
    )
    assert netutil.client_ip(broken) == "10.0.0.1"


# ---------------------------------------------------------------------------
# 8. Не светим панель: robots.txt, noindex, ссылки
# ---------------------------------------------------------------------------
def test_robots_txt_forbids_everything(client):
    response = client.get("/robots.txt")
    assert response.status_code == 200
    assert "Disallow: /" in response.text
    # Главная ошибка — перечислить закрытые пути: это карта для сканера.
    assert "admin" not in response.text.lower()


def test_admin_pages_are_noindex(client):
    make_admin()
    login(client, ADMIN_EMAIL, ADMIN_PASSWORD)
    response = client.get("/admin/")
    assert "noindex" in response.headers.get("x-robots-tag", "")


def test_public_html_has_no_admin_link(client):
    make_admin()
    login(client, ADMIN_EMAIL, ADMIN_PASSWORD)
    html = client.get("/").text
    assert 'href="/admin' not in html


def test_spoofed_xff_does_not_reach_the_audit_log(client, monkeypatch):
    """Сквозная проверка: подделанный X-Forwarded-For не попадает в журнал.

    На живом Render прокси дописывает настоящий адрес в конец заголовка,
    поэтому клиент может прислать любой префикс. Если бы мы читали начало,
    в журнале оказался бы чужой IP — и лимиты по адресу обходились бы
    сменой заголовка на каждом запросе.
    """
    monkeypatch.setattr(settings, "trust_proxy", True)
    monkeypatch.setattr(settings, "trust_proxy_hops", 1)

    client.get("/admin", headers={"x-forwarded-for": "203.0.113.9, 154.47.19.38"})

    with SessionLocal() as db:
        row = db.scalars(select(AuditLog).order_by(AuditLog.id.desc())).first()
    assert row is not None
    assert row.ip_plain == "154.47.19.38", "в журнал попал подделанный адрес"
