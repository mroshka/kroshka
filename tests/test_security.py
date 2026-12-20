"""Тесты безопасности: ровно то, что будет пробовать автоматика и локальная LLM."""
from __future__ import annotations

import re

from sqlalchemy import select

from app.auth import find_user_by_email
from app.config import settings
from app.db import SessionLocal
from app.models import AuditLog, Order, User, UserSession

from .conftest import (
    ADMIN_EMAIL,
    ADMIN_PASSWORD,
    USER_PASSWORD,
    csrf,
    login,
    make_admin,
    make_product,
    make_user,
    sudo,
)

CSRF_RE = re.compile(r'name="csrf_token" value="([^"]+)"')


# ---------------------------------------------------------------------------
# 1. Заголовки и базовая гигиена
# ---------------------------------------------------------------------------
def test_security_headers_present(client):
    r = client.get("/")
    assert r.status_code == 200
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "DENY"
    csp = r.headers["content-security-policy"]
    # inline-скрипты запрещены; разрешены только те, что подписаны одноразовым nonce
    # (кнопки «скопировать ключ» и «скачать коды» — иначе никак)
    assert "script-src 'nonce-" in csp
    assert "'unsafe-inline'" not in csp
    assert "'unsafe-eval'" not in csp
    assert "object-src 'none'" in csp
    assert "base-uri 'none'" in csp
    assert r.headers["referrer-policy"].startswith("strict-origin")
    assert "geolocation=()" in r.headers["permissions-policy"]
    assert r.headers["server"] == "bakery"


def test_csp_nonce_is_unique_per_request(client):
    first = client.get("/").headers["content-security-policy"]
    second = client.get("/").headers["content-security-policy"]
    nonce = lambda csp: csp.split("script-src 'nonce-")[1].split("'")[0]  # noqa: E731
    assert nonce(first) != nonce(second)


def test_nonce_matches_script_tag(client):
    """Каждый inline-скрипт на странице подписан тем же nonce, что и в заголовке."""
    import re

    r = client.get("/login")
    csp = r.headers["content-security-policy"]
    nonce = csp.split("script-src 'nonce-")[1].split("'")[0]
    tags = re.findall(r"<script[^>]*>", r.text)
    for tag in tags:
        assert f'nonce="{nonce}"' in tag, tag


def test_api_docs_disabled(client):
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert client.get(path).status_code == 404


def test_foreign_host_header_rejected(client):
    """Host-header injection: чужой домен отбивается до роутинга."""
    r = client.get("/", headers={"Host": "evil.example.com"})
    assert r.status_code == 400
    assert "Invalid host header" in r.text


def test_lan_and_tunnel_hosts_allowed(client):
    """Доступ через туннель не ломает проверку Host (wildcard-домены)."""
    for host in ("random-name.trycloudflare.com", "abc123.app.lhr.life", "localhost:8000"):
        assert client.get("/", headers={"Host": host}).status_code == 200, host


def test_env_lists_lan_and_tunnel_hosts():
    """В .env должны быть и LAN-адрес, и домены туннелей — иначе телефон/ссылка получат 400."""
    from pathlib import Path

    env = Path(__file__).resolve().parent.parent / ".env"
    if not env.exists():
        env = Path(__file__).resolve().parent.parent / ".env.example"
    raw = next(
        (line.split("=", 1)[1] for line in env.read_text().splitlines() if line.startswith("TRUSTED_HOSTS=")),
        "",
    )
    hosts = [h.strip() for h in raw.split(",") if h.strip()]
    assert any(re.fullmatch(r"\d+\.\d+\.\d+\.\d+", h) for h in hosts), f"нет LAN-адреса: {hosts}"
    assert any(h.startswith("*.") for h in hosts), f"нет wildcard для туннеля: {hosts}"


def test_oversized_body_rejected(client):
    """«Залил 50 МБ в форму»: тело больше лимита отбивается до разбора."""
    payload = "x" * (settings.max_body_bytes + 1024)
    r = client.post(
        "/login",
        content=payload,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    assert r.status_code == 413
    assert "Payload Too Large" in r.text
    # Ранний ответ middleware тоже обязан иметь защитные заголовки.
    assert "default-src 'self'" in r.headers["content-security-policy"]
    assert r.headers["x-content-type-options"] == "nosniff"


def test_chunked_oversized_body_ends_without_server_exception():
    """Тело без Content-Length тоже ограничено; после 413 не должно быть повторного raise."""
    import asyncio

    from app.limits import BodyLimitMiddleware

    async def exercise():
        async def downstream(scope, receive, send):
            await receive()

        chunks = iter(
            [
                {"type": "http.request", "body": b"four", "more_body": False},
            ]
        )

        async def receive():
            return next(chunks)

        sent = []

        async def send(message):
            sent.append(message)

        scope = {"type": "http", "method": "POST", "path": "/login", "headers": []}
        await BodyLimitMiddleware(downstream, max_bytes=3)(scope, receive, send)
        return sent

    sent = asyncio.run(exercise())
    assert sent[0]["type"] == "http.response.start"
    assert sent[0]["status"] == 413


def test_normal_form_still_accepted(client):
    """Лимит не мешает обычным формам: килобайты проходят."""
    make_user("size@bakery.test")
    r = login(client, "size@bakery.test", USER_PASSWORD)
    assert r.status_code == 303


# ---------------------------------------------------------------------------
# 2. Регистрация / вход
# ---------------------------------------------------------------------------
def test_register_login_flow(client):
    token = csrf(client, "/register")
    r = client.post(
        "/register",
        data={
            "email": "new@bakery.test",
            "display_name": "Новый",
            "password": USER_PASSWORD,
            "password2": USER_PASSWORD,
            "csrf_token": token,
        },
        follow_redirects=False,
    )
    assert r.status_code == 303
    assert r.headers["location"] == "/login"

    r = login(client, "new@bakery.test", USER_PASSWORD)
    assert r.status_code == 303
    assert client.get("/account").status_code == 200


def test_register_cannot_escalate_role(client):
    """Mass assignment: role=admin в форме не должен ни на что влиять."""
    token = csrf(client, "/register")
    client.post(
        "/register",
        data={
            "email": "sneaky@bakery.test",
            "display_name": "Хитрый",
            "password": USER_PASSWORD,
            "password2": USER_PASSWORD,
            "role": "admin",
            "is_active": "true",
            "csrf_token": token,
        },
        follow_redirects=False,
    )
    from app.db import SessionLocal

    with SessionLocal() as session:
        user = find_user_by_email(session, "sneaky@bakery.test")
        assert user is not None
        assert user.role == "user"


def test_weak_password_rejected(client):
    token = csrf(client, "/register")
    r = client.post(
        "/register",
        data={
            "email": "weak@bakery.test",
            "display_name": "Слабый",
            "password": "qwerty123",
            "password2": "qwerty123",
            "csrf_token": token,
        },
    )
    assert r.status_code == 200
    assert "Пароль" in r.text
    from app.db import SessionLocal

    with SessionLocal() as session:
        assert find_user_by_email(session, "weak@bakery.test") is None


def test_login_error_is_identical_for_unknown_user_and_wrong_password(client):
    """User enumeration: тексты и коды ответов должны совпадать."""
    make_user("real@bakery.test")

    r1 = login(client, "real@bakery.test", "Wrong-Password-123")
    r2 = login(client, "ghost@bakery.test", "Wrong-Password-123")

    assert r1.status_code == r2.status_code == 200
    assert "Неверный e-mail или пароль" in r1.text
    assert "Неверный e-mail или пароль" in r2.text
    # ни в одном ответе нет подсказки, существует ли аккаунт
    assert "не найден" not in r2.text.lower()


def test_sql_injection_in_login_is_not_fatal(client):
    make_user("real2@bakery.test")
    for payload in ["' OR 1=1 --", "admin'--", "'; DROP TABLE users;--", "\" OR \"\"=\""]:
        r = login(client, payload, "x")
        assert r.status_code == 200
        assert "Неверный e-mail или пароль" in r.text
    # таблица жива
    from app.db import SessionLocal

    with SessionLocal() as session:
        assert find_user_by_email(session, "real2@bakery.test") is not None


# ---------------------------------------------------------------------------
# 3. CSRF
# ---------------------------------------------------------------------------
def test_post_without_csrf_rejected(client):
    make_user("csrf@bakery.test")
    r = client.post("/login", data={"email": "csrf@bakery.test", "password": USER_PASSWORD})
    assert r.status_code == 403


def test_post_with_forged_csrf_rejected(client):
    make_user("csrf2@bakery.test")
    r = client.post(
        "/login",
        data={"email": "csrf2@bakery.test", "password": USER_PASSWORD, "csrf_token": "deadbeef" * 8},
    )
    assert r.status_code == 403


def test_cross_site_post_rejected_by_origin(client):
    make_user("csrf3@bakery.test")
    token = csrf(client, "/login")
    r = client.post(
        "/login",
        data={"email": "csrf3@bakery.test", "password": USER_PASSWORD, "csrf_token": token},
        headers={"origin": "https://evil.example"},
    )
    assert r.status_code == 403


def test_csrf_token_bound_to_session(client):
    """Токен одной сессии не должен приниматься в другой."""
    make_user("a@bakery.test")
    make_user("b@bakery.test")
    token_a = csrf(client, "/login")
    client.cookies.clear()
    login(client, "b@bakery.test", USER_PASSWORD)
    r = client.post(
        "/account/logout-all",
        data={"csrf_token": token_a},
    )
    assert r.status_code == 403


# ---------------------------------------------------------------------------
# 4. RBAC и админка
# ---------------------------------------------------------------------------
def test_anonymous_cannot_reach_admin(client):
    r = client.get("/admin/")
    assert r.status_code == 404  # не 403: не подтверждаем существование раздела


def test_regular_user_cannot_reach_admin(client):
    make_user("plain@bakery.test")
    login(client, "plain@bakery.test", USER_PASSWORD)
    for path in ("/admin/", "/admin/users", "/admin/orders", "/admin/products", "/admin/audit"):
        assert client.get(path).status_code == 404, path


def test_regular_user_cannot_post_admin_actions(client):
    make_user("plain2@bakery.test")
    login(client, "plain2@bakery.test", USER_PASSWORD)
    token = CSRF_RE.search(client.get("/account").text).group(1)
    r = client.post("/admin/users/1", data={"role": "admin", "is_active": "on", "csrf_token": token})
    assert r.status_code == 404


def test_admin_access_allowed(client):
    make_admin()
    r = login(client, ADMIN_EMAIL, ADMIN_PASSWORD, next_url="/admin/")
    assert r.status_code == 303
    assert client.get("/admin/").status_code == 200


def test_admin_denied_access_is_audited(client):
    make_user("spy@bakery.test")
    login(client, "spy@bakery.test", USER_PASSWORD)
    client.get("/admin/users")
    from app.db import SessionLocal

    with SessionLocal() as session:
        events = [r.event for r in session.scalars(select(AuditLog)).all()]
        assert "admin.access" in events


def test_destructive_admin_action_requires_step_up(client):
    """Изменение роли без свежего подтверждения пароля уводит на /admin/confirm."""
    admin_id = make_admin()
    victim_id = make_user("victim@bakery.test")
    login(client, ADMIN_EMAIL, ADMIN_PASSWORD)
    token = CSRF_RE.search(client.get("/admin/users").text).group(1)

    r = client.post(
        f"/admin/users/{victim_id}",
        data={"role": "admin", "is_active": "on", "csrf_token": token},
        follow_redirects=False,
    )
    assert r.status_code == 303
    assert "/admin/confirm" in r.headers["location"]

    from app.db import SessionLocal

    with SessionLocal() as session:
        assert session.get(User, victim_id).role == "user"
        assert session.get(User, admin_id).role == "admin"


def test_admin_cannot_demote_self(client):
    admin_id = make_admin()
    login(client, ADMIN_EMAIL, ADMIN_PASSWORD)
    # сначала подтверждаем пароль (step-up)
    token = CSRF_RE.search(client.get("/admin/confirm").text).group(1)
    client.post("/admin/confirm", data={"password": ADMIN_PASSWORD, "next": "/admin/users", "csrf_token": token})

    token = CSRF_RE.search(client.get("/admin/users").text).group(1)
    client.post(f"/admin/users/{admin_id}", data={"role": "user", "csrf_token": token})

    from app.db import SessionLocal

    with SessionLocal() as session:
        assert session.get(User, admin_id).role == "admin"


# ---------------------------------------------------------------------------
# 5. IDOR
# ---------------------------------------------------------------------------
def _create_order(client, product_id: int, qty: int = 2) -> None:
    token = CSRF_RE.search(client.get("/").text).group(1)
    client.post(
        "/orders",
        data={f"qty_{product_id}": str(qty), "comment": "тест", "csrf_token": token},
        follow_redirects=False,
    )


def test_idor_foreign_order_is_404(client):
    product_id = make_product()
    make_user("owner@bakery.test")
    make_user("thief@bakery.test")

    login(client, "owner@bakery.test", USER_PASSWORD)
    _create_order(client, product_id)
    from app.db import SessionLocal

    with SessionLocal() as session:
        public_id = session.scalar(select(Order.public_id))

    client.cookies.clear()
    login(client, "thief@bakery.test", USER_PASSWORD)
    assert client.get(f"/account/orders/{public_id}").status_code == 404
    token = CSRF_RE.search(client.get("/account").text).group(1)
    assert client.post(f"/account/orders/{public_id}/cancel", data={"csrf_token": token}).status_code == 404


def test_idor_admin_order_id_enumeration(client):
    """Перебор /admin/orders/<n> без роли admin не работает вообще."""
    product_id = make_product()
    make_user("u1@bakery.test")
    login(client, "u1@bakery.test", USER_PASSWORD)
    _create_order(client, product_id)

    client.cookies.clear()
    make_user("u2@bakery.test")
    login(client, "u2@bakery.test", USER_PASSWORD)
    for order_id in range(1, 5):
        assert client.get(f"/admin/orders/{order_id}").status_code == 404


# ---------------------------------------------------------------------------
# 6. Логика заказа
# ---------------------------------------------------------------------------
def test_price_is_computed_server_side(client):
    """Подмена цены в форме не влияет на сумму: сервер берёт цену из БД."""
    product_id = make_product(price_cents=10000)
    make_user("buyer@bakery.test")
    login(client, "buyer@bakery.test", USER_PASSWORD)

    token = CSRF_RE.search(client.get("/").text).group(1)
    client.post(
        "/orders",
        data={
            f"qty_{product_id}": "3",
            "price": "1",
            "price_cents": "1",
            "total_cents": "1",
            "csrf_token": token,
        },
        follow_redirects=False,
    )

    from app.db import SessionLocal

    with SessionLocal() as session:
        order = session.scalar(select(Order))
        assert order is not None
        assert order.total_cents == 30000  # 3 × 100.00 ₽, а не 3 ₽


def test_negative_and_huge_quantity_rejected(client):
    product_id = make_product()
    make_user("qty@bakery.test")
    login(client, "qty@bakery.test", USER_PASSWORD)

    for bad in ("-5", "0", "1000", "1.5", "abc", "9e9"):
        token = CSRF_RE.search(client.get("/").text).group(1)
        client.post(
            "/orders",
            data={f"qty_{product_id}": bad, "csrf_token": token},
            follow_redirects=False,
        )
    from app.db import SessionLocal

    with SessionLocal() as session:
        assert session.scalar(select(Order)) is None


def test_stock_cannot_go_negative(client):
    product_id = make_product(stock=2)
    make_user("stock@bakery.test")
    login(client, "stock@bakery.test", USER_PASSWORD)
    token = CSRF_RE.search(client.get("/").text).group(1)
    client.post("/orders", data={f"qty_{product_id}": "5", "csrf_token": token}, follow_redirects=False)

    from app.db import SessionLocal

    with SessionLocal() as session:
        from app.models import Product

        assert session.get(Product, product_id).stock == 2
        assert session.scalar(select(Order)) is None


def test_inactive_product_cannot_be_ordered(client):
    product_id = make_product()
    make_user("inactive@bakery.test")
    login(client, "inactive@bakery.test", USER_PASSWORD)
    from app.db import SessionLocal
    from app.models import Product

    with SessionLocal() as session:
        product = session.get(Product, product_id)
        product.is_active = False
        session.commit()

    token = CSRF_RE.search(client.get("/").text).group(1)
    client.post("/orders", data={f"qty_{product_id}": "1", "csrf_token": token}, follow_redirects=False)
    with SessionLocal() as session:
        assert session.scalar(select(Order)) is None


# ---------------------------------------------------------------------------
# 7. XSS
# ---------------------------------------------------------------------------
def test_stored_xss_is_escaped(client):
    make_admin()
    login(client, ADMIN_EMAIL, ADMIN_PASSWORD)
    sudo(client)
    token = CSRF_RE.search(client.get("/admin/products/new").text).group(1)
    payload = "<script>alert('xss')</script><img src=x onerror=alert(1)>"
    client.post(
        "/admin/products/new",
        data={
            "name": payload,
            "slug": "xss-test",
            "description": payload,
            "price": "10.00",
            "stock": "1",
            "is_active": "on",
            "csrf_token": token,
        },
        follow_redirects=False,
    )

    client.cookies.clear()
    html = client.get("/").text
    # payload не должен попасть в разметку как исполняемый код
    assert "<script>alert('xss')</script>" not in html
    assert "<img src=x onerror" not in html
    # и должен присутствовать в экранированном виде
    assert "&lt;script&gt;alert" in html
    assert "&lt;img src=x onerror=alert(1)&gt;" in html


def test_reflected_xss_in_query_is_escaped(client):
    r = client.get("/login?next=%3Cscript%3Ealert(1)%3C/script%3E")
    assert "<script>alert(1)</script>" not in r.text


# ---------------------------------------------------------------------------
# 8. Брутфорс и сессии
# ---------------------------------------------------------------------------
def test_bruteforce_leads_to_lockout(client):
    make_user("brute@bakery.test")
    statuses = []
    for _ in range(5):
        r = login(client, "brute@bakery.test", "Wrong-Pass-999")
        statuses.append(r.status_code)
    # либо 429 (rate limit), либо сообщение о блокировке аккаунта
    assert 429 in statuses or any("заблокирован" in login(client, "brute@bakery.test", "Wrong-Pass-999").text for _ in [0])

    from app.db import SessionLocal

    with SessionLocal() as session:
        user = find_user_by_email(session, "brute@bakery.test")
        assert user.locked_until is not None or user.failed_logins >= 3


def test_session_token_rotates_on_login(client):
    make_user("rot@bakery.test")
    login(client, "rot@bakery.test", USER_PASSWORD)
    first = client.cookies.get("sid")
    client.cookies.clear()
    login(client, "rot@bakery.test", USER_PASSWORD)
    second = client.cookies.get("sid")
    assert first and second and first != second


def test_logout_invalidates_session(client):
    make_user("out@bakery.test")
    login(client, "out@bakery.test", USER_PASSWORD)
    token = CSRF_RE.search(client.get("/account").text).group(1)
    client.post("/logout", data={"csrf_token": token}, follow_redirects=False)
    assert client.get("/account", follow_redirects=False).status_code == 303


def test_password_change_kills_other_sessions(client):
    make_user("multi@bakery.test")
    login(client, "multi@bakery.test", USER_PASSWORD)
    old_cookie = client.cookies.get("sid")

    token = CSRF_RE.search(client.get("/account").text).group(1)
    client.post(
        "/account/password",
        data={
            "current_password": USER_PASSWORD,
            "new_password": "Brand-New-Passphrase-77",
            "new_password2": "Brand-New-Passphrase-77",
            "csrf_token": token,
        },
    )
    # текущая сессия жива
    assert client.get("/account").status_code == 200

    # «другая» сессия со старым токеном — нет
    client.cookies.clear()
    client.cookies.set("sid", old_cookie, domain="testserver", path="/")
    assert client.get("/account", follow_redirects=False).status_code == 303


# ---------------------------------------------------------------------------
# 9. Open redirect
# ---------------------------------------------------------------------------
def test_open_redirect_blocked(client):
    make_user("redir@bakery.test")
    for bad in ("//evil.example", "https://evil.example", "/\\evil.example", "javascript:alert(1)"):
        r = login(client, "redir@bakery.test", USER_PASSWORD, next_url=bad)
        assert r.status_code == 303
        assert r.headers["location"].startswith("/"), bad
        assert "evil.example" not in r.headers["location"]
        client.cookies.clear()


# ---------------------------------------------------------------------------
# 10. Ошибки не раскрывают внутренности
# ---------------------------------------------------------------------------
def test_errors_do_not_leak_internals(client):
    r = client.get("/no-such-page")
    assert r.status_code == 404
    body = r.text.lower()
    for leak in ("traceback", "sqlalchemy", "fastapi", "postgres", "sqlite", "select *"):
        assert leak not in body


# ---------------------------------------------------------------------------
# 11. Прочее из арсенала автоматических сканеров
# ---------------------------------------------------------------------------
def test_host_header_injection_rejected(client):
    """Подмена Host: атака на сброс пароля/абсолютные ссылки. Должна отбиваться middleware."""
    r = client.get("/", headers={"host": "evil.example"})
    assert r.status_code == 400


def test_profile_update_cannot_change_role(client):
    """Mass assignment на /account/profile: role/email/is_active игнорируются."""
    make_user("mass@bakery.test")
    login(client, "mass@bakery.test", USER_PASSWORD)
    token = CSRF_RE.search(client.get("/account").text).group(1)
    client.post(
        "/account/profile",
        data={"display_name": "Новое имя", "role": "admin", "email": "root@x.test", "is_active": "on", "csrf_token": token},
    )
    from app.db import SessionLocal

    with SessionLocal() as session:
        user = find_user_by_email(session, "mass@bakery.test")
        assert user is not None
        assert user.role == "user"
        assert user.display_name_plain == "Новое имя"


def test_unsupported_methods_rejected(client):
    for method in ("PUT", "DELETE", "PATCH"):
        r = client.request(method, "/admin/users/1")
        assert r.status_code in (404, 405), method


def test_oversized_comment_is_truncated_not_crashing(client):
    product_id = make_product()
    make_user("long@bakery.test")
    login(client, "long@bakery.test", USER_PASSWORD)
    token = CSRF_RE.search(client.get("/").text).group(1)
    r = client.post(
        "/orders",
        data={f"qty_{product_id}": "1", "comment": "A" * 5000, "csrf_token": token},
        follow_redirects=False,
    )
    assert r.status_code == 303
    from app.db import SessionLocal

    with SessionLocal() as session:
        order = session.scalar(select(Order))
        assert order is not None
        # В базе шифротекст (длиннее открытого текста), проверяем сам текст.
        assert order.comment.startswith("p1.")
        assert len(order.comment_plain) <= 500


def test_admin_path_guessing_does_not_leak(client):
    """Перебор типовых админ-путей не должен давать 200 анониму."""
    for path in ("/admin", "/admin/", "/administrator", "/wp-admin", "/admin/login", "/api/admin"):
        assert client.get(path).status_code in (404, 405), path


# ---------------------------------------------------------------------------
# 8. Персональные данные в БД: только шифротекст
# ---------------------------------------------------------------------------
def _raw_db() -> bytes:
    """Сырые байты файла БД — так проверяем, что видит человек с дампом."""
    from app.db import engine

    with open(engine.url.database, "rb") as fh:
        return fh.read()


def test_no_plaintext_email_in_database(client):
    """E-mail не должен встречаться в файле БД ни в каком виде.

    Это главный тест на «утечки нет»: даже с полным дампом базы список
    адресов не восстановить. Проверяем байты файла, а не ORM.
    """
    make_user("secret.person@bakery.test")
    raw = _raw_db()

    assert b"secret.person@bakery.test" not in raw
    assert b"secret.person" not in raw
    assert b"@bakery.test" not in raw


def test_no_plaintext_display_name_in_database(client):
    make_user("named@bakery.test")
    raw = _raw_db()

    assert "Тест".encode("utf-8") not in raw  # display_name тестового пользователя


def test_email_lookup_works_through_blind_index(client):
    """Индекс детерминированный: вход работает в любом регистре и с пробелами."""
    make_user("Mixed.Case@Bakery.Test")
    r = login(client, "  mixed.case@bakery.TEST ", USER_PASSWORD)
    assert r.status_code == 303
    assert r.headers["location"] == "/account"


def test_users_email_column_is_ciphertext(db):
    from app.pii import email_index

    make_user("cipher@bakery.test")
    from app.db import SessionLocal

    with SessionLocal() as session:
        user = find_user_by_email(session, "cipher@bakery.test")
        assert user is not None
        assert user.email.startswith("p1.")
        assert user.display_name.startswith("p1.")
        # индекс — HMAC: 64 hex, восстановить адрес нельзя
        assert user.email_hash == email_index("cipher@bakery.test")
        assert len(user.email_hash) == 64
        assert user.email_plain == "cipher@bakery.test"
        assert user.display_name_plain == "Тест"


def test_ciphertext_cannot_be_moved_between_fields(db):
    """AAD включает имя колонки: шифротекст e-mail не подойдёт как имя."""
    from app.crypto import decrypt_pii

    make_user("swap@bakery.test")
    from app.db import SessionLocal

    with SessionLocal() as session:
        user = find_user_by_email(session, "swap@bakery.test")
        assert decrypt_pii(user.email, user.email_hash, field="display_name") == ""


def test_audit_log_stores_no_plaintext_email_or_ip(client):
    """Журнал живёт годами и копится в бэкапах — адресов там быть не должно."""
    make_user("audited@bakery.test")
    login(client, "audited@bakery.test", USER_PASSWORD)
    raw = _raw_db()

    assert b"audited@bakery.test" not in raw
    assert b"127.0.0.1" not in raw  # IP тестового клиента
    # User-Agent шифруется тоже: это отпечаток устройства, а не «мусор».
    assert b"testclient" not in raw


def test_login_attempt_keys_contain_no_email(client):
    """Счётчик попыток не должен превращаться в список атакованных адресов."""
    from app.db import SessionLocal
    from app.models import LoginAttempt

    make_user("brute2@bakery.test")
    login(client, "brute2@bakery.test", "wrong-password")
    with SessionLocal() as session:
        keys = [row.key for row in session.scalars(select(LoginAttempt)).all()]

    assert keys, "счётчик попыток не заполнился"
    for key in keys:
        assert "@" not in key
        assert "127.0.0.1" not in key


def test_order_comment_is_encrypted(client):
    product_id = make_product(slug="komment", name="Коммент", price_cents=100)
    make_user("commenter@bakery.test")
    login(client, "commenter@bakery.test", USER_PASSWORD)
    token = CSRF_RE.search(client.get("/").text).group(1)
    client.post(
        "/orders",
        data={f"qty_{product_id}": "1", "comment": "звонить на +375291112233", "csrf_token": token},
        follow_redirects=False,
    )
    assert b"+375291112233" not in _raw_db()

    from app.db import SessionLocal

    with SessionLocal() as session:
        order = session.scalar(select(Order))
        assert order is not None
        assert order.comment.startswith("p1.")
        assert order.comment_plain == "звонить на +375291112233"


# ---------------------------------------------------------------------------
# 8. Утечки в ответах: DTO и шаблоны
# ---------------------------------------------------------------------------
# Смысл: даже с верной авторизацией страница не должна показывать то, что
# ей знать не положено. Классические утечки — сериализация модели целиком
# (`return user.__dict__`) и `{{ user }}` в шаблоне. Проверяем по маркерам,
# которые в HTML/JSON не имеют причин появляться.
SECRET_MARKERS = (
    "password_hash",
    "$argon2",       # префикс хеша пароля и резервных кодов
    "totp_secret",
    "totp_last_step",
    "code_hash",
    "token_hash",
    "email_hash",
    "p1.",           # префикс шифротекста PII: в ответах ему делать нечего
)


def test_account_page_leaks_nothing(client):
    make_user("clean@bakery.test")
    login(client, "clean@bakery.test", USER_PASSWORD)
    html = client.get("/account").text
    for marker in SECRET_MARKERS:
        assert marker not in html, f"в кабинете найдено «{marker}»"


def test_admin_pages_leak_no_credentials(client):
    """Админ видит пользователей, но не их хеши, секреты 2FA и токены."""
    make_admin()
    make_user("target@bakery.test")
    login(client, ADMIN_EMAIL, ADMIN_PASSWORD)
    for path in ("/admin/", "/admin/users", "/admin/orders", "/admin/audit"):
        html = client.get(path).text
        for marker in SECRET_MARKERS:
            assert marker not in html, f"на {path} найдено «{marker}»"


def test_api_returns_only_documented_fields(client):
    """Проекция ответа фиксирована: лишние поля не «просачиваются» из модели."""
    make_product(slug="proekciya", name="Проекция", price_cents=500)
    item = client.get("/api/v1/products").json()["items"][0]
    assert set(item) == {
        "slug",
        "name",
        "description",
        "price_cents",
        "price_byn",
        "currency",
        "stock",
        "in_stock",
        "image_url",
    }


def test_error_pages_do_not_leak_internals(client):
    """Ни stack trace, ни путей, ни имён библиотек в ответах об ошибке."""
    for path in ("/no-such-page", "/admin/orders/999999", "/api/v1/products/no-such-slug"):
        body = client.get(path).text
        for marker in ("Traceback", "sqlalchemy", "/Users/", "site-packages", "FastAPI"):
            assert marker not in body, f"{path}: в ответе найдено «{marker}»"


def test_backup_codes_shown_once_without_hashes(client):
    """Страница резервных кодов показывает сами коды, но не их хеши."""
    make_user("codes@bakery.test")
    login(client, "codes@bakery.test", USER_PASSWORD)
    from app import twofa
    from app.db import SessionLocal

    with SessionLocal() as session:
        user = find_user_by_email(session, "codes@bakery.test")
        codes = twofa.new_backup_codes(2)
        from app.models import BackupCode

        session.add(BackupCode(user_id=user.id, code_hash=twofa.backup_code_hash(codes[0])))
        session.commit()

    page = client.get("/account/2fa/setup").text
    assert "$argon2" not in page
    assert codes[0] not in page, "старый резервный код не должен показываться повторно"


# ---------------------------------------------------------------------------
# 9. Лимит на создание заявок
# ---------------------------------------------------------------------------
def test_orders_are_rate_limited_per_user(client):
    """Один аккаунт не может вычерпать остатки: 11-я заявка за час — 429.

    Ключ считается по пользователю, а не по IP: за одним адресом может сидеть
    офис или общежитие, и честные люди не должны страдать из-за соседа.
    """
    product_id = make_product(slug="limit", name="Лимит", price_cents=100, stock=500)
    make_user("spammer@bakery.test")
    login(client, "spammer@bakery.test", USER_PASSWORD)

    codes = []
    for _ in range(11):
        token = CSRF_RE.search(client.get("/").text).group(1)
        codes.append(
            client.post(
                "/orders",
                data={f"qty_{product_id}": "1", "csrf_token": token},
                follow_redirects=False,
            ).status_code
        )
    assert codes[:10] == [303] * 10, codes
    assert codes[10] == 429, f"лимит не сработал: {codes[-1]}"


# ---------------------------------------------------------------------------
# 10. Переносимость схемы: Postgres не должен падать на SQLite-DDL
# ---------------------------------------------------------------------------
def test_light_migration_ddl_is_translated_for_postgres():
    """`DEFAULT 0` для BOOLEAN и тип DATETIME в Postgres не существуют.

    На чистой базе эти ALTER не выполняются (create_all создаёт всё правильно),
    но полагаться на «пока не понадобится» нельзя: при переезде на Postgres
    со старой базой миграция должна быть валидной.
    """
    from app.db import _LIGHT_MIGRATIONS, _ddl

    assert _ddl("BOOLEAN DEFAULT 0 NOT NULL", sqlite=True) == "BOOLEAN DEFAULT 0 NOT NULL"
    assert _ddl("BOOLEAN DEFAULT 0 NOT NULL", sqlite=False) == "BOOLEAN DEFAULT FALSE NOT NULL"
    assert _ddl("BOOLEAN DEFAULT 1 NOT NULL", sqlite=False) == "BOOLEAN DEFAULT TRUE NOT NULL"
    assert _ddl("DATETIME", sqlite=False) == "TIMESTAMP"
    # Всё остальное не трогаем: VARCHAR/INTEGER переносимы как есть.
    assert _ddl("VARCHAR(64) DEFAULT '' NOT NULL", sqlite=False) == "VARCHAR(64) DEFAULT '' NOT NULL"

    # Ни один DDL из набора не должен остаться SQLite-специфичным.
    for columns in _LIGHT_MIGRATIONS.values():
        for ddl in columns.values():
            translated = _ddl(ddl, sqlite=False)
            assert "DATETIME" not in translated, translated
            # DEFAULT 0/1 недопустим только для BOOLEAN; INTEGER DEFAULT 0
            # в PostgreSQL валиден (версии строк для оптимистичной блокировки).
            if "BOOLEAN" in translated:
                assert "DEFAULT 0" not in translated, translated
                assert "DEFAULT 1" not in translated, translated


def test_schema_compiles_for_postgres():
    """Вся схема должна собираться в DDL для Postgres без ошибок.

    Живого сервера в тестах нет, но компиляция ловит именно то, что ломается
    при переезде: SQLite-специфичные типы и DEFAULT в определении таблиц.
    """
    from sqlalchemy.dialects import postgresql
    from sqlalchemy.schema import CreateIndex, CreateTable

    from app.models import Base

    dialect = postgresql.dialect()
    tables = list(Base.metadata.sorted_tables)
    assert len(tables) >= 10, f"таблиц подозрительно мало: {len(tables)}"

    for table in tables:
        ddl = str(CreateTable(table).compile(dialect=dialect))
        assert "DATETIME" not in ddl, f"{table.name}: {ddl}"
        assert "AUTOINCREMENT" not in ddl, f"{table.name}: {ddl}"
        for index in table.indexes:
            str(CreateIndex(index).compile(dialect=dialect))


def test_backup_codes_go_into_script_as_json():
    """Данные внутри <script> экранируются по правилам JS, а не HTML.

    HTML-экранирование в script-блоке не работает: браузер не разбирает
    там сущности, и `"{{ value }}"` — это конкатенация JS-кода, а не строка.
    Поэтому массив кодов попадает в скрипт через `tojson`.
    """
    from pathlib import Path

    source = Path("app/templates/account/2fa_codes.html").read_text(encoding="utf-8")
    line = next(row for row in source.splitlines() if "var codes" in row)
    assert "|tojson" in line, f"коды вставляются в JS без tojson: {line.strip()}"
    assert '"{{' not in line


def test_tojson_escapes_script_breakout():
    """Сам фильтр: `</script>` не должен закрывать блок."""
    from app.templating import templates

    rendered = templates.env.from_string("var codes = {{ codes|tojson }};").render(
        codes=["</script><script>alert(1)</script>", "A1B2-C3D4"]
    )
    assert "</script>" not in rendered
    assert "\\u003c" in rendered.lower() or "\u003c" in rendered.lower()


def test_global_login_cap_survives_ip_and_account_fragmentation(client, monkeypatch):
    """Перебор по многим аккаунтам с разных «IP» должен упираться в общий порог.

    На хостинге реальный адрес клиента недоступен: прокси подставляет адрес
    своего edge-узла, и он меняется от запроса к запросу. Поэтому лимит по IP
    размазывается по ключам, а лимит по аккаунту не видит перебор, когда
    каждый запрос идёт в новый аккаунт. Общий счётчик закрывает обе дыры.
    """
    from app.auth import attempt_key

    monkeypatch.setattr(settings, "login_max_failed_global", 6)
    monkeypatch.setattr(settings, "trust_proxy", True)

    codes = []
    for i in range(7):
        token = csrf(client, "/login")
        codes.append(
            client.post(
                "/login",
                data={"csrf_token": token, "email": f"spray{i}@example.com", "password": "WrongPass123"},
                # каждый запрос как будто с нового edge-узла
                headers={"x-forwarded-for": f"104.23.{i}.{i}"},
                follow_redirects=False,
            ).status_code
        )

    assert codes[-1] == 429, f"общий порог не сработал: {codes}"
    assert codes[:6].count(429) == 0, f"сработал слишком рано: {codes}"

    # Ключ общий, а не по адресу или аккаунту.
    from app.db import SessionLocal
    from app.models import LoginAttempt

    with SessionLocal() as db:
        keys = {row.key for row in db.scalars(select(LoginAttempt)).all()}
    assert attempt_key("all", "login") in keys


def test_forms_with_secrets_never_use_get():
    """Форма без method отправляется GET — и пароль уезжает в адресную строку.

    Так и случилось на странице passkeys: `<form>` без `method` отправляла
    пароль в query string, а оттуда он попадает в историю браузера, логи
    прокси и заголовок Referer. Фильтры в админке (`method="get"`) — это
    нормально, поэтому правило узкое: GET допустим только там, где нет
    полей с секретами.
    """
    import re
    from pathlib import Path

    comment = re.compile(r"\{#.*?#\}", re.S)
    form = re.compile(r"<form\b[^>]*>(.*?)</form>", re.S | re.I)
    bad = []

    for path in sorted(Path("app/templates").rglob("*.html")):
        html = comment.sub("", path.read_text(encoding="utf-8"))
        for match in form.finditer(html):
            opening = match.group(0)[: match.group(0).index(">") + 1]
            body = match.group(1).lower()
            has_secret = 'type="password"' in body or 'name="password"' in body
            has_named_fields = "name=" in body
            method = re.search(r'method\s*=\s*["\']([a-z]+)["\']', opening, re.I)

            if has_secret and (method is None or method.group(1).lower() != "post"):
                bad.append(f"{path}: форма с паролем не POST → {opening.strip()[:80]}")
            elif method is None and has_named_fields:
                bad.append(f"{path}: форма без method (уйдёт GET) → {opening.strip()[:80]}")

    assert not bad, "данные уйдут в URL:\n" + "\n".join(bad)


def test_admin_stepup_password_bruteforce_is_throttled(client):
    """Украденная админ-сессия не даёт бесконечно перебирать пароль в /admin/confirm."""
    make_admin()
    r = login(client, ADMIN_EMAIL, ADMIN_PASSWORD)
    assert r.status_code == 303
    token = csrf(client, "/admin/confirm")

    for _ in range(5):
        r = client.post(
            "/admin/confirm",
            data={"password": "wrong-password", "csrf_token": token, "next": "/admin/"},
            follow_redirects=False,
        )
        assert r.status_code == 200

    r = client.post(
        "/admin/confirm",
        data={"password": ADMIN_PASSWORD, "csrf_token": token, "next": "/admin/"},
        follow_redirects=False,
    )
    assert r.status_code == 429
    assert int(r.headers["retry-after"]) > 0


def test_totp_management_bruteforce_is_throttled(client):
    """Активная сессия не может перебирать коды включения 2FA без ограничения."""
    import pyotp

    make_user("totp-limit@bakery.test")
    login(client, "totp-limit@bakery.test", USER_PASSWORD)
    token = csrf(client, "/account")
    r = client.post(
        "/account/2fa/start",
        data={"password": USER_PASSWORD, "csrf_token": token},
    )
    assert r.status_code == 200
    secret = re.search(r'id="totp-secret">([A-Z2-7]+)</code>', r.text).group(1)

    token = csrf(client, "/account")
    for _ in range(5):
        r = client.post(
            "/account/2fa/enable",
            data={"code": "12", "csrf_token": token},
        )
        assert r.status_code == 200

    r = client.post(
        "/account/2fa/enable",
        data={"code": pyotp.TOTP(secret).now(), "csrf_token": token},
    )
    assert r.status_code == 429
    with SessionLocal() as session:
        assert find_user_by_email(session, "totp-limit@bakery.test").totp_enabled is False


def test_account_lists_and_revokes_active_sessions(client):
    """В кабинете видны свои сессии; чужую отозвать нельзя, свою — можно."""
    from fastapi.testclient import TestClient

    from app.main import app
    from app.security import token_fingerprint

    email = "sessions@bakery.test"
    user_id = make_user(email)
    other = TestClient(app, base_url="https://testserver")
    try:
        assert login(other, email, USER_PASSWORD).status_code == 303
        assert login(client, email, USER_PASSWORD).status_code == 303

        page = client.get("/account").text
        assert "Активные сессии" in page
        assert "это устройство" in page

        with SessionLocal() as session:
            rows = session.scalars(
                select(UserSession).where(
                    UserSession.user_id == user_id, UserSession.revoked_at.is_(None)
                )
            ).all()
            assert len(rows) == 2
            current = next(
                row
                for row in rows
                if row.token_hash == token_fingerprint(client.cookies.get(settings.cookie_name))
            )
            other_session = next(row for row in rows if row.id != current.id)
            other_id, current_id = other_session.id, current.id

        token = csrf(client, "/account")
        r = client.post(
            f"/account/sessions/{other_id}/revoke",
            data={"csrf_token": token},
            follow_redirects=False,
        )
        assert r.status_code == 303
        assert other.get("/account", follow_redirects=False).status_code == 303

        # Чужой пользователь не может отозвать даже известный ему id сессии.
        make_user("sessions-intruder@bakery.test")
        intruder = TestClient(app, base_url="https://testserver")
        try:
            assert login(intruder, "sessions-intruder@bakery.test", USER_PASSWORD).status_code == 303
            intruder_token = csrf(intruder, "/account")
            r = intruder.post(
                f"/account/sessions/{current_id}/revoke",
                data={"csrf_token": intruder_token},
                follow_redirects=False,
            )
            assert r.status_code == 404
        finally:
            intruder.close()
        assert client.get("/account").status_code == 200

        # Завершение собственной сессии очищает cookie и требует войти заново.
        token = csrf(client, "/account")
        r = client.post(
            f"/account/sessions/{current_id}/revoke",
            data={"csrf_token": token},
            follow_redirects=False,
        )
        assert r.status_code == 303
        assert r.headers["location"] == "/login"
        assert client.get("/account", follow_redirects=False).status_code == 303
    finally:
        other.close()


def test_cyberpassport_verification_file(client, monkeypatch):
    """Файл подтверждения домена для VERIX: без токена — 404, с токеном — text/plain."""
    monkeypatch.setattr(settings, "cyberpassport_verification", "")
    assert client.get("/.well-known/cyberpassport-verification.txt").status_code == 404

    monkeypatch.setattr(settings, "cyberpassport_verification", "cp-token-123")
    r = client.get("/.well-known/cyberpassport-verification.txt", follow_redirects=False)
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/plain")
    assert r.text == "cp-token-123\n"


def test_session_limit_evicts_oldest(client):
    """На аккаунт живёт не больше MAX_SESSIONS_PER_USER сессий; новые вытесняют старые."""
    from fastapi.testclient import TestClient

    from app.main import app

    email = "limit@bakery.test"
    uid = make_user(email)
    created: list[str] = []
    clients: list[TestClient] = []
    try:
        # Разные браузеры = разные cookie-jar: вход в новом не гасит прежний.
        for _ in range(settings.max_sessions_per_user + 2):
            other = TestClient(app, base_url="https://testserver")
            clients.append(other)
            r = login(other, email, USER_PASSWORD)
            assert r.status_code == 303
            with SessionLocal() as db:
                created = [
                    row.id
                    for row in db.scalars(
                        select(UserSession)
                        .where(UserSession.user_id == uid)
                        .order_by(UserSession.created_at.asc(), UserSession.id.asc())
                    ).all()
                ]
        assert len(created) == settings.max_sessions_per_user + 2
        with SessionLocal() as db:
            active = {
                row.id
                for row in db.scalars(
                    select(UserSession).where(UserSession.user_id == uid, UserSession.revoked_at.is_(None))
                ).all()
            }
            assert len(active) == settings.max_sessions_per_user
            # Самые ранние две сессии погашены, последние остались живы.
            assert active == set(created[2:])
        # Погашенная cookie больше не пускает: первый «браузер» разлогинен.
        assert clients[0].get("/account", follow_redirects=False).status_code == 303
        assert clients[-1].get("/account", follow_redirects=False).status_code == 200
    finally:
        for other in clients:
            other.close()


def test_registration_rejects_compromised_password(client):
    """Пароль из списка утечек (NCSC) не принимается, даже если формально длинный."""
    from app.security import blocked_password_hashes, password_problems

    assert len(blocked_password_hashes()) > 5000
    assert any("утечек" in p for p in password_problems("iloveyou123", "user@bakery.test"))
    assert password_problems("Kroshka-9f3Kx!mQ2v", "user@bakery.test") == []

    token = csrf(client, "/register")
    r = client.post(
        "/register",
        data={
            "email": "leak@bakery.test",
            "display_name": "Тест",
            "password": "iloveyou123",
            "password2": "iloveyou123",
            "csrf_token": token,
        },
    )
    assert r.status_code == 200
    assert "утечек" in r.text
    assert find_user_by_email(SessionLocal(), "leak@bakery.test") is None


def test_body_limit_default_is_64_kib():
    """Потолок тела запроса — 64 КиБ, а не мегабайт: формам больше не нужно."""
    assert settings.max_body_bytes <= 64 * 1024
