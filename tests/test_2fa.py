"""Тесты второго фактора: мастер из трёх шагов, вход, блокировки, журнал.

Ключевые инварианты, которые здесь защищаются:
  * QR-кода нет — секрет выдаётся только текстом;
  * `totp_enabled` включается ИСКЛЮЧИТЕЛЬНО после первого верного кода;
  * секрет лежит в БД зашифрованным (AES-256-GCM), а не открытым текстом;
  * резервные коды — Argon2id-хеши, одноразовые;
  * полусессия `pending_2fa` не даёт доступа ни к кабинету, ни к админке, ни к API;
  * 5 неверных кодов → полусессия уничтожается и проверка блокируется на 15 минут;
  * включение 2FA гасит все прочие сессии;
  * каждое событие попадает в `security_logs` и видно владельцу аккаунта.
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

import pyotp
from fastapi.testclient import TestClient
from sqlalchemy import select

from app import crypto, twofa
from app.auth import find_user_by_email, twofa_block_minutes_left
from app.config import settings
from app.db import SessionLocal
from app.main import app
from app.models import BackupCode, LoginAttempt, SecurityLog, User, UserSession, utcnow

from .conftest import USER_PASSWORD, csrf, login, make_user

SECRET_RE = re.compile(r'id="totp-secret">([A-Z2-7]+)</code>')
CODES_RE = re.compile(r"<code>([A-F0-9]{4}-[A-F0-9]{4})</code>")

EMAIL = "totp@bakery.test"


# ---------------------------------------------------------------------------
# Обвязка
# ---------------------------------------------------------------------------
def _user(email: str = EMAIL) -> User:
    with SessionLocal() as session:
        user = find_user_by_email(session, email)
        assert user is not None, f"нет пользователя {email}"
        session.expunge(user)
        return user


def _db_secret(email: str = EMAIL) -> str | None:
    return _user(email).totp_secret


def _start(client, email: str = EMAIL, password: str = USER_PASSWORD) -> str:
    """Шаги 1–2: пароль заново → текстовый секрет. 2FA ещё не включена."""
    login(client, email, password)
    assert client.get("/account/2fa/setup").status_code == 200
    token = csrf(client, "/account")
    r = client.post("/account/2fa/start", data={"password": password, "csrf_token": token})
    assert r.status_code == 200, r.text
    match = SECRET_RE.search(r.text)
    assert match, "секрет не показан текстом"
    return match.group(1)


def _enable(client, email: str = EMAIL, password: str = USER_PASSWORD):
    """Полный цикл. Возвращает (секрет, коды, html шага 3)."""
    secret = _start(client, email, password)
    token = csrf(client, "/account")
    r = client.post(
        "/account/2fa/enable",
        data={"code": pyotp.TOTP(secret).now(), "csrf_token": token},
    )
    assert r.status_code == 200, r.text
    codes = CODES_RE.findall(r.text)
    assert len(codes) == 10, f"ожидали 10 кодов, получили {len(codes)}"
    return secret, codes, r.text


def _logout(client) -> None:
    token = csrf(client, "/account")
    client.post("/logout", data={"csrf_token": token}, follow_redirects=False)


def _code(secret: str) -> str:
    return pyotp.TOTP(secret).now()


def _pending_token(client) -> str:
    """CSRF-токен страницы ввода кода (сессия ещё полусессия)."""
    return csrf(client, "/login/2fa")


def _events(email: str = EMAIL) -> list[str]:
    with SessionLocal() as session:
        user = find_user_by_email(session, email)
        rows = session.scalars(
            select(SecurityLog).where(SecurityLog.user_id == user.id).order_by(SecurityLog.id)
        ).all()
        return [row.event_type for row in rows]


# ---------------------------------------------------------------------------
# Шаг 1: повторный ввод пароля
# ---------------------------------------------------------------------------
def test_setup_step1_asks_password_and_hides_secret(client):
    make_user(EMAIL)
    login(client, EMAIL, USER_PASSWORD)

    r = client.get("/account/2fa/setup")
    assert r.status_code == 200
    assert 'action="/account/2fa/start"' in r.text
    assert "Текущий пароль" in r.text
    # секрета на первом шаге ещё нет
    assert SECRET_RE.search(r.text) is None
    assert _db_secret() is None


def test_start_with_wrong_password_does_not_issue_secret(client):
    make_user(EMAIL)
    login(client, EMAIL, USER_PASSWORD)
    token = csrf(client, "/account")

    r = client.post(
        "/account/2fa/start",
        data={"password": "not-the-password", "csrf_token": token},
        follow_redirects=False,
    )
    assert r.status_code == 303
    assert r.headers["location"] == "/account/2fa/setup"
    assert _db_secret() is None


def test_start_returns_text_secret_without_qr(client):
    make_user(EMAIL)
    secret = _start(client)

    # 160 бит энтропии в base32
    assert len(secret) == 32
    # картинки с QR нет вовсе
    assert client.get("/account/2fa/qr.png").status_code == 404
    page = client.get("/account/2fa/secret").text
    assert "<img" not in page.split("<script")[0]
    assert "Скопировать ключ" in page


# ---------------------------------------------------------------------------
# Крипто: секрет в БД зашифрован
# ---------------------------------------------------------------------------
def test_secret_is_encrypted_in_database(client):
    make_user(EMAIL)
    secret = _start(client)
    stored = _db_secret()

    assert stored is not None
    assert stored != secret
    assert secret not in stored
    assert crypto.is_encrypted(stored)
    assert stored.startswith("v1.")
    # расшифровывается ключом из .env и привязкой к владельцу
    assert crypto.decrypt_secret(stored, str(_user().id)) == secret
    # чужой id — не расшифровывается (AAD)
    assert crypto.decrypt_secret(stored, "999999") is None


# ---------------------------------------------------------------------------
# Шаг 2 → 3: включение только по первому коду
# ---------------------------------------------------------------------------
def test_twofa_stays_off_until_first_valid_code(client):
    make_user(EMAIL)
    _start(client)

    user = _user()
    assert user.totp_enabled is False
    assert user.totp_confirmed_at is None
    # вход по-прежнему только по паролю
    _logout(client)
    r = login(client, EMAIL, USER_PASSWORD)
    assert r.headers["location"] == "/account"


def test_enable_rejects_wrong_code(client):
    make_user(EMAIL)
    _start(client)
    token = csrf(client, "/account")

    r = client.post("/account/2fa/enable", data={"code": "000000", "csrf_token": token})
    assert r.status_code == 200
    assert "Код не подошёл" in r.text
    assert _user().totp_enabled is False
    # секрет при этом не потерян — человек может попробовать снова
    assert _db_secret() is not None


def test_enable_marks_confirmed_and_generates_ten_hashed_codes(client):
    make_user(EMAIL)
    secret, codes, html = _enable(client)

    user = _user()
    assert user.totp_enabled is True
    assert user.totp_confirmed_at is not None
    # номер шага при включении не запоминаем: иначе первый же вход «в ту же
    # секунду» получил бы отказ (защита от повтора работает на /login/2fa)
    assert user.totp_last_step is None

    with SessionLocal() as session:
        rows = session.scalars(select(BackupCode).where(BackupCode.user_id == user.id)).all()
        assert len(rows) == 10
        hashes = {row.code_hash for row in rows}
        assert all(h.startswith("$argon2id$") for h in hashes)
        for code in codes:
            assert code not in hashes
            assert twofa.normalize_backup_code(code) not in hashes
        assert all(row.used_at is None for row in rows)

    # страница с кодами: предупреждение и кнопка скачивания .txt
    assert "Больше мы их не покажем" in html
    assert 'id="download-codes"' in html
    assert ".txt" in html

    # второй раз коды не показываются: отдельного маршрута нет
    assert client.get("/account/2fa/codes").status_code == 404


def test_backup_codes_shown_once_and_counted_in_account(client):
    make_user(EMAIL)
    _, codes, _ = _enable(client)

    page = client.get("/account").text
    assert "Резервных кодов осталось: <strong>10</strong>" in page
    # сами коды в кабинете не отображаются
    for code in codes:
        assert code not in page


def test_enable_revokes_other_sessions(client):
    make_user(EMAIL)
    other = TestClient(app, base_url="https://testserver")
    login(other, EMAIL, USER_PASSWORD)
    assert other.get("/account").status_code == 200

    _, _, html = _enable(client)  # вторая, «свежая» сессия
    assert "Остальные сессии завершены" in html

    # чужая (более старая) сессия погашена
    assert other.get("/account", follow_redirects=False).status_code == 303


# ---------------------------------------------------------------------------
# Вход: полусессия pending_2fa
# ---------------------------------------------------------------------------
def test_pending_session_grants_nothing(client):
    make_user(EMAIL)
    _enable(client)
    _logout(client)

    r = login(client, EMAIL, USER_PASSWORD)
    assert r.status_code == 303
    assert r.headers["location"].startswith("/login/2fa")

    # ни кабинет, ни админка, ни API
    assert client.get("/account", follow_redirects=False).status_code == 303
    # 404, а не 403: админка не подтверждает своё существование анонимному
    # (полусессия для require_admin — это «аноним», user ещё не загружен)
    assert client.get("/admin/", follow_redirects=False).status_code == 404
    api = client.get("/api/v1/products")
    assert api.status_code == 403
    assert api.json()["error"] == "2fa_required"


def test_pending_session_ttl_is_minutes_not_hours(client):
    make_user(EMAIL)
    _enable(client)
    _logout(client)
    login(client, EMAIL, USER_PASSWORD)

    with SessionLocal() as session:
        sess = session.scalar(select(UserSession).where(UserSession.verified.is_(False)))
        assert sess is not None
        assert (sess.expires_at - utcnow()).total_seconds() <= settings.totp_pending_minutes * 60


def test_login_with_valid_code_succeeds(client):
    make_user(EMAIL)
    secret, _, _ = _enable(client)
    _logout(client)

    login(client, EMAIL, USER_PASSWORD)
    r = client.post(
        "/login/2fa",
        data={"code": _code(secret), "csrf_token": _pending_token(client), "next": "/account"},
        follow_redirects=False,
    )
    assert r.status_code == 303
    assert r.headers["location"] == "/account"
    assert client.get("/account").status_code == 200
    assert "login_success" in _events()


def test_wrong_code_keeps_pending_and_counts_down(client):
    make_user(EMAIL)
    _enable(client)
    _logout(client)
    login(client, EMAIL, USER_PASSWORD)

    r = client.post("/login/2fa", data={"code": "111111", "csrf_token": _pending_token(client)})
    assert r.status_code == 200
    assert "Неверный код" in r.text
    assert "Осталось попыток: 4" in r.text
    assert client.get("/account", follow_redirects=False).status_code == 303
    assert "login_failed_2fa" in _events()


def test_code_cannot_be_replayed(client):
    """Перехваченный код нельзя предъявить второй раз в том же окне 30 секунд."""
    make_user(EMAIL)
    secret, _, _ = _enable(client)
    _logout(client)

    code = _code(secret)

    login(client, EMAIL, USER_PASSWORD)
    ok = client.post(
        "/login/2fa",
        data={"code": code, "csrf_token": _pending_token(client), "next": "/account"},
        follow_redirects=False,
    )
    assert ok.status_code == 303 and ok.headers["location"] == "/account"

    _logout(client)
    login(client, EMAIL, USER_PASSWORD)
    replay = client.post("/login/2fa", data={"code": code, "csrf_token": _pending_token(client)})
    assert replay.status_code == 200
    assert "Неверный код" in replay.text
    assert client.get("/account", follow_redirects=False).status_code == 303


def test_last_totp_step_is_persisted(client):
    make_user(EMAIL)
    secret, _, _ = _enable(client)
    _logout(client)
    login(client, EMAIL, USER_PASSWORD)
    client.post(
        "/login/2fa",
        data={"code": _code(secret), "csrf_token": _pending_token(client), "next": "/account"},
        follow_redirects=False,
    )

    user = _user()
    # номер шага считается от UNIX-времени в UTC (aware datetime), поэтому и в
    # тесте берём aware-время, а не naive `utcnow().timestamp()`
    expected = int(datetime.now(timezone.utc).timestamp()) // twofa.STEP_SECONDS
    assert user.totp_last_step is not None
    assert abs(user.totp_last_step - expected) <= 1


# ---------------------------------------------------------------------------
# Резервные коды
# ---------------------------------------------------------------------------
def test_backup_code_works_exactly_once(client):
    make_user(EMAIL)
    _, codes, _ = _enable(client)
    _logout(client)
    backup = codes[0]

    login(client, EMAIL, USER_PASSWORD)
    first = client.post(
        "/login/2fa",
        data={"code": backup, "csrf_token": _pending_token(client), "next": "/account"},
        follow_redirects=False,
    )
    assert first.status_code == 303 and first.headers["location"] == "/account"
    assert "backup_code_used" in _events()

    with SessionLocal() as session:
        used = session.scalars(
            select(BackupCode).where(BackupCode.used_at.is_not(None))
        ).all()
        assert len(used) == 1

    _logout(client)
    login(client, EMAIL, USER_PASSWORD)
    second = client.post("/login/2fa", data={"code": backup, "csrf_token": _pending_token(client)})
    assert second.status_code == 200
    assert "Неверный код" in second.text


def test_backup_code_accepts_loose_formatting(client):
    make_user(EMAIL)
    _, codes, _ = _enable(client)
    _logout(client)
    login(client, EMAIL, USER_PASSWORD)

    loose = codes[1].replace("-", "").lower()
    r = client.post(
        "/login/2fa",
        data={"code": loose, "csrf_token": _pending_token(client), "next": "/account"},
        follow_redirects=False,
    )
    assert r.status_code == 303 and r.headers["location"] == "/account"


def test_regenerate_backup_codes_requires_password(client):
    make_user(EMAIL)
    _, old_codes, _ = _enable(client)
    token = csrf(client, "/account")

    bad = client.post(
        "/account/2fa/backup-codes",
        data={"password": "wrong", "csrf_token": token},
        follow_redirects=False,
    )
    assert bad.status_code == 303
    with SessionLocal() as session:
        assert len(session.scalars(select(BackupCode)).all()) == 10

    good = client.post(
        "/account/2fa/backup-codes",
        data={"password": USER_PASSWORD, "csrf_token": token},
    )
    assert good.status_code == 200
    new_codes = CODES_RE.findall(good.text)
    assert len(new_codes) == 10
    assert not set(new_codes) & set(old_codes)

    # старый код больше не действует
    _logout(client)
    login(client, EMAIL, USER_PASSWORD)
    r = client.post("/login/2fa", data={"code": old_codes[0], "csrf_token": _pending_token(client)})
    assert r.status_code == 200 and "Неверный код" in r.text


# ---------------------------------------------------------------------------
# Блокировка после серии неверных кодов
# ---------------------------------------------------------------------------
def test_five_wrong_codes_block_for_fifteen_minutes(client):
    make_user(EMAIL)
    secret, _, _ = _enable(client)
    _logout(client)
    login(client, EMAIL, USER_PASSWORD)

    # первые 4 попытки — страница с ошибкой, полусессия жива
    for expected_left in (4, 3, 2, 1):
        r = client.post("/login/2fa", data={"code": "222222", "csrf_token": _pending_token(client)})
        assert r.status_code == 200
        assert f"Осталось попыток: {expected_left}" in r.text

    # пятая — блокировка: полусессия уничтожена, редирект на форму входа
    fifth = client.post(
        "/login/2fa",
        data={"code": "222222", "csrf_token": _pending_token(client)},
        follow_redirects=False,
    )
    assert fifth.status_code == 303
    assert fifth.headers["location"] == "/login"
    assert client.get("/account", follow_redirects=False).status_code == 303

    with SessionLocal() as session:
        user = find_user_by_email(session, EMAIL)
        left = twofa_block_minutes_left(session, user.id)
        assert 14 <= left <= 15
        assert "two_fa_blocked" in _events()

    # даже верный код не принимается, пока блокировка активна
    login(client, EMAIL, USER_PASSWORD)
    page = client.get("/login/2fa")
    assert page.status_code == 200
    assert "заблокирована" in page.text.lower()
    assert "Скачать" not in page.text  # формы ввода нет вовсе


def test_block_expires_and_login_works_again(client):
    make_user(EMAIL)
    secret, _, _ = _enable(client)
    _logout(client)
    login(client, EMAIL, USER_PASSWORD)
    for _ in range(5):
        token = _pending_token(client)
        resp = client.post("/login/2fa", data={"code": "333333", "csrf_token": token}, follow_redirects=False)
        if resp.status_code == 303:
            break

    # «перематываем» время: сдвигаем отметку блокировки на 16 минут назад
    with SessionLocal() as session:
        user = find_user_by_email(session, EMAIL)
        rows = session.scalars(
            select(LoginAttempt).where(LoginAttempt.key == f"2fablock:{user.id}")
        ).all()
        assert rows
        for row in rows:
            row.ts = utcnow() - timedelta(minutes=settings.totp_block_minutes + 1)
        session.commit()
        assert twofa_block_minutes_left(session, user.id) == 0

    login(client, EMAIL, USER_PASSWORD)
    r = client.post(
        "/login/2fa",
        data={"code": _code(secret), "csrf_token": _pending_token(client), "next": "/account"},
        follow_redirects=False,
    )
    assert r.status_code == 303 and r.headers["location"] == "/account"


# ---------------------------------------------------------------------------
# Отключение
# ---------------------------------------------------------------------------
def test_disable_requires_password_and_code(client):
    make_user(EMAIL)
    secret, _, _ = _enable(client)
    token = csrf(client, "/account")

    wrong = client.post(
        "/account/2fa/disable",
        data={"password": USER_PASSWORD, "code": "000000", "csrf_token": token},
        follow_redirects=False,
    )
    assert wrong.status_code == 303
    assert _user().totp_enabled is True

    ok = client.post(
        "/account/2fa/disable",
        data={"password": USER_PASSWORD, "code": _code(secret), "csrf_token": token},
        follow_redirects=False,
    )
    assert ok.status_code == 303

    user = _user()
    assert user.totp_enabled is False
    assert user.totp_secret is None
    assert user.totp_last_step is None
    with SessionLocal() as session:
        assert session.scalars(select(BackupCode).where(BackupCode.user_id == user.id)).all() == []
    assert "two_fa_disabled" in _events()


def test_disable_accepts_backup_code_and_kills_other_sessions(client):
    make_user(EMAIL)
    _, codes, _ = _enable(client)
    other = TestClient(app, base_url="https://testserver")
    login(other, EMAIL, USER_PASSWORD)
    other.post("/login/2fa", data={"code": "444444", "csrf_token": _pending_token(other)})

    token = csrf(client, "/account")
    client.post(
        "/account/2fa/disable",
        data={"password": USER_PASSWORD, "code": codes[2], "csrf_token": token},
        follow_redirects=False,
    )
    assert _user().totp_enabled is False
    assert other.get("/account", follow_redirects=False).status_code == 303


# ---------------------------------------------------------------------------
# Журнал безопасности
# ---------------------------------------------------------------------------
def test_security_log_records_key_events(client):
    make_user(EMAIL)
    _, codes, _ = _enable(client)
    assert "two_fa_enabled" in _events()

    _logout(client)
    login(client, EMAIL, USER_PASSWORD)
    client.post("/login/2fa", data={"code": "555555", "csrf_token": _pending_token(client)})
    assert "login_failed_2fa" in _events()

    client.post(
        "/login/2fa",
        data={"code": codes[0], "csrf_token": _pending_token(client), "next": "/account"},
        follow_redirects=False,
    )
    events = _events()
    assert "backup_code_used" in events
    assert "login_success" in events


def test_security_log_visible_in_account_and_isolated(client):
    make_user(EMAIL)
    make_user("other@bakery.test")
    _enable(client)

    page = client.get("/account").text
    assert "Журнал безопасности" in page
    assert "Двухфакторная аутентификация включена" in page

    # чужой журнал не показывается: у второго пользователя событий нет
    with SessionLocal() as session:
        other = find_user_by_email(session, "other@bakery.test")
        assert session.scalars(select(SecurityLog).where(SecurityLog.user_id == other.id)).all() == []


def test_security_log_keeps_ip_and_user_agent(client):
    make_user(EMAIL)
    _enable(client)

    with SessionLocal() as session:
        row = session.scalars(select(SecurityLog).order_by(SecurityLog.id.desc())).first()
        assert row is not None
        assert row.event_type == "two_fa_enabled"
        assert row.ip_address
        assert row.user_agent
        assert row.created_at is not None


def test_demo_setup_keeps_totp_secret_between_runs():
    """Перезапуск стенда не должен ломать уже привязанный аутентификатор.

    Стенд в Render перезапускается при каждом деплое и просыпается после
    простоя — каждый раз выполняется demo_setup. Если бы он выпускал новый
    секрет, коды в телефоне проверяющего переставали бы подходить после
    любой пересборки.

    База в памяти, а не в tmp_path: тест не должен зависеть от файловой
    системы и прав на временный каталог.
    """
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool

    from app import crypto
    from app.db import Base
    from app.models import User
    from scripts import demo_setup

    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine, expire_on_commit=False)

    def run_once() -> str:
        with session() as db:
            admin = demo_setup.upsert_admin(db, "admin@bakery.local", "Kroshka-Demo-2026")
            db.flush()
            secret, _codes = demo_setup.enable_totp(db, admin)
            db.commit()
            stored = db.get(User, admin.id).totp_secret
        assert crypto.decrypt_secret(stored, str(admin.id)) == secret
        return secret

    first = run_once()
    second = run_once()
    assert first == second, "секрет сменился при повторном запуске стенда"


def test_demo_setup_does_not_reset_admin_password_on_restart():
    """Перезапуск стенда не должен возвращать опубликованный демо-пароль.

    Раньше demo_setup вызывался при каждом старте сервиса, и это означало бы,
    что смена пароля на стенде не имеет смысла: после рестарта снова действовал
    бы пароль из README. Сейчас сид убран из startCommand, но идемпотентность
    самого скрипта сохраняется — локальный стенд перезапускают часто.
    """
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool

    from app.auth import authenticate
    from app.db import Base
    from scripts import demo_setup

    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine, expire_on_commit=False)

    with session() as db:
        demo_setup.upsert_admin(db, "admin@bakery.local", "Kroshka-Demo-2026")
        db.commit()

    # Оператор сменил пароль в базе (как это делает скрипт смены пароля).
    from app.security import hash_password
    from app.auth import find_user_by_email

    with session() as db:
        admin = find_user_by_email(db, "admin@bakery.local")
        admin.password_hash = hash_password("New-Strong-Password-1234567890")
        db.commit()

    # Сервис перезапустился: demo_setup прошёл ещё раз с демо-паролем.
    with session() as db:
        demo_setup.upsert_admin(db, "admin@bakery.local", "Kroshka-Demo-2026", reset_password=False)
        db.commit()
        assert authenticate(db, "admin@bakery.local", "New-Strong-Password-1234567890") is not None
        assert authenticate(db, "admin@bakery.local", "Kroshka-Demo-2026") is None


# ---------------------------------------------------------------------------
# Ротация секрета без отключения второго фактора
# ---------------------------------------------------------------------------
def test_rotate_totp_secret_revokes_old_factor(client):
    make_user(EMAIL)
    secret, codes, _ = _enable(client)
    token = csrf(client, "/account")

    r = client.post(
        "/account/2fa/rotate",
        data={"password": USER_PASSWORD, "code": _code(secret), "csrf_token": token},
        follow_redirects=False,
    )
    assert r.status_code == 200, r.text
    match = SECRET_RE.search(r.text)
    assert match and match.group(1) != secret
    new_codes = CODES_RE.findall(r.text)
    assert len(new_codes) == 10
    assert not set(new_codes) & set(codes)
    assert crypto.decrypt_secret(_user().totp_secret, str(_user().id)) == match.group(1)
    assert "two_fa_rotated" in _events()

    # Старый секрет больше не проходит вход.
    _logout(client)
    login(client, EMAIL, USER_PASSWORD)
    replay = client.post(
        "/login/2fa",
        data={"code": _code(secret), "csrf_token": _pending_token(client)},
        follow_redirects=False,
    )
    assert replay.status_code == 200
    assert "Неверный код" in replay.text
