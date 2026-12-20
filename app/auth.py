"""Жизненный цикл сессий и вход/выход. Вся логика — в одном месте, роутеры её только вызывают."""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import threading
import urllib.error
import urllib.request
import uuid
from datetime import timedelta

from fastapi import HTTPException, Request, Response
from sqlalchemy import event, func, or_, select, text, update
from sqlalchemy.orm import Session

from .config import settings
from .crypto import decrypt_pii
from .models import (
    ROLE_ADMIN,
    AppSetting,
    AuditLog,
    BackupCode,
    LoginAttempt,
    SecurityLog,
    User,
    UserSession,
    utcnow,
)
from .pii import email_index, encrypt_field, ip_index
from .security import (
    attempts_count,
    clear_attempts,
    csrf_token_for,
    hash_password,
    new_token,
    record_attempt,
    throttle_retry_after,
    token_fingerprint,
    verify_password,
)
from . import admin_shield, twofa


# ---------------------------------------------------------------------------
# Аудит
# ---------------------------------------------------------------------------
log = logging.getLogger("bakery.audit")

AUDIT_CHAIN_GENESIS = "0" * 64
_AUDIT_CHAIN_LOCK = threading.Lock()
# События, о которых внешний webhook узнаёт сразу после commit. В payload
# намеренно нет e-mail, IP и текста PII — только идентификаторы и хеш записи.
_ALERT_EVENTS = frozenset(
    {
        "admin.user.update",
        "admin.user.escalation_denied",
        "admin.permission",
        "admin.security.alert_settings",
        "admin.sudo_required",
        "admin.perimeter.host",
        "admin.perimeter.network",
        "login.admin_ok",
        "login.admin_passkey_ok",
        "login.2fa.blocked",
        "2fa.reset_cli",
    }
)


def _audit_key() -> bytes:
    return hmac.new(
        settings.secret_key.encode("utf-8"), b"audit-chain-v1", hashlib.sha256
    ).digest()


def _audit_digest(row: AuditLog) -> str:
    """HMAC канонического представления записи и ссылки на предыдущую."""
    payload = json.dumps(
        [
            row.ts.isoformat(timespec="microseconds"),
            row.event,
            row.outcome,
            row.actor_user_id,
            row.actor_email or "",
            row.ip or "",
            row.user_agent or "",
            row.target or "",
            row.detail or "",
            row.request_id or "",
            row.prev_hash or "",
        ],
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    return hmac.new(_audit_key(), payload, hashlib.sha256).hexdigest()


def seal_audit_entry(db: Session, row: AuditLog) -> AuditLog:
    """Проставляет prev_hash/entry_hash до вставки записи.

    В PostgreSQL транзакционная advisory-lock сериализует чтение хвоста между
    воркерами. В одном процессе дополнительно держим threading.Lock (нужен для
    SQLite, где отдельные процессы не видят этот lock; для одного воркера Render
    этого достаточно).
    """
    if row.ts is None:
        row.ts = utcnow()
    with _AUDIT_CHAIN_LOCK:
        bind = db.get_bind()
        if bind is not None and bind.dialect.name == "postgresql":
            db.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": 523608741962785})
        previous = db.scalar(
            select(AuditLog.entry_hash)
            .where(AuditLog.entry_hash.is_not(None))
            .order_by(AuditLog.id.desc())
            .limit(1)
        )
        row.prev_hash = previous or AUDIT_CHAIN_GENESIS
        row.entry_hash = _audit_digest(row)
    return row


def verify_audit_chain(db: Session) -> tuple[bool, int, int | None]:
    """Проверяет целостность СОХРАНИВШИХСЯ запечатанных записей.

    Возвращает (цел, проверено, id сбоя). Проверка не доказывает полноту
    истории: удаление хвоста не ломает хеши оставшегося префикса. Для
    обнаружения удаления нужен внешний якорь последней записи или независимый
    архив событий.
    """
    expected = AUDIT_CHAIN_GENESIS
    checked = 0
    rows = db.scalars(
        select(AuditLog).where(AuditLog.entry_hash.is_not(None)).order_by(AuditLog.id)
    ).all()
    for row in rows:
        if row.prev_hash != expected or not hmac.compare_digest(
            row.entry_hash or "", _audit_digest(row)
        ):
            return False, checked, row.id
        expected = row.entry_hash
        checked += 1
    return True, checked, None


def _is_alert_event(event: str, outcome: str, actor: User | None) -> bool:
    if event in _ALERT_EVENTS or event.startswith("admin.perimeter."):
        return True
    if event == "admin.sudo" and outcome == "fail":
        return True
    if event == "login.2fa.ok" and actor is not None and actor.role == ROLE_ADMIN:
        return True
    return False


def alert_signature(body: bytes, secret: str) -> str:
    """Подпись тела webhook: sha256=HMAC-SHA256(secret, body)."""
    return "sha256=" + hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()


ALERT_SETTING_KEY = "security_alert_webhook"
# Итог последней попытки доставки (время, ok, HTTP-код/ошибка). Лежит рядом с
# настройкой, зашифрован тем же ключом: в панели видно, доходят ли оповещения,
# и не приходится гадать, работает ли webhook.
ALERT_STATUS_KEY = "security_alert_webhook_status"


def load_security_alert_config(db: Session) -> tuple[str, str, str]:
    """Возвращает (url, secret, source): source = db | env | none.

    Настройка из панели (БД, зашифрована) имеет приоритет над env. Это позволяет
    включить webhook без доступа к панели хостинга.
    """
    row = db.get(AppSetting, ALERT_SETTING_KEY)
    if row is not None:
        try:
            plain = decrypt_pii(row.value, row.key, field="value")
            data = json.loads(plain) if plain else {}
            if isinstance(data, dict) and isinstance(data.get("url"), str):
                return data["url"], str(data.get("secret") or ""), "db"
        except Exception:  # noqa: BLE001 - повреждённая настройка не должна ронять сайт
            log.warning("security alert setting is unreadable")
        return "", "", "db"
    if settings.security_alert_webhook:
        return (
            settings.security_alert_webhook,
            settings.security_alert_webhook_secret,
            "env",
        )
    return "", "", "none"


def security_alert_version(db: Session) -> int:
    """Версия настройки webhook для оптимистичной блокировки формы."""
    row = db.get(AppSetting, ALERT_SETTING_KEY)
    return int(row.version) if row is not None else 0


def save_security_alert_config(
    db: Session, url: str, secret: str, user_id: int | None
) -> None:
    plain = json.dumps({"url": url, "secret": secret}, ensure_ascii=False, separators=(",", ":"))
    encrypted = encrypt_field(plain, ALERT_SETTING_KEY, field="value")
    row = db.get(AppSetting, ALERT_SETTING_KEY)
    if row is None:
        db.add(
            AppSetting(
                key=ALERT_SETTING_KEY,
                value=encrypted,
                version=1,
                updated_at=utcnow(),
                updated_by_user_id=user_id,
            )
        )
    else:
        row.value = encrypted
        row.version = int(row.version or 0) + 1
        row.updated_at = utcnow()
        row.updated_by_user_id = user_id
    db.flush()


def clear_security_alert_config(db: Session) -> None:
    row = db.get(AppSetting, ALERT_SETTING_KEY)
    if row is not None:
        db.delete(row)
    # Статус от старого адреса больше не актуален: не показываем его в панели.
    status_row = db.get(AppSetting, ALERT_STATUS_KEY)
    if status_row is not None:
        db.delete(status_row)
    db.flush()


def _status_timestamp() -> str:
    return utcnow().isoformat(timespec="seconds") + "Z"


def load_alert_delivery_status(db: Session) -> dict | None:
    """Последняя попытка доставки оповещения или None, если её ещё не было."""
    row = db.get(AppSetting, ALERT_STATUS_KEY)
    if row is None:
        return None
    try:
        plain = decrypt_pii(row.value, row.key, field="value")
        data = json.loads(plain) if plain else None
        return data if isinstance(data, dict) else None
    except Exception:  # noqa: BLE001 - битый статус не должен ронять панель
        log.warning("security alert status is unreadable")
        return None


def _store_alert_status(db: Session, record: dict) -> None:
    plain = json.dumps(record, ensure_ascii=False, separators=(",", ":"))
    encrypted = encrypt_field(plain, ALERT_STATUS_KEY, field="value")
    row = db.get(AppSetting, ALERT_STATUS_KEY)
    if row is None:
        db.add(AppSetting(key=ALERT_STATUS_KEY, value=encrypted, updated_at=utcnow()))
    else:
        row.value = encrypted
        row.updated_at = utcnow()
    db.flush()


def _write_alert_status(record: dict) -> None:
    """Сохраняет статус отдельной сессией (фоновый поток после commit)."""
    try:
        from .db import SessionLocal

        with SessionLocal() as db:
            _store_alert_status(db, record)
            db.commit()
    except Exception as exc:  # noqa: BLE001 - статус не должен влиять на сайт
        log.warning("security alert status write failed: %s", type(exc).__name__)


def _post_alert(url: str, secret: str, payload: dict) -> tuple[bool, int | None, str | None]:
    """POST во внешний приёмник. Возвращает (ok, http_status, короткая ошибка).

    В ошибку попадает только код ответа или класс исключения: URL приёмника
    часто содержит токен и в интерфейс/лог попадать не должен.
    """
    try:
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "User-Agent": "kroshka-audit-alert/1.0",
        }
        if secret:
            headers["X-Kroshka-Signature"] = alert_signature(body, secret)
        request = urllib.request.Request(url, data=body, headers=headers, method="POST")
        with urllib.request.urlopen(request, timeout=3) as response:  # noqa: S310 - URL из доверенной настройки
            response.read(256)
            code = getattr(response, "status", None) or response.getcode()
        return True, int(code) if code else None, None
    except urllib.error.HTTPError as exc:
        return False, int(exc.code), f"HTTP {exc.code}"
    except Exception as exc:  # noqa: BLE001 - внешний сервис не должен влиять на сайт
        return False, None, type(exc).__name__


def _resolved_alert_config() -> tuple[str, str]:
    """Читает настройку из БД отдельной сессией (вызывается из фонового потока)."""
    try:
        from .db import SessionLocal

        with SessionLocal() as db:
            url, secret, _source = load_security_alert_config(db)
            return url, secret
    except Exception as exc:  # noqa: BLE001
        log.warning("security alert config lookup failed: %s", type(exc).__name__)
        return settings.security_alert_webhook, settings.security_alert_webhook_secret


def _deliver_security_alert(payload: dict) -> None:
    """Best-effort POST во внешний сервис. Ошибка доставки не ломает запрос."""
    url, secret = _resolved_alert_config()
    if not url:
        return
    ok, status, error = _post_alert(url, secret, payload)
    _write_alert_status(
        {
            "at": _status_timestamp(),
            "ok": ok,
            "status": status,
            "error": error,
            "event": str(payload.get("event") or ""),
            "kind": "alert",
        }
    )
    if not ok:
        log.warning("security alert delivery failed: %s", error or "unknown")


def send_test_security_alert(db: Session) -> tuple[bool, int | None, str | None]:
    """Синхронно шлёт тестовое оповещение и запоминает итог для панели.

    Нужно, чтобы администратор мог проверить доставку кнопкой и сразу увидеть
    ответ приёмника, не дожидаясь реального критичного события.
    """
    url, secret, _source = load_security_alert_config(db)
    if not url:
        return False, None, "not_configured"
    payload = {
        "source": "kroshka",
        "event": "alert.test",
        "outcome": "ok",
        "actor_user_id": None,
        "target": "security",
        "detail": "test",
        "ts": _status_timestamp(),
        "request_id": uuid.uuid4().hex,
        "entry_hash": "",
    }
    ok, status, error = _post_alert(url, secret, payload)
    _store_alert_status(
        db,
        {
            "at": _status_timestamp(),
            "ok": ok,
            "status": status,
            "error": error,
            "event": "alert.test",
            "kind": "test",
        },
    )
    return ok, status, error


def _alert_target_configured() -> bool:
    if settings.security_alert_webhook:
        return True
    try:
        from .db import SessionLocal

        with SessionLocal() as db:
            return db.get(AppSetting, ALERT_SETTING_KEY) is not None
    except Exception:  # noqa: BLE001
        return False


@event.listens_for(Session, "after_commit")
def _flush_security_alerts(session: Session) -> None:
    alerts = session.info.pop("security_alerts", None)
    if not alerts or not _alert_target_configured():
        return
    for payload in alerts:
        try:
            threading.Thread(
                target=_deliver_security_alert, args=(payload,), daemon=True
            ).start()
        except RuntimeError:
            log.warning("security alert thread could not be started")


@event.listens_for(Session, "after_rollback")
def _drop_security_alerts(session: Session) -> None:
    session.info.pop("security_alerts", None)


def _write_audit(
    db: Session,
    request: Request,
    event: str,
    *,
    outcome: str,
    actor: User | None,
    actor_email: str | None,
    target: str,
    detail: str,
) -> None:
    # request_id участвует в AAD шифротекста, поэтому он обязан быть непустым
    # даже если middleware почему-то не сработал.
    request_id = getattr(request.state, "request_id", "") or uuid.uuid4().hex
    owner = f"al:{request_id}:{event}"
    email = (actor.email_plain if actor else actor_email) or ""
    ip = client_ip(request)

    row = AuditLog(
        ts=utcnow(),
        event=event,
        outcome=outcome,
        actor_user_id=actor.id if actor else None,
        # Журнал — самое долгоживущее место с адресами: только шифротекст.
        actor_email=encrypt_field(email, owner, field="actor_email") if email else None,
        ip=encrypt_field(ip, owner, field="ip"),
        user_agent=encrypt_field(
            (request.headers.get("user-agent") or "")[:255], owner, field="user_agent"
        ),
        target=target[:120],
        detail=detail[:500],
        request_id=request_id,
    )
    seal_audit_entry(db, row)
    db.add(row)
    if _is_alert_event(event, outcome, actor):
        queue_security_alert(db, row)
    db.flush()


def queue_security_alert(db: Session, row: AuditLog) -> None:
    """Кладёт безопасный payload в очередь Session; уйдёт только после commit."""
    db.info.setdefault("security_alerts", []).append(
        {
            "source": "kroshka",
            "event": row.event,
            "outcome": row.outcome,
            "actor_user_id": row.actor_user_id,
            "target": row.target,
            "detail": row.detail,
            "ts": row.ts.isoformat(timespec="seconds") + "Z",
            "request_id": row.request_id,
            "entry_hash": row.entry_hash,
        }
    )


def audit(
    db: Session,
    request: Request,
    event: str,
    *,
    outcome: str = "ok",
    actor: User | None = None,
    actor_email: str | None = None,
    target: str = "",
    detail: str = "",
) -> None:
    """Событие в общей транзакции запроса (пишется вместе с бизнес-изменениями)."""
    _write_audit(db, request, event, outcome=outcome, actor=actor, actor_email=actor_email, target=target, detail=detail)


def audit_deny(
    db: Session,
    request: Request,
    event: str,
    *,
    outcome: str = "deny",
    actor: User | None = None,
    actor_email: str | None = None,
    target: str = "",
    detail: str = "",
) -> None:
    """Событие отказа, которое ОБЯЗАНО выжить.

    Отказ в доступе всегда заканчивается исключением -> get_db делает rollback.
    Поэтому пишем событие и сразу коммитим: иначе журнал «попыток влезть в админку»
    окажется пустым ровно тогда, когда он нужнее всего.

    Отдельное соединение здесь использовать нельзя: в SQLite это второй писатель
    и мгновенный `database is locked`, поэтому коммитим ту же сессию.
    """
    _write_audit(db, request, event, outcome=outcome, actor=actor, actor_email=actor_email, target=target, detail=detail)
    db.commit()


def client_ip(request: Request) -> str:
    """IP клиента. Логика живёт в app/netutil.py — одна на всё приложение.

    Там же объяснено, почему X-Forwarded-For читается только при TRUST_PROXY=1.
    """
    from .netutil import client_ip as _client_ip

    return _client_ip(request)


# ---------------------------------------------------------------------------
# Сессии
# ---------------------------------------------------------------------------
def _set_cookie(response: Response, token: str) -> None:
    response.set_cookie(
        key=settings.cookie_name,
        value=token,
        max_age=settings.session_abs_hours * 3600,
        httponly=True,          # JS не читает cookie -> украсть через XSS нельзя
        secure=True,            # всегда: браузер не отдаст cookie по http (localhost — исключение)
        samesite="lax",         # CSRF-барьер №1, при этом не ломает обычную навигацию
        path="/",
    )


def clear_cookie(response: Response) -> None:
    response.delete_cookie(key=settings.cookie_name, path="/", httponly=True, secure=True, samesite="lax")


def create_session(
    db: Session,
    request: Request,
    response: Response,
    user: User,
    *,
    verified: bool = True,
    ttl_minutes: int | None = None,
    admin: bool = False,
) -> UserSession:
    """Создаёт НОВУЮ сессию и всегда выдаёт НОВЫЙ токен (защита от session fixation).

    verified=False — «полусессия»: пароль верный, но второй фактор ещё не пройден.
    Живёт несколько минут и не даёт доступа ни к чему, кроме формы 2FA.

    admin=True — сессия администратора: короткий срок (60 минут по умолчанию)
    и HMAC(User-Agent), чтобы украденная cookie не заработала в другом браузере.
    """
    token = new_token()
    now = utcnow()
    if admin:
        ttl = timedelta(minutes=settings.admin_session_minutes)
    elif ttl_minutes:
        ttl = timedelta(minutes=ttl_minutes)
    else:
        ttl = timedelta(hours=settings.session_abs_hours)
    sess = UserSession(
        id=uuid.uuid4().hex,
        user_id=user.id,
        token_hash=token_fingerprint(token),
        csrf_secret=new_token(),
        created_at=now,
        last_seen_at=now,
        expires_at=now + ttl,
        verified=verified,
        is_admin=admin,
        ua_hash=admin_shield.ua_fingerprint(request) if admin else "",
    )
    # IP и User-Agent шифруются: AAD — id сессии, он известен до вставки.
    sess.set_ip(client_ip(request))
    sess.set_user_agent(request.headers.get("user-agent") or "")
    db.add(sess)
    db.flush()
    _enforce_session_limit(db, user.id, keep_id=sess.id)
    _set_cookie(response, token)
    return sess


def _enforce_session_limit(db: Session, user_id: int, *, keep_id: str) -> int:
    """Вытесняет самые ранние сессии, когда их стало больше лимита.

    Новая сессия всегда остаётся, а из прежних живут только `limit - 1`
    самых свежих. Отозванная сессия сразу перестаёт пускать: load_session
    проверяет revoked_at на каждом запросе.
    """
    limit = settings.max_sessions_per_user
    if limit <= 0:
        return 0
    now = utcnow()
    others = db.scalars(
        select(UserSession)
        .where(
            UserSession.user_id == user_id,
            UserSession.revoked_at.is_(None),
            UserSession.expires_at > now,
            UserSession.id != keep_id,
        )
        .order_by(UserSession.created_at.desc(), UserSession.id.desc())
    ).all()
    stale = others[max(limit - 1, 0):]
    for old in stale:
        old.revoked_at = now
        old.flash = None
    if stale:
        db.flush()
    return len(stale)


def load_session(db: Session, request: Request) -> UserSession | None:
    """Достаёт живую сессию по cookie. Побочный эффект: продлевает idle-таймаут."""
    token = request.cookies.get(settings.cookie_name)
    if not token or len(token) > 200:
        return None
    sess = db.scalar(select(UserSession).where(UserSession.token_hash == token_fingerprint(token)))
    if sess is None:
        return None

    now = utcnow()
    if sess.revoked_at is not None or sess.expires_at <= now:
        return None

    # Админская сессия: сначала проверяем, что это тот же браузер. UA сменился —
    # значит cookie предъявили из другого места; гасим сессию, а не пускаем.
    if sess.is_admin and sess.ua_hash:
        if not hmac.compare_digest(sess.ua_hash, admin_shield.ua_fingerprint(request)):
            sess.revoked_at = now
            db.flush()
            return None

    # Idle-таймаут: у админа он короче, чем у обычного посетителя.
    idle_minutes = settings.admin_idle_minutes if sess.is_admin else settings.session_idle_minutes
    if sess.last_seen_at + timedelta(minutes=idle_minutes) <= now:
        sess.revoked_at = now
        db.flush()
        return None

    # Продление last_seen пишем не чаще раза в минуту — иначе лишняя запись на каждый запрос.
    if sess.last_seen_at + timedelta(seconds=60) <= now:
        sess.last_seen_at = now
        db.flush()
    return sess


def promote_session(db: Session, sess: UserSession, response: Response) -> None:
    """Второй фактор пройден: превращаем полусессию в полноценную.

    Токен и CSRF-секрет при этом меняются: смена уровня доступа = смена
    идентификатора сессии, иначе возможна фиксация.
    """
    token = new_token()
    sess.token_hash = token_fingerprint(token)
    sess.csrf_secret = new_token()
    sess.verified = True
    # Для админа второй фактор не должен «продлевать» сессию до 12 часов.
    if sess.is_admin:
        sess.expires_at = utcnow() + timedelta(minutes=settings.admin_session_minutes)
    else:
        sess.expires_at = utcnow() + timedelta(hours=settings.session_abs_hours)
    sess.last_seen_at = utcnow()
    db.flush()
    _set_cookie(response, token)


def revoke_session(db: Session, sess: UserSession) -> None:
    sess.revoked_at = utcnow()
    sess.flash = None
    db.flush()


def revoke_all_user_sessions(db: Session, user_id: int, *, except_id: str | None = None) -> int:
    """Гасит все сессии пользователя (смена пароля, блокировка, «выйти везде»)."""
    stmt = update(UserSession).where(UserSession.user_id == user_id, UserSession.revoked_at.is_(None))
    if except_id:
        stmt = stmt.where(UserSession.id != except_id)
    result = db.execute(stmt.values(revoked_at=utcnow()))
    db.flush()
    return int(result.rowcount or 0)


def session_csrf_token(sess: UserSession) -> str:
    """CSRF-токен, привязанный к сессии: HMAC(secret, session_id)."""
    return csrf_token_for(sess.id, sess.csrf_secret)


def grant_sudo(db: Session, sess: UserSession) -> None:
    """Step-up аутентификация: подтверждение паролем перед опасными действиями."""
    sess.sudo_until = utcnow() + timedelta(minutes=settings.sudo_minutes)
    db.flush()


def has_sudo(sess: UserSession | None) -> bool:
    return bool(sess and sess.sudo_until and sess.sudo_until > utcnow())


def backup_codes_left(db: Session, user_id: int) -> int:
    """Сколько резервных кодов ещё не использовано."""
    return (
        db.scalar(
            select(func.count())
            .select_from(BackupCode)
            .where(BackupCode.user_id == user_id, BackupCode.used_at.is_(None))
        )
        or 0
    )


def claim_totp_step(db: Session, user: User, step: int) -> bool:
    """Атомарно запоминает использованный шаг TOTP.

    Условное UPDATE в БД, а не чтение и последующая запись: два параллельных
    запроса с одним и тем же кодом не должны оба повысить уровень сессии.
    В Postgres второй UPDATE ждёт фиксации первого и затем не находит строку
    по условию `totp_last_step < step`, поэтому возвращает 0 строк. Именно
    количество затронутых строк решает, был ли фактор принят.
    """
    result = db.execute(
        update(User)
        .where(User.id == user.id)
        .where(or_(User.totp_last_step.is_(None), User.totp_last_step < step))
        .values(totp_last_step=step)
    )
    return (result.rowcount or 0) == 1


def consume_backup_code(db: Session, user: User, raw_code: str) -> bool:
    """Проверяет резервный код и гасит его условным UPDATE.

    Хеши Argon2id с солью, поэтому точного поиска по хешу не существует —
    перебираем неиспользованные записи (их не больше десяти). Само гашение
    идёт через `UPDATE ... WHERE used_at IS NULL`: даже если два запроса
    одновременно сверили хеш, второй не получит ни одной обновлённой строки.
    """
    if not (raw_code or "").strip():
        return False
    rows = db.scalars(
        select(BackupCode).where(BackupCode.user_id == user.id, BackupCode.used_at.is_(None))
    ).all()
    for row in rows:
        if twofa.backup_code_matches(row.code_hash, raw_code):
            result = db.execute(
                update(BackupCode)
                .where(BackupCode.id == row.id, BackupCode.used_at.is_(None))
                .values(used_at=utcnow())
            )
            return (result.rowcount or 0) == 1
    return False


# ---------------------------------------------------------------------------
# Повторная аутентификация внутри активной сессии
# ---------------------------------------------------------------------------
def _sensitive_key(user_id: int, scope: str) -> str:
    """Общий счётчик на пользователя и тип проверки, без PII в ключе."""
    return attempt_key(f"reauth_{scope}", str(user_id))


def enforce_sensitive_rate_limit(
    db: Session, request: Request, user: User, action: str, *, scope: str = "password"
) -> None:
    """Закрывает неограниченный перебор пароля/TOTP после кражи сессии.

    Применяется к повторному паролю, смене пароля, управлению 2FA и passkeys.
    Все такие парольные проверки делят один счётчик: нельзя обойти лимит,
    переключаясь между соседними формами.
    """
    key = _sensitive_key(user.id, scope)
    retry = throttle_retry_after(
        db, [(key, settings.reauth_max_attempts)], settings.reauth_window_minutes
    )
    if not retry:
        return
    audit_deny(db, request, f"{action}.ratelimit", outcome="deny", actor=user)
    raise HTTPException(status_code=429, headers={"Retry-After": str(retry)})


def note_sensitive_failure(db: Session, user: User, *, scope: str = "password") -> None:
    record_attempt(db, _sensitive_key(user.id, scope))


def clear_sensitive_failures(db: Session, user: User, *, scope: str = "password") -> None:
    clear_attempts(db, _sensitive_key(user.id, scope))


def twofa_block_minutes_left(db: Session, user_id: int) -> int:
    """Сколько минут ещё действует блокировка проверки 2FA. 0 — не заблокирована.

    Блокировка ставится после `TOTP_MAX_ATTEMPTS` неверных кодов и живёт
    `TOTP_BLOCK_MINUTES` (15 по умолчанию). Считаем по времени последней
    неудачи, а не по счётчику: так срок всегда честный.
    """
    key = f"2fablock:{user_id}"
    if attempts_count(db, key, settings.totp_block_minutes) == 0:
        return 0
    last = db.scalar(select(func.max(LoginAttempt.ts)).where(LoginAttempt.key == key))
    if last is None:
        return 0
    elapsed = (utcnow() - last).total_seconds()
    left = settings.totp_block_minutes * 60 - elapsed
    return max(1, int(left // 60) + 1) if left > 0 else 0


# ---------------------------------------------------------------------------
# Журнал безопасности (виден самому пользователю)
# ---------------------------------------------------------------------------
SECURITY_EVENT_LABELS: dict[str, str] = {
    "login_success": "Успешный вход",
    "login_failed_password": "Неудачная попытка входа",
    "login_failed_2fa": "Неверный код второго фактора",
    "login_trusted_device": "Вход с доверенного устройства",
    "two_fa_enabled": "Двухфакторная аутентификация включена",
    "two_fa_disabled": "Двухфакторная аутентификация отключена",
    "two_fa_rotated": "Секрет второго фактора и резервные коды обновлены",
    "two_fa_blocked": "Проверка второго фактора заблокирована",
    "backup_code_used": "Использован резервный код",
    "password_changed": "Пароль изменён",
    "guard_device_revoked": "Доверенное устройство отозвано",
    "guard_devices_revoked_all": "Снято доверие со всех устройств",
    "passkey_added": "Добавлен passkey (ключ входа)",
    "passkey_removed": "Удалён passkey",
    "login_passkey": "Вход по passkey",
}


def log_security(db: Session, request: Request, user: User | None, event_type: str) -> None:
    """Пишет событие в `security_logs` — журнал, который видит владелец аккаунта.

    Дублирует часть `audit_log` намеренно: аудит читает только администратор,
    а человек должен сам замечать «а не заходил ли кто-то ещё под моим паролем».
    Пишем в транзакции запроса — вместе с самим действием.
    """
    if user is None:
        return
    # created_at задаём явно: он входит в AAD шифротекста IP, а значение
    # по умолчанию появляется только на INSERT.
    log = SecurityLog(
        user_id=user.id,
        event_type=event_type[:48],
        created_at=utcnow(),
    )
    log.set_ip(client_ip(request))
    log.set_user_agent(request.headers.get("user-agent") or "")
    db.add(log)


def flash(request: Request, message: str) -> None:
    """Одноразовое сообщение в серверной сессии (не в cookie — не раздувает заголовки)."""
    sess: UserSession | None = getattr(request.state, "session", None)
    if sess is not None:
        sess.flash = message[:300]


def pop_flash(request: Request) -> str | None:
    sess: UserSession | None = getattr(request.state, "session", None)
    if sess is None or not sess.flash:
        return None
    msg = sess.flash
    sess.flash = None
    return msg


# ---------------------------------------------------------------------------
# Аутентификация
# ---------------------------------------------------------------------------
def authenticate(db: Session, email: str, password: str) -> User | None:
    """Проверка пары email/пароль. Время ответа одинаково для «нет юзера» и «неверный пароль»."""
    user = find_user_by_email(db, email)
    if user is None:
        from .security import dummy_verify

        dummy_verify()  # не даём измерить разницу во времени
        return None
    ok, needs_rehash = verify_password(password, user.password_hash)
    if not ok:
        return None
    if needs_rehash:
        user.password_hash = hash_password(password)
        db.flush()
    return user


def find_user_by_email(db: Session, email: str) -> User | None:
    """Поиск пользователя по e-mail.

    В базе открытого адреса нет — только шифротекст, поэтому ищем по слепому
    индексу (`users.email_hash`). Он детерминированный, так что вход работает
    как обычный `WHERE email = ?`, но дамп базы адресов не выдаёт.
    """
    if not (email or "").strip():
        return None
    return db.scalar(select(User).where(User.email_hash == email_index(email)))


def attempt_key(kind: str, value: str) -> str:
    """Ключ счётчика попыток без открытых PII.

    Раньше в `login_attempts.key` лежало `acct:ivan@mail.ru` — то есть список
    адресов, которые пытались подобрать. Теперь там HMAC: счётчик работает
    так же, а адрес из ключа не читается.
    """
    digest = ip_index(value) if kind == "ip" else email_index(value)
    return f"{kind}:{digest[:32]}"
