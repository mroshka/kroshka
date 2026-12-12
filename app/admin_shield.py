"""Admin Shield — то, что защищает именно админ-панель.

Идея: админка — самая ценная страница сайта, поэтому для неё действуют
отдельные, более злые правила, чем для витрины.

  * **Короткая сессия.** Админ входит на 60 минут (не 12 часов) и вылетает
    после 15 минут бездействия (не 30). Украденная cookie успевает сгореть.
  * **Привязка к браузеру.** В сессии лежит HMAC(User-Agent). Тот же токен,
    предъявленный из другого браузера, сессию убивает, а не открывает панель.
  * **Step-up на каждое изменение.** Цена, статус заказа, роль пользователя —
    всё требует повторного пароля за последние 10 минут (`require_sudo`).
    Угон сессии без пароля не даёт изменить ни строчки.
  * **Жёсткий перебор.** Для админского аккаунта 3 попытки вместо 5 и лок
    на 30 минут; счётчики отдельные от обычных пользователей.
  * **Honeypot + автобан.** Запросы к `/wp-admin`, `/.env`, `/phpmyadmin`
    и подобным «чужим» путям считаются: после 5 попаданий IP уходит в бан
    на 30 минут. Сканер словаря не доходит до настоящей формы входа.
  * **Аварийный замок.** Файл `.admin-lock` (или `ADMIN_LOCKDOWN=1`) закрывает
    панель полностью: все админ-маршруты отвечают 404, даже с верной сессией.

Почему honeypot вообще работает: у нас нет WordPress, PHP и `.env` в вебе,
поэтому любой запрос к этим путям — гарантированно не наш пользователь.
"""
from __future__ import annotations

import hashlib
import hmac
from datetime import timedelta
from pathlib import Path

from fastapi import Request
from sqlalchemy import delete, select
from sqlalchemy.orm import Session
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import PlainTextResponse

from .config import settings
from .db import SessionLocal
from .models import BlockedIP, IntrusionStrike, utcnow
from .pii import ip_index

ROOT = Path(__file__).resolve().parent.parent
LOCK_FILE = ROOT / ".admin-lock"

# Пути, которых у нас нет и быть не может. Список намеренно короткий:
# чем он длиннее, тем выше шанс забанить живого человека, который ошибся адресом.
HONEYPOT_PATHS = frozenset(
    {
        "/wp-admin",
        "/wp-login.php",
        "/wp-admin/",
        "/wordpress",
        "/phpmyadmin",
        "/pma",
        "/admin.php",
        "/administrator",
        "/.env",
        "/.git/config",
        "/config.php",
        "/backup.zip",
        "/db.sql",
        "/server-status",
    }
)

# Окно, в котором считаем попадания сканера.
STRIKE_WINDOW_MINUTES = 10


# ---------------------------------------------------------------------------
# Отпечаток браузера и замок
# ---------------------------------------------------------------------------
def ua_fingerprint(request: Request) -> str:
    """HMAC(User-Agent): необратим, но позволяет сравнить «тот же браузер или нет»."""
    ua = (request.headers.get("user-agent") or "")[:400]
    return hmac.new(
        settings.secret_key.encode("utf-8"), f"admin-ua-v1\n{ua}".encode("utf-8"), hashlib.sha256
    ).hexdigest()


def is_locked() -> bool:
    """Аварийная блокировка: env-флаг или файл в корне проекта."""
    return settings.admin_lockdown or LOCK_FILE.exists()


def set_lock(locked: bool) -> bool:
    """Включает/выключает замок файлом. Возвращает новое состояние."""
    if locked:
        LOCK_FILE.write_text(f"locked at {utcnow().isoformat()}\n", encoding="utf-8")
    elif LOCK_FILE.exists():
        LOCK_FILE.unlink()
    return is_locked()


# ---------------------------------------------------------------------------
# Honeypot и бан
# ---------------------------------------------------------------------------
def _hash_ip(ip: str) -> str:
    return ip_index(ip or "")


def note_strike(db: Session, ip: str, path: str) -> bool:
    """Записывает попадание в honeypot. True — если IP только что забанен."""
    ip_hash = _hash_ip(ip)
    now = utcnow()
    db.add(IntrusionStrike(ip_hash=ip_hash, path=path[:120], ts=now))
    db.flush()

    window_start = now - timedelta(minutes=STRIKE_WINDOW_MINUTES)
    hits = db.query(IntrusionStrike).filter(
        IntrusionStrike.ip_hash == ip_hash, IntrusionStrike.ts >= window_start
    ).count()

    if hits < settings.admin_honeypot_strikes:
        db.commit()
        return False

    until = now + timedelta(minutes=settings.admin_ban_minutes)
    existing = db.scalar(select(BlockedIP).where(BlockedIP.ip_hash == ip_hash))
    if existing is None:
        db.add(BlockedIP(ip_hash=ip_hash, reason="honeypot", hits=hits, until=until))
    else:
        existing.until = until
        existing.hits = hits
        existing.reason = "honeypot"
    db.commit()
    return True


def is_blocked(db: Session, ip: str) -> bool:
    ip_hash = _hash_ip(ip)
    row = db.scalar(select(BlockedIP).where(BlockedIP.ip_hash == ip_hash))
    if row is None:
        return False
    if row.until <= utcnow():
        db.delete(row)
        db.commit()
        return False
    return True


def blocked_ips(db: Session) -> list[BlockedIP]:
    now = utcnow()
    return list(
        db.scalars(
            select(BlockedIP).where(BlockedIP.until > now).order_by(BlockedIP.until.desc())
        ).all()
    )


def unblock_all(db: Session) -> int:
    result = db.query(BlockedIP).delete()
    db.commit()
    return int(result or 0)


def sweep(db: Session) -> None:
    """Чистит старые попадания и истёкшие баны: таблицы не должны расти вечно."""
    now = utcnow()
    db.execute(delete(IntrusionStrike).where(IntrusionStrike.ts < now - timedelta(days=2)))
    db.execute(delete(BlockedIP).where(BlockedIP.until <= now))
    db.commit()


# ---------------------------------------------------------------------------
# Middleware
# ---------------------------------------------------------------------------
class AdminShieldMiddleware(BaseHTTPMiddleware):
    """Проверки, которые должны срабатывать до роутинга.

    Дорогие запросы к БД делаем только для тех путей, где это имеет смысл:
    статика и витрина не платят за защиту админки.
    """

    async def dispatch(self, request: Request, call_next):
        path = request.url.path
        admin_prefix = settings.admin_base

        interesting = (
            path in HONEYPOT_PATHS
            or path == admin_prefix
            or path.startswith(admin_prefix + "/")
            or path in ("/login", "/register")
        )
        if not interesting:
            return await call_next(request)

        with SessionLocal() as db:
            ip = _client_ip(request)

            # 1. Забаненный сканер не получает даже форму входа.
            if is_blocked(db, ip):
                return PlainTextResponse("Access denied", status_code=403)

            # 2. Honeypot: путь, которого у нас нет. Считаем и отвечаем 404.
            if path in HONEYPOT_PATHS:
                just_banned = note_strike(db, ip, path)
                sweep(db)
                if just_banned:
                    return PlainTextResponse("Access denied", status_code=403)
                return PlainTextResponse("Not Found", status_code=404)

            # 3. Аварийный замок: панель закрыта целиком, ответ неотличим от 404.
            if is_locked() and (path == admin_prefix or path.startswith(admin_prefix + "/")):
                return PlainTextResponse("Not Found", status_code=404)

        return await call_next(request)


def _client_ip(request: Request) -> str:
    """Тот же порядок, что в auth.client_ip: XFF только первый адрес."""
    xff = request.headers.get("x-forwarded-for")
    if xff:
        return xff.split(",")[0].strip()[:45]
    return (request.client.host if request.client else "")[:45]
