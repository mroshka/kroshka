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
  * **Периметр.** Панель отвечает только с доверенных IP/CIDR
    (`ADMIN_ALLOWED_NETWORKS`) и только на своём хосте (`ADMIN_HOST`).
    Остальным — 404, как будто страницы не существует. Проверка стоит в
    middleware, до роутинга: забыть повесить её на новый маршрут нельзя.
  * **Honeypot + автобан.** Запросы к `/wp-admin`, `/.env`, `/phpmyadmin`
    и подобным «чужим» путям считаются: после 5 попаданий IP уходит в бан
    на 30 минут. Сканер словаря не доходит до настоящей формы входа.
    Если панель перенесена с `/admin`, старый путь тоже становится приманкой.
  * **Аварийный замок.** Файл `.admin-lock` (или `ADMIN_LOCKDOWN=1`) закрывает
    панель полностью: все админ-маршруты отвечают 404, даже с верной сессией.

Почему honeypot вообще работает: у нас нет WordPress, PHP и `.env` в вебе,
поэтому любой запрос к этим путям — гарантированно не наш пользователь.
"""
from __future__ import annotations

import asyncio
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
from .netutil import client_ip, ip_allowed, request_host
from .pii import ip_index

ROOT = Path(__file__).resolve().parent.parent
LOCK_FILE = ROOT / ".admin-lock"

# Пути, которых у нас нет и быть не может. Список намеренно широкий, но
# только «чужие» пути: WordPress/PHP, утечки файлов, серверные консоли и
# то, что спрашивают ИИ-агенты. Живой человек сюда не заходит никогда, поэтому
# попадание — гарантированный сканер или бот. Настоящие маршруты приложения
# (витрина, /booking, /login, /admin) в список не входят.
HONEYPOT_PATHS = frozenset(
    {
        # WordPress и PHP
        "/wp-admin",
        "/wp-admin/",
        "/wp-login.php",
        "/wordpress",
        "/xmlrpc.php",
        "/phpmyadmin",
        "/pma",
        "/admin.php",
        "/administrator",
        "/config.php",
        "/phpinfo.php",
        # Утечки файлов и конфигов
        "/.env",
        "/.git/config",
        "/.git/HEAD",
        "/.git",
        "/backup.zip",
        "/backup.sql",
        "/db.sql",
        "/dump.sql",
        "/config.json",
        "/docker-compose.yml",
        "/Dockerfile",
        "/.DS_Store",
        "/.aws/credentials",
        "/.ssh/id_rsa",
        "/id_rsa",
        # Серверные консоли, фреймворки, отладочные интерфейсы
        "/server-status",
        "/actuator",
        "/actuator/env",
        "/actuator/health",
        "/console",
        "/debug",
        "/cgi-bin/luci",
        "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php",
        "/swagger.json",
        "/api-docs",
        "/swagger-ui.html",
        "/graphql",
        # ИИ-агенты и «утечки» админки
        "/llms.txt",
        "/llms-full.txt",
        "/ai.txt",
        "/.well-known/ai-plugin.json",
        "/.well-known/mcp.json",
        "/mcp",
        "/admin/login",
        "/api/admin",
        "/api/v1/admin",
    }
)

# Окно, в котором считаем попадания сканера.
STRIKE_WINDOW_MINUTES = 10

# Если панель перенесена на нестандартный путь, старый `/admin` становится
# приманкой: там никогда не будет нашей страницы, зато сканеры ходят туда
# первым делом. Так «спрятанный» путь ещё и работает как датчик.
LEGACY_ADMIN_PATHS = ("/admin", "/admin/")


def is_decoy(path: str) -> bool:
    """Путь, которого у нас нет по определению."""
    if path in HONEYPOT_PATHS:
        return True
    if settings.admin_base != "/admin":
        return path in LEGACY_ADMIN_PATHS or path.startswith("/admin/")
    return False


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


def ban_ip(db: Session, ip: str, path: str, *, reason: str = "honeypot") -> None:
    """Мгновенный бан без счётчика попаданий — для активных ловушек.

    Срабатывает, когда сканер/ИИ-агент не просто читает чужой путь, а
    пытается туда что-то отправить (POST/PUT/DELETE). Живой браузер по этим
    адресам формы не шлёт, значит это бот — ждать пяти попаданий незачем.
    """
    ip_hash = _hash_ip(ip)
    now = utcnow()
    db.add(IntrusionStrike(ip_hash=ip_hash, path=path[:120], ts=now))
    until = now + timedelta(minutes=settings.admin_ban_minutes)
    existing = db.scalar(select(BlockedIP).where(BlockedIP.ip_hash == ip_hash))
    if existing is None:
        db.add(BlockedIP(ip_hash=ip_hash, reason=reason, hits=1, until=until))
    else:
        existing.until = until
        existing.reason = reason
        existing.hits = (existing.hits or 0) + 1
    db.commit()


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
        is_admin_path = path == admin_prefix or path.startswith(admin_prefix + "/")

        interesting = (
            is_admin_path
            or is_decoy(path)
            or path in ("/login", "/register")
            or path.startswith("/login/passkey")
        )
        if not interesting:
            return await call_next(request)

        # Tarpit для приманок: «думаем» до открытия сессии БД, чтобы спящий
        # таймер не держал соединение из пула (поток сканеров иначе выел бы
        # пул и затормозил бы витрину). POST в приманку не спит — он банится.
        if (
            is_decoy(path)
            and request.method in ("GET", "HEAD", "OPTIONS")
            and settings.honeypot_delay_ms > 0
        ):
            await asyncio.sleep(settings.honeypot_delay_ms / 1000)

        with SessionLocal() as db:
            ip = client_ip(request)

            # 0. Периметр. Панель физически не отвечает вне доверенной сети
            #    и на чужом хосте. Отвечаем 404, а не 403: не подтверждаем,
            #    что по этому адресу вообще что-то есть.
            if is_admin_path:
                if settings.admin_host and request_host(request) != settings.admin_host:
                    _note_perimeter_deny(db, request, "host")
                    return PlainTextResponse("Not Found", status_code=404)
                if not ip_allowed(ip, settings.admin_allowed_networks):
                    _note_perimeter_deny(db, request, "network")
                    return PlainTextResponse("Not Found", status_code=404)

            # 1. Забаненный сканер не получает даже форму входа.
            if is_blocked(db, ip):
                return PlainTextResponse("Access denied", status_code=403)

            # 2. Honeypot: путь, которого у нас нет. Считаем и отвечаем 404.
            if is_decoy(path):
                # 2a. Ловушка с отправкой формы: POST/PUT/DELETE на чужой путь —
                #     это уже не любопытный сканер, а бот, пробующий подобрать
                #     пароль или залить оболочку. Баним сразу, без пяти strikes.
                if request.method not in ("GET", "HEAD", "OPTIONS"):
                    ban_ip(db, ip, path, reason="honeypot_trap")
                    _note_trap(db, request, ip, path, event="admin.honeypot.trap")
                    return PlainTextResponse("Access denied", status_code=403)

                just_banned = note_strike(db, ip, path)
                sweep(db)
                if just_banned:
                    _note_trap(db, request, ip, path, event="admin.honeypot.ban")
                    return PlainTextResponse("Access denied", status_code=403)
                return PlainTextResponse("Not Found", status_code=404)

            # 3. Аварийный замок: панель закрыта целиком, ответ неотличим от 404.
            if is_locked() and is_admin_path:
                return PlainTextResponse("Not Found", status_code=404)

        return await call_next(request)


def _note_perimeter_deny(db: Session, request: Request, reason: str) -> None:
    """Отказ периметра — в аудит. Такие события редки и всегда интересны."""
    from .auth import audit_deny

    # Именно audit_deny: middleware закрывает сессию без commit, и обычный
    # audit() потерялся бы вместе с транзакцией.
    audit_deny(
        db,
        request,
        f"admin.perimeter.{reason}",
        outcome="deny",
        detail=f"ip#{ip_index(client_ip(request))[:8]}",
    )


def _note_trap(db: Session, request: Request, ip: str, path: str, *, event: str) -> None:
    """Срабатывание ловушки — в аудит (и в webhook, если он настроен).

    Путь пишем как есть: это чужой адрес вроде /wp-login.php, персональных
    данных там нет, зато владельцу видно, что именно искал бот.
    """
    from .auth import audit_deny

    audit_deny(
        db,
        request,
        event,
        outcome="deny",
        detail=f"ip#{ip_index(ip)[:8]} {path[:60]}",
    )
