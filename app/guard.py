"""Крошка Guard — «доверенные устройства» поверх TOTP, как в Steam Guard.

Зачем это нужно. Второй фактор защищает вход, но если спрашивать код при каждом
входе с домашнего ноутбука, человек начнёт искать обходные пути: отключит 2FA
или будет держать резервный код в закладках. Steam решил это «доверенными
компьютерами»: один раз ввёл код — и на этом устройстве месяц не спрашивают.

Как устроено, и почему именно так:

  * после успешного второго фактора можно поставить галочку «запомнить»;
    сервер выдаёт СЛУЧАЙНЫЙ токен (32 байта), а в БД кладёт только его HMAC.
    Дамп базы не даёт войти: по хешу токен не восстановить;
  * токен живёт в отдельной cookie `guard` (`__Host-guard` в проде) с флагами
    HttpOnly + Secure + SameSite=Lax. Это НЕ сессионная cookie: она лишь
    говорит «этому браузеру код уже показывали»;
  * cookie выглядит как `<id>.<token>`: id нужен, чтобы найти строку одним
    запросом, token — чтобы доказать владение. Сравнение — compare_digest;
  * срок фиксированный (30 дней от выдачи), а не скользящий: иначе устройство,
    которым пользуются каждый день, доверенно бесконечно;
  * доверие снимается автоматически при смене пароля, отключении второго
    фактора и сбросе 2FA администратором — это ровно те события, после которых
    старая cookie не должна ничего значить;
  * IP в отпечаток устройства НЕ входит: у мобильного интернета он меняется
    каждые несколько минут, и «доверенность» отваливалась бы постоянно.
"""
from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import uuid
from datetime import timedelta

from fastapi import Request, Response
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from .config import settings
from .models import TrustedDevice, User, utcnow

TRUST_DAYS = 30
COOKIE_NAME = "__Host-guard" if settings.is_prod else "guard"


# ---------------------------------------------------------------------------
# Ключи и отпечатки
# ---------------------------------------------------------------------------
def _key() -> bytes:
    """Ключ для HMAC устройств. Выведен из SECRET_KEY с отдельной меткой.

    Отдельная метка важна: этот ключ не должен совпадать с ключом PII или
    ключом индекса e-mail — иначе компрометация одного места ослабляет другое.
    """
    return hmac.new(settings.secret_key.encode("utf-8"), b"guard-device-v1", hashlib.sha256).digest()


def token_hash(token: str) -> str:
    return hmac.new(_key(), token.encode("utf-8"), hashlib.sha256).hexdigest()


def device_key(request: Request, user_id: int) -> str:
    """Необратимый отпечаток «браузер + язык» в рамках одного аккаунта.

    Нужен только для того, чтобы повторное «запомнить» на том же браузере
    заменяло старую запись, а не копило дубли. Включаем user_id, чтобы по
    значению нельзя было связать устройства разных людей.
    """
    ua = (request.headers.get("user-agent") or "")[:255]
    lang = (request.headers.get("accept-language") or "")[:120]
    payload = f"{user_id}\n{ua}\n{lang}".encode("utf-8")
    return hmac.new(_key(), payload, hashlib.sha256).hexdigest()


_BROWSERS = (
    ("Edg/", "Edge"),
    ("OPR/", "Opera"),
    ("YaBrowser/", "Яндекс.Браузер"),
    ("Firefox/", "Firefox"),
    ("Chrome/", "Chrome"),
    ("Safari/", "Safari"),
)

_SYSTEMS = (
    ("Windows", "Windows"),
    ("Android", "Android"),
    ("iPhone", "iPhone"),
    ("iPad", "iPad"),
    ("Mac OS X", "macOS"),
    ("Linux", "Linux"),
)


def device_label(user_agent: str) -> str:
    """Человеческое имя устройства: «Chrome · macOS». Без версий и лишних деталей.

    Полный User-Agent в интерфейс не выводим: он длинный, и в нём бывает
    больше информации, чем нужно для узнавания «свой компьютер или нет».
    """
    ua = user_agent or ""
    browser = next((name for needle, name in _BROWSERS if needle in ua), "")
    system = next((name for needle, name in _SYSTEMS if needle in ua), "")
    if browser and system:
        return f"{browser} · {system}"
    if browser:
        return browser
    if system:
        return system
    return "Неизвестное устройство"


# ---------------------------------------------------------------------------
# Cookie
# ---------------------------------------------------------------------------
def _set_cookie(response: Response, device_id: str, token: str, *, days: int = TRUST_DAYS) -> None:
    response.set_cookie(
        key=COOKIE_NAME,
        value=f"{device_id}.{token}",
        max_age=days * 24 * 3600,
        httponly=True,                 # JS не прочитает -> XSS не украдёт доверие
        secure=settings.cookie_secure,
        samesite="lax",
        path="/",
    )


def clear_cookie(response: Response) -> None:
    response.delete_cookie(
        key=COOKIE_NAME,
        path="/",
        httponly=True,
        secure=settings.cookie_secure,
        samesite="lax",
    )


# ---------------------------------------------------------------------------
# Операции с устройствами
# ---------------------------------------------------------------------------
def issue(db: Session, request: Request, response: Response, user: User) -> TrustedDevice:
    """Выдаёт доверие текущему браузеру. Вызывать только после верного 2FA."""
    # Повторное «запомнить» на том же браузере: старая запись больше не нужна.
    for old in db.scalars(
        select(TrustedDevice).where(
            TrustedDevice.user_id == user.id,
            TrustedDevice.device_key == device_key(request, user.id),
            TrustedDevice.revoked_at.is_(None),
        )
    ).all():
        old.revoked_at = utcnow()

    token = secrets.token_urlsafe(32)
    device = TrustedDevice(
        id=uuid.uuid4().hex,
        user_id=user.id,
        token_hash=token_hash(token),
        device_key=device_key(request, user.id),
        expires_at=utcnow() + timedelta(days=TRUST_DAYS),
    )
    device.set_label(device_label(request.headers.get("user-agent") or ""))
    db.add(device)
    db.flush()
    _set_cookie(response, device.id, token)
    return device


def lookup(db: Session, request: Request, user: User) -> TrustedDevice | None:
    """Ищет действующее доверие по cookie. Любая несостыковка — None, без исключений.

    Проверяем ВСЁ: формат, владельца, отзыв, срок, HMAC токена. Ошибка в одном
    из шагов не должна давать доступ — поэтому по умолчанию возвращаем None.
    """
    raw = request.cookies.get(COOKIE_NAME) or ""
    if "." not in raw or len(raw) > 200:
        return None
    device_id, token = raw.split(".", 1)
    if not re.fullmatch(r"[0-9a-f]{32}", device_id) or not token:
        return None

    device = db.get(TrustedDevice, device_id)
    if device is None or device.user_id != user.id:
        return None
    if device.revoked_at is not None or device.expires_at <= utcnow():
        return None
    if not hmac.compare_digest(device.token_hash, token_hash(token)):
        return None
    # Cookie доверия — не самостоятельный пропуск с любого браузера. Сверяем
    # отпечаток, сохранённый при выдаче. Смена UA/языка лишь снова попросит TOTP;
    # пустой отпечаток старой/повреждённой записи тоже не даёт обхода (fail-closed).
    if not device.device_key or not hmac.compare_digest(
        device.device_key, device_key(request, user.id)
    ):
        return None
    return device


def touch(db: Session, device: TrustedDevice) -> None:
    """Отмечает использование. Срок не продлеваем — см. докстринг модуля."""
    device.last_used_at = utcnow()
    db.flush()


def revoke(db: Session, device: TrustedDevice) -> None:
    device.revoked_at = utcnow()
    db.flush()


def revoke_all(db: Session, user_id: int, *, except_id: str | None = None) -> int:
    """Снимает доверие со всех устройств пользователя. Возвращает число отозванных."""
    stmt = update(TrustedDevice).where(
        TrustedDevice.user_id == user_id, TrustedDevice.revoked_at.is_(None)
    )
    if except_id:
        stmt = stmt.where(TrustedDevice.id != except_id)
    result = db.execute(stmt.values(revoked_at=utcnow()))
    db.flush()
    return int(result.rowcount or 0)


def active_devices(db: Session, user_id: int) -> list[TrustedDevice]:
    """Действующие доверия, свежие сверху. Просроченные не показываем."""
    return list(
        db.scalars(
            select(TrustedDevice)
            .where(
                TrustedDevice.user_id == user_id,
                TrustedDevice.revoked_at.is_(None),
                TrustedDevice.expires_at > utcnow(),
            )
            .order_by(TrustedDevice.last_used_at.desc(), TrustedDevice.created_at.desc())
        ).all()
    )
