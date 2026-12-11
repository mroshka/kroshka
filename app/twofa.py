"""Второй фактор: TOTP (RFC 6238) и резервные коды.

Решения:
  * TOTP считается через pyotp — не пишем свой HMAC-цикл;
  * окно проверки ±1 шаг (30 с) — компенсирует расхождение часов, но не больше;
  * повторное использование кода запрещено: запоминаем номер последнего шага
    (иначе перехваченный код можно предъявить второй раз в те же 30 секунд);
  * резервные коды хранятся только хешами и гасятся после использования.
"""
from __future__ import annotations

import hashlib
import hmac
import io
import re
import secrets
from datetime import datetime, timezone

import pyotp
import segno

from .config import settings

STEP_SECONDS = 30
DIGITS = 6
BACKUP_CODES_COUNT = 10


# ---------------------------------------------------------------------------
# TOTP
# ---------------------------------------------------------------------------
def new_secret() -> str:
    """160 бит энтропии в base32 — стандарт для TOTP."""
    return pyotp.random_base32()


def provisioning_uri(secret: str, email: str) -> str:
    return pyotp.TOTP(secret, digits=DIGITS, interval=STEP_SECONDS).provisioning_uri(
        name=email, issuer_name=settings.totp_issuer
    )


def normalize_code(raw: str | None) -> str:
    """Пользователь может ввести «123 456» или «123-456» — приводим к 6 цифрам."""
    return re.sub(r"\D", "", raw or "")[:DIGITS]


def verify(secret: str | None, raw_code: str | None, last_step: int | None) -> tuple[bool, int | None]:
    """Возвращает (успех, использованный_шаг).

    Шаг возвращается, чтобы вызывающий код сохранил его и заблокировал повтор.
    """
    if not secret:
        return False, None
    code = normalize_code(raw_code)
    if len(code) != DIGITS:
        return False, None

    totp = pyotp.TOTP(secret, digits=DIGITS, interval=STEP_SECONDS)
    current = int(datetime.now(timezone.utc).timestamp()) // STEP_SECONDS

    for step in (current, current - 1, current + 1):
        expected = totp.generate_otp(step)
        if hmac.compare_digest(expected, code):
            if last_step is not None and step <= last_step:
                return False, None  # этот код (или более старый) уже использовали
            return True, step
    return False, None


def qr_png(uri: str, scale: int = 6) -> bytes:
    """QR-код в PNG. segno рисует PNG сам, без Pillow."""
    buffer = io.BytesIO()
    segno.make(uri, error="m").save(buffer, kind="png", scale=scale, border=2)
    return buffer.getvalue()


# ---------------------------------------------------------------------------
# Резервные коды
# ---------------------------------------------------------------------------
def new_backup_codes(count: int = BACKUP_CODES_COUNT) -> list[str]:
    """10 кодов вида A1B2-C3D4. Показываются один раз, в базе — только хеши."""
    codes: list[str] = []
    for _ in range(count):
        raw = secrets.token_hex(4).upper()  # 8 hex-символов = 32 бита
        codes.append(f"{raw[:4]}-{raw[4:]}")
    return codes


def backup_code_hash(code: str) -> str:
    normalized = re.sub(r"[^A-Z0-9]", "", (code or "").upper())
    return hashlib.sha256(f"backup|{normalized}".encode("utf-8")).hexdigest()
