"""Второй фактор: TOTP (RFC 6238) и резервные коды.

Решения и почему именно так:
  * TOTP считает `pyotp` — свой HMAC-цикл не пишем, чтобы не наделать ошибок
    в сравнении и усечении кода;
  * окно проверки ±1 шаг (30 с) компенсирует расхождение часов, но не больше:
    широкое окно превращается в дыру;
  * повторное использование кода запрещено: запоминаем номер последнего шага
    (иначе перехваченный код можно предъявить второй раз в те же 30 секунд);
  * секрет в БД лежит только в зашифрованном виде (см. `app/crypto.py`);
  * резервные коды хранятся как Argon2id-хеши и гасятся после использования.

QR-кодов в проекте нет намеренно: секрет выдаётся текстом, пользователь вводит
его в приложение вручную. Меньше кода — меньше поверхности атаки, и не нужна
картинка, которую можно случайно сфотографировать с экрана.
"""
from __future__ import annotations

import hmac
import re
import secrets
from datetime import datetime, timezone

import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

from .config import settings

STEP_SECONDS = 30
DIGITS = 6
BACKUP_CODES_COUNT = 10

# Отдельный хешер: параметры легче парольных, потому что при входе нужно
# проверить до 10 хешей подряд. Всё равно Argon2id, а не SHA-256: коды короткие.
_backup_hasher = PasswordHasher(
    time_cost=settings.backup_code_time_cost,
    memory_cost=settings.backup_code_memory_kib,
    parallelism=settings.backup_code_parallelism,
    hash_len=32,
    salt_len=16,
)


# ---------------------------------------------------------------------------
# TOTP
# ---------------------------------------------------------------------------
def new_secret() -> str:
    """160 бит энтропии в base32 — стандартная длина секрета для TOTP."""
    return pyotp.random_base32()


def normalize_code(raw: str | None) -> str:
    """Пользователь может ввести «123 456» или «123-456» — приводим к 6 цифрам."""
    return re.sub(r"\D", "", raw or "")[:DIGITS]


def verify(secret: str | None, raw_code: str | None, last_step: int | None) -> tuple[bool, int | None]:
    """Возвращает (успех, использованный_шаг).

    Шаг возвращается, чтобы вызывающий код сохранил его и заблокировал повтор.
    Сравнение — `hmac.compare_digest`, чтобы не утекало время посимвольного
    сравнения.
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


# ---------------------------------------------------------------------------
# Резервные коды
# ---------------------------------------------------------------------------
def new_backup_codes(count: int = BACKUP_CODES_COUNT) -> list[str]:
    """10 кодов вида A1B2-C3D4. Показываются один раз, в базе — только Argon2id-хеши."""
    codes: list[str] = []
    for _ in range(count):
        raw = secrets.token_hex(4).upper()  # 8 hex-символов = 32 бита энтропии
        codes.append(f"{raw[:4]}-{raw[4:]}")
    return codes


def normalize_backup_code(code: str | None) -> str:
    """«a1b2 c3d4», «A1B2-C3D4» и «A1B2C3D4» — один и тот же код."""
    return re.sub(r"[^A-Z0-9]", "", (code or "").upper())


def backup_code_hash(code: str) -> str:
    return _backup_hasher.hash(normalize_backup_code(code))


def backup_code_matches(stored_hash: str, code: str) -> bool:
    """Проверка кода по хешу. Любая ошибка формата — «не подошёл», а не 500."""
    candidate = normalize_backup_code(code)
    if not candidate:
        return False
    try:
        return _backup_hasher.verify(stored_hash, candidate)
    except (VerificationError, InvalidHashError):
        return False
