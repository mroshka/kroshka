"""Криптография и защитные примитивы.

Принцип: не пишем свою криптографию. Пароли — Argon2id из argon2-cffi,
токены — secrets (CSPRNG из ОС), сравнение — hmac.compare_digest.
"""
from __future__ import annotations

import functools
import gzip
import hashlib
import hmac
import re
import secrets
import unicodedata
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import urlsplit

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from argon2.low_level import Type
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from .config import settings
from .models import LoginAttempt, utcnow

# ---------------------------------------------------------------------------
# Пароли
# ---------------------------------------------------------------------------
# OWASP Password Storage Cheat Sheet (Argon2id): m=19MiB, t=2, p=1 — минимум.
# Берём с запасом: 64 MiB, t=3, p=4 (~50-80 мс на проверку на слабом VPS).
_hasher = PasswordHasher(
    time_cost=settings.argon2_time_cost,
    memory_cost=settings.argon2_memory_kib,
    parallelism=settings.argon2_parallelism,
    hash_len=32,
    salt_len=16,
    type=Type.ID,
)

# Фиктивный хеш: нужен, чтобы проверка для НЕсуществующего пользователя занимала
# столько же времени, сколько для существующего (защита от timing-enumeration).
_DUMMY_HASH = _hasher.hash("timing-equalizer-not-a-real-password")

MIN_PASSWORD_LEN = 10
MAX_PASSWORD_LEN = 128  # верхняя граница обязательна: Argon2 на 10 МБ пароля = DoS


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password: str, stored_hash: str) -> tuple[bool, bool]:
    """Возвращает (валиден, нужен_рехеш)."""
    try:
        _hasher.verify(stored_hash, password)
        return True, _hasher.check_needs_rehash(stored_hash)
    except VerifyMismatchError:
        return False, False
    except (VerificationError, InvalidHashError):
        return False, False


def dummy_verify() -> None:
    """Сжечь столько же CPU, сколько реальная проверка пароля."""
    try:
        _hasher.verify(_DUMMY_HASH, "wrong-password")
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        pass


_PWNED_HINTS = {"password", "qwerty", "123456", "admin", "letmein", "bakery", "parol", "qwerty123"}

# Список самых частых паролей из утечек: NCSC Top 100 000 (SecLists,
# Passwords/Common-Credentials/100k-most-used-passwords-NCSC.txt,
# SHA-256 исходника c2e5696882c603b76bb67a47ee970897e5a76fc4c3f5547abe3d0ca340c576e0).
# В репозитории лежат только SHA-256-хэши паролей длиной >= MIN_PASSWORD_LEN:
# открытых паролей в файле нет, а по хэшу проверить кандидата можно офлайн,
# без отправки пароля во внешний сервис.
_BLOCKED_FILE = Path(__file__).resolve().parent / "data" / "blocked_passwords.txt.gz"


@functools.lru_cache(maxsize=1)
def blocked_password_hashes() -> frozenset[str]:
    """Хэши паролей из утечек. Нет файла — пустое множество (сайт работает)."""
    try:
        with gzip.open(_BLOCKED_FILE, "rt", encoding="ascii") as fh:
            return frozenset(line.strip() for line in fh if line.strip())
    except OSError:
        return frozenset()


def password_problems(password: str, email: str = "") -> list[str]:
    """Политика паролей. Без «сложных символов» — длина важнее (NIST SP 800-63B)."""
    problems: list[str] = []
    if len(password) < MIN_PASSWORD_LEN:
        problems.append(f"Пароль короче {MIN_PASSWORD_LEN} символов")
    if len(password) > MAX_PASSWORD_LEN:
        problems.append(f"Пароль длиннее {MAX_PASSWORD_LEN} символов")
    low = password.lower()
    if any(h in low for h in _PWNED_HINTS):
        problems.append("Пароль содержит типовую основу (password/qwerty/123456/admin…)")
    if hashlib.sha256(password.encode("utf-8")).hexdigest() in blocked_password_hashes():
        problems.append("Этот пароль есть в списках утечек — выберите другой")
    if email and email.split("@")[0].lower() in low and len(email.split("@")[0]) >= 3:
        problems.append("Пароль не должен содержать логин/e-mail")
    if len(set(password)) < 5:
        problems.append("Слишком мало уникальных символов")
    return problems


# ---------------------------------------------------------------------------
# Токены сессий
# ---------------------------------------------------------------------------
def new_token() -> str:
    """256 бит энтропии, URL-safe."""
    return secrets.token_urlsafe(32)


def token_fingerprint(token: str) -> str:
    """В БД храним только отпечаток: дамп БД не даёт угнать активные сессии."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# CSRF
# ---------------------------------------------------------------------------
def csrf_token_for(session_id: str, csrf_secret: str) -> str:
    """Токен привязан к конкретной сессии и подписан серверным ключом.

    Свойства:
      * нельзя подделать, не зная SECRET_KEY;
      * нельзя переиспользовать в другой сессии (привязка к session_id);
      * не нужно хранить в БД отдельно — выводится из (session_id, csrf_secret).
    """
    msg = f"csrf|{session_id}|{csrf_secret}".encode("utf-8")
    return hmac.new(settings.secret_key.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def csrf_valid(submitted: str | None, expected: str) -> bool:
    if not submitted:
        return False
    return hmac.compare_digest(submitted.strip(), expected)


# Для анонимных форм (вход/регистрация) сессии ещё нет. Используем подписанный
# stateless-токен: подделать нельзя без SECRET_KEY, прочитать с чужого сайта —
# нельзя из-за same-origin policy. Срок жизни — 2 часа.
_anon_signer = URLSafeTimedSerializer(settings.secret_key, salt="anon-csrf-v1", signer_kwargs={"digest_method": hashlib.sha256})


def anon_csrf_token() -> str:
    return _anon_signer.dumps(secrets.token_urlsafe(16))


def anon_csrf_valid(token: str | None) -> bool:
    if not token:
        return False
    try:
        _anon_signer.loads(token, max_age=7200)
        return True
    except (BadSignature, SignatureExpired, Exception):  # noqa: B014 - любой мусор = невалидно
        return False


# ---------------------------------------------------------------------------
# Нормализация и валидация ввода
# ---------------------------------------------------------------------------
_EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}$")
_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def normalize_email(raw: str | None) -> str:
    """Приводит e-mail к каноническому виду (реализация — в app/pii.py).

    Живёт там, потому что от этой же нормализации считается слепой индекс
    e-mail: две разные нормализации = «пользователь есть, но вход не находит».
    """
    from .pii import normalize_email as _normalize

    return _normalize(raw)


def valid_email(email: str) -> bool:
    if len(email) > 254 or email.count("@") != 1:
        return False
    return bool(_EMAIL_RE.match(email))


def clean_text(raw: str | None, max_len: int, *, allow_newlines: bool = False) -> str:
    """Убирает управляющие символы и обрезает длину.

    ВАЖНО: это НЕ замена экранированию при выводе. Текст хранится как есть,
    экранируется Jinja2 (autoescape=True) при рендере.
    """
    if not raw:
        return ""
    value = unicodedata.normalize("NFC", raw)
    value = _CTRL_RE.sub("", value)
    if not allow_newlines:
        value = value.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    value = re.sub(r"\s{2,}", " ", value).strip()
    return value[:max_len]


def safe_next_url(candidate: str | None, default: str = "/account") -> str:
    """Защита от open redirect: разрешаем только относительные пути внутри сайта."""
    if not candidate:
        return default
    # Отсекаем схему, хост, protocol-relative //evil.com и бэкслеши (\evil.com в некоторых клиентах).
    if "\\" in candidate or candidate.startswith("//") or candidate.startswith("/\\"):
        return default
    parts = urlsplit(candidate)
    if parts.scheme or parts.netloc:
        return default
    if not candidate.startswith("/"):
        return default
    if any(ch in candidate for ch in "\r\n"):
        return default
    return candidate[:512]


# ---------------------------------------------------------------------------
# Rate limiting / антибрутфорс
# ---------------------------------------------------------------------------
def _cutoff(window_minutes: int) -> datetime:
    return utcnow() - timedelta(minutes=window_minutes)


def record_attempt(db: Session, key: str) -> None:
    db.add(LoginAttempt(key=key, ts=utcnow()))
    db.flush()


def attempts_count(db: Session, key: str, window_minutes: int) -> int:
    total = db.scalar(
        select(func.count(LoginAttempt.id)).where(
            LoginAttempt.key == key, LoginAttempt.ts >= _cutoff(window_minutes)
        )
    )
    return int(total or 0)


def clear_attempts(db: Session, key: str) -> None:
    db.execute(delete(LoginAttempt).where(LoginAttempt.key == key))


def prune_attempts(db: Session, older_than_hours: int = 24) -> None:
    db.execute(delete(LoginAttempt).where(LoginAttempt.ts < utcnow() - timedelta(hours=older_than_hours)))


def throttle_retry_after(db: Session, keys: list[tuple[str, int]], window_minutes: int) -> int:
    """Возвращает 0, если лимит не превышен, иначе — секунды до следующей попытки.

    keys: [(ключ, максимум_попыток), ...] — проверяем и по IP, и по аккаунту.
    """
    worst = 0
    for key, limit in keys:
        used = attempts_count(db, key, window_minutes)
        if used >= limit:
            # Экспоненциальный backoff: чем больше превышение, тем дольше ждать.
            over = used - limit + 1
            worst = max(worst, min(60 * (2 ** min(over, 6)), 3600))
    return worst
