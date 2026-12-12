"""Персональные данные: как они лежат в БД и как по ним искать.

Три функции, которых достаточно для всей схемы:

  * `encrypt_field` / `decrypt_field` — AES-256-GCM (см. crypto.py). В БД лежит
    только шифротекст с префиксом `p1.`, привязанный к строке (AAD) и к имени
    колонки, чтобы шифротекст нельзя было переставить в другое место;
  * `email_index` / `ip_index` — детерминированный HMAC («слепой индекс»).
    Нужен там, где по PII надо ИСКАТЬ: вход по e-mail, лимиты по e-mail и IP.
    По индексу нельзя восстановить значение, но можно сравнить.

Правило проекта: если поле идентифицирует человека — оно либо зашифровано,
либо заменено индексом. Открытым остаётся только то, что человека не называет
(цена, дата, статус, число гостей).
"""
from __future__ import annotations

import secrets
import unicodedata

from .crypto import blind_index, decrypt_pii, encrypt_pii, is_pii_encrypted

__all__ = [
    "normalize_email",
    "email_index",
    "ip_index",
    "encrypt_field",
    "decrypt_field",
    "is_encrypted_field",
    "public_tag",
]


def normalize_email(raw: str | None) -> str:
    """Приводит e-mail к каноническому виду.

    Без нормализации 'Ivan@Mail.ru ' и 'ivan@mail.ru' — два разных аккаунта,
    и появляется возможность обойти лимиты/дублировать учётки.
    ВАЖНО: индекс e-mail считается от ЭТОЙ же функции, иначе вход не найдёт
    пользователя, зарегистрированного в другом регистре.
    """
    if not raw:
        return ""
    value = unicodedata.normalize("NFKC", raw).strip().lower()
    return value.replace("\u200b", "").replace("\ufeff", "")


def email_index(email: str | None) -> str:
    """Слепой индекс e-mail: 64 hex. Уникальный ключ поиска пользователя."""
    return blind_index(normalize_email(email), "email")


def ip_index(ip: str | None) -> str:
    """Слепой индекс IP. Используется в ключах rate limit и в аудите."""
    return blind_index((ip or "").strip(), "ip")


def encrypt_field(plaintext: str | None, owner: str, *, field: str) -> str:
    """Шифрует поле строки `owner` (публичный номер записи)."""
    return encrypt_pii(plaintext or "", owner, field=field)


def decrypt_field(blob: str | None, owner: str, *, field: str) -> str:
    """Расшифровывает поле. Пустая строка, если ключ/тег/префикс не сошлись."""
    return decrypt_pii(blob, owner, field=field)


def is_encrypted_field(blob: str | None) -> bool:
    return is_pii_encrypted(blob)


def public_tag(prefix: str, length: int = 6) -> str:
    """Публичный номер записи: `ST-1A2B3C`, `BK-9F0E1D`.

    Не равен id: последовательный id позволял бы перебирать чужие записи.
    """
    return f"{prefix}-{secrets.token_hex(length // 2).upper()}"
