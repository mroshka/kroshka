"""Шифрование секретов «at rest»: AES-256-GCM.

Зачем: TOTP-секрет — это, по сути, второй пароль. Если база утечёт (дамп,
бэкап, SQL-инъекция в чужом сервисе), секреты не должны читаться напрямую.
Шифрование ключом из `.env` отделяет базу от ключа: дамп без `.env` бесполезен.

Параметры:
  * алгоритм — AES-256-GCM (AEAD): даёт и конфиденциальность, и целостность;
  * nonce — 12 случайных байт на каждое шифрование (96 бит, NIST SP 800-38D);
    повтор nonce при одном ключе ломает GCM, поэтому он всегда случайный;
  * AAD — привязка к владельцу (`totp:<user_id>`). Шифротекст нельзя переставить
    из строки одного пользователя в строку другого: тег не сойдётся;
  * формат — `v1.<base64url(nonce || ciphertext||tag)>`; префикс версии нужен,
    чтобы в будущем сменить схему без слепой попытки расшифровать старые данные.
"""
from __future__ import annotations

import base64
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .config import settings

PREFIX = "v1."
NONCE_BYTES = 12


def _aad(owner: str) -> bytes:
    return f"totp:{owner}".encode("utf-8")


def encrypt_secret(plaintext: str, owner: str) -> str:
    """Шифрует секрет. `owner` — идентификатор пользователя (строка)."""
    if not plaintext:
        raise ValueError("пустой секрет шифровать нечего")
    nonce = os.urandom(NONCE_BYTES)
    ciphertext = AESGCM(settings.totp_encryption_key).encrypt(
        nonce, plaintext.encode("utf-8"), _aad(owner)
    )
    return PREFIX + base64.urlsafe_b64encode(nonce + ciphertext).decode("ascii")


def decrypt_secret(blob: str | None, owner: str) -> str | None:
    """Расшифровывает секрет. None — если данных нет, ключ не тот или тег не сошёлся.

    Молча возвращаем None, а не бросаем исключение: вызывающий код в этом случае
    просто считает, что второй фактор недоступен, и не пускает по коду.
    """
    if not blob or not is_encrypted(blob):
        return None
    try:
        raw = base64.urlsafe_b64decode(blob[len(PREFIX) :])
        nonce, ciphertext = raw[:NONCE_BYTES], raw[NONCE_BYTES:]
        return AESGCM(settings.totp_encryption_key).decrypt(nonce, ciphertext, _aad(owner)).decode("utf-8")
    except (InvalidTag, ValueError):
        return None


def is_encrypted(blob: str | None) -> bool:
    return bool(blob) and blob.startswith(PREFIX)
