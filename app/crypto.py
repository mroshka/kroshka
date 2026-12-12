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


# ---------------------------------------------------------------------------
# Персональные данные (PII): имя, телефон, комментарий гостя
# ---------------------------------------------------------------------------
# Отличие от TOTP-секретов только в ключе и AAD. AAD привязывает шифротекст
# к строке брони: нельзя переставить телефон из одной брони в другую —
# тег не сойдётся, и decrypt_pii вернёт None вместо чужих данных.

PII_PREFIX = "p1."


def _pii_aad(owner: str, field: str = "") -> bytes:
    """AAD = «к какому полю какой записи относится шифротекст».

    Два измерения: `owner` (номер строки) и `field` (имя колонки). Без второго
    можно было бы переставить шифротекст e-mail в колонку имени внутри той же
    строки — тег бы сошёлся. С `field` такая перестановка не пройдёт.
    """
    return (f"pii:{owner}:{field}" if field else f"pii:{owner}").encode("utf-8")


def encrypt_pii(plaintext: str, owner: str, *, field: str = "") -> str:
    """Шифрует персональные данные. `owner` — публичный номер записи."""
    nonce = os.urandom(NONCE_BYTES)
    ciphertext = AESGCM(settings.pii_encryption_key).encrypt(
        nonce, (plaintext or "").encode("utf-8"), _pii_aad(owner, field)
    )
    return PII_PREFIX + base64.urlsafe_b64encode(nonce + ciphertext).decode("ascii")


def decrypt_pii(blob: str | None, owner: str, *, field: str = "") -> str:
    """Расшифровывает PII. Пустая строка — если ключ не тот или тег не сошёлся.

    Не бросаем исключение: страница админки должна открыться даже с битым
    шифротекстом, просто вместо данных покажет прочерк.
    """
    if not blob:
        return ""
    if not blob.startswith(PII_PREFIX):
        # Данные из версии до шифрования (или подложенные вручную) — не доверяем.
        return ""
    try:
        raw = base64.urlsafe_b64decode(blob[len(PII_PREFIX) :])
        nonce, ciphertext = raw[:NONCE_BYTES], raw[NONCE_BYTES:]
        return AESGCM(settings.pii_encryption_key).decrypt(nonce, ciphertext, _pii_aad(owner, field)).decode("utf-8")
    except (InvalidTag, ValueError):
        return ""


def is_pii_encrypted(blob: str | None) -> bool:
    return bool(blob) and blob.startswith(PII_PREFIX)


# ---------------------------------------------------------------------------
# Слепой индекс (blind index) — поиск по зашифрованному полю
# ---------------------------------------------------------------------------
# Проблема: e-mail зашифрован разными nonce, поэтому `WHERE email = ?` больше
# не работает, а `LIKE` по шифротексту бессмыслен. Решение — детерминированный
# HMAC-SHA256 от нормализованного значения: по нему можно искать и строить
# уникальный индекс, но восстановить исходный e-mail из него нельзя (в отличие
# от простого SHA-256, здесь нужен ещё и ключ — перебор «по словарю» без него
# невозможен).
#
# Ключ индекса выводится из ключа PII через HKDF с отдельной солью: один ключ
# на две задачи не переиспользуем (принцип разделения ключей).


def blind_index(value: str, scope: str) -> str:
    """Детерминированный ключевой хеш: 64 hex-символа."""
    import hashlib
    import hmac

    msg = f"{scope}:{(value or '').strip().lower()}".encode("utf-8")
    return hmac.new(settings.pii_index_key, msg, hashlib.sha256).hexdigest()


def short_index(value: str, scope: str, length: int = 32) -> str:
    """Тот же индекс, но укороченный — для ключей rate limit (там 64 знака много)."""
    return blind_index(value, scope)[:length]
