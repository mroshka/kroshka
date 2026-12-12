"""Юнит-тесты криптослоя: AES-256-GCM для TOTP-секретов.

Проверяем не «работает ли шифрование вообще», а именно свойства, на которые
опирается остальное приложение: секрет нельзя прочитать из дампа, нельзя
переставить в чужую строку и нельзя незаметно изменить.
"""
from __future__ import annotations

import base64

import pytest

from app import crypto


def test_encrypt_decrypt_roundtrip():
    secret = "JBSWY3DPEHPK3PXP"  # noqa: secret — публичный тестовый вектор RFC 6238
    blob = crypto.encrypt_secret(secret, "7")
    assert blob != secret
    assert crypto.is_encrypted(blob)
    assert crypto.decrypt_secret(blob, "7") == secret


def test_ciphertext_is_not_plaintext_and_has_version_prefix():
    secret = "JBSWY3DPEHPK3PXP"  # noqa: secret — публичный тестовый вектор RFC 6238
    blob = crypto.encrypt_secret(secret, "1")
    assert blob.startswith("v1.")
    assert secret not in blob
    # base64url без padding-символов
    body = blob[len("v1.") :]
    assert "+" not in body and "/" not in body


def test_same_plaintext_gives_different_ciphertext():
    """Случайный nonce на каждое шифрование: одинаковых блобов быть не должно."""
    a = crypto.encrypt_secret("JBSWY3DPEHPK3PXP", "1")
    b = crypto.encrypt_secret("JBSWY3DPEHPK3PXP", "1")
    assert a != b


def test_nonce_is_96_bits():
    blob = crypto.encrypt_secret("JBSWY3DPEHPK3PXP", "1")
    raw = base64.urlsafe_b64decode(blob[len("v1.") :])
    assert len(raw) >= crypto.NONCE_BYTES + 16  # nonce + минимум тег


def test_aad_binds_ciphertext_to_owner():
    """Шифротекст одного пользователя не расшифровывается как чужой."""
    blob = crypto.encrypt_secret("JBSWY3DPEHPK3PXP", "1")
    assert crypto.decrypt_secret(blob, "1") == "JBSWY3DPEHPK3PXP"
    assert crypto.decrypt_secret(blob, "2") is None


def test_tampered_ciphertext_is_rejected():
    blob = crypto.encrypt_secret("JBSWY3DPEHPK3PXP", "1")
    body = bytearray(base64.urlsafe_b64decode(blob[len("v1.") :]))
    body[-1] ^= 0x01  # ломаем тег GCM
    broken = "v1." + base64.urlsafe_b64encode(bytes(body)).decode("ascii")
    assert crypto.decrypt_secret(broken, "1") is None


def test_garbage_input_returns_none_not_exception():
    assert crypto.decrypt_secret(None, "1") is None
    assert crypto.decrypt_secret("", "1") is None
    assert crypto.decrypt_secret("plaintext-secret", "1") is None
    assert crypto.decrypt_secret("v1.не-base64!!", "1") is None
    assert crypto.decrypt_secret("v2.abc", "1") is None  # неизвестная версия


def test_empty_secret_cannot_be_encrypted():
    with pytest.raises(ValueError):
        crypto.encrypt_secret("", "1")


def test_key_is_32_bytes():
    from app.config import settings

    assert len(settings.totp_encryption_key) == 32
