"""Виртуальный аутентификатор для тестов: собирает НАСТОЯЩИЕ WebAuthn-ответы.

Зачем: проверять passkey «на моках» бессмысленно — весь смысл в подписи.
Здесь генерируется ключ P-256, собирается authenticatorData по формату
WebAuthn и подписывается ECDSA. Сервер проверяет это той же библиотекой,
что и браузерный ответ, поэтому тест ловит реальные ошибки в обвязке:
неверный origin, протухший challenge, подменённый счётчик.

Ничего «доверенного» здесь нет: приватный ключ существует только в памяти
теста, как и в настоящем аутентификаторе.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os

import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec


def b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64d(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


class VirtualAuthenticator:
    """Один «ключ»: устройство + приватный ключ + счётчик подписей."""

    def __init__(self, rp_id: str, origin: str, *, user_handle: bytes | None = None):
        self.rp_id = rp_id
        self.origin = origin
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.credential_id = os.urandom(16)
        self.sign_count = 0
        self.user_handle = user_handle or os.urandom(16)
        self.aaguid = b"\x00" * 16

    # --- служебное ---------------------------------------------------
    def _rp_id_hash(self) -> bytes:
        return hashlib.sha256(self.rp_id.encode("utf-8")).digest()

    def _cose_key(self) -> bytes:
        numbers = self.key.public_key().public_numbers()
        return cbor2.dumps(
            {
                1: 2,  # kty: EC2
                3: -7,  # alg: ES256
                -1: 1,  # crv: P-256
                -2: numbers.x.to_bytes(32, "big"),
                -3: numbers.y.to_bytes(32, "big"),
            }
        )

    def _client_data(self, kind: str, challenge: str) -> bytes:
        return json.dumps(
            {
                "type": kind,
                "challenge": challenge,
                "origin": self.origin,
                "crossOrigin": False,
            },
            separators=(",", ":"),
        ).encode("utf-8")

    # --- регистрация -------------------------------------------------
    def attestation(self, options: dict, *, uv: bool = True) -> dict:
        """Ответ на navigator.credentials.create (fmt=none)."""
        challenge = options["challenge"]
        client_data = self._client_data("webauthn.create", challenge)
        flags = 0x01 | 0x40 | (0x04 if uv else 0x00)  # UP | AT | UV
        auth_data = (
            self._rp_id_hash()
            + bytes([flags])
            + self.sign_count.to_bytes(4, "big")
            + self.aaguid
            + len(self.credential_id).to_bytes(2, "big")
            + self.credential_id
            + self._cose_key()
        )
        attestation_object = cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": auth_data})
        return {
            "id": b64e(self.credential_id),
            "rawId": b64e(self.credential_id),
            "type": "public-key",
            "response": {
                "clientDataJSON": b64e(client_data),
                "attestationObject": b64e(attestation_object),
                "transports": ["internal"],
            },
            "clientExtensionResults": {},
        }

    # --- вход --------------------------------------------------------
    def assertion(self, options: dict, *, uv: bool = True, bump: bool = True) -> dict:
        """Ответ на navigator.credentials.get."""
        if bump:
            self.sign_count += 1
        challenge = options["challenge"]
        client_data = self._client_data("webauthn.get", challenge)
        flags = 0x01 | (0x04 if uv else 0x00)  # UP | UV
        auth_data = (
            self._rp_id_hash()
            + bytes([flags])
            + self.sign_count.to_bytes(4, "big")
        )
        signature = self.key.sign(
            auth_data + hashlib.sha256(client_data).digest(),
            ec.ECDSA(hashes.SHA256()),
        )
        return {
            "id": b64e(self.credential_id),
            "rawId": b64e(self.credential_id),
            "type": "public-key",
            "response": {
                "clientDataJSON": b64e(client_data),
                "authenticatorData": b64e(auth_data),
                "signature": b64e(signature),
                "userHandle": b64e(self.user_handle),
            },
            "clientExtensionResults": {},
        }
