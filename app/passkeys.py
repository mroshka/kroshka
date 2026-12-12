"""Passkeys (WebAuthn) — второй фактор, устойчивый к фишингу.

Почему это лучше TOTP и кодов из SMS:

  * приватный ключ никогда не покидает устройство (Secure Enclave, TPM,
    аппаратный ключ), поэтому украсть его с сервера невозможно;
  * браузер сам проверяет origin и подписывает только «свой» домен, поэтому
    копия страницы входа на phishing-домене не получит подпись — в отличие
    от кода, который человек просто введёт куда угодно;
  * подпись одноразовая: перехваченный ответ нельзя повторить (challenge
    живёт 5 минут и хранится в подписанной cookie).

Проверку подписей делает библиотека `webauthn` (её же использует Duo).
Своей криптографии здесь нет — только аккуратная обвязка: challenge,
привязка к пользователю и учёт счётчика подписей.
"""
from __future__ import annotations

import base64
import json
import uuid

from fastapi import Request, Response
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from sqlalchemy import select
from sqlalchemy.orm import Session

from .config import settings
from .guard import device_label
from .models import Passkey, User, utcnow
from .netutil import request_origin, rp_id

try:  # pragma: no cover - зависит от окружения
    from webauthn import (
        generate_authentication_options,
        generate_registration_options,
        verify_authentication_response,
        verify_registration_response,
    )
    from webauthn.helpers import base64url_to_bytes, bytes_to_base64url, options_to_json
    from webauthn.helpers.exceptions import WebAuthnException
    from webauthn.helpers.structs import (
        AuthenticatorSelectionCriteria,
        PublicKeyCredentialDescriptor,
        ResidentKeyRequirement,
        UserVerificationRequirement,
    )

    AVAILABLE = True
except ImportError:  # библиотека не установлена — фича просто выключена
    AVAILABLE = False
    WebAuthnException = Exception  # type: ignore[assignment,misc]


CHALLENGE_COOKIE = "__Host-pk" if settings.is_prod else "pk"
CHALLENGE_MAX_AGE = 300  # 5 минут на «начал — подтвердил»
MAX_PASSKEYS = 10

_serializer = URLSafeTimedSerializer(settings.secret_key, salt="passkey-challenge-v1")


class PasskeyError(Exception):
    """Ожидаемая ошибка церемонии. Наружу — общий текст, детали — в лог."""


# ---------------------------------------------------------------------------
# base64url без padding (формат WebAuthn)
# ---------------------------------------------------------------------------
def b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64d(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


# ---------------------------------------------------------------------------
# Challenge: подписанная cookie вместо строки в БД
# ---------------------------------------------------------------------------
def start_challenge(response: Response, *, kind: str, challenge: bytes, user_id: int = 0) -> None:
    """Кладём challenge в подписанную cookie.

    Подпись SECRET_KEY исключает подмену: клиент может прочитать значение,
    но не может выбрать своё. В БД ничего не пишем — анонимному входу
    (ещё без сессии) это единственный дешёвый способ хранить состояние.
    """
    token = _serializer.dumps({"c": b64e(challenge), "k": kind, "u": user_id})
    response.set_cookie(
        CHALLENGE_COOKIE,
        token,
        max_age=CHALLENGE_MAX_AGE,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="lax",
        path="/",
    )


def read_challenge(request: Request, *, kind: str, user_id: int = 0) -> bytes | None:
    raw = request.cookies.get(CHALLENGE_COOKIE)
    if not raw:
        return None
    try:
        data = _serializer.loads(raw, max_age=CHALLENGE_MAX_AGE)
    except (BadSignature, SignatureExpired):
        return None
    if not isinstance(data, dict) or data.get("k") != kind:
        return None
    if user_id and data.get("u") != user_id:
        return None
    try:
        return b64d(str(data.get("c") or ""))
    except (ValueError, TypeError):
        return None


def clear_challenge(response: Response) -> None:
    response.delete_cookie(CHALLENGE_COOKIE, path="/", httponly=True, secure=settings.cookie_secure, samesite="lax")


# ---------------------------------------------------------------------------
# Регистрация ключа (пользователь уже вошёл)
# ---------------------------------------------------------------------------
def begin_registration(db: Session, request: Request, user: User) -> tuple[str, bytes]:
    """Возвращает (JSON для navigator.credentials.create, challenge)."""
    if not AVAILABLE:
        raise PasskeyError("webauthn library is not installed")
    existing = list(db.scalars(select(Passkey).where(Passkey.user_id == user.id)).all())
    if len(existing) >= MAX_PASSKEYS:
        raise PasskeyError("too many passkeys")

    options = generate_registration_options(
        rp_id=rp_id(request),
        rp_name=settings.webauthn_rp_name,
        # user.id — стабильный идентификатор: по нему браузер узнаёт «своего»
        # пользователя в списке passkeys, поэтому e-mail сюда не кладём.
        user_id=str(user.id).encode("utf-8"),
        user_name=user.email_plain,
        user_display_name=user.display_name_plain,
        exclude_credentials=[
            PublicKeyCredentialDescriptor(id=b64d(p.credential_id)) for p in existing
        ],
        authenticator_selection=AuthenticatorSelectionCriteria(
            # PREFERRED, а не REQUIRED: иначе аппаратные ключи без resident-памяти
            # (обычные FIDO2-брелоки) не смогут зарегистрироваться.
            resident_key=ResidentKeyRequirement.PREFERRED,
            user_verification=UserVerificationRequirement.REQUIRED,
        ),
        timeout=120_000,
    )
    return options_to_json(options), options.challenge


def finish_registration(
    db: Session, request: Request, user: User, credential: dict, challenge: bytes
) -> Passkey:
    """Проверяет attestation и сохраняет публичный ключ."""
    if not AVAILABLE:
        raise PasskeyError("webauthn library is not installed")
    try:
        verified = verify_registration_response(
            credential=credential,
            expected_challenge=challenge,
            expected_rp_id=rp_id(request),
            expected_origin=request_origin(request),
            require_user_presence=True,
            # UV обязателен: без него ключ можно использовать без биометрии/PIN,
            # т.е. «нашёл ноутбук — вошёл».
            require_user_verification=True,
        )
    except (WebAuthnException, ValueError, KeyError, TypeError) as exc:
        raise PasskeyError(f"registration rejected: {exc}") from None

    credential_id = bytes_to_base64url(verified.credential_id)
    if db.scalar(select(Passkey).where(Passkey.credential_id == credential_id)) is not None:
        raise PasskeyError("credential already registered")

    transports = credential.get("response", {}).get("transports") or []
    passkey = Passkey(
        id=uuid.uuid4().hex,
        user_id=user.id,
        credential_id=credential_id,
        public_key=verified.credential_public_key,
        sign_count=int(verified.sign_count or 0),
        transports=",".join(str(t) for t in transports)[:64],
    )
    passkey.set_label(device_label(request.headers.get("user-agent") or ""))
    db.add(passkey)
    db.flush()
    return passkey


# ---------------------------------------------------------------------------
# Вход по ключу (может быть без e-mail: discoverable credentials)
# ---------------------------------------------------------------------------
def begin_authentication(db: Session, request: Request) -> tuple[str, bytes]:
    """Параметры входа. Список ключей НЕ передаём.

    `allowCredentials` с ключами конкретного аккаунта позволил бы узнать,
    у кого passkey включён (перечисление аккаунтов). Поэтому вход всегда
    «безымянный»: браузер сам показывает сохранённые ключи, а сервер узнаёт
    пользователя уже по `credential_id` из подписанного ответа.
    """
    if not AVAILABLE:
        raise PasskeyError("webauthn library is not installed")

    options = generate_authentication_options(
        rp_id=rp_id(request),
        timeout=120_000,
        allow_credentials=None,
        user_verification=UserVerificationRequirement.REQUIRED,
    )
    return options_to_json(options), options.challenge


def finish_authentication(
    db: Session, request: Request, credential: dict, challenge: bytes
) -> tuple[User, Passkey]:
    """Проверяет подпись. Возвращает (пользователь, ключ) или бросает PasskeyError."""
    if not AVAILABLE:
        raise PasskeyError("webauthn library is not installed")

    raw_id = str(credential.get("rawId") or credential.get("id") or "")
    passkey = db.scalar(select(Passkey).where(Passkey.credential_id == raw_id))
    if passkey is None:
        # Не подсказываем, существует ли такой ключ.
        raise PasskeyError("unknown credential")

    user = db.get(User, passkey.user_id)
    if user is None or not user.is_active:
        raise PasskeyError("inactive user")

    try:
        verified = verify_authentication_response(
            credential=credential,
            expected_challenge=challenge,
            expected_rp_id=rp_id(request),
            expected_origin=request_origin(request),
            credential_public_key=passkey.public_key,
            credential_current_sign_count=passkey.sign_count,
            require_user_verification=True,
        )
    except (WebAuthnException, ValueError, KeyError, TypeError) as exc:
        raise PasskeyError(f"assertion rejected: {exc}") from None

    passkey.sign_count = int(verified.new_sign_count or 0)
    passkey.last_used_at = utcnow()
    db.flush()
    return user, passkey


# ---------------------------------------------------------------------------
# Хранилище
# ---------------------------------------------------------------------------
def list_for_user(db: Session, user_id: int) -> list[Passkey]:
    return list(
        db.scalars(
            select(Passkey).where(Passkey.user_id == user_id).order_by(Passkey.created_at.desc())
        ).all()
    )


def count_for_user(db: Session, user_id: int) -> int:
    return len(list_for_user(db, user_id))


def delete(db: Session, passkey: Passkey) -> None:
    db.delete(passkey)
    db.flush()


def parse_credential(raw: object) -> dict:
    """Достаёт объект креденшела из JSON-тела запроса."""
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        try:
            parsed = json.loads(raw)
        except ValueError:
            raise PasskeyError("malformed credential") from None
        if isinstance(parsed, dict):
            return parsed
    raise PasskeyError("malformed credential")
