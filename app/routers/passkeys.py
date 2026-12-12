"""Passkeys: страница управления ключами и церемонии WebAuthn.

Два независимых сценария:

  * кабинет (`/account/passkeys`) — привязать новый ключ или удалить старый;
    изменение ключей требует повторного пароля (step-up), иначе угнанная
    сессия могла бы «подложить» свой ключ;
  * вход (`/login/passkey/...`) — анонимная церемония: браузер находит
    сохранённый ключ сам (discoverable credential), e-mail вводить не нужно.

Все ответы — JSON: страница общается с сервером через fetch, а не формами.
"""
from __future__ import annotations

import json
import logging
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import auth, passkeys
from ..auth import attempt_key
from ..config import settings
from ..deps import ContextDep, DbDep, csrf_protect, require_user
from ..models import ROLE_ADMIN, Passkey, User
from ..security import (
    record_attempt,
    safe_next_url,
    throttle_retry_after,
    verify_password,
)
from ..templating import render

log = logging.getLogger("bakery.passkeys")
router = APIRouter()

# Сколько раз можно ошибиться паролем при управлении ключами.
STEPUP_MAX_FAILS = 5
STEPUP_WINDOW_MINUTES = 10
# Сколько попыток входа по ключу допускаем с одного IP.
PASSKEY_LOGIN_MAX = 20
PASSKEY_LOGIN_WINDOW = 10


# ---------------------------------------------------------------------------
# Мелочи
# ---------------------------------------------------------------------------
def _fail(status: int, code: str, headers: dict[str, str] | None = None) -> JSONResponse:
    """Ошибка без подробностей: клиенту — код, серверу — лог."""
    return JSONResponse({"ok": False, "error": code}, status_code=status, headers=headers)


async def _json_body(request: Request) -> dict[str, Any]:
    try:
        data = await request.json()
    except Exception:  # noqa: BLE001 - любое «не JSON» одинаково бесполезно
        raise HTTPException(status_code=400) from None
    return data if isinstance(data, dict) else {}


def _current_user(request: Request) -> User | None:
    return getattr(request.state, "user", None)


def _confirm_password(db: Session, request: Request, user: User, password: str) -> bool:
    """Повторный пароль перед изменением ключей. С лимитом попыток."""
    key = attempt_key("passkey_stepup", str(user.id))
    retry = throttle_retry_after(db, [(key, STEPUP_MAX_FAILS)], STEPUP_WINDOW_MINUTES)
    if retry:
        auth.audit_deny(db, request, "passkey.stepup_ratelimit", outcome="deny", actor=user)
        raise HTTPException(
            status_code=429,
            headers={"Retry-After": str(retry)},
            detail="Слишком много попыток. Попробуйте позже.",
        )
    ok, _ = verify_password(password or "", user.password_hash)
    if not ok:
        record_attempt(db, key)
        auth.audit_deny(db, request, "passkey.stepup_failed", outcome="deny", actor=user)
        return False
    return True


def _grant_stepup(db: DbDep, request: Request, user: User) -> None:
    sess = getattr(request.state, "session", None)
    if sess is not None:
        auth.grant_sudo(db, sess)


# ---------------------------------------------------------------------------
# Страница управления ключами
# ---------------------------------------------------------------------------
@router.get("/account/passkeys")
def passkeys_page(
    request: Request,
    db: DbDep,
    user: Annotated[User, Depends(require_user)],
):
    items = passkeys.list_for_user(db, user.id)
    return render(
        request,
        "account/passkeys.html",
        page="account",
        passkeys=items,
        available=passkeys.AVAILABLE,
        max_passkeys=passkeys.MAX_PASSKEYS,
        passkey_only=settings.admin_passkey_only and user.role == ROLE_ADMIN,
        required=request.query_params.get("required") == "1",
    )


@router.post("/account/passkeys/begin")
async def passkeys_begin(
    request: Request,
    db: DbDep,
    _ctx: ContextDep,
    _csrf: Annotated[None, Depends(csrf_protect)],
):
    """Шаг 1: выдаём параметры для navigator.credentials.create."""
    user = _current_user(request)
    if user is None:
        return _fail(401, "auth")
    if not passkeys.AVAILABLE or not settings.passkey_enabled:
        return _fail(404, "disabled")

    body = await _json_body(request)
    sess = getattr(request.state, "session", None)
    if not auth.has_sudo(sess):
        if not _confirm_password(db, request, user, str(body.get("password") or "")):
            return _fail(403, "password")

    try:
        options_json, challenge = passkeys.begin_registration(db, request, user)
    except passkeys.PasskeyError as exc:
        log.warning("passkey begin failed for user %s: %s", user.id, exc)
        return _fail(400, "failed")

    response = JSONResponse({"ok": True, "publicKey": json.loads(options_json)})
    passkeys.start_challenge(response, kind="reg", challenge=challenge, user_id=user.id)
    return response


@router.post("/account/passkeys/complete")
async def passkeys_complete(
    request: Request,
    db: DbDep,
    _ctx: ContextDep,
    _csrf: Annotated[None, Depends(csrf_protect)],
):
    """Шаг 2: проверяем attestation и сохраняем публичный ключ."""
    user = _current_user(request)
    if user is None:
        return _fail(401, "auth")
    if not passkeys.AVAILABLE or not settings.passkey_enabled:
        return _fail(404, "disabled")

    challenge = passkeys.read_challenge(request, kind="reg", user_id=user.id)
    if challenge is None:
        return _fail(400, "challenge")

    body = await _json_body(request)
    try:
        credential = passkeys.parse_credential(body.get("credential"))
        item = passkeys.finish_registration(db, request, user, credential, challenge)
    except passkeys.PasskeyError as exc:
        log.warning("passkey registration rejected for user %s: %s", user.id, exc)
        auth.audit_deny(db, request, "passkey.register_failed", outcome="deny", actor=user)
        return _fail(400, "failed")

    auth.audit(db, request, "passkey.added", actor=user, target=f"passkey:{item.id[:8]}")
    auth.log_security(db, request, user, "passkey_added")

    response = JSONResponse({"ok": True, "id": item.id, "label": item.label_plain})
    passkeys.clear_challenge(response)
    return response


@router.post("/account/passkeys/{passkey_id}/delete")
async def passkeys_delete(
    request: Request,
    db: DbDep,
    passkey_id: str,
    user: Annotated[User, Depends(require_user)],
    _csrf: Annotated[None, Depends(csrf_protect)],
):
    """Удаление ключа. Фильтр по user_id — в SQL, чужой id даёт 404."""
    item = db.scalar(
        select(Passkey).where(Passkey.id == passkey_id, Passkey.user_id == user.id)
    )
    if item is None:
        raise HTTPException(status_code=404)

    sess = getattr(request.state, "session", None)
    if not auth.has_sudo(sess):
        form = await request.form()
        password = form.get("password")
        if not isinstance(password, str) or not _confirm_password(db, request, user, password):
            return RedirectResponse("/account/passkeys?error=password", status_code=303)

    auth.audit(db, request, "passkey.removed", actor=user, target=f"passkey:{item.id[:8]}")
    auth.log_security(db, request, user, "passkey_removed")
    passkeys.delete(db, item)
    auth.flash(request, "Ключ удалён.")
    return RedirectResponse("/account/passkeys", status_code=303)


# ---------------------------------------------------------------------------
# Вход по ключу
# ---------------------------------------------------------------------------
@router.post("/login/passkey/begin")
async def login_begin(
    request: Request,
    db: DbDep,
    _ctx: ContextDep,
    _csrf: Annotated[None, Depends(csrf_protect)],
):
    if not passkeys.AVAILABLE or not settings.passkey_enabled:
        return _fail(404, "disabled")

    ip = auth.client_ip(request)
    key = attempt_key("passkey_ip", ip)
    retry = throttle_retry_after(db, [(key, PASSKEY_LOGIN_MAX)], PASSKEY_LOGIN_WINDOW)
    if retry:
        auth.audit_deny(db, request, "passkey.ratelimit", outcome="deny", detail=f"ip#{ip[:8]}")
        return _fail(429, "ratelimit", headers={"Retry-After": str(retry)})

    try:
        options_json, challenge = passkeys.begin_authentication(request)
    except passkeys.PasskeyError:
        return _fail(400, "failed")

    response = JSONResponse({"ok": True, "publicKey": json.loads(options_json)})
    passkeys.start_challenge(response, kind="auth", challenge=challenge)
    return response


@router.post("/login/passkey/complete")
async def login_complete(
    request: Request,
    db: DbDep,
    _ctx: ContextDep,
    _csrf: Annotated[None, Depends(csrf_protect)],
):
    if not passkeys.AVAILABLE or not settings.passkey_enabled:
        return _fail(404, "disabled")

    ip = auth.client_ip(request)
    key = attempt_key("passkey_ip", ip)
    retry = throttle_retry_after(db, [(key, PASSKEY_LOGIN_MAX)], PASSKEY_LOGIN_WINDOW)
    if retry:
        return _fail(429, "ratelimit", headers={"Retry-After": str(retry)})

    challenge = passkeys.read_challenge(request, kind="auth")
    if challenge is None:
        return _fail(400, "challenge")

    body = await _json_body(request)
    try:
        credential = passkeys.parse_credential(body.get("credential"))
        user, item = passkeys.finish_authentication(db, request, credential, challenge)
    except passkeys.PasskeyError as exc:
        record_attempt(db, key)
        log.warning("passkey login rejected: %s", exc)
        auth.audit_deny(db, request, "login.passkey_failed", outcome="deny", detail=f"ip#{ip[:8]}")
        return _fail(401, "failed")

    # Успех: новый токен сессии (анти-fixation), счётчики сбрасываем.
    old = getattr(request.state, "session", None)
    if old is not None:
        auth.revoke_session(db, old)

    user.failed_logins = 0
    user.locked_until = None
    is_admin = user.role == ROLE_ADMIN

    default_next = f"{settings.admin_base}/" if is_admin else "/account"
    response = JSONResponse(
        {"ok": True, "next": safe_next_url(body.get("next"), default_next)}
    )
    auth.create_session(db, request, response, user, admin=is_admin)
    passkeys.clear_challenge(response)

    auth.audit(
        db,
        request,
        "login.admin_passkey_ok" if is_admin else "login.passkey_ok",
        actor=user,
        detail=f"key#{item.id[:8]} ip#{ip[:8]}",
    )
    auth.log_security(db, request, user, "login_passkey")
    return response
