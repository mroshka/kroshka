"""Регистрация, вход, выход."""
from __future__ import annotations

import time
from datetime import timedelta
from typing import Annotated
from urllib.parse import quote

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import RedirectResponse
from pydantic import ValidationError
from sqlalchemy import select

from ..auth import (
    attempt_key,
    audit,
    audit_deny,
    authenticate,
    backup_codes_left,
    claim_totp_step,
    clear_cookie,
    client_ip,
    consume_backup_code,
    create_session,
    find_user_by_email,
    flash,
    log_security,
    promote_session,
    revoke_session,
    twofa_block_minutes_left,
)
from ..config import settings
from ..deps import ContextDep, DbDep, csrf_protect
from ..models import ROLE_ADMIN, User, utcnow
from ..netutil import request_host
from ..pii import ip_index
from .. import crypto, guard, passkeys as passkey_engine, twofa
from ..schemas import LoginForm, RegisterForm, error_message
from ..security import (
    attempts_count,
    clear_attempts,
    hash_password,
    prune_attempts,
    record_attempt,
    safe_next_url,
    throttle_retry_after,
)
from ..templating import render

router = APIRouter()

# Единый текст для всех неудачных входов: не даём отличить «нет такого e-mail»
# от «неверный пароль» (защита от user enumeration).
LOGIN_FAIL_MESSAGE = "Неверный e-mail или пароль"
REGISTER_DUP_MESSAGE = "Не удалось создать аккаунт. Проверьте данные или войдите, если он уже существует"


def _too_many(minutes: int, retry: int):
    raise HTTPException(
        status_code=429,
        headers={"Retry-After": str(retry)},
        detail=f"Слишком много попыток. Повторите через {max(1, minutes)} мин.",
    )


@router.get("/register")
def register_page(request: Request, _ctx: ContextDep):
    if getattr(request.state, "user", None):
        return RedirectResponse("/account", status_code=303)
    return render(request, "register.html", page="register")


@router.post("/register")
async def register(
    request: Request,
    db: DbDep,
    _ctx: ContextDep,
    _csrf: Annotated[None, Depends(csrf_protect)],
):
    if not settings.allow_register:
        raise HTTPException(status_code=404)

    from ..auth import client_ip

    ip_key = attempt_key("reg", client_ip(request))
    retry = throttle_retry_after(db, [(ip_key, settings.register_max_per_ip)], 60)
    if retry:
        audit_deny(db, request, "register.ratelimit", outcome="deny", detail=ip_key)
        _too_many(60, retry)

    form = await request.form()
    raw = {k: form.get(k) for k in ("email", "display_name", "password", "password2")}
    raw = {k: (v if isinstance(v, str) else "") for k, v in raw.items()}

    try:
        data = RegisterForm(**raw)  # type: ignore[arg-type]
    except ValidationError as exc:
        record_attempt(db, ip_key)
        return render(request, "register.html", page="register", error=error_message(exc), form=raw)

    problems = data.validate_pair()
    if problems:
        record_attempt(db, ip_key)
        return render(request, "register.html", page="register", error=problems[0], form=raw)

    existing = find_user_by_email(db, data.email)
    if existing is not None:
        # Не подтверждаем существование аккаунта, но событие пишем в аудит.
        record_attempt(db, ip_key)
        audit(db, request, "register.duplicate", outcome="fail", actor_email=data.email, target=ip_key)
        return render(request, "register.html", page="register", error=REGISTER_DUP_MESSAGE, form=raw)

    user = User.build(
        email=data.email,
        password_hash=hash_password(data.password),
        display_name=data.display_name,
        # РОЛЬ ЗАДАЁТСЯ ТОЛЬКО ЗДЕСЬ И ТОЛЬКО КОНСТАНТОЙ.
        # Никакое поле формы не может сделать пользователя админом.
        role="user",
        is_active=True,
    )
    db.add(user)
    db.flush()

    clear_attempts(db, ip_key)
    audit(db, request, "register.ok", actor=user, target=f"user:{user.id}")
    flash(request, "Аккаунт создан. Войдите, чтобы оформить заказ.")
    return RedirectResponse("/login", status_code=303)


@router.get("/login")
def login_page(request: Request, _ctx: ContextDep, next: str | None = None):
    if getattr(request.state, "user", None):
        return RedirectResponse("/account", status_code=303)
    return render(request, "login.html", page="login", next=safe_next_url(next))


@router.post("/login")
async def login(
    request: Request,
    db: DbDep,
    _ctx: ContextDep,
    _csrf: Annotated[None, Depends(csrf_protect)],
):
    from ..auth import client_ip

    form = await request.form()
    raw = {k: form.get(k) for k in ("email", "password", "next")}
    raw = {k: (v if isinstance(v, str) else "") for k, v in raw.items()}
    next_url = safe_next_url(raw.get("next"))

    try:
        data = LoginForm(email=raw["email"], password=raw["password"])
    except ValidationError:
        # Формат e-mail неверный — отвечаем тем же текстом, что и при неверном пароле.
        return render(request, "login.html", page="login", error=LOGIN_FAIL_MESSAGE, form=raw, next=next_url)

    ip = client_ip(request)
    user = find_user_by_email(db, data.email)

    # Для админа — отдельный счётчик по IP и задержка. Но НЕ блокируем всю
    # учётку по анонимным ошибкам: иначе любой желающий мог бы отрезать
    # владельца от панели, а при отсутствии passkey — от всех способов входа.
    is_admin_account = user is not None and user.role == ROLE_ADMIN
    # Админа без явного next ведём сразу в панель, а не в кабинет покупателя.
    if is_admin_account and not raw.get("next"):
        next_url = f"{settings.admin_base}/"
    if is_admin_account:
        ip_key = attempt_key("admin_ip", ip)
        acct_key = attempt_key("admin_acct", data.email)
        max_ip = settings.admin_login_max_per_ip
        max_acct = settings.admin_login_max_per_account
    else:
        ip_key = attempt_key("ip", ip)
        acct_key = attempt_key("acct", data.email)
        max_ip = settings.login_max_per_ip
        max_acct = settings.login_max_per_account

    prune_attempts(db)

    # Третий ключ — общий на весь сайт. Лимит по IP на хостинге ненадёжен:
    # прокси подставляет адрес своего edge-узла, и он меняется от запроса
    # к запросу, поэтому счётчик по адресу размазывается и не срабатывает.
    # Глобальный порог закрывает именно перебор по многим аккаунтам.
    all_key = attempt_key("all", "login")

    checks = [(ip_key, max_ip), (all_key, settings.login_max_failed_global)]
    if not is_admin_account:
        checks.append((acct_key, max_acct))
    retry = throttle_retry_after(db, checks, settings.login_window_minutes)
    if retry:
        audit_deny(db, request, "login.ratelimit", outcome="deny", actor_email=data.email, detail=f"ip#{ip_index(ip)[:8]}")
        raise HTTPException(
            status_code=429,
            headers={"Retry-After": str(retry)},
            detail="Слишком много попыток входа. Попробуйте позже.",
        )

    # --- блокировка аккаунта по серии неудач (не админов) ---
    # админскую учётку анонимный трафик блокировать не может; счётчик по IP
    # ограничивает источник, а passkey остаётся независимым путём входа.
    if not is_admin_account and user is not None and user.locked_until and user.locked_until > utcnow():
        audit(db, request, "login.locked", outcome="deny", actor_email=data.email)
        left = int((user.locked_until - utcnow()).total_seconds() // 60) + 1
        return render(
            request,
            "login.html",
            page="login",
            error=f"Аккаунт временно заблокирован. Повторите через {left} мин.",
            form=raw,
            next=next_url,
        )

    authed = authenticate(db, data.email, data.password)

    if authed is None:
        record_attempt(db, ip_key)
        if not is_admin_account:
            record_attempt(db, acct_key)
        record_attempt(db, all_key)
        if user is not None:
            user.failed_logins += 1
            if not is_admin_account and user.failed_logins >= max_acct:
                # Экспоненциальный backoff для покупателей: 15 мин, 30 мин, 60 мин…
                factor = min(2 ** (user.failed_logins - settings.login_max_per_account), 8)
                user.locked_until = utcnow() + timedelta(minutes=settings.lockout_minutes * factor)
                audit(
                    db,
                    request,
                    "login.account_locked",
                    outcome="deny",
                    actor_email=data.email,
                    detail=f"fails={user.failed_logins}",
                )
        audit(db, request, "login.fail", outcome="fail", actor_email=data.email, detail=f"ip#{ip_index(ip)[:8]}")
        log_security(db, request, user, "login_failed_password")

        # Задержка именно для админского аккаунта: скрипт, который перебирает
        # панель, платит за каждую попытку. Человеку 0,3–1 с незаметны.
        if is_admin_account and settings.admin_login_delay_ms > 0:
            penalty = min(user.failed_logins if user is not None else 1, 3)
            time.sleep(settings.admin_login_delay_ms * penalty / 1000)

        return render(request, "login.html", page="login", error=LOGIN_FAIL_MESSAGE, form=raw, next=next_url)

    if not authed.is_active:
        audit(db, request, "login.inactive", outcome="deny", actor=authed)
        return render(request, "login.html", page="login", error=LOGIN_FAIL_MESSAGE, form=raw, next=next_url)

    # Панель существует только на своём хосте. Если ADMIN_HOST задан, вход
    # в аккаунт владельца с любого другого адреса не начинается вовсе:
    # отвечаем тем же текстом, что при неверном пароле, и пишем отказ.
    if (
        authed.role == ROLE_ADMIN
        and settings.admin_host
        and request_host(request) != settings.admin_host
    ):
        audit(db, request, "login.admin_wrong_host", outcome="deny", actor=authed)
        return render(request, "login.html", page="login", error=LOGIN_FAIL_MESSAGE, form=raw, next=next_url)

    # Режим «только passkey»: если у админа есть ключ, пароль и TOTP больше
    # не принимаются. Именно это закрывает фишинг: поддельная страница может
    # украсть пароль и код, но не подпись WebAuthn.
    admin_has_passkey = (
        authed.role == ROLE_ADMIN
        and passkey_engine.AVAILABLE
        and settings.passkey_enabled
        and passkey_engine.count_for_user(db, authed.id) > 0
    )
    # Пароль не может быть единственным фактором для админа с passkey:
    # если TOTP у него нет, require_admin_2fa разрешил бы панель «по наличию
    # ключа», но сам ключ при таком входе не проверялся. Поэтому сразу требуем
    # церемонию WebAuthn. ADMIN_PASSKEY_ONLY распространяет это правило и на
    # аккаунты с TOTP.
    passkey_required = admin_has_passkey and (
        settings.admin_passkey_only or (settings.require_admin_2fa and not authed.totp_enabled)
    )
    if passkey_required:
        audit(db, request, "login.passkey_required", outcome="deny", actor=authed)
        return render(
            request,
            "login.html",
            page="login",
            error="Для этого аккаунта вход только по passkey. Нажмите «Войти с passkey».",
            form=raw,
            next=next_url,
        )

    # Успех: сбрасываем счётчики, гасим прежнюю сессию, выдаём новую (анти-fixation).
    authed.failed_logins = 0
    authed.locked_until = None
    clear_attempts(db, acct_key)

    old = getattr(request.state, "session", None)
    if old is not None:
        revoke_session(db, old)

    if authed.totp_enabled:
        # Доверенное устройство: код уже вводили, показывать снова не нужно.
        # Это единственная ветка, где второй фактор пропускается, — и только
        # при живой cookie, HMAC которой совпал с записью в БД.
        device = guard.lookup(db, request, authed)
        if device is not None:
            guard.touch(db, device)
            resp = RedirectResponse(next_url, status_code=303)
            create_session(db, request, resp, authed, admin=is_admin_account)
            audit(
                db,
                request,
                "login.2fa.trusted",
                actor=authed,
                detail=f"dev#{device.id[:8]}",
            )
            log_security(db, request, authed, "login_trusted_device")
            return resp

        # Пароль верный, но выдаём только «полусессию» на несколько минут.
        resp = RedirectResponse(f"/login/2fa?next={quote(next_url, safe='')}", status_code=303)
        create_session(
            db,
            request,
            resp,
            authed,
            verified=False,
            ttl_minutes=settings.totp_pending_minutes,
            admin=is_admin_account,
        )
        audit(db, request, "login.2fa_required", actor=authed, detail=f"ip#{ip_index(ip)[:8]}")
        return resp

    resp = RedirectResponse(next_url, status_code=303)
    create_session(db, request, resp, authed, admin=is_admin_account)
    audit(
        db,
        request,
        "login.admin_ok" if is_admin_account else "login.ok",
        actor=authed,
        detail=f"ip#{ip_index(ip)[:8]}",
    )
    log_security(db, request, authed, "login_success")
    return resp


@router.post("/logout")
async def logout(
    request: Request,
    db: DbDep,
    _ctx: ContextDep,
    _csrf: Annotated[None, Depends(csrf_protect)],
):
    sess = getattr(request.state, "session", None)
    user = getattr(request.state, "user", None)
    if sess is not None:
        revoke_session(db, sess)
    audit(db, request, "logout", actor=user)
    resp = RedirectResponse("/", status_code=303)
    clear_cookie(resp)
    return resp


# ---------------------------------------------------------------------------
# Второй фактор при входе
#
# Состояние pending_2fa: после верного пароля выдаётся НЕ полноценная сессия,
# а ограниченная запись `sessions.verified = false` с TTL 5 минут. Такая cookie
# не даёт ни роли, ни доступа к кабинету и админке — только к этой странице.
# ---------------------------------------------------------------------------
@router.get("/login/2fa")
def twofa_page(request: Request, db: DbDep, _ctx: ContextDep, next: str | None = None):
    sess = getattr(request.state, "session", None)
    if sess is None or sess.verified:
        return RedirectResponse("/login", status_code=303)

    user = db.get(User, sess.user_id)
    if user is None or not user.is_active:
        revoke_session(db, sess)
        resp = RedirectResponse("/login", status_code=303)
        clear_cookie(resp)
        return resp

    default_next = f"{settings.admin_base}/" if user.role == ROLE_ADMIN else "/account"
    return render(
        request,
        "login_2fa.html",
        page="login",
        next=safe_next_url(next, default_next),
        codes_left=backup_codes_left(db, user.id),
        blocked_minutes=twofa_block_minutes_left(db, user.id),
        trust_days=guard.TRUST_DAYS,
    )


@router.post("/login/2fa")
async def twofa_submit(
    request: Request,
    db: DbDep,
    _ctx: ContextDep,
    _csrf: Annotated[None, Depends(csrf_protect)],
):
    sess = getattr(request.state, "session", None)
    if sess is None or sess.verified:
        return RedirectResponse("/login", status_code=303)

    form = await request.form()
    next_url = safe_next_url(form.get("next") if isinstance(form.get("next"), str) else None)
    code = form.get("code") if isinstance(form.get("code"), str) else ""
    remember = form.get("remember") == "1"

    key = f"2fa:{sess.id}"
    user = db.get(User, sess.user_id)
    if user is None or not user.is_active:
        revoke_session(db, sess)
        resp = RedirectResponse("/login", status_code=303)
        clear_cookie(resp)
        return resp

    # Блокировка после серии неверных кодов: полусессию не жалко, начинай заново.
    left = twofa_block_minutes_left(db, user.id)
    if left:
        revoke_session(db, sess)
        resp = RedirectResponse("/login", status_code=303)
        clear_cookie(resp)
        flash(request, f"Проверка кода заблокирована. Повторите вход через {left} мин.")
        return resp

    ok, step = False, None
    used_backup = False

    # Секрет в БД зашифрован; если ключ не подходит — расшифровка вернёт None,
    # и останется только вход по резервному коду.
    secret = crypto.decrypt_secret(user.totp_secret, str(user.id))
    ok, step = twofa.verify(secret, code, user.totp_last_step)
    # Повышаем уровень только если условное UPDATE затронуло ровно одну строку.
    # Без этого два параллельных запроса с перехваченным кодом прошли бы оба.
    if ok and step is not None:
        ok = claim_totp_step(db, user, step)

    if not ok:
        step = None
        # Резервный код: одноразовый, Argon2id-хеш, гасится условным UPDATE.
        used_backup = consume_backup_code(db, user, code)
        ok = used_backup

    if not ok:
        record_attempt(db, key)
        audit(db, request, "login.2fa.fail", outcome="fail", actor=user, detail=f"ip#{ip_index(client_ip(request))[:8]}")
        log_security(db, request, user, "login_failed_2fa")

        if attempts_count(db, key, settings.login_window_minutes) >= settings.totp_max_attempts:
            # Исчерпали попытки: гасим полусессию и блокируем проверку на 15 минут.
            record_attempt(db, f"2fablock:{user.id}")
            revoke_session(db, sess)
            log_security(db, request, user, "two_fa_blocked")
            audit(db, request, "login.2fa.blocked", outcome="deny", actor=user, detail="max attempts")
            resp = RedirectResponse("/login", status_code=303)
            clear_cookie(resp)
            flash(
                request,
                f"Слишком много неверных кодов. Проверка заблокирована на {settings.totp_block_minutes} минут.",
            )
            return resp

        remaining = settings.totp_max_attempts - attempts_count(db, key, settings.login_window_minutes)
        return render(
            request,
            "login_2fa.html",
            page="login",
            next=next_url,
            codes_left=backup_codes_left(db, user.id),
            blocked_minutes=0,
            trust_days=guard.TRUST_DAYS,
            remember=remember,
            error=f"Неверный код. Осталось попыток: {remaining}.",
        )

    # totp_last_step уже зафиксирован атомарным UPDATE выше; повторной записи
    # в ORM здесь быть не должно — она снова открыла бы окно гонки.
    clear_attempts(db, key)
    clear_attempts(db, f"2fablock:{user.id}")

    resp = RedirectResponse(next_url, status_code=303)
    promote_session(db, sess, resp)
    audit(db, request, "login.2fa.ok", actor=user, detail="backup-code" if used_backup else "totp")
    log_security(db, request, user, "backup_code_used" if used_backup else "login_success")

    if remember:
        # Доверие выдаём ТОЛЬКО после верного кода — до этого момента запись
        # в trusted_devices ничего бы не значила, но и появляться ей рано.
        device = guard.issue(db, request, resp, user)
        audit(db, request, "2fa.device_trusted", actor=user, detail=f"dev#{device.id[:8]}")
    return resp
