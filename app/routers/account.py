"""Личный кабинет: профиль, смена пароля, свои заказы (IDOR-защита)."""
from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import RedirectResponse
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import selectinload

from ..auth import (
    SECURITY_EVENT_LABELS,
    audit,
    authenticate,
    backup_codes_left,
    claim_totp_step,
    clear_cookie,
    clear_sensitive_failures,
    consume_backup_code,
    enforce_sensitive_rate_limit,
    flash,
    log_security,
    note_sensitive_failure,
    revoke_all_user_sessions,
    revoke_session,
)
from ..config import settings
from ..models import ROLE_ADMIN, BackupCode, TrustedDevice
from .. import crypto, guard, passkeys, twofa
from ..deps import DbDep, csrf_protect, require_user
from ..models import Order, SecurityLog, User, UserSession, utcnow
from ..schemas import PasswordChangeForm, ProfileForm, error_message
from ..security import hash_password, password_problems
from ..templating import render

router = APIRouter()


def _own_order(db: DbDep, user: User, public_id: str) -> Order:
    """ЕДИНСТВЕННЫЙ правильный способ достать заказ пользователя.

    Фильтр по user_id — в самом SQL-запросе, а не проверкой после загрузки.
    Подстановка чужого public_id вернёт 404 (а не 403): не подтверждаем существование.
    """
    order = db.scalar(
        select(Order)
        .options(selectinload(Order.items))
        .where(Order.public_id == public_id, Order.user_id == user.id)
    )
    if order is None:
        raise HTTPException(status_code=404)
    return order


@router.get("/account")
def account_page(request: Request, db: DbDep, user: Annotated[User, Depends(require_user)]):
    orders = db.scalars(
        select(Order)
        .options(selectinload(Order.items))
        .where(Order.user_id == user.id)
        .order_by(Order.created_at.desc())
        .limit(50)
    ).all()

    # Журнал безопасности: последние события именно этого аккаунта.
    security_events = db.scalars(
        select(SecurityLog)
        .where(SecurityLog.user_id == user.id)
        .order_by(SecurityLog.created_at.desc(), SecurityLog.id.desc())
        .limit(15)
    ).all()

    active_sessions = db.scalars(
        select(UserSession)
        .where(
            UserSession.user_id == user.id,
            UserSession.revoked_at.is_(None),
            UserSession.expires_at > utcnow(),
        )
        .order_by(UserSession.last_seen_at.desc(), UserSession.created_at.desc())
        .limit(30)
    ).all()
    current_session = getattr(request.state, "session", None)
    current_session_id = current_session.id if current_session is not None else ""

    passkey_count = passkeys.count_for_user(db, user.id) if passkeys.AVAILABLE else 0
    can_disable_2fa = not (
        user.role == ROLE_ADMIN and settings.require_admin_2fa and not passkey_count
    )
    return render(
        request,
        "account.html",
        page="account",
        orders=orders,
        codes_left=backup_codes_left(db, user.id) if user.totp_enabled else 0,
        devices=guard.active_devices(db, user.id) if user.totp_enabled else [],
        passkey_count=passkey_count,
        can_disable_2fa=can_disable_2fa,
        active_sessions=active_sessions,
        current_session_id=current_session_id,
        security_events=security_events,
        event_labels=SECURITY_EVENT_LABELS,
    )


@router.post("/account/profile")
async def update_profile(
    request: Request,
    db: DbDep,
    user: Annotated[User, Depends(require_user)],
    _csrf: Annotated[None, Depends(csrf_protect)],
):
    form = await request.form()
    try:
        data = ProfileForm(display_name=form.get("display_name") if isinstance(form.get("display_name"), str) else "")
    except ValidationError as exc:
        flash(request, error_message(exc))
        return RedirectResponse("/account", status_code=303)

    # Обновляем ТОЛЬКО разрешённое поле. role/email/is_active отсюда недостижимы.
    # Через set_display_name: колонка в БД шифруется, присваивать её напрямую нельзя.
    user.set_display_name(data.display_name)
    audit(db, request, "profile.update", actor=user, target=f"user:{user.id}")
    flash(request, "Профиль обновлён")
    return RedirectResponse("/account", status_code=303)


@router.post("/account/password")
async def change_password(
    request: Request,
    db: DbDep,
    user: Annotated[User, Depends(require_user)],
    _csrf: Annotated[None, Depends(csrf_protect)],
):
    form = await request.form()
    raw = {k: form.get(k) for k in ("current_password", "new_password", "new_password2")}
    raw = {k: (v if isinstance(v, str) else "") for k, v in raw.items()}

    try:
        data = PasswordChangeForm(**raw)  # type: ignore[arg-type]
    except ValidationError as exc:
        flash(request, error_message(exc))
        return RedirectResponse("/account", status_code=303)

    enforce_sensitive_rate_limit(db, request, user, "password.change")
    if authenticate(db, user.email_plain, data.current_password) is None:
        note_sensitive_failure(db, user)
        audit(db, request, "password.change", outcome="deny", actor=user, detail="bad current password")
        flash(request, "Текущий пароль указан неверно")
        return RedirectResponse("/account", status_code=303)
    clear_sensitive_failures(db, user)

    if data.new_password != data.new_password2:
        flash(request, "Новые пароли не совпадают")
        return RedirectResponse("/account", status_code=303)

    problems = password_problems(data.new_password, user.email_plain)
    if problems:
        flash(request, problems[0])
        return RedirectResponse("/account", status_code=303)

    user.password_hash = hash_password(data.new_password)
    user.password_changed_at = utcnow()
    # Смена пароля убивает ВСЕ прочие сессии — украденная cookie перестаёт работать.
    sess = getattr(request.state, "session", None)
    killed = revoke_all_user_sessions(db, user.id, except_id=sess.id if sess else None)
    # И снимает доверие со всех устройств: «запомнить меня» не должно переживать
    # смену пароля, иначе старый ноутбук остался бы входом в аккаунт.
    untrusted = guard.revoke_all(db, user.id)
    audit(
        db,
        request,
        "password.change",
        actor=user,
        detail=f"revoked_sessions={killed} untrusted={untrusted}",
    )
    log_security(db, request, user, "password_changed")
    flash(request, "Пароль изменён. Остальные сессии завершены.")
    return RedirectResponse("/account", status_code=303)


@router.post("/account/logout-all")
async def logout_all(
    request: Request,
    db: DbDep,
    user: Annotated[User, Depends(require_user)],
    _csrf: Annotated[None, Depends(csrf_protect)],
):
    killed = revoke_all_user_sessions(db, user.id)
    audit(db, request, "logout.all", actor=user, detail=f"revoked={killed}")
    sess = getattr(request.state, "session", None)
    if sess is not None:
        revoke_session(db, sess)

    resp = RedirectResponse("/login", status_code=303)
    clear_cookie(resp)
    return resp


@router.post("/account/sessions/{session_id}/revoke")
async def revoke_one_session(
    session_id: str,
    request: Request,
    db: DbDep,
    user: Annotated[User, Depends(require_user)],
    _csrf: Annotated[None, Depends(csrf_protect)],
):
    """Отзыв одной сессии. Чужой id ищем только среди своих -> 404."""
    target = db.scalar(
        select(UserSession).where(
            UserSession.id == session_id,
            UserSession.user_id == user.id,
        )
    )
    if target is None:
        raise HTTPException(status_code=404)

    current = getattr(request.state, "session", None)
    revoke_session(db, target)
    audit(
        db,
        request,
        "session.revoke",
        actor=user,
        target=f"session:{target.id[:8]}",
        detail="current" if current is not None and target.id == current.id else "other",
    )
    if current is not None and target.id == current.id:
        resp = RedirectResponse("/login", status_code=303)
        clear_cookie(resp)
        return resp
    flash(request, "Сессия завершена")
    return RedirectResponse("/account", status_code=303)


@router.get("/account/orders/{public_id}")
def order_detail(
    public_id: str,
    request: Request,
    db: DbDep,
    user: Annotated[User, Depends(require_user)],
):
    order = _own_order(db, user, public_id[:20])
    return render(request, "order.html", page="account", order=order)


@router.post("/account/orders/{public_id}/cancel")
async def cancel_order(
    public_id: str,
    request: Request,
    db: DbDep,
    user: Annotated[User, Depends(require_user)],
    _csrf: Annotated[None, Depends(csrf_protect)],
):
    order = _own_order(db, user, public_id[:20])
    # Логика статусов: отменить можно только ещё не подтверждённый заказ.
    if order.status != "new":
        audit(db, request, "order.cancel", outcome="deny", actor=user, target=order.public_id, detail=order.status)
        flash(request, "Заказ уже в работе — отмена недоступна, позвоните в пекарню")
        return RedirectResponse(f"/account/orders/{order.public_id}", status_code=303)

    order.status = "cancelled"
    for item in order.items:
        if item.product_id:
            from ..models import Product

            product = db.get(Product, item.product_id)
            if product is not None:
                product.stock += item.qty  # возвращаем на склад
    audit(db, request, "order.cancel", actor=user, target=order.public_id)
    flash(request, "Заказ отменён")
    return RedirectResponse("/account", status_code=303)


# ---------------------------------------------------------------------------
# Второй фактор: TOTP по RFC 6238
#
# Мастер из трёх шагов:
#   1. GET  /account/2fa/setup   — повторный ввод пароля (re-authentication);
#   2. POST /account/2fa/start   — выдаём Base32-секрет; 2FA ещё НЕ включена;
#   3. POST /account/2fa/enable  — проверяем первый код, включаем, выдаём коды.
#
# QR-кодов нет намеренно: секрет показывается текстом. Картинку можно незаметно
# сфотографировать с экрана (в том числе удалённо), а текстовый ключ человек
# вводит в приложение осознанно. Заодно исчезает зависимость от segno.
# ---------------------------------------------------------------------------
@router.get("/account/2fa/setup")
def twofa_setup(
    request: Request,
    db: DbDep,
    user: Annotated[User, Depends(require_user)],
    required: str | None = None,
):
    """Шаг 1: пароль заново. Настройка 2FA — чувствительное действие."""
    if user.totp_enabled:
        flash(request, "Двухфакторная аутентификация уже включена")
        return RedirectResponse("/account", status_code=303)

    return render(request, "account/2fa_setup.html", page="account", required=bool(required))


@router.post("/account/2fa/start")
async def twofa_start(
    request: Request,
    db: DbDep,
    user: Annotated[User, Depends(require_user)],
    _csrf: Annotated[None, Depends(csrf_protect)],
):
    """Шаг 2: проверяем пароль и выдаём секрет.

    Секрет сохраняем зашифрованным, но `totp_enabled` остаётся False: пока не
    введён первый валидный код, второй фактор не действует и не мешает войти.
    """
    if user.totp_enabled:
        flash(request, "Двухфакторная аутентификация уже включена")
        return RedirectResponse("/account", status_code=303)

    form = await request.form()
    password = form.get("password") if isinstance(form.get("password"), str) else ""

    enforce_sensitive_rate_limit(db, request, user, "2fa.start")
    if authenticate(db, user.email_plain, password) is None:
        note_sensitive_failure(db, user)
        audit(db, request, "2fa.start", outcome="deny", actor=user, detail="bad password")
        flash(request, "Пароль неверен")
        return RedirectResponse("/account/2fa/setup", status_code=303)
    clear_sensitive_failures(db, user)

    secret = twofa.new_secret()
    user.totp_secret = crypto.encrypt_secret(secret, str(user.id))
    user.totp_enabled = False
    user.totp_confirmed_at = None
    user.totp_last_step = None

    audit(db, request, "2fa.enroll_started", actor=user, target=f"user:{user.id}")
    return render(request, "account/2fa_secret.html", page="account", secret=secret)


@router.get("/account/2fa/secret")
def twofa_secret_page(
    request: Request,
    db: DbDep,
    user: Annotated[User, Depends(require_user)],
):
    """Возврат на шаг 2 (например, после неверного кода или перезагрузки страницы)."""
    if user.totp_enabled or not user.totp_secret:
        return RedirectResponse("/account/2fa/setup", status_code=303)

    secret = crypto.decrypt_secret(user.totp_secret, str(user.id))
    if secret is None:
        # Ключ шифрования сменился — старый секрет не восстановить. Начинаем заново.
        user.totp_secret = None
        flash(request, "Ключ настройки не читается. Начните подключение заново.")
        return RedirectResponse("/account/2fa/setup", status_code=303)

    return render(request, "account/2fa_secret.html", page="account", secret=secret)


@router.post("/account/2fa/enable")
async def twofa_enable(
    request: Request,
    db: DbDep,
    user: Annotated[User, Depends(require_user)],
    _csrf: Annotated[None, Depends(csrf_protect)],
):
    """Шаг 3: первый код подтверждает привязку. Только здесь 2FA включается."""
    if user.totp_enabled or not user.totp_secret:
        flash(request, "Сначала начните подключение второго фактора")
        return RedirectResponse("/account/2fa/setup", status_code=303)

    form = await request.form()
    code = form.get("code") if isinstance(form.get("code"), str) else ""

    secret = crypto.decrypt_secret(user.totp_secret, str(user.id))
    if secret is None:
        user.totp_secret = None
        flash(request, "Ключ настройки не читается. Начните заново.")
        return RedirectResponse("/account/2fa/setup", status_code=303)

    enforce_sensitive_rate_limit(db, request, user, "2fa.enable", scope="totp")
    ok, _step = twofa.verify(secret, code, None)
    if not ok:
        note_sensitive_failure(db, user, scope="totp")
        audit(db, request, "2fa.enable", outcome="fail", actor=user, detail="bad code")
        log_security(db, request, user, "login_failed_2fa")
        return render(
            request,
            "account/2fa_secret.html",
            page="account",
            secret=secret,
            error="Код не подошёл. Проверьте время на телефоне и попробуйте снова.",
        )

    clear_sensitive_failures(db, user, scope="totp")
    user.totp_enabled = True
    user.totp_confirmed_at = utcnow()
    # Номер шага здесь НЕ запоминаем: иначе человек, включивший 2FA и сразу
    # вышедший/вошедший в течение тех же 30 секунд, получил бы «неверный код».
    # Защита от повтора нужна на входе (login/2fa) — там она и работает.
    user.totp_last_step = None

    # Резервные коды выдаём сразу после привязки: без них потеря телефона
    # означала бы потерю аккаунта. В БД — только Argon2id-хеши.
    for old in db.scalars(select(BackupCode).where(BackupCode.user_id == user.id)):
        db.delete(old)
    codes = twofa.new_backup_codes()
    for code_value in codes:
        db.add(BackupCode(user_id=user.id, code_hash=twofa.backup_code_hash(code_value)))

    # Если аккаунт увели, включение 2FA выкидывает чужие сессии.
    sess = getattr(request.state, "session", None)
    revoked = revoke_all_user_sessions(db, user.id, except_id=sess.id if sess else None)
    # Доверие, выданное до включения Guard, больше не действует: привязка
    # изменилась, старые «запомненные» браузеры должны пройти код заново.
    guard.revoke_all(db, user.id)

    audit(db, request, "2fa.enabled", actor=user, target=f"user:{user.id}", detail=f"revoked={revoked}")
    log_security(db, request, user, "two_fa_enabled")
    # Показываем коды ровно один раз — в базе только хеши.
    return render(
        request, "account/2fa_codes.html", page="account", codes=codes, first_time=True, revoked=revoked
    )


@router.post("/account/2fa/rotate")
async def twofa_rotate(
    request: Request,
    db: DbDep,
    user: Annotated[User, Depends(require_user)],
    _csrf: Annotated[None, Depends(csrf_protect)],
):
    """Меняет TOTP-секрет, не отключая второй фактор.

    Обычный путь «отключить → включить» для сотрудника закрыт: какое-то время
    аккаунт остался бы вообще без второго фактора. Здесь старый код проверяется
    атомарно, а новый секрет и коды начинают действовать в одной транзакции.
    """
    form = await request.form()
    password = form.get("password") if isinstance(form.get("password"), str) else ""
    code = form.get("code") if isinstance(form.get("code"), str) else ""

    if not user.totp_enabled or not user.totp_secret:
        flash(request, "Сначала включите второй фактор")
        return RedirectResponse("/account", status_code=303)

    enforce_sensitive_rate_limit(db, request, user, "2fa.rotate")
    if authenticate(db, user.email_plain, password) is None:
        note_sensitive_failure(db, user)
        audit(db, request, "2fa.rotate", outcome="deny", actor=user, detail="bad password")
        flash(request, "Пароль неверен")
        return RedirectResponse("/account", status_code=303)
    clear_sensitive_failures(db, user)

    enforce_sensitive_rate_limit(db, request, user, "2fa.rotate", scope="totp")
    secret = crypto.decrypt_secret(user.totp_secret, str(user.id))
    ok, step = twofa.verify(secret, code, user.totp_last_step)
    if ok and step is not None:
        ok = claim_totp_step(db, user, step)
    if not ok:
        note_sensitive_failure(db, user, scope="totp")
        audit(db, request, "2fa.rotate", outcome="deny", actor=user, detail="bad code")
        log_security(db, request, user, "login_failed_2fa")
        flash(request, "Неверный код подтверждения")
        return RedirectResponse("/account", status_code=303)
    clear_sensitive_failures(db, user, scope="totp")

    new_secret = twofa.new_secret()
    user.totp_secret = crypto.encrypt_secret(new_secret, str(user.id))
    user.totp_confirmed_at = utcnow()
    user.totp_last_step = None  # новый секрет: старый шаг больше не имеет смысла

    for old in db.scalars(select(BackupCode).where(BackupCode.user_id == user.id)):
        db.delete(old)
    codes = twofa.new_backup_codes()
    for value in codes:
        db.add(BackupCode(user_id=user.id, code_hash=twofa.backup_code_hash(value)))

    sess = getattr(request.state, "session", None)
    revoked = revoke_all_user_sessions(db, user.id, except_id=sess.id if sess else None)
    guard.revoke_all(db, user.id)
    audit(db, request, "2fa.rotated", actor=user, target=f"user:{user.id}", detail=f"revoked={revoked}")
    log_security(db, request, user, "two_fa_rotated")

    # Секрет и коды показываем ровно один раз: в базе только шифротекст и хеши.
    return render(
        request,
        "account/2fa_rotated.html",
        page="account",
        secret=new_secret,
        codes=codes,
        revoked=revoked,
    )


@router.post("/account/2fa/backup-codes")
async def twofa_regenerate_backup(
    request: Request,
    db: DbDep,
    user: Annotated[User, Depends(require_user)],
    _csrf: Annotated[None, Depends(csrf_protect)],
):
    form = await request.form()
    password = form.get("password") if isinstance(form.get("password"), str) else ""

    if not user.totp_enabled:
        flash(request, "Двухфакторная аутентификация не включена")
        return RedirectResponse("/account", status_code=303)

    enforce_sensitive_rate_limit(db, request, user, "2fa.backup_regenerate")
    if authenticate(db, user.email_plain, password) is None:
        note_sensitive_failure(db, user)
        audit(db, request, "2fa.backup_regenerate", outcome="deny", actor=user, detail="bad password")
        flash(request, "Пароль неверен")
        return RedirectResponse("/account", status_code=303)
    clear_sensitive_failures(db, user)

    for old in db.scalars(select(BackupCode).where(BackupCode.user_id == user.id)):
        db.delete(old)
    codes = twofa.new_backup_codes()
    for code_value in codes:
        db.add(BackupCode(user_id=user.id, code_hash=twofa.backup_code_hash(code_value)))

    audit(db, request, "2fa.backup_regenerate", actor=user)
    return render(
        request,
        "account/2fa_codes.html",
        page="account",
        codes=codes,
        first_time=False,
        revoked=0,
    )


@router.post("/account/2fa/disable")
async def twofa_disable(
    request: Request,
    db: DbDep,
    user: Annotated[User, Depends(require_user)],
    _csrf: Annotated[None, Depends(csrf_protect)],
):
    form = await request.form()
    password = form.get("password") if isinstance(form.get("password"), str) else ""
    code = form.get("code") if isinstance(form.get("code"), str) else ""

    # Отключение второго фактора — ослабление защиты: требуем И пароль, И текущий код.
    enforce_sensitive_rate_limit(db, request, user, "2fa.disable")
    if authenticate(db, user.email_plain, password) is None:
        note_sensitive_failure(db, user)
        audit(db, request, "2fa.disable", outcome="deny", actor=user, detail="bad password")
        flash(request, "Пароль неверен")
        return RedirectResponse("/account", status_code=303)
    clear_sensitive_failures(db, user)

    if user.totp_enabled:
        # Подтверждаем владение вторым фактором: подойдёт код из приложения
        # или неиспользованный резервный код. Перебор кода ограничен отдельно.
        enforce_sensitive_rate_limit(db, request, user, "2fa.disable", scope="totp")
        secret = crypto.decrypt_secret(user.totp_secret, str(user.id))
        ok, _step = twofa.verify(secret, code, None)
        if not ok:
            ok = consume_backup_code(db, user, code)

        if not ok:
            note_sensitive_failure(db, user, scope="totp")
            audit(db, request, "2fa.disable", outcome="deny", actor=user, detail="bad code")
            log_security(db, request, user, "login_failed_2fa")
            flash(request, "Неверный код подтверждения")
            return RedirectResponse("/account", status_code=303)
        clear_sensitive_failures(db, user, scope="totp")

    if user.role == ROLE_ADMIN and settings.require_admin_2fa:
        has_passkey = (
            passkeys.AVAILABLE
            and settings.passkey_enabled
            and passkeys.count_for_user(db, user.id) > 0
        )
        if not has_passkey:
            audit(
                db,
                request,
                "2fa.disable",
                outcome="deny",
                actor=user,
                detail="admin requires second factor",
            )
            flash(
                request,
                "Второй фактор обязателен для сотрудника. Сначала подключите passkey, затем можно отключить TOTP.",
            )
            return RedirectResponse("/account", status_code=303)

    user.totp_enabled = False
    user.totp_secret = None
    user.totp_last_step = None
    user.totp_confirmed_at = None
    for old in db.scalars(select(BackupCode).where(BackupCode.user_id == user.id)):
        db.delete(old)

    sess = getattr(request.state, "session", None)
    revoke_all_user_sessions(db, user.id, except_id=sess.id if sess else None)
    # Без второго фактора «доверенные устройства» бессмысленны, а после
    # повторного включения старые записи не должны пропускать вход.
    guard.revoke_all(db, user.id)
    audit(db, request, "2fa.disabled", actor=user, target=f"user:{user.id}")
    log_security(db, request, user, "two_fa_disabled")
    flash(request, "Двухфакторная аутентификация отключена")
    return RedirectResponse("/account", status_code=303)


# ---------------------------------------------------------------------------
# Крошка Guard: доверенные устройства
#
# Логика «запомнить этот браузер» живёт в app/guard.py. Здесь — только
# страница управления и две операции, обе привязаны к user_id в самом SQL:
# чужой id устройства даёт 404, а не «отказано» (не подтверждаем существование).
# ---------------------------------------------------------------------------
@router.get("/account/guard")
def guard_page(
    request: Request,
    db: DbDep,
    user: Annotated[User, Depends(require_user)],
):
    devices = guard.active_devices(db, user.id) if user.totp_enabled else []
    events = db.scalars(
        select(SecurityLog)
        .where(SecurityLog.user_id == user.id)
        .order_by(SecurityLog.created_at.desc(), SecurityLog.id.desc())
        .limit(8)
    ).all()
    return render(
        request,
        "account/guard.html",
        page="account",
        devices=devices,
        codes_left=backup_codes_left(db, user.id) if user.totp_enabled else 0,
        security_events=events,
        event_labels=SECURITY_EVENT_LABELS,
        trust_days=guard.TRUST_DAYS,
        now=utcnow(),
    )


@router.post("/account/guard/devices/{device_id}/revoke")
async def guard_revoke_device(
    device_id: str,
    request: Request,
    db: DbDep,
    user: Annotated[User, Depends(require_user)],
    _csrf: Annotated[None, Depends(csrf_protect)],
):
    device = db.scalar(
        select(TrustedDevice).where(
            TrustedDevice.id == device_id[:32], TrustedDevice.user_id == user.id
        )
    )
    if device is None:
        raise HTTPException(status_code=404)

    guard.revoke(db, device)
    audit(
        db,
        request,
        "guard.device_revoked",
        actor=user,
        target=f"user:{user.id}",
        detail=f"dev#{device.id[:8]}",
    )
    log_security(db, request, user, "guard_device_revoked")

    resp = RedirectResponse("/account/guard", status_code=303)
    # Если снимаем доверие с этого же браузера — cookie больше не нужна.
    if (request.cookies.get(guard.COOKIE_NAME) or "").startswith(f"{device.id}."):
        guard.clear_cookie(resp)
    flash(request, "Устройство больше не доверенное — при следующем входе спросим код")
    return resp


@router.post("/account/guard/devices/revoke-all")
async def guard_revoke_all_devices(
    request: Request,
    db: DbDep,
    user: Annotated[User, Depends(require_user)],
    _csrf: Annotated[None, Depends(csrf_protect)],
):
    # Текущее устройство оставляем доверенным: иначе человек выкинет сам себя
    # и при следующем входе получит код, хотя только что был в кабинете.
    current = guard.lookup(db, request, user)
    killed = guard.revoke_all(db, user.id, except_id=current.id if current else None)
    audit(db, request, "guard.devices_revoked_all", actor=user, detail=f"revoked={killed}")
    log_security(db, request, user, "guard_devices_revoked_all")
    if killed:
        flash(request, f"Снято доверие с устройств: {killed}. Этот браузер остался доверенным")
    else:
        flash(request, "Доверенных устройств не было")
    return RedirectResponse("/account/guard", status_code=303)
