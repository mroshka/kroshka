"""Личный кабинет: профиль, смена пароля, свои заказы (IDOR-защита)."""
from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response
from fastapi.responses import RedirectResponse
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import selectinload

from ..auth import (
    audit,
    authenticate,
    backup_codes_left,
    flash,
    revoke_all_user_sessions,
    revoke_session,
)
from ..config import settings
from ..models import BackupCode
from .. import twofa
from ..deps import DbDep, csrf_protect, require_user
from ..models import Order, User, utcnow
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
    return render(
        request,
        "account.html",
        page="account",
        orders=orders,
        codes_left=backup_codes_left(db, user.id) if user.twofa_kind == "codes" else 0,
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
    user.display_name = data.display_name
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

    if authenticate(db, user.email, data.current_password) is None:
        audit(db, request, "password.change", outcome="deny", actor=user, detail="bad current password")
        flash(request, "Текущий пароль указан неверно")
        return RedirectResponse("/account", status_code=303)

    if data.new_password != data.new_password2:
        flash(request, "Новые пароли не совпадают")
        return RedirectResponse("/account", status_code=303)

    problems = password_problems(data.new_password, user.email)
    if problems:
        flash(request, problems[0])
        return RedirectResponse("/account", status_code=303)

    user.password_hash = hash_password(data.new_password)
    user.password_changed_at = utcnow()
    # Смена пароля убивает ВСЕ прочие сессии — украденная cookie перестаёт работать.
    sess = getattr(request.state, "session", None)
    killed = revoke_all_user_sessions(db, user.id, except_id=sess.id if sess else None)
    audit(db, request, "password.change", actor=user, detail=f"revoked_sessions={killed}")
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
    from ..auth import clear_cookie

    resp = RedirectResponse("/login", status_code=303)
    clear_cookie(resp)
    flash(request, "Все сессии завершены")
    return resp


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
# Второй фактор (TOTP)
# ---------------------------------------------------------------------------
@router.get("/account/2fa/setup")
def twofa_setup(
    request: Request,
    db: DbDep,
    user: Annotated[User, Depends(require_user)],
    required: str | None = None,
):
    if user.totp_enabled:
        flash(request, "Двухфакторная аутентификация уже включена")
        return RedirectResponse("/account", status_code=303)

    if not user.totp_secret:
        # Секрет создаётся один раз и живёт в БД до подтверждения кодом.
        user.totp_secret = twofa.new_secret()
        db.flush()

    return render(
        request,
        "account/2fa_setup.html",
        page="account",
        secret=user.totp_secret,
        required=bool(required),
    )


@router.get("/account/2fa/qr.png")
def twofa_qr(request: Request, db: DbDep, user: Annotated[User, Depends(require_user)]):
    """QR-код для приложения-аутентификатора.

    Отдаём картинкой, а не инлайновым SVG в шаблоне: так не нужен `|safe`,
    и исключена подстановка чего-либо в разметку.
    """
    if user.totp_enabled or not user.totp_secret:
        raise HTTPException(status_code=404)

    png = twofa.qr_png(twofa.provisioning_uri(user.totp_secret, user.email))
    return Response(
        content=png,
        media_type="image/png",
        headers={"Cache-Control": "no-store, max-age=0"},
    )


@router.post("/account/2fa/enable")
async def twofa_enable(
    request: Request,
    db: DbDep,
    user: Annotated[User, Depends(require_user)],
    _csrf: Annotated[None, Depends(csrf_protect)],
):
    form = await request.form()
    code = form.get("code") if isinstance(form.get("code"), str) else ""

    ok, step = twofa.verify(user.totp_secret, code, None)
    if not ok:
        audit(db, request, "2fa.enable", outcome="fail", actor=user, detail="bad code")
        return render(
            request,
            "account/2fa_setup.html",
            page="account",
            secret=user.totp_secret,
            required=False,
            error="Код не подошёл. Проверьте время на телефоне и попробуйте снова.",
        )

    user.totp_enabled = True
    user.twofa_method = "totp"
    user.totp_confirmed_at = utcnow()
    # Номер шага здесь НЕ запоминаем: иначе человек, включивший 2FA и сразу
    # вышедший/вошедший в течение тех же 30 секунд, получил бы «неверный код».
    # Защита от повтора включается на входе (login/2fa) — там она и нужна.
    user.totp_last_step = None

    # Резервные коды: старые гасим, выдаём новую партию
    for old in db.scalars(select(BackupCode).where(BackupCode.user_id == user.id)):
        db.delete(old)
    codes = twofa.new_backup_codes()
    for code_value in codes:
        db.add(BackupCode(user_id=user.id, code_hash=twofa.backup_code_hash(code_value)))

    audit(db, request, "2fa.enabled", actor=user, target=f"user:{user.id}")
    # Показываем коды ровно один раз — в базе только хеши.
    return render(request, "account/2fa_codes.html", page="account", codes=codes, first_time=True)


@router.post("/account/2fa/enable-codes")
async def twofa_enable_codes(
    request: Request,
    db: DbDep,
    user: Annotated[User, Depends(require_user)],
    _csrf: Annotated[None, Depends(csrf_protect)],
):
    """Второй фактор без приложения: список одноразовых кодов.

    Человек один раз сохраняет 10 кодов и при входе вводит по одному.
    Ничего скачивать не нужно. TOTP-секрет при этом не создаётся.

    Пароль обязателен: иначе угнанная сессия могла бы включить 2FA и
    заблокировать владельца снаружи.
    """
    if user.totp_enabled:
        flash(request, "Двухфакторная аутентификация уже включена")
        return RedirectResponse("/account", status_code=303)

    form = await request.form()
    password = form.get("password") if isinstance(form.get("password"), str) else ""

    if authenticate(db, user.email, password) is None:
        audit(db, request, "2fa.enable_codes", outcome="deny", actor=user, detail="bad password")
        flash(request, "Пароль неверен")
        return RedirectResponse("/account/2fa/setup", status_code=303)

    user.totp_enabled = True
    user.twofa_method = "codes"
    user.totp_confirmed_at = utcnow()
    # TOTP-секрет не нужен: способ другой. Заодно чистим, если он был создан.
    user.totp_secret = None
    user.totp_last_step = None

    for old in db.scalars(select(BackupCode).where(BackupCode.user_id == user.id)):
        db.delete(old)
    codes = twofa.new_backup_codes()
    for code_value in codes:
        db.add(BackupCode(user_id=user.id, code_hash=twofa.backup_code_hash(code_value)))

    audit(db, request, "2fa.enabled", actor=user, target=f"user:{user.id}", detail="method=codes")
    # Показываем коды ровно один раз — в базе только хеши.
    return render(
        request, "account/2fa_codes.html", page="account", codes=codes, first_time=True, method="codes"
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

    if authenticate(db, user.email, password) is None:
        audit(db, request, "2fa.backup_regenerate", outcome="deny", actor=user, detail="bad password")
        flash(request, "Пароль неверен")
        return RedirectResponse("/account", status_code=303)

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
        method=user.twofa_kind,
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
    if authenticate(db, user.email, password) is None:
        audit(db, request, "2fa.disable", outcome="deny", actor=user, detail="bad password")
        flash(request, "Пароль неверен")
        return RedirectResponse("/account", status_code=303)

    if user.twofa_kind == "codes":
        # Подтверждаем владение списком: подойдёт любой неиспользованный код.
        candidate = twofa.backup_code_hash(code)
        listed = db.scalar(
            select(BackupCode).where(
                BackupCode.user_id == user.id,
                BackupCode.code_hash == candidate,
                BackupCode.used_at.is_(None),
            )
        )
        ok = listed is not None
    else:
        ok, _ = twofa.verify(user.totp_secret, code, None)

    if not ok:
        audit(db, request, "2fa.disable", outcome="deny", actor=user, detail="bad code")
        flash(request, "Неверный код подтверждения")
        return RedirectResponse("/account", status_code=303)

    user.totp_enabled = False
    user.twofa_method = None
    user.totp_secret = None
    user.totp_last_step = None
    user.totp_confirmed_at = None
    for old in db.scalars(select(BackupCode).where(BackupCode.user_id == user.id)):
        db.delete(old)

    sess = getattr(request.state, "session", None)
    revoke_all_user_sessions(db, user.id, except_id=sess.id if sess else None)
    audit(db, request, "2fa.disabled", actor=user, target=f"user:{user.id}")
    flash(request, "Двухфакторная аутентификация отключена")
    return RedirectResponse("/account", status_code=303)
