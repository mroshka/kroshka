"""Админ-панель. Каждый роут защищён require_admin; опасные — ещё и require_sudo.

Никакой «защиты через скрытие кнопок»: если запрос пришёл без роли admin,
ответ будет 404 и запись в аудит, независимо от того, что было в HTML.
"""
from __future__ import annotations

from datetime import timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import RedirectResponse
from pydantic import ValidationError
from sqlalchemy import func, select
from sqlalchemy.orm import selectinload

from .. import admin_shield
from ..auth import (
    audit,
    authenticate,
    clear_sensitive_failures,
    enforce_sensitive_rate_limit,
    flash,
    grant_sudo,
    note_sensitive_failure,
    revoke_all_user_sessions,
)
from ..config import settings
from ..deps import DbDep, csrf_protect, require_admin, require_sudo
from ..models import (
    ORDER_TRANSITIONS,
    RESERVATION_STATUSES,
    RESERVATION_TRANSITIONS,
    ROLE_ADMIN,
    AuditLog,
    IntrusionStrike,
    Order,
    OrderItem,
    Passkey,
    Product,
    Reservation,
    TrustedDevice,
    User,
    UserSession,
    utcnow,
)
from ..schemas import (
    AdminOrderStatusForm,
    AdminProductForm,
    AdminUserForm,
    error_message,
)
from ..templating import render

router = APIRouter()

AdminDep = Annotated[User, Depends(require_admin)]
SudoDep = Annotated[User, Depends(require_sudo)]
CsrfDep = Annotated[None, Depends(csrf_protect)]

PAGE_SIZE = 25


def _page(raw: str | None) -> int:
    try:
        return max(1, min(int(raw or "1"), 500))
    except ValueError:
        return 1


# ---------------------------------------------------------------------------
# Дашборд
# ---------------------------------------------------------------------------
@router.get("")
@router.get("/")
def dashboard(request: Request, db: DbDep, admin: AdminDep):
    stats = {
        "orders_new": db.scalar(select(func.count(Order.id)).where(Order.status == "new")) or 0,
        "orders_total": db.scalar(select(func.count(Order.id))) or 0,
        "users_total": db.scalar(select(func.count(User.id))) or 0,
        "products_active": db.scalar(select(func.count(Product.id)).where(Product.is_active.is_(True))) or 0,
        "revenue_cents": db.scalar(
            select(func.coalesce(func.sum(Order.total_cents), 0)).where(Order.status.in_(("done", "ready", "baking", "confirmed")))
        )
        or 0,
    }
    recent = db.scalars(select(Order).order_by(Order.created_at.desc()).limit(10)).all()

    # --- блок «Безопасность»: состояние Admin Shield прямо на дашборде ---
    day_ago = utcnow() - timedelta(hours=24)
    security = {
        "locked": admin_shield.is_locked(),
        "blocked": admin_shield.blocked_ips(db),
        "strikes_24h": db.scalar(
            select(func.count(IntrusionStrike.id)).where(IntrusionStrike.ts >= day_ago)
        )
        or 0,
        "failed_24h": db.scalar(
            select(func.count(AuditLog.id)).where(
                AuditLog.event.in_(("login.fail", "login.admin_locked", "admin.sudo_required")),
                AuditLog.ts >= day_ago,
            )
        )
        or 0,
        "admin_sessions": db.scalar(
            select(func.count(UserSession.id)).where(
                UserSession.user_id == admin.id,
                UserSession.revoked_at.is_(None),
                UserSession.expires_at > utcnow(),
            )
        )
        or 0,
        "last_admin_login": db.scalar(
            select(AuditLog)
            .where(AuditLog.event == "login.admin_ok")
            .order_by(AuditLog.id.desc())
            .limit(1)
        ),
        "session_minutes": settings.admin_session_minutes,
        "idle_minutes": settings.admin_idle_minutes,
        # Новые слои: периметр и passkeys. Показываем, что они реально работают,
        # а не «включены в конфиге».
        "perimeter_24h": db.scalar(
            select(func.count(AuditLog.id)).where(
                AuditLog.event.like("admin.perimeter.%"), AuditLog.ts >= day_ago
            )
        )
        or 0,
        "admin_logins_24h": db.scalar(
            select(func.count(AuditLog.id)).where(
                AuditLog.event.in_(("login.admin_ok", "login.admin_passkey_ok")),
                AuditLog.ts >= day_ago,
            )
        )
        or 0,
        "passkeys": db.scalar(select(func.count(Passkey.id))) or 0,
        "new_devices_24h": db.scalar(
            select(func.count(TrustedDevice.id)).where(TrustedDevice.created_at >= day_ago)
        )
        or 0,
    }

    return render(
        request,
        "admin/dashboard.html",
        page="admin",
        admin=admin,
        stats=stats,
        recent=recent,
        security=security,
    )


# ---------------------------------------------------------------------------
# Товары
# ---------------------------------------------------------------------------
@router.get("/products")
def products_list(request: Request, db: DbDep, admin: AdminDep):
    products = db.scalars(select(Product).order_by(Product.id.desc())).all()
    return render(request, "admin/products.html", page="admin", admin=admin, products=products)


@router.get("/products/new")
def product_new_page(request: Request, admin: AdminDep):
    return render(request, "admin/product_form.html", page="admin", admin=admin, product=None, form={})


@router.post("/products/new")
async def product_create(request: Request, db: DbDep, admin: SudoDep, _csrf: CsrfDep):
    form = await request.form()
    raw = {
        "name": form.get("name") or "",
        "slug": form.get("slug") or "",
        "description": form.get("description") or "",
        "price": form.get("price") or "",
        "stock": form.get("stock") or "0",
        "is_active": form.get("is_active") == "on",
    }
    raw = {k: (v if isinstance(v, str) or isinstance(v, bool) else "") for k, v in raw.items()}
    try:
        data = AdminProductForm(**raw)  # type: ignore[arg-type]
        price_cents = data.price_cents()
    except ValidationError as exc:
        return render(
            request, "admin/product_form.html", page="admin", admin=admin, product=None, form=raw, error=error_message(exc)
        )
    except ValueError as exc:
        return render(
            request, "admin/product_form.html", page="admin", admin=admin, product=None, form=raw, error=str(exc)
        )

    if db.scalar(select(Product).where(Product.slug == data.slug)) is not None:
        return render(
            request,
            "admin/product_form.html",
            page="admin",
            admin=admin,
            product=None,
            form=raw,
            error="Такой slug уже занят",
        )

    product = Product(
        name=data.name,
        slug=data.slug,
        description=data.description,
        price_cents=price_cents,
        stock=data.stock,
        is_active=data.is_active,
    )
    db.add(product)
    db.flush()
    audit(db, request, "admin.product.create", actor=admin, target=f"product:{product.id}", detail=f"price={price_cents}")
    flash(request, "Позиция добавлена")
    return RedirectResponse(f"{request.app.state.admin_base}/products", status_code=303)


@router.get("/products/{product_id}/edit")
def product_edit_page(product_id: int, request: Request, db: DbDep, admin: AdminDep):
    product = db.get(Product, product_id)
    if product is None:
        raise HTTPException(status_code=404)
    form = {
        "name": product.name,
        "slug": product.slug,
        "description": product.description,
        "price": f"{product.price_cents / 100:.2f}".replace(".", ","),  # BYN: запятая
        "stock": str(product.stock),
        "is_active": product.is_active,
    }
    return render(request, "admin/product_form.html", page="admin", admin=admin, product=product, form=form)


@router.post("/products/{product_id}/edit")
async def product_update(product_id: int, request: Request, db: DbDep, admin: SudoDep, _csrf: CsrfDep):
    product = db.get(Product, product_id)
    if product is None:
        raise HTTPException(status_code=404)

    form = await request.form()
    raw = {
        "name": form.get("name") or "",
        "slug": form.get("slug") or "",
        "description": form.get("description") or "",
        "price": form.get("price") or "",
        "stock": form.get("stock") or "0",
        "is_active": form.get("is_active") == "on",
    }
    raw = {k: (v if isinstance(v, str) or isinstance(v, bool) else "") for k, v in raw.items()}
    try:
        data = AdminProductForm(**raw)  # type: ignore[arg-type]
        price_cents = data.price_cents()
    except (ValidationError, ValueError) as exc:
        msg = error_message(exc) if isinstance(exc, ValidationError) else str(exc)
        return render(
            request, "admin/product_form.html", page="admin", admin=admin, product=product, form=raw, error=msg
        )

    clash = db.scalar(select(Product).where(Product.slug == data.slug, Product.id != product.id))
    if clash is not None:
        return render(
            request,
            "admin/product_form.html",
            page="admin",
            admin=admin,
            product=product,
            form=raw,
            error="Такой slug уже занят",
        )

    old_price = product.price_cents
    # Явное присваивание разрешённых полей — никакого setattr из словаря формы.
    product.name = data.name
    product.slug = data.slug
    product.description = data.description
    product.price_cents = price_cents
    product.stock = data.stock
    product.is_active = data.is_active
    product.updated_at = utcnow()
    audit(
        db,
        request,
        "admin.product.update",
        actor=admin,
        target=f"product:{product.id}",
        detail=f"price {old_price}->{price_cents}",
    )
    flash(request, "Позиция обновлена")
    return RedirectResponse(f"{request.app.state.admin_base}/products", status_code=303)


@router.post("/products/{product_id}/delete")
async def product_delete(
    product_id: int,
    request: Request,
    db: DbDep,
    admin: SudoDep,  # удаление — только после повторного ввода пароля
    _csrf: CsrfDep,
):
    product = db.get(Product, product_id)
    if product is None:
        raise HTTPException(status_code=404)
    # Мягкое удаление: история заказов не должна терять позиции.
    product.is_active = False
    audit(db, request, "admin.product.disable", actor=admin, target=f"product:{product.id}", detail=product.name)
    flash(request, "Позиция снята с продажи")
    return RedirectResponse(f"{request.app.state.admin_base}/products", status_code=303)


# ---------------------------------------------------------------------------
# Заказы
# ---------------------------------------------------------------------------
@router.get("/orders")
def orders_list(request: Request, db: DbDep, admin: AdminDep, status: str | None = None, p: str | None = None):
    page = _page(p)
    stmt = select(Order).options(selectinload(Order.items), selectinload(Order.user))
    if status in ("new", "confirmed", "baking", "ready", "done", "cancelled"):
        stmt = stmt.where(Order.status == status)
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    orders = db.scalars(
        stmt.order_by(Order.created_at.desc()).limit(PAGE_SIZE).offset((page - 1) * PAGE_SIZE)
    ).all()
    return render(
        request,
        "admin/orders.html",
        page="admin",
        admin=admin,
        orders=orders,
        status_filter=status or "",
        page_no=page,
        pages=max(1, (total + PAGE_SIZE - 1) // PAGE_SIZE),
        total=total,
    )


@router.get("/orders/{order_id}")
def order_view(order_id: int, request: Request, db: DbDep, admin: AdminDep):
    order = db.scalar(
        select(Order).options(selectinload(Order.items), selectinload(Order.user)).where(Order.id == order_id)
    )
    if order is None:
        raise HTTPException(status_code=404)
    return render(request, "admin/order_view.html", page="admin", admin=admin, order=order)


@router.post("/orders/{order_id}/status")
async def order_status(
    order_id: int, request: Request, db: DbDep, admin: SudoDep, _csrf: CsrfDep
):
    order = db.get(Order, order_id)
    if order is None:
        raise HTTPException(status_code=404)

    form = await request.form()
    try:
        data = AdminOrderStatusForm(status=form.get("status") if isinstance(form.get("status"), str) else "")
    except ValidationError:
        flash(request, "Недопустимый статус")
        return RedirectResponse(f"{request.app.state.admin_base}/orders/{order_id}", status_code=303)

    # Машина состояний: только разрешённые переходы. Нельзя «done -> new» и т.п.
    if data.status not in ORDER_TRANSITIONS.get(order.status, ()):
        audit(
            db,
            request,
            "admin.order.status",
            outcome="deny",
            actor=admin,
            target=order.public_id,
            detail=f"{order.status}->{data.status}",
        )
        flash(request, f"Переход {order.status} → {data.status} недопустим")
        return RedirectResponse(f"{request.app.state.admin_base}/orders/{order_id}", status_code=303)

    old = order.status
    order.status = data.status
    order.updated_at = utcnow()
    audit(db, request, "admin.order.status", actor=admin, target=order.public_id, detail=f"{old}->{data.status}")
    flash(request, "Статус обновлён")
    return RedirectResponse(f"{request.app.state.admin_base}/orders/{order_id}", status_code=303)


# ---------------------------------------------------------------------------
# Пользователи и роли
# ---------------------------------------------------------------------------
@router.get("/users")
def users_list(request: Request, db: DbDep, admin: AdminDep, p: str | None = None):
    page = _page(p)
    total = db.scalar(select(func.count(User.id))) or 0
    users = db.scalars(
        select(User).order_by(User.created_at.desc()).limit(PAGE_SIZE).offset((page - 1) * PAGE_SIZE)
    ).all()
    return render(
        request,
        "admin/users.html",
        page="admin",
        admin=admin,
        users=users,
        page_no=page,
        pages=max(1, (total + PAGE_SIZE - 1) // PAGE_SIZE),
        total=total,
    )


@router.post("/users/{user_id}")
async def user_update(
    user_id: int,
    request: Request,
    db: DbDep,
    admin: SudoDep,  # изменение роли/блокировка — только после step-up
    _csrf: CsrfDep,
):
    target = db.get(User, user_id)
    if target is None:
        raise HTTPException(status_code=404)

    # Нельзя разжаловать/заблокировать себя: это гарантирует, что админ не «сломает» систему.
    if target.id == admin.id:
        audit(db, request, "admin.user.update", outcome="deny", actor=admin, target=f"user:{target.id}", detail="self")
        flash(request, "Нельзя менять собственную роль или блокировать себя")
        return RedirectResponse(f"{request.app.state.admin_base}/users", status_code=303)

    form = await request.form()
    try:
        data = AdminUserForm(
            role=form.get("role") if isinstance(form.get("role"), str) else "",
            is_active=form.get("is_active") == "on",
        )
    except ValidationError as exc:
        flash(request, error_message(exc))
        return RedirectResponse(f"{request.app.state.admin_base}/users", status_code=303)

    old_role, old_active = target.role, target.is_active
    target.role = data.role
    target.is_active = data.is_active

    if not target.is_active or data.role != ROLE_ADMIN:
        # Понижение прав/блокировка мгновенно гасят все сессии пользователя.
        revoke_all_user_sessions(db, target.id)

    audit(
        db,
        request,
        "admin.user.update",
        actor=admin,
        target=f"user:{target.id}",
        detail=f"role {old_role}->{data.role}, active {old_active}->{data.is_active}",
    )
    flash(request, "Пользователь обновлён")
    return RedirectResponse(f"{request.app.state.admin_base}/users", status_code=303)


# ---------------------------------------------------------------------------
# Аудит и step-up
# ---------------------------------------------------------------------------
@router.get("/audit")
def audit_log(request: Request, db: DbDep, admin: AdminDep, p: str | None = None, event: str | None = None):
    page = _page(p)
    stmt = select(AuditLog)
    if event and event.replace(".", "").replace("_", "").isalnum() and len(event) <= 64:
        stmt = stmt.where(AuditLog.event == event)
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = db.scalars(
        stmt.order_by(AuditLog.id.desc()).limit(PAGE_SIZE).offset((page - 1) * PAGE_SIZE)
    ).all()
    return render(
        request,
        "admin/audit.html",
        page="admin",
        admin=admin,
        rows=rows,
        event_filter=event or "",
        page_no=page,
        pages=max(1, (total + PAGE_SIZE - 1) // PAGE_SIZE),
        total=total,
    )


@router.get("/confirm")
def confirm_page(request: Request, admin: AdminDep, next: str | None = None):
    from ..security import safe_next_url

    return render(
        request,
        "admin/confirm.html",
        page="admin",
        admin=admin,
        next=safe_next_url(next, request.app.state.admin_base),
    )


@router.post("/confirm")
async def confirm_password(request: Request, db: DbDep, admin: AdminDep, _csrf: CsrfDep):
    from ..security import safe_next_url

    form = await request.form()
    password = form.get("password") if isinstance(form.get("password"), str) else ""
    next_url = safe_next_url(form.get("next") if isinstance(form.get("next"), str) else None, request.app.state.admin_base)

    enforce_sensitive_rate_limit(db, request, admin, "admin.sudo")
    if authenticate(db, admin.email_plain, password) is None:
        note_sensitive_failure(db, admin)
        audit(db, request, "admin.sudo", outcome="fail", actor=admin, detail="bad password")
        return render(request, "admin/confirm.html", page="admin", admin=admin, next=next_url, error="Пароль неверен")
    clear_sensitive_failures(db, admin)

    sess = getattr(request.state, "session", None)
    if sess is not None:
        grant_sudo(db, sess)
    audit(db, request, "admin.sudo", actor=admin)
    flash(request, "Подтверждено на 10 минут")
    return RedirectResponse(next_url, status_code=303)


@router.get("/reservations")
def reservations_list(
    request: Request, db: DbDep, admin: AdminDep, status: str | None = None, p: str | None = None
):
    page = _page(p)
    stmt = select(Reservation)
    if status in RESERVATION_STATUSES:
        stmt = stmt.where(Reservation.status == status)
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    # Ближайшие брони сверху: администратору нужен сегодняшний вечер, а не архив.
    rows = db.scalars(
        stmt.order_by(Reservation.date.asc(), Reservation.time.asc())
        .limit(PAGE_SIZE)
        .offset((page - 1) * PAGE_SIZE)
    ).all()
    return render(
        request,
        "admin/reservations.html",
        page="admin",
        admin=admin,
        rows=rows,
        status_filter=status or "",
        page_no=page,
        pages=max(1, (total + PAGE_SIZE - 1) // PAGE_SIZE),
        total=total,
    )


@router.post("/reservations/{res_id}/status")
async def reservation_status(
    res_id: int, request: Request, db: DbDep, admin: SudoDep, _csrf: CsrfDep
):
    res = db.get(Reservation, res_id)
    if res is None:
        raise HTTPException(status_code=404)

    form = await request.form()
    raw = form.get("status")
    wanted = raw if isinstance(raw, str) else ""

    # Та же машина состояний, что у заказов: переход вне графа отклоняется.
    if wanted not in RESERVATION_TRANSITIONS.get(res.status, ()):
        audit(
            db, request, "admin.reservation.status", outcome="deny", actor=admin,
            target=res.public_id, detail=f"{res.status}->{wanted}",
        )
        flash(request, f"Переход {res.status} → {wanted} недопустим")
        return RedirectResponse(f"{request.app.state.admin_base}/reservations", status_code=303)

    old = res.status
    res.status = wanted
    res.updated_at = utcnow()
    audit(db, request, "admin.reservation.status", actor=admin, target=res.public_id, detail=f"{old}->{wanted}")
    flash(request, "Бронь обновлена")
    return RedirectResponse(f"{request.app.state.admin_base}/reservations", status_code=303)
