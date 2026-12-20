"""Админ-панель. Каждый роут защищён require_admin; опасные — ещё и require_sudo.

Никакой «защиты через скрытие кнопок»: если запрос пришёл без роли admin,
ответ будет 404 и запись в аудит, независимо от того, что было в HTML.
"""
from __future__ import annotations

from datetime import timedelta
from typing import Annotated
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import RedirectResponse
from pydantic import ValidationError
from sqlalchemy import func, select
from sqlalchemy.orm import selectinload

from .. import admin_shield, crypto, twofa
from ..auth import (
    audit,
    authenticate,
    claim_totp_step,
    clear_security_alert_config,
    clear_sensitive_failures,
    enforce_sensitive_rate_limit,
    flash,
    grant_sudo,
    load_security_alert_config,
    load_alert_delivery_status,
    note_sensitive_failure,
    revoke_all_user_sessions,
    save_security_alert_config,
    security_alert_version,
    send_test_security_alert,
    verify_audit_chain,
)
from ..config import settings
from ..deps import DbDep, csrf_protect, require_admin, require_permission
from ..models import (
    ORDER_TRANSITIONS,
    PERM_AUDIT_VIEW,
    PERM_DASHBOARD_VIEW,
    PERM_FINANCE_VIEW,
    PERM_ORDERS_MANAGE,
    PERM_ORDERS_VIEW,
    PERM_PRODUCTS_MANAGE,
    PERM_PRODUCTS_VIEW,
    PERM_RESERVATIONS_MANAGE,
    PERM_RESERVATIONS_VIEW,
    PERM_USERS_MANAGE,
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
    permissions_for,
    utcnow,
)
from ..schemas import (
    AdminOrderStatusForm,
    AdminProductForm,
    SecurityAlertForm,
    error_message,
)
from ..templating import render

router = APIRouter()

AdminDep = Annotated[User, Depends(require_admin)]


def _parse_version(raw: object) -> int:
    """Версия из скрытого поля формы. Нечисло/пусто — заведомо устаревшая (-1)."""
    if isinstance(raw, str):
        raw = raw.strip()
        if raw.isdigit() and len(raw) <= 9:
            return int(raw)
    return -1
CsrfDep = Annotated[None, Depends(csrf_protect)]

# Каждый маршрут получает только своё атомарное право. Изменения дополнительно
# требуют свежего подтверждения пароля (sudo).
DashboardDep = Annotated[User, Depends(require_permission(PERM_DASHBOARD_VIEW))]
ProductsView = Annotated[User, Depends(require_permission(PERM_PRODUCTS_VIEW))]
ProductsManage = Annotated[User, Depends(require_permission(PERM_PRODUCTS_MANAGE))]
ProductsManageSudo = Annotated[
    User, Depends(require_permission(PERM_PRODUCTS_MANAGE, sudo=True))
]
OrdersView = Annotated[User, Depends(require_permission(PERM_ORDERS_VIEW))]
OrdersManageSudo = Annotated[User, Depends(require_permission(PERM_ORDERS_MANAGE, sudo=True))]
ReservationsView = Annotated[User, Depends(require_permission(PERM_RESERVATIONS_VIEW))]
ReservationsManageSudo = Annotated[
    User, Depends(require_permission(PERM_RESERVATIONS_MANAGE, sudo=True))
]
UsersManage = Annotated[User, Depends(require_permission(PERM_USERS_MANAGE))]
UsersManageSudo = Annotated[User, Depends(require_permission(PERM_USERS_MANAGE, sudo=True))]
AuditView = Annotated[User, Depends(require_permission(PERM_AUDIT_VIEW))]
AuditSudo = Annotated[User, Depends(require_permission(PERM_AUDIT_VIEW, sudo=True))]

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
def dashboard(request: Request, db: DbDep, admin: DashboardDep):
    perms = permissions_for(admin)
    can_orders = PERM_ORDERS_VIEW in perms
    can_finance = PERM_FINANCE_VIEW in perms
    can_security = PERM_AUDIT_VIEW in perms

    stats = {
        "orders_new": 0,
        "orders_total": 0,
        "users_total": 0,
        "products_active": 0,
        "revenue_cents": 0,
    }
    if can_orders or can_finance:
        stats["orders_new"] = (
            db.scalar(select(func.count(Order.id)).where(Order.status == "new")) or 0
        )
        stats["orders_total"] = db.scalar(select(func.count(Order.id))) or 0
    if can_finance:
        stats["revenue_cents"] = (
            db.scalar(
                select(func.coalesce(func.sum(Order.total_cents), 0)).where(
                    Order.status.in_(("done", "ready", "baking", "confirmed"))
                )
            )
            or 0
        )
    if PERM_USERS_MANAGE in perms:
        stats["users_total"] = db.scalar(select(func.count(User.id))) or 0
    if PERM_PRODUCTS_VIEW in perms:
        stats["products_active"] = (
            db.scalar(select(func.count(Product.id)).where(Product.is_active.is_(True))) or 0
        )

    # Финансы не получают список клиентов и их e-mail — только суммы.
    recent = (
        db.scalars(select(Order).order_by(Order.created_at.desc()).limit(10)).all()
        if can_orders
        else []
    )

    # Блок «Безопасность» доступен только должности с правом просмотра аудита.
    security = {}
    if can_security:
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
def products_list(request: Request, db: DbDep, admin: ProductsView):
    products = db.scalars(select(Product).order_by(Product.id.desc())).all()
    return render(request, "admin/products.html", page="admin", admin=admin, products=products)


@router.get("/products/new")
def product_new_page(request: Request, admin: ProductsManage):
    return render(request, "admin/product_form.html", page="admin", admin=admin, product=None, form={})


@router.post("/products/new")
async def product_create(request: Request, db: DbDep, admin: ProductsManageSudo, _csrf: CsrfDep):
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
def product_edit_page(product_id: int, request: Request, db: DbDep, admin: ProductsManage):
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
async def product_update(product_id: int, request: Request, db: DbDep, admin: ProductsManageSudo, _csrf: CsrfDep):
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
    # Оптимистичная блокировка: форма присылает версию, которую видела.
    given_version = _parse_version(form.get("version"))
    if given_version != product.version:
        audit(
            db,
            request,
            "admin.product.update",
            outcome="deny",
            actor=admin,
            target=f"product:{product.id}",
            detail=f"stale version {given_version}!={product.version}",
        )
        return render(
            request,
            "admin/product_form.html",
            status_code=409,
            page="admin",
            admin=admin,
            product=product,
            form=raw,
            error="Позиция уже изменена в другой вкладке. Проверьте поля и сохраните ещё раз.",
        )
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
    product.version = int(product.version or 0) + 1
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
    admin: ProductsManageSudo,  # удаление — только после повторного ввода пароля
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
def orders_list(request: Request, db: DbDep, admin: OrdersView, status: str | None = None, p: str | None = None):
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
def order_view(order_id: int, request: Request, db: DbDep, admin: OrdersView):
    order = db.scalar(
        select(Order).options(selectinload(Order.items), selectinload(Order.user)).where(Order.id == order_id)
    )
    if order is None:
        raise HTTPException(status_code=404)
    return render(request, "admin/order_view.html", page="admin", admin=admin, order=order)


@router.post("/orders/{order_id}/status")
async def order_status(
    order_id: int, request: Request, db: DbDep, admin: OrdersManageSudo, _csrf: CsrfDep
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
def users_list(request: Request, db: DbDep, admin: UsersManage, p: str | None = None):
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
    admin: UsersManageSudo,  # изменение доступа — только после step-up
    _csrf: CsrfDep,
):
    """Единственное действие с покупателем — блокировка/разблокировка.

    Владелец в системе ровно один (см. частичный уникальный индекс
    ux_users_single_admin). Назначить второго администратора или выдать
    должность через веб нельзя: даже если дописать role=admin / staff_role
    в POST, сервер отвечает отказом и пишет попытку в журнал.
    """
    target = db.get(User, user_id)
    if target is None:
        raise HTTPException(status_code=404)

    base = f"{request.app.state.admin_base}/users"

    # Аккаунт владельца через панель не меняется: ни роль, ни активность.
    if target.id == admin.id or target.role == ROLE_ADMIN:
        audit(
            db,
            request,
            "admin.user.update",
            outcome="deny",
            actor=admin,
            target=f"user:{target.id}",
            detail="owner protected",
        )
        flash(request, "Аккаунт владельца изменить нельзя: администратор в системе один")
        return RedirectResponse(base, status_code=303)

    form = await request.form()
    requested_role = form.get("role") if isinstance(form.get("role"), str) else ""
    requested_staff = form.get("staff_role") if isinstance(form.get("staff_role"), str) else ""
    if requested_role not in ("", "user") or requested_staff:
        audit(
            db,
            request,
            "admin.user.escalation_denied",
            outcome="deny",
            actor=admin,
            target=f"user:{target.id}",
            detail=f"single-admin policy: role={requested_role[:16]!r} staff_role={requested_staff[:32]!r}",
        )
        flash(request, "В системе может быть только один администратор — владелец")
        return RedirectResponse(base, status_code=303)

    old_active = target.is_active
    new_active = form.get("is_active") == "on"
    if new_active != old_active:
        target.is_active = new_active
        # Блокировка покупателя мгновенно гасит его сессии.
        if not new_active:
            revoke_all_user_sessions(db, target.id)
        audit(
            db,
            request,
            "admin.user.update",
            actor=admin,
            target=f"user:{target.id}",
            detail=f"active {old_active}->{new_active}",
        )
        flash(request, "Пользователь обновлён" + ("; его сессии завершены" if not new_active else ""))
    else:
        flash(request, "Пользователь обновлён")
    return RedirectResponse(base, status_code=303)


# ---------------------------------------------------------------------------
# Аудит и step-up
# ---------------------------------------------------------------------------
@router.get("/audit")
def audit_log(request: Request, db: DbDep, admin: AuditView, p: str | None = None, event: str | None = None):
    page = _page(p)
    stmt = select(AuditLog)
    if event and event.replace(".", "").replace("_", "").isalnum() and len(event) <= 64:
        stmt = stmt.where(AuditLog.event == event)
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = db.scalars(
        stmt.order_by(AuditLog.id.desc()).limit(PAGE_SIZE).offset((page - 1) * PAGE_SIZE)
    ).all()
    chain_ok, chain_checked, chain_bad_id = verify_audit_chain(db)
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
        chain_ok=chain_ok,
        chain_checked=chain_checked,
        chain_bad_id=chain_bad_id,
    )


@router.get("/security")
def security_alerts_page(request: Request, db: DbDep, admin: AuditView):
    url, secret, source = load_security_alert_config(db)
    return render(
        request,
        "admin/security.html",
        page="admin",
        admin=admin,
        webhook_url=url if source == "db" else "",
        webhook_configured=bool(url),
        secret_configured=bool(secret),
        source=source,
        delivery=load_alert_delivery_status(db),
        alert_version=security_alert_version(db),
    )


@router.post("/security")
async def security_alerts_update(
    request: Request, db: DbDep, admin: AuditSudo, _csrf: CsrfDep
):
    form = await request.form()
    try:
        data = SecurityAlertForm(
            action=form.get("action") if isinstance(form.get("action"), str) else "",
            url=form.get("url") if isinstance(form.get("url"), str) else "",
            secret=form.get("secret") if isinstance(form.get("secret"), str) else "",
            version=form.get("version") if isinstance(form.get("version"), str) else "0",
        )
    except ValidationError as exc:
        flash(request, error_message(exc))
        return RedirectResponse(f"{request.app.state.admin_base}/security", status_code=303)

    if data.action == "test":
        ok, status, error = send_test_security_alert(db)
        audit(
            db,
            request,
            "admin.security.alert_test",
            actor=admin,
            target="security",
            detail="ok" if ok else f"fail:{status or error or 'unknown'}",
        )
        if ok:
            flash(request, f"Тестовое оповещение доставлено приёмнику (HTTP {status or 'ok'})")
        elif error == "not_configured":
            flash(request, "Webhook не настроен — тестовое оповещение отправлять некуда")
        else:
            flash(
                request,
                "Тестовое оповещение не доставлено: "
                + (f"приёмник ответил HTTP {status}" if status else f"ошибка {error or 'сети'}"),
            )
        return RedirectResponse(f"{request.app.state.admin_base}/security", status_code=303)

    if data.action == "clear":
        clear_security_alert_config(db)
        audit(db, request, "admin.security.alert_settings", actor=admin, target="security", detail="cleared")
        flash(request, "Настройка из панели удалена; действует значение из окружения, если оно задано")
        return RedirectResponse(f"{request.app.state.admin_base}/security", status_code=303)

    url = data.url.strip()
    parts = urlsplit(url)
    if (
        len(url) > 500
        or parts.scheme != "https"
        or not parts.netloc
        or parts.username is not None
        or parts.password is not None
    ):
        flash(request, "Нужен HTTPS URL без логина и пароля в адресе")
        return RedirectResponse(f"{request.app.state.admin_base}/security", status_code=303)

    # Оптимистичная блокировка: если настройку уже сохранили в другой вкладке
    # или другим запросом, версия в базе не совпадёт с той, что видела форма.
    current_version = security_alert_version(db)
    if _parse_version(data.version) != current_version:
        audit(
            db,
            request,
            "admin.security.alert_settings",
            outcome="deny",
            actor=admin,
            target="security",
            detail=f"stale version {data.version}!={current_version}",
        )
        flash(request, "Настройка уже изменена в другой вкладке. Обновите страницу и повторите.")
        return RedirectResponse(f"{request.app.state.admin_base}/security", status_code=303)

    existing_url, existing_secret, source = load_security_alert_config(db)
    secret = data.secret.strip()
    # Пустое поле секрета сохраняет прежний секрет для того же URL.
    if not secret and source in ("db", "env") and existing_url == url:
        secret = existing_secret
    save_security_alert_config(db, url, secret, admin.id)
    audit(db, request, "admin.security.alert_settings", actor=admin, target="security", detail="configured")
    flash(request, "Внешние оповещения сохранены. URL и секрет зашифрованы в базе")
    return RedirectResponse(f"{request.app.state.admin_base}/security", status_code=303)


@router.get("/confirm")
def confirm_page(request: Request, admin: AdminDep, next: str | None = None):
    from ..security import safe_next_url

    return render(
        request,
        "admin/confirm.html",
        page="admin",
        admin=admin,
        next=safe_next_url(next, request.app.state.admin_base),
        sudo_minutes=settings.sudo_minutes,
    )


@router.post("/confirm")
async def confirm_password(request: Request, db: DbDep, admin: AdminDep, _csrf: CsrfDep):
    from ..security import safe_next_url

    form = await request.form()
    password = form.get("password") if isinstance(form.get("password"), str) else ""
    code = form.get("code") if isinstance(form.get("code"), str) else ""
    next_url = safe_next_url(form.get("next") if isinstance(form.get("next"), str) else None, request.app.state.admin_base)

    enforce_sensitive_rate_limit(db, request, admin, "admin.sudo")
    if authenticate(db, admin.email_plain, password) is None:
        note_sensitive_failure(db, admin)
        audit(db, request, "admin.sudo", outcome="fail", actor=admin, detail="bad password")
        return render(
            request,
            "admin/confirm.html",
            page="admin",
            admin=admin,
            next=next_url,
            sudo_minutes=settings.sudo_minutes,
            error="Пароль неверен",
        )

    # Step-up = пароль + второй фактор. Если у владельца включён TOTP, одного
    # пароля мало: угнанной сессии недостаточно для смены цен и блокировок.
    # Код проверяется с тем же запретом повтора, что и при входе: уже принятый
    # шаг (в том числе код, которым только что вошли) второй раз не сработает.
    if admin.totp_enabled:
        secret = crypto.decrypt_secret(admin.totp_secret, str(admin.id))
        ok, step = twofa.verify(secret, code, admin.totp_last_step)
        if not ok or step is None or not claim_totp_step(db, admin, step):
            note_sensitive_failure(db, admin)
            audit(db, request, "admin.sudo", outcome="fail", actor=admin, detail="bad totp")
            return render(
                request,
                "admin/confirm.html",
                page="admin",
                admin=admin,
                next=next_url,
                sudo_minutes=settings.sudo_minutes,
                error="Код 2FA неверен или уже использован. Дождитесь нового кода в приложении.",
            )
    clear_sensitive_failures(db, admin)

    sess = getattr(request.state, "session", None)
    if sess is not None:
        grant_sudo(db, sess)
    audit(db, request, "admin.sudo", actor=admin, detail="password+totp" if admin.totp_enabled else "password")
    flash(request, f"Подтверждено на {settings.sudo_minutes} минут")
    return RedirectResponse(next_url, status_code=303)


@router.get("/reservations")
def reservations_list(
    request: Request, db: DbDep, admin: ReservationsView, status: str | None = None, p: str | None = None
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
    res_id: int, request: Request, db: DbDep, admin: ReservationsManageSudo, _csrf: CsrfDep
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
