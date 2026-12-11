"""Публичная часть: витрина и оформление заявки."""
from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import RedirectResponse
from sqlalchemy import select

from ..auth import audit, flash
from ..deps import ContextDep, DbDep, csrf_protect, require_user
from ..models import Order, OrderItem, Product, User
from ..security import clean_text
import secrets
from ..templating import render

router = APIRouter()

MAX_ITEMS_PER_ORDER = 30
MAX_TOTAL_CENTS = 500_000  # 5 000 Br — верхняя граница, чтобы не «сломать» логику суммой


@router.get("/")
def index(request: Request, db: DbDep, _ctx: ContextDep):
    products = db.scalars(
        select(Product).where(Product.is_active.is_(True)).order_by(Product.id)
    ).all()
    return render(request, "index.html", products=products, page="home")


@router.get("/product/{slug}")
def product_page(slug: str, request: Request, db: DbDep, _ctx: ContextDep):
    product = db.scalar(select(Product).where(Product.slug == slug, Product.is_active.is_(True)))
    if product is None:
        raise HTTPException(status_code=404)
    return render(request, "product.html", product=product, page="home")


def _parse_items(form) -> tuple[dict[int, int], str]:
    """Читает только ключи qty_<id>. Всё остальное в форме игнорируется (mass assignment)."""
    items: dict[int, int] = {}
    for key, value in form.multi_items():
        if not isinstance(key, str) or not key.startswith("qty_"):
            continue
        pid_part = key[4:]
        if not pid_part.isdigit() or len(pid_part) > 9 or not isinstance(value, str):
            continue
        raw = value.strip()
        if raw in ("", "0"):
            continue
        if not raw.isdigit():
            return {}, "Количество должно быть целым числом"
        qty = int(raw)
        if qty < 1 or qty > 99:
            return {}, "Количество по одной позиции: от 1 до 99"
        items[int(pid_part)] = qty
        if len(items) > MAX_ITEMS_PER_ORDER:
            return {}, "Слишком много позиций в одном заказе"
    return items, ""


@router.post("/orders")
async def create_order(
    request: Request,
    db: DbDep,
    user: Annotated[User, Depends(require_user)],
    _csrf: Annotated[None, Depends(csrf_protect)],
):
    form = await request.form()
    items, err = _parse_items(form)
    comment = clean_text(form.get("comment") if isinstance(form.get("comment"), str) else "", 500, allow_newlines=True)

    if not items:
        flash(request, err or "Выберите хотя бы одну позицию")
        return RedirectResponse("/", status_code=303)

    products = db.scalars(
        select(Product).where(Product.id.in_(list(items.keys())), Product.is_active.is_(True))
    ).all()
    by_id = {p.id: p for p in products}

    if len(by_id) != len(items):
        flash(request, "Часть позиций больше недоступна, обновите меню")
        return RedirectResponse("/", status_code=303)

    # ЦЕНА И СУММА СЧИТАЮТСЯ ТОЛЬКО НА СЕРВЕРЕ из БД.
    # Клиент присылает лишь product_id и qty — подменить цену в запросе невозможно.
    total = 0
    lines: list[tuple[Product, int]] = []
    for pid, qty in items.items():
        product = by_id[pid]
        if product.stock < qty:
            flash(request, f"«{product.name}»: осталось только {product.stock} шт.")
            return RedirectResponse("/", status_code=303)
        total += product.price_cents * qty
        lines.append((product, qty))

    if total > MAX_TOTAL_CENTS:
        flash(request, "Сумма заказа слишком большая — свяжитесь с пекарней")
        return RedirectResponse("/", status_code=303)

    order = Order(
        public_id="BK-" + secrets.token_hex(4).upper(),
        user_id=user.id,
        status="new",
        total_cents=total,
        comment=comment,
    )
    db.add(order)
    db.flush()

    for product, qty in lines:
        db.add(
            OrderItem(
                order_id=order.id,
                product_id=product.id,
                product_name=product.name,  # снимок: изменение меню не перепишет историю
                unit_price_cents=product.price_cents,
                qty=qty,
            )
        )
        product.stock -= qty

    audit(db, request, "order.create", actor=user, target=order.public_id, detail=f"total={total}")
    flash(request, f"Заказ {order.public_id} принят. Мы свяжемся с вами.")
    return RedirectResponse("/account", status_code=303)
