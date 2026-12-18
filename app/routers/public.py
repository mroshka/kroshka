"""Публичная часть: витрина, оформление заявки, бронь столика."""
from __future__ import annotations

import re
from datetime import date, timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import RedirectResponse
from sqlalchemy import select

from ..auth import attempt_key, audit, audit_deny, client_ip, flash
from ..config import settings
from ..deps import ContextDep, DbDep, csrf_protect, require_user
from ..models import (
    PERM_RESERVATIONS_VIEW,
    ROLE_ADMIN,
    Order,
    OrderItem,
    Product,
    Reservation,
    User,
    permissions_for,
)
from ..crypto import encrypt_pii
from ..security import clean_text, record_attempt, throttle_retry_after
import secrets
from ..templating import render

router = APIRouter()

MAX_ITEMS_PER_ORDER = 30
MAX_TOTAL_CENTS = 500_000  # 5 000 Br — верхняя граница, чтобы не «сломать» логику суммой

# Только новые 64-битные номера существуют на публичной странице. Короткие
# ссылки из старых записей получают 404: они были единственным ключом к PII.
STRONG_BOOKING_ID = re.compile(r"^ST-[0-9A-F]{16}$")


def _too_many(retry: int) -> None:
    """429 с Retry-After. Текст нейтральный: не подсказываем, где граница."""
    raise HTTPException(
        status_code=429,
        headers={"Retry-After": str(retry)},
        detail="Слишком много запросов. Попробуйте позже.",
    )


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

    # Лимит на заявки: без него один аккаунт с ботом вычерпывает остатки
    # и топит список заявок в админке. Ключ — по пользователю, а не по IP:
    # за одним адресом может сидеть общежитие или офис.
    order_key = attempt_key("order", str(user.id))
    retry = throttle_retry_after(db, [(order_key, settings.order_max_per_hour)], 60)
    if retry:
        audit_deny(db, request, "order.ratelimit", outcome="deny", actor=user, detail=order_key)
        _too_many(retry)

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
    )
    # Комментарий клиента — свободный текст, часто с телефоном и адресом:
    # в БД только шифротекст, AAD — публичный номер заказа.
    order.set_comment(comment)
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
    # Считаем только успешные заявки: отказ по валидации не должен съедать лимит.
    record_attempt(db, order_key)
    flash(request, f"Заказ {order.public_id} принят. Мы свяжемся с вами.")
    return RedirectResponse("/account", status_code=303)


# ---------------------------------------------------------------------------
# Бронь столика
# ---------------------------------------------------------------------------
# Публичная форма: гость бронирует без входа. Значит, всё, что приходит,
# недоверенное — валидируем на сервере каждое поле и ничего не берём из формы
# «как есть». Телефон приводим к одному виду, дату и время сверяем со списком
# слотов, а не парсим «как получится».

BOOKING_SLOTS = tuple(
    f"{hour:02d}:{minute:02d}" for hour in range(10, 21) for minute in (0, 30)
)  # 10:00 … 20:30
BOOKING_HORIZON_DAYS = 60
BOOKING_MAX_GUESTS = 12
PHONE_RE = re.compile(r"^\+375(?:25|29|33|44)\d{7}$")


def _norm_phone(raw: str) -> str:
    """+375 25 777-77-77 / 80257777777 / 375257777777 -> +375257777777."""
    digits = re.sub(r"[^\d+]", "", raw or "")
    if digits.startswith("80"):
        digits = "+375" + digits[2:]
    elif digits.startswith("375"):
        digits = "+" + digits
    return digits


def _booking_form_values(form) -> dict[str, str]:
    """Только известные поля. Всё остальное из формы игнорируется."""
    out: dict[str, str] = {}
    for field, limit in (
        ("name", 60), ("phone", 20), ("date", 10), ("time", 5), ("guests", 2), ("comment", 300),
    ):
        value = form.get(field)
        out[field] = clean_text(value, limit) if isinstance(value, str) else ""
    return out


def _validate_booking(values: dict[str, str]) -> tuple[dict[str, object], dict[str, str]]:
    """Возвращает (очищенные данные, ошибки по полям)."""
    errors: dict[str, str] = {}
    today = date.today()

    name = values["name"]
    if len(name) < 2:
        errors["name"] = "Как к вам обращаться? Минимум 2 символа."

    phone = _norm_phone(values["phone"])
    if not PHONE_RE.match(phone):
        errors["phone"] = "Телефон в формате +375 25 777-77-77."

    raw_date = values["date"]
    parsed: date | None = None
    try:
        parsed = date.fromisoformat(raw_date)
    except ValueError:
        errors["date"] = "Выберите дату."
    else:
        if parsed < today:
            errors["date"] = "Дата уже прошла."
        elif parsed > today + timedelta(days=BOOKING_HORIZON_DAYS):
            errors["date"] = f"Бронируем не дальше чем на {BOOKING_HORIZON_DAYS} дней."

    when = values["time"]
    if when not in BOOKING_SLOTS:
        errors["time"] = "Выберите время из списка."

    guests_raw = values["guests"] or "2"
    if not guests_raw.isdigit():
        errors["guests"] = "Сколько вас человек?"
        guests = 2
    else:
        guests = int(guests_raw)
        if guests < 1 or guests > BOOKING_MAX_GUESTS:
            errors["guests"] = f"От 1 до {BOOKING_MAX_GUESTS} гостей. Больше — позвоните нам."

    data: dict[str, object] = {
        "name": name,
        "phone": phone,
        "date": parsed.isoformat() if parsed else raw_date,
        "time": when,
        "guests": guests,
        "comment": values["comment"],
    }
    return data, errors


@router.get("/booking")
def booking_page(request: Request, _ctx: ContextDep):
    viewer = getattr(request.state, "view_user", None)
    form = {
        "name": getattr(viewer, "display_name", "") if viewer else "",
        "phone": "",
        "date": date.today().isoformat(),
        "time": "18:00",
        "guests": "2",
        "comment": "",
    }
    return render(
        request,
        "booking.html",
        page="booking",
        form=form,
        errors={},
        slots=BOOKING_SLOTS,
        max_guests=BOOKING_MAX_GUESTS,
        horizon=BOOKING_HORIZON_DAYS,
        today=date.today().isoformat(),
        last_day=(date.today() + timedelta(days=BOOKING_HORIZON_DAYS)).isoformat(),
    )


@router.post("/booking")
async def booking_create(request: Request, db: DbDep, _ctx: ContextDep, _csrf: Annotated[None, Depends(csrf_protect)]):
    form = await request.form()
    values = _booking_form_values(form)

    # Форма анонимная, поэтому единственный якорь для лимита — IP.
    booking_key = attempt_key("booking", client_ip(request))
    retry = throttle_retry_after(db, [(booking_key, settings.booking_max_per_hour)], 60)
    if retry:
        audit_deny(db, request, "booking.ratelimit", outcome="deny", detail=booking_key)
        _too_many(retry)

    data, errors = _validate_booking(values)

    if errors:
        return render(
            request,
            "booking.html",
            status_code=400,
            page="booking",
            form=values,
            errors=errors,
            slots=BOOKING_SLOTS,
            max_guests=BOOKING_MAX_GUESTS,
            horizon=BOOKING_HORIZON_DAYS,
            today=date.today().isoformat(),
            last_day=(date.today() + timedelta(days=BOOKING_HORIZON_DAYS)).isoformat(),
        )

    # Сначала номер брони, потом шифрование: он же служит AAD, поэтому
    # шифротекст нельзя будет перенести в другую строку таблицы.
    # 64 бита энтропии вместо 24: даже распределённый перебор не должен быть
    # практичным. Длина ST- + 16 hex = 19, помещается в существующий String(20);
    # старые короткие ссылки продолжают работать без миграции.
    public_id = "ST-" + secrets.token_hex(8).upper()
    # Если гость зашёл в аккаунт, привязываем бронь к нему: только его сессия
    # (или администратор) увидит имя, телефон и комментарий на странице брони.
    viewer = getattr(request.state, "user", None)
    reservation = Reservation(
        public_id=public_id,
        user_id=viewer.id if viewer is not None else None,
        name=encrypt_pii(str(data["name"]), public_id),
        phone=encrypt_pii(str(data["phone"]), public_id),
        comment=encrypt_pii(str(data["comment"]), public_id),
        date=str(data["date"]),
        time=str(data["time"]),
        guests=int(data["guests"]),  # type: ignore[arg-type]
        status="new",
    )
    db.add(reservation)
    record_attempt(db, booking_key)
    audit(db, request, "reservation.create", target=reservation.public_id, detail=f"{data['date']} {data['time']}")
    return RedirectResponse(f"/booking/{reservation.public_id}", status_code=303)


@router.get("/booking/{public_id}")
def booking_done(public_id: str, request: Request, db: DbDep, _ctx: ContextDep):
    # Номер брони — не ключ доступа к персональным данным. Проверяем формат
    # сразу: старые короткие номера больше не открывают страницу вовсе.
    if not STRONG_BOOKING_ID.fullmatch(public_id):
        raise HTTPException(status_code=404)

    # Лимит на перебор остаётся: даже 64 бита энтропии не отменяют защиту от
    # наивного обхода номеров и тормоз на сканирование.
    view_key = attempt_key("bview", client_ip(request))
    retry = throttle_retry_after(db, [(view_key, settings.booking_view_max_per_10min)], 10)
    if retry:
        audit_deny(db, request, "reservation.view_ratelimit", outcome="deny", detail=view_key)
        _too_many(retry)

    record_attempt(db, view_key)
    # Коммитим сразу: ниже возможен 404, а get_db на исключении откатывает
    # сессию — счётчик перебора обнулялся бы на каждом промахе, то есть
    # лимит работал бы только для угаданных номеров.
    db.commit()

    reservation = db.scalar(select(Reservation).where(Reservation.public_id == public_id))
    if reservation is None:
        raise HTTPException(status_code=404)

    viewer = getattr(request.state, "user", None)
    owner = viewer is not None and reservation.user_id == viewer.id
    staff = (
        viewer is not None
        and viewer.role == ROLE_ADMIN
        and PERM_RESERVATIONS_VIEW in permissions_for(viewer)
    )
    return render(
        request,
        "booking_done.html",
        page="booking",
        reservation=reservation,
        can_view_details=owner or staff,
    )
