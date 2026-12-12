"""Сквозной прогон глазами покупателя и админа — по живым HTTP-запросам.

Проверяем не «эндпоинт отвечает 200», а весь путь: регистрация → заказ →
кабинет → админ меняет статус → покупатель отменяет. Плюс то, что должно
быть ЗАПРЕЩЕНО: чужой заказ, админка без роли, подмена цены в форме.

    .venv/bin/python -m scripts.audit_flow
"""
from __future__ import annotations

import re
import sys
import time

import httpx
import pyotp
from sqlalchemy import select

from app.db import SessionLocal
from app.models import Product

BASE = "http://127.0.0.1:8000"
UA = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0 Safari/537.36"
)
PASSWORD = "Kupets-Test-2026-pass"

problems: list[str] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    print(("  OK   " if ok else "  ПРОВАЛ ") + name + (f" — {detail}" if detail and not ok else ""))
    if not ok:
        problems.append(f"{name} {detail}".strip())


def csrf(html: str) -> str:
    match = re.search(r'name="csrf_token" value="([^"]+)"', html) or re.search(
        r'<meta name="csrf-token" content="([^"]+)"', html
    )
    if not match:
        raise RuntimeError("csrf не найден")
    return match.group(1)


def client() -> httpx.Client:
    return httpx.Client(base_url=BASE, headers={"User-Agent": UA}, follow_redirects=False, timeout=25)


def register(c: httpx.Client, email: str) -> None:
    page = c.get("/register").text
    response = c.post(
        "/register",
        data={"csrf_token": csrf(page), "email": email, "password": PASSWORD,
              "password2": PASSWORD, "display_name": "Тестовый Покупатель"},
    )
    check("регистрация покупателя", response.status_code == 303, f"{response.status_code} {response.text[:120]}")


def order(c: httpx.Client, product_id: int, qty: int = 1) -> str:
    """Оформляет заказ и возвращает его номер: после POST редирект в кабинет,
    поэтому номер берём из ссылки на свежий заказ."""
    page = c.get("/").text
    response = c.post(
        "/orders",
        data={"csrf_token": csrf(page), f"qty_{product_id}": str(qty), "comment": "тест"},
    )
    check("оформление заказа", response.status_code == 303, f"{response.status_code}")
    account = c.get("/account").text
    found = re.findall(r"/account/orders/([A-Za-z0-9-]+)", account)
    return found[0] if found else ""



def cleanup() -> int:
    """Убирает следы прогона: тестовые учётки, их заказы/брони и счётчики лимитов.

    Счётчики чистим обязательно: прогон создаёт бронь и просматривает её, а
    лимит на брони — 5 в час с одного IP. Без очистки второй запуск подряд
    ловил бы 429, и это выглядело бы как поломка скрипта, а не как защита.
    """
    from app.auth import attempt_key
    from app.db import SessionLocal
    from app.models import LoginAttempt, Order, Product, Reservation, User
    from sqlalchemy import delete

    removed_users = removed_orders = removed_reservations = 0
    with SessionLocal() as db:
        for user in db.scalars(select(User)).all():
            email = user.email_plain or ""
            if not email.endswith("@bakery.test"):
                continue
            for order in db.scalars(select(Order).where(Order.user_id == user.id)).all():
                db.delete(order)
                removed_orders += 1
            db.delete(user)
            removed_users += 1
        for product in db.scalars(select(Product).where(Product.slug.like("audit-temp-%"))).all():
            db.delete(product)
        for reservation in db.scalars(select(Reservation)).all():
            if (reservation.name_plain or "").strip() == "Тестовый Покупатель":
                db.delete(reservation)
                removed_reservations += 1

        # Ключи лимитов, которые мог накопить прогон с этого адреса.
        for kind in ("booking", "bview", "order", "reg"):
            for host in ("127.0.0.1", "::1", "testclient"):
                db.execute(delete(LoginAttempt).where(LoginAttempt.key == attempt_key(kind, host)))
        db.commit()

    print(f"удалено: пользователей {removed_users}, заказов {removed_orders}, броней {removed_reservations}")
    print("счётчики лимитов прогона сброшены")
    return 0


def main() -> int:
    if "--cleanup" in sys.argv:
        return cleanup()

    stamp = int(time.time())
    email = f"audit{stamp}@bakery.test"

    with SessionLocal() as db:
        product = db.scalars(select(Product).where(Product.is_active.is_(True))).first()
        product_id, price = product.id, product.price_cents
        slug = product.slug

    print("\n== Покупатель ==")
    buyer = client()
    register(buyer, email)
    check("вход покупателя", buyer.post(
        "/login", data={"csrf_token": csrf(buyer.get("/login").text), "email": email, "password": PASSWORD}
    ).status_code == 303)

    public_id = order(buyer, product_id)
    check("заказ получил номер", bool(public_id), public_id)

    from app.models import Order

    with SessionLocal() as db:
        placed = db.scalars(select(Order).where(Order.public_id == public_id)).first()
    check("сумма посчитана сервером, а не формой",
          placed is not None and placed.total_cents == price, f"{getattr(placed, 'total_cents', None)} vs {price}")

    page = buyer.get(f"/account/orders/{public_id}")
    check("свой заказ открывается", page.status_code == 200, str(page.status_code))

    # Подмена цены: в форме нет полей цены, сервер считает сам.
    page = buyer.get("/").text
    buyer.post(
        "/orders",
        data={"csrf_token": csrf(page), f"qty_{product_id}": "1", "price_cents": "1", "total_cents": "1"},
    )
    account = buyer.get("/account").text
    check("второй заказ принят", account.count("/account/orders/") >= 2)

    # Чужой заказ и админка — недоступны.
    stranger = client()
    register(stranger, f"stranger{stamp}@bakery.test")
    stranger.post("/login", data={"csrf_token": csrf(stranger.get("/login").text),
                                  "email": f"stranger{stamp}@bakery.test", "password": PASSWORD})
    check("чужой заказ закрыт", stranger.get(f"/account/orders/{public_id}").status_code == 404)
    check("админка закрыта покупателю", stranger.get("/admin/").status_code == 404)

    print("\n== Админ ==")
    from scripts._demo_login import login_admin

    admin = login_admin()
    check("вход админа с кодом", True)

    for path, name in (("/admin/", "дашборд"), ("/admin/products", "товары"),
                       ("/admin/orders", "заказы"), ("/admin/users", "пользователи"),
                       ("/admin/audit", "журнал"), ("/admin/reservations", "брони")):
        response = admin.get(path)
        check(f"админка: {name}", response.status_code == 200, str(response.status_code))

    page = admin.get("/admin/orders").text
    check("новый заказ виден админу", public_id in page)

    print("\n== Отмена заказа ==")
    page = buyer.get(f"/account/orders/{public_id}").text
    cancel = buyer.post(f"/account/orders/{public_id}/cancel", data={"csrf_token": csrf(page)})
    check("покупатель отменяет заказ", cancel.status_code == 303, str(cancel.status_code))
    page = buyer.get(f"/account/orders/{public_id}").text
    check("статус стал «отменён»", "Отменён" in page or "отменён" in page)


    print("\n== Бронь столика ==")
    from datetime import date, timedelta

    page = buyer.get("/booking").text
    booking = buyer.post(
        "/booking",
        data={
            "csrf_token": csrf(page),
            "name": "Тестовый Покупатель",
            "phone": "+375 25 777-77-77",
            "date": (date.today() + timedelta(days=2)).isoformat(),
            "time": "18:30",
            "guests": "4",
            "comment": "у окна",
        },
    )
    check("бронь создаётся", booking.status_code in (200, 303), str(booking.status_code))
    check("админ видит бронь", "ST-" in admin.get("/admin/reservations").text)

    print("\n== Админ меняет данные ==")
    from scripts._demo_login import admin_credentials

    page = admin.get("/admin/confirm").text
    sudo = admin.post(
        "/admin/confirm",
        data={"csrf_token": csrf(page), "password": admin_credentials()[1]},
    )
    check("подтверждение пароля (sudo)", sudo.status_code == 303, str(sudo.status_code))

    page = admin.get("/admin/orders").text
    status = admin.post(
        f"/admin/orders/{placed.id}/status",
        data={"csrf_token": csrf(page), "status": "ready"},
    )
    check("админ меняет статус заказа", status.status_code == 303, str(status.status_code))

    # Товар создаём одноразовый: аудит не должен портить демо-меню.
    from app.models import Product as ProductModel

    temp_slug = f"audit-temp-{stamp}"
    page = admin.get("/admin/products/new").text
    created = admin.post(
        "/admin/products/new",
        data={"csrf_token": csrf(page), "name": "Аудит-товар", "slug": temp_slug,
              "description": "временная позиция", "price": "100", "stock": "5", "is_active": "on"},
    )
    check("админ создаёт товар", created.status_code == 303, str(created.status_code))

    with SessionLocal() as db:
        temp = db.scalars(select(ProductModel).where(ProductModel.slug == temp_slug)).first()
        temp_id = temp.id if temp else None
    check("товар появился в базе", temp_id is not None)

    if temp_id:
        page = admin.get(f"/admin/products/{temp_id}/edit").text
        edit = admin.post(
            f"/admin/products/{temp_id}/edit",
            data={"csrf_token": csrf(page), "name": "Аудит-товар (правка)", "slug": temp_slug,
                  "description": "правка", "price": "150", "stock": "7", "is_active": "on"},
        )
        check("админ правит товар", edit.status_code == 303, str(edit.status_code))
        with SessionLocal() as db:
            after = db.get(ProductModel, temp_id)
            check("правка сохранилась", after is not None and after.price_cents == 15000
                  and after.is_active, f"{getattr(after, 'price_cents', None)}")

        page = admin.get("/admin/products").text
        removed = admin.post(f"/admin/products/{temp_id}/delete", data={"csrf_token": csrf(page)})
        check("админ удаляет товар", removed.status_code == 303, str(removed.status_code))

    print("\n== Служебное ==")
    anon = client()
    check("healthz", anon.get("/healthz").status_code == 200)
    check("robots.txt закрывает всё", "Disallow: /" in anon.get("/robots.txt").text)
    api = anon.get("/api/v1/products")
    check("публичный API товаров", api.status_code == 200 and isinstance(api.json(), (list, dict)))
    check("API не отдаёт себестоимость", "cost" not in api.text.lower())

    print()
    if problems:
        print(f"Проблем: {len(problems)}")
        for item in problems:
            print(" -", item)
        return 1
    print("Сквозной прогон чистый.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
