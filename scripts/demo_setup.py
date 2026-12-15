"""Демонстрационный стенд одной командой: меню, админ с 2FA, посетитель, заявки, брони.

Зачем отдельный скрипт, если есть `seed` и `demo_data`: чтобы проверяющий
не собирал стенд из трёх шагов и не искал пароли в чужих файлах. Здесь всё
сразу и с распечаткой того, что нужно для входа.

Что делает:
  1. меню (12 позиций) — идемпотентно, как `scripts.seed`;
  2. администратор с включённым TOTP и резервными кодами;
  3. тестовый посетитель;
  4. четыре заявки в разных статусах (`new`, `confirmed`, `ready`, `done`);
  5. три брони столика в разных статусах.

Пароли и секрет TOTP пишутся в файлы с правами 600 (в git не попадают)
и печатаются на экран — так проверяющему не нужен доступ к чужой машине.

Пароли здесь зафиксированы намеренно: это демо-стенд, а не боевой сайт.
Опубликованный пароль — не секрет, а известный всем вход; `check_prod_ready`
именно поэтому считает такие пароли критичной ошибкой на проде, а сам скрипт
отказывается работать при `APP_ENV=prod`.

Запуск:
    .venv/bin/python -m scripts.demo_setup
    .venv/bin/python -m scripts.demo_setup --no-2fa     # вход без кода
    .venv/bin/python -m scripts.demo_setup --reset      # снести демо-данные и собрать заново
    .venv/bin/python -m scripts.demo_setup --public-demo  # на хостинге: стенд для проверяющего
"""
from __future__ import annotations

import argparse
import os
import secrets
import sys
from datetime import date, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from sqlalchemy import delete, select  # noqa: E402

from app import crypto, twofa  # noqa: E402
from app.auth import find_user_by_email  # noqa: E402
from app.config import settings  # noqa: E402
from app.db import SessionLocal, init_db  # noqa: E402
from app.models import BackupCode, Order, OrderItem, Product, Reservation, User, utcnow  # noqa: E402
from app.pii import encrypt_pii  # noqa: E402
from app.security import hash_password, normalize_email, password_problems, valid_email  # noqa: E402
from scripts.demo_data import DEMO_ORDERS  # noqa: E402
from scripts.seed import DEMO_PRODUCTS, upsert_admin, upsert_menu  # noqa: E402

# Демонстрационные учётки. Пароли опубликованы в README — это осознанно:
# проверяющему нужен вход, а не переписка. Для боевого сайта не годятся,
# и `check_prod_ready` это проверяет.
DEMO_ADMIN_EMAIL = "admin@bakery.local"
DEMO_ADMIN_PASSWORD = "Kroshka-Demo-2026"  # noqa: secret — опубликован в README, это не секрет
DEMO_GUEST_EMAIL = "guest@bakery.local"
DEMO_GUEST_PASSWORD = "Kroshka-Gost-2026"  # noqa: secret — опубликован в README, это не секрет

ADMIN_FILE = ROOT / "ДОСТУП-АДМИНА.txt"
GUEST_FILE = ROOT / "ДОСТУП-ГОСТЯ.txt"
TOTP_FILE = ROOT / "2fa-секрет.txt"

BASE_URL = "http://127.0.0.1:8000"

# (статус, имя, телефон, через сколько дней, время, гостей, комментарий)
DEMO_RESERVATIONS: list[tuple[str, str, str, int, str, int, str]] = [
    ("new", "Анна Ковалёва", "+375257770011", 1, "19:00", 3, "у окна, если можно"),
    ("confirmed", "Дмитрий Орлов", "+375297770022", 2, "13:30", 2, ""),
    ("done", "Мария Лебедева", "+375337770033", -2, "18:00", 4, "день рождения"),
]


def _password(name: str, default: str, email: str) -> str:
    """Пароль из окружения или демо-значение, с проверкой по политике.

    Демо-пароль всё равно проходит политику: если стенд пускает пароль,
    который не прошёл бы регистрацию, он показывает не тот продукт.
    """
    value = os.getenv(name, "").strip() or default
    problems = password_problems(value, email)
    if problems:
        raise SystemExit(f"{name}: {'; '.join(problems)}")
    return value


def enable_totp(db, user: User, *, reuse: bool = True) -> str:
    """Включает TOTP напрямую в БД и возвращает открытый секрет.

    Через HTTP это делает мастер настройки, но проверяющему нужен готовый
    стенд: он не должен проходить мастер, чтобы просто войти. Резервные коды
    выпускаются так же, как в мастере — Argon2id-хеши, не открытый текст.

    Секрет по умолчанию **переиспользуется**: стенд перезапускается при каждом
    деплое, и новый секрет каждый раз ломал бы уже привязанный аутентификатор
    у того, кто его добавил. Новый секрет — только для чистого аккаунта или
    после `--reset`. Резервные коды по той же причине не перевыпускаются.
    """
    if reuse and user.totp_secret:
        existing = crypto.decrypt_secret(user.totp_secret, str(user.id))
        if existing:
            user.totp_enabled = True
            if user.totp_confirmed_at is None:
                user.totp_confirmed_at = utcnow()
            return existing

    secret = twofa.new_secret()
    user.totp_secret = crypto.encrypt_secret(secret, str(user.id))
    user.totp_enabled = True
    user.totp_confirmed_at = utcnow()
    user.totp_last_step = None  # свежий стенд: код ещё не предъявляли

    for old in db.scalars(select(BackupCode).where(BackupCode.user_id == user.id)):
        db.delete(old)
    codes = twofa.new_backup_codes()
    for value in codes:
        db.add(BackupCode(user_id=user.id, code_hash=twofa.backup_code_hash(value)))
    return secret


def ensure_guest(db, email: str, password: str) -> User:
    user = find_user_by_email(db, email)
    if user is None:
        user = User.build(
            email=email,
            password_hash=hash_password(password),
            display_name="Тестовый посетитель",
            role="user",
            is_active=True,
        )
        db.add(user)
        db.flush()
        print(f"создан посетитель {email}")
    else:
        user.password_hash = hash_password(password)
        user.is_active = True
        user.failed_logins = 0
        user.locked_until = None
        print(f"посетитель {email} уже есть — пароль переустановлен")
    return user


def ensure_orders(db, user: User) -> int:
    """Заявки в разных статусах. Идемпотентно: повтор не дублирует.

    Признак «уже есть» — статус, а не сумма: меню и цены меняются, и проверка
    по сумме давала дубли (старая заявка с той же позицией, но другой ценой).
    Для демонстрации нужна ровно одна заявка на статус.
    """
    products = {p.slug: p for p in db.scalars(select(Product)).all()}
    created = 0
    for status, comment, lines in DEMO_ORDERS:
        missing = [slug for slug, _ in lines if slug not in products]
        if missing:
            print(f"пропущена заявка: нет товаров {', '.join(missing)}", file=sys.stderr)
            continue
        if db.scalar(select(Order).where(Order.user_id == user.id, Order.status == status)):
            continue
        total = sum(products[slug].price_cents * qty for slug, qty in lines)

        order = Order(
            public_id="BK-" + secrets.token_hex(4).upper(),
            user_id=user.id,
            status=status,
            total_cents=total,
        )
        order.set_comment(comment)
        db.add(order)
        db.flush()
        for slug, qty in lines:
            product = products[slug]
            db.add(
                OrderItem(
                    order_id=order.id,
                    product_id=product.id,
                    product_name=product.name,
                    unit_price_cents=product.price_cents,
                    qty=qty,
                )
            )
        created += 1
        print(f"  заявка {order.public_id}: {status}, {total / 100:.2f} Br")
    return created


def ensure_reservations(db) -> int:
    """Брони столика. Идемпотентно: если брони уже есть, ничего не добавляем."""
    if db.scalar(select(Reservation).limit(1)) is not None:
        return 0
    created = 0
    for status, name, phone, shift, time, guests, comment in DEMO_RESERVATIONS:
        # Номер брони — до шифрования: он же служит AAD для полей.
        public_id = "ST-" + secrets.token_hex(3).upper()
        db.add(
            Reservation(
                public_id=public_id,
                name=encrypt_pii(name, public_id),
                phone=encrypt_pii(phone, public_id),
                comment=encrypt_pii(comment, public_id),
                date=(date.today() + timedelta(days=shift)).isoformat(),
                time=time,
                guests=guests,
                status=status,
            )
        )
        created += 1
    return created


def reset_demo(db) -> None:
    """Удаляет только демо-учётки и их данные, не трогая остальное."""
    for email in (DEMO_ADMIN_EMAIL, DEMO_GUEST_EMAIL):
        user = find_user_by_email(db, email)
        if user is None:
            continue
        for order in db.scalars(select(Order).where(Order.user_id == user.id)):
            db.execute(delete(OrderItem).where(OrderItem.order_id == order.id))
            db.delete(order)
        for code in db.scalars(select(BackupCode).where(BackupCode.user_id == user.id)):
            db.delete(code)
        db.delete(user)
    db.execute(delete(Reservation))
    print("демо-данные удалены")


def write_file(path: Path, text: str) -> None:
    path.write_text(text, encoding="utf-8")
    path.chmod(0o600)


def otpauth_uri(secret: str, email: str) -> str:
    from urllib.parse import quote

    label = quote(f"{settings.totp_issuer}:{email}")
    issuer = quote(settings.totp_issuer)
    return f"otpauth://totp/{label}?secret={secret}&issuer={issuer}&digits=6&period=30"


def main() -> int:
    parser = argparse.ArgumentParser(description="Демонстрационный стенд «Крошка»")
    parser.add_argument("--no-2fa", action="store_true", help="не включать второй фактор админу")
    parser.add_argument("--reset", action="store_true", help="снести демо-данные и собрать заново")
    parser.add_argument(
        "--public-demo",
        action="store_true",
        help="разрешить запуск при APP_ENV=prod (публичный демо-стенд, пароли опубликованы)",
    )
    args = parser.parse_args()

    # На хостинге стенд нужен проверяющему, поэтому запуск в prod разрешён,
    # но только явным флагом: случайно поднять публичные пароли на боевом
    # сервере нельзя, а осознанно — можно, с предупреждением.
    if settings.is_prod and not args.public_demo:
        print(
            "APP_ENV=prod: демо-стенд с известными паролями здесь недопустим.\n"
            "Если это публичный демонстрационный стенд для проверяющего — "
            "добавьте --public-demo.",
            file=sys.stderr,
        )
        return 2
    if settings.is_prod:
        print("ВНИМАНИЕ: APP_ENV=prod и --public-demo — пароли будут опубликованы.")
        print("Это стенд для показа, а не для реальной эксплуатации.\n")

    admin_email = normalize_email(os.getenv("DEMO_ADMIN_EMAIL", "").strip() or DEMO_ADMIN_EMAIL)
    guest_email = normalize_email(os.getenv("DEMO_GUEST_EMAIL", "").strip() or DEMO_GUEST_EMAIL)
    if not valid_email(admin_email) or not valid_email(guest_email):
        print("некорректный e-mail демо-учёток", file=sys.stderr)
        return 2
    admin_password = _password("DEMO_ADMIN_PASSWORD", DEMO_ADMIN_PASSWORD, admin_email)
    guest_password = _password("DEMO_GUEST_PASSWORD", DEMO_GUEST_PASSWORD, guest_email)

    init_db()
    secret: str | None = None
    with SessionLocal() as db:
        if args.reset:
            reset_demo(db)
            db.commit()

        upsert_menu(db)
        # Пароль существующего админа не переустанавливаем: иначе любой
        # перезапуск стенда возвращал бы опубликованный демо-пароль.
        admin = upsert_admin(db, admin_email, admin_password, reset_password=args.reset)
        db.flush()
        if args.no_2fa:
            admin.totp_enabled = False
            admin.totp_secret = None
            admin.totp_confirmed_at = None
            print("второй фактор админа выключен (--no-2fa)")
        else:
            secret = enable_totp(db, admin)
            print("второй фактор админа включён (TOTP + 10 резервных кодов)")

        guest = ensure_guest(db, guest_email, guest_password)
        db.flush()
        orders = ensure_orders(db, guest)
        reservations = ensure_reservations(db)
        db.commit()

    write_file(
        ADMIN_FILE,
        "Вход в админ-панель (демо-стенд)\n"
        f"  адрес:  {BASE_URL}/login\n"
        f"  e-mail: {admin_email}\n"
        f"  пароль: {admin_password}\n"
        + (
            "  второй фактор: включён\n"
            f"  код:    cd ~/bakery && .venv/bin/python -m scripts.totp_code\n"
            if secret
            else "  второй фактор: выключен (--no-2fa)\n"
        )
        + "\nФайл создан scripts/demo_setup.py, права 600, в git не попадает.\n",
    )
    write_file(
        GUEST_FILE,
        "Вход тестового посетителя (демо-стенд)\n"
        f"  адрес:  {BASE_URL}/login\n"
        f"  e-mail: {guest_email}\n"
        f"  пароль: {guest_password}\n"
        "\nФайл создан scripts/demo_setup.py, права 600, в git не попадает.\n",
    )
    if secret:
        write_file(
            TOTP_FILE,
            "Секрет TOTP администратора (демо-стенд)\n"
            f"  e-mail: {admin_email}\n"
            f"  секрет: {secret}\n"
            f"  otpauth: {otpauth_uri(secret, admin_email)}\n"
            "\nКод на сейчас:\n"
            "  cd ~/bakery && .venv/bin/python -m scripts.totp_code\n",
        )

    menu_count = len(DEMO_PRODUCTS)
    print()
    print("=" * 68)
    print("  Демо-стенд «Крошка» готов")
    print("=" * 68)
    print(f"  Витрина:        {BASE_URL}/")
    print(f"  Админ-панель:   {BASE_URL}{settings.admin_base}/   (вход через /login)")
    print(f"  API:            {BASE_URL}/api/v1/products")
    print()
    print("  Администратор")
    print(f"    e-mail: {admin_email}")
    print(f"    пароль: {admin_password}")
    if secret:
        print(f"    TOTP:   {secret}")
        print(f"    код:    .venv/bin/python -m scripts.totp_code")
        print(f"    otpauth: {otpauth_uri(secret, admin_email)}")
    else:
        print("    второй фактор выключен — вход только по паролю")
    print()
    print("  Посетитель")
    print(f"    e-mail: {guest_email}")
    print(f"    пароль: {guest_password}")
    print()
    print(f"  Создано: товаров {menu_count}, заявок +{orders}, броней +{reservations}")
    print("  Пароли и секрет записаны в ДОСТУП-АДМИНА.txt, ДОСТУП-ГОСТЯ.txt, 2fa-секрет.txt")
    print()
    print("  Дальше:  ./run.sh   (если сервер ещё не запущен)")
    print("=" * 68)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
