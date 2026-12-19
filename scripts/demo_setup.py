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

Учётки и секрет TOTP пишутся ТОЛЬко в файлы с правами 600 (в git не попадают).
Никогда не печатаем их в stdout: логи старта читаются через панель хостинга,
и пара «пароль + TOTP-секрет» в логе означает полный доступ к админке.

Скрипт принципиально не работает при `APP_ENV=prod`: демо-пароли опубликованы
в README, и на публичном сервере это был бы готовый вход. Для учебного стенда
есть `scripts/training_setup.py` — он использует отдельную базу и разовую
учётку со случайными данными, которую передают преподавателю отдельно.

Запуск:
    .venv/bin/python -m scripts.demo_setup                 # локальная SQLite-база
    .venv/bin/python -m scripts.demo_setup --no-2fa        # вход без кода
    .venv/bin/python -m scripts.demo_setup --reset         # снести демо-данные и собрать заново
    .venv/bin/python -m scripts.training_setup             # учебный стенд, отдельная БД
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
from app.models import (  # noqa: E402
    BackupCode,
    Order,
    OrderItem,
    Product,
    Reservation,
    TrustedDevice,
    User,
    UserSession,
    utcnow,
)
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


def enable_totp(db, user: User, *, reuse: bool = True) -> tuple[str, list[str]]:
    """Включает TOTP в БД и возвращает (секрет, резервные коды).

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
            # Коды уже выданы ранее и в базе лежат только хеши — показать
            # открытые значения повторно невозможно, поэтому пустой список.
            return existing, []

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
    return secret, codes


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
        # 64 бита энтропии — как у броней, созданных через публичную форму.
        # Короткие 24-битные номера больше не создаём ни на одном стенде.
        public_id = "ST-" + secrets.token_hex(8).upper()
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
        # Удаление учётки не должно оставлять живые сессии и доверенные
        # устройства: они продолжали бы пускать в панель после --reset.
        db.execute(delete(UserSession).where(UserSession.user_id == user.id))
        db.execute(delete(TrustedDevice).where(TrustedDevice.user_id == user.id))
        db.delete(user)
    db.execute(delete(Reservation))
    print("демо-данные удалены")


def write_file(path: Path, text: str) -> None:
    path.write_text(text, encoding="utf-8")
    path.chmod(0o600)


TRAINING_FILE = ROOT / "ДОСТУП-УЧЕБНЫЙ.txt"


def revoke_admin_access(db, user: User) -> None:
    """Отзываем всё, что могло бы пустить в панель после смены учётки."""
    db.execute(delete(UserSession).where(UserSession.user_id == user.id))
    db.execute(delete(TrustedDevice).where(TrustedDevice.user_id == user.id))
    user.failed_logins = 0
    user.locked_until = None
    db.flush()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Демонстрационный стенд «Крошка»")
    parser.add_argument("--no-2fa", action="store_true", help="не включать второй фактор админу")
    parser.add_argument("--reset", action="store_true", help="снести демо-данные и собрать заново")
    parser.add_argument(
        "--training",
        action="store_true",
        help="учебный стенд: случайная разовая учётка на отдельной базе",
    )
    # Устаревший флаг из старого startCommand на Render. Принимаем его, чтобы
    # `demo_setup --public-demo && uvicorn ...` не падал с ошибкой argparse,
    # пока Blueprint на хостинге не синхронизирован с новым render.yaml.
    parser.add_argument("--public-demo", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)

    if args.public_demo:
        print(
            "Флаг --public-demo устарел: демо-данные на публичном сервере не создаются. "
            "Синхронизируйте Blueprint в Render — в render.yaml уже просто uvicorn.",
            file=sys.stderr,
        )
        if settings.is_prod:
            # Ничего не сеем, но и не мешаем следующей команде `&& uvicorn` стартовать.
            return 0

    # Никаких демо-учёток на публичном сервере. Флага-исключения больше нет:
    # --public-demo давал оба фактора в логе старта.
    if settings.is_prod:
        print(
            "APP_ENV=prod: демо-стенд здесь недопустим. "
            "Для учебного сценария используйте scripts/training_setup.py "
            "с отдельной базой.",
            file=sys.stderr,
        )
        return 2
    if args.training and args.no_2fa:
        print("--training всегда требует второй фактор", file=sys.stderr)
        return 2
    # Прямой вызов --training без отдельного файла БД слишком легко направить
    # на рабочую базу: пускаем только через обёртку, которая её подменила.
    if args.training and not os.getenv("TRAINING_DB_PATH"):
        print("Запустите учебный стенд: .venv/bin/python -m scripts.training_setup", file=sys.stderr)
        return 2

    if args.training:
        # Вымышленные адреса и случайные пароли: эту учётку нельзя угадать
        # по README, она выдаётся один раз и только преподавателю.
        admin_email = normalize_email(f"teacher-{secrets.token_hex(4)}@training.local")
        guest_email = normalize_email(f"guest-{secrets.token_hex(4)}@training.local")
        admin_password = "Tr-" + secrets.token_urlsafe(24)
        guest_password = "Gst-" + secrets.token_urlsafe(24)
    else:
        admin_email = normalize_email(os.getenv("DEMO_ADMIN_EMAIL", "").strip() or DEMO_ADMIN_EMAIL)
        guest_email = normalize_email(os.getenv("DEMO_GUEST_EMAIL", "").strip() or DEMO_GUEST_EMAIL)
        admin_password = _password("DEMO_ADMIN_PASSWORD", DEMO_ADMIN_PASSWORD, admin_email)
        guest_password = _password("DEMO_GUEST_PASSWORD", DEMO_GUEST_PASSWORD, guest_email)
    if not valid_email(admin_email) or not valid_email(guest_email):
        print("некорректный e-mail демо-учёток", file=sys.stderr)
        return 2

    init_db()
    secret: str | None = None
    codes: list[str] = []
    with SessionLocal() as db:
        if args.reset:
            reset_demo(db)
            db.commit()

        upsert_menu(db)
        # Обычный перезапуск не переустанавливает пароль. Для учебного стенда
        # учётка разовая, поэтому пароль и факторы задаём заново.
        admin = upsert_admin(
            db, admin_email, admin_password, reset_password=args.reset or args.training
        )
        db.flush()
        revoke_admin_access(db, admin)
        if args.no_2fa:
            admin.totp_enabled = False
            admin.totp_secret = None
            admin.totp_confirmed_at = None
        else:
            secret, codes = enable_totp(db, admin, reuse=not args.training)

        guest = ensure_guest(db, guest_email, guest_password)
        db.flush()
        orders = ensure_orders(db, guest)
        reservations = ensure_reservations(db)
        db.commit()

    totp_block = (
        "  второй фактор: TOTP\n"
        f"  секрет TOTP: {secret}\n"
        f"  резервные коды: {', '.join(codes) if codes else 'уже выпущены ранее'}\n"
        "  код на сейчас: .venv/bin/python -m scripts.totp_code\n"
        if secret
        else "  второй фактор: выключен\n"
    )
    if args.training:
        write_file(
            TRAINING_FILE,
            "УЧЕБНЫЙ СТЕНД «Крошка» — передать преподавателю лично\n"
            f"  база:   {os.getenv('TRAINING_DB_PATH')}\n"
            f"  вход:   {BASE_URL}/login\n"
            f"  админ:  {admin_email} / {admin_password}\n"
            f"  гость:  {guest_email} / {guest_password}\n"
            + totp_block
            + "\nУчётка разовая. Не копируйте этот файл в репозиторий и логи.\n",
        )
        credentials = TRAINING_FILE
    else:
        write_file(
            ADMIN_FILE,
            "Вход в админ-панель (демо-стенд)\n"
            f"  адрес:  {BASE_URL}/login\n"
            f"  e-mail: {admin_email}\n"
            f"  пароль: {admin_password}\n" + totp_block,
        )
        write_file(
            GUEST_FILE,
            "Вход тестового посетителя (демо-стенд)\n"
            f"  адрес:  {BASE_URL}/login\n"
            f"  e-mail: {guest_email}\n"
            f"  пароль: {guest_password}\n",
        )
        if secret:
            write_file(
                TOTP_FILE,
                "Секрет TOTP администратора (демо-стенд)\n"
                f"  e-mail: {admin_email}\n"
                f"  секрет: {secret}\n"
                f"  код:    .venv/bin/python -m scripts.totp_code\n",
            )
        credentials = ADMIN_FILE

    # В stdout — только путь к файлу. Ни паролей, ни секретов, ни otpauth-URI.
    print(f"Стенд готов: товаров {len(DEMO_PRODUCTS)}, заявок +{orders}, броней +{reservations}.")
    print(f"Учётки записаны в {credentials.name} (права 600); в лог ничего не выведено.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
