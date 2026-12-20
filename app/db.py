"""Подключение к БД. Только ORM/параметризованные запросы — конкатенации строк нет нигде."""
from __future__ import annotations

import logging
import re
import secrets
import time
from collections.abc import Iterator
from typing import Any

from sqlalchemy import create_engine, event
from sqlalchemy.engine import Engine
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from .config import settings

log = logging.getLogger("bakery.db")


class Base(DeclarativeBase):
    pass


connect_args: dict[str, Any] = {}
if settings.is_sqlite:
    # check_same_thread=False нужен для пула потоков uvicorn; безопасность это не снижает,
    # т.к. каждый запрос получает свою сессию SQLAlchemy.
    connect_args = {"check_same_thread": False, "timeout": 15}

engine: Engine = create_engine(
    settings.database_url,
    echo=False,
    future=True,
    pool_pre_ping=True,
    connect_args=connect_args,
)

if settings.is_sqlite:

    @event.listens_for(engine, "connect")
    def _sqlite_pragmas(dbapi_conn, _record):  # pragma: no cover - инфраструктурный код
        cur = dbapi_conn.cursor()
        # Внешние ключи в SQLite выключены по умолчанию — без этого каскады/связи не работают.
        cur.execute("PRAGMA foreign_keys=ON")
        cur.execute("PRAGMA journal_mode=WAL")
        cur.execute("PRAGMA synchronous=NORMAL")
        cur.execute("PRAGMA busy_timeout=15000")
        cur.close()


SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False, class_=Session)


def get_db() -> Iterator[Session]:
    """FastAPI-зависимость: одна сессия на запрос, гарантированный rollback при ошибке."""
    db = SessionLocal()
    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


# Колонки, добавленные после первого релиза. create_all не меняет существующие
# таблицы, поэтому доводим схему вручную. Для боевого проекта — Alembic.
#
# Замечание про totp_secret: модель объявляет VARCHAR(255) (там лежит base64
# шифротекста). SQLite длину не проверяет, поэтому старые базы работают как есть.
# На PostgreSQL понадобится ALTER TABLE users ALTER COLUMN totp_secret TYPE VARCHAR(255).
_LIGHT_MIGRATIONS: dict[str, dict[str, str]] = {
    "users": {
        "totp_secret": "VARCHAR(255)",
        "totp_enabled": "BOOLEAN DEFAULT 0 NOT NULL",
        "totp_confirmed_at": "DATETIME",
        "totp_last_step": "INTEGER",
        # Слепой индекс e-mail (HMAC). Добавляется nullable: у старых строк его
        # нет, а NOT NULL в ALTER TABLE без DEFAULT SQLite не примет.
        # Заполняется миграцией _migrate_pii() при старте.
        "email_hash": "VARCHAR(64)",
        # Должность сотрудника. Старые администраторы получают superadmin
        # миграцией ниже; обычные пользователи остаются с NULL.
        "staff_role": "VARCHAR(32)",
    },
    "sessions": {
        "verified": "BOOLEAN DEFAULT 1 NOT NULL",
        # Админская сессия: короткий TTL и привязка к браузеру.
        "is_admin": "BOOLEAN DEFAULT 0 NOT NULL",
        "ua_hash": "VARCHAR(64) DEFAULT '' NOT NULL",
    },
    "audit_log": {
        "prev_hash": "VARCHAR(64)",
        "entry_hash": "VARCHAR(64)",
    },
    "reservations": {
        # Кто создал бронь. Старые записи остаются без владельца: их детали
        # видит только администратор, а не любой, у кого есть ссылка.
        "user_id": "INTEGER",
    },
    # Оптимистичная блокировка: версия строки для форм редактирования.
    "products": {"version": "INTEGER DEFAULT 0 NOT NULL"},
    "app_settings": {"version": "INTEGER DEFAULT 0 NOT NULL"},
}

# Тот же DDL, но в терминах PostgreSQL: `DEFAULT 0` для BOOLEAN и тип DATETIME
# там не существуют. На чистой базе эти ALTER не выполняются вообще (create_all
# создаёт всё правильно), но «работает, пока не понадобится» — это не работает.
_PG_DDL = {
    "BOOLEAN DEFAULT 0 NOT NULL": "BOOLEAN DEFAULT FALSE NOT NULL",
    "BOOLEAN DEFAULT 1 NOT NULL": "BOOLEAN DEFAULT TRUE NOT NULL",
    "DATETIME": "TIMESTAMP",
}


def _ddl(ddl: str, *, sqlite: bool | None = None) -> str:
    """DDL под текущую СУБД. SQLite — как есть, Postgres — переведённый.

    Параметр `sqlite` нужен тестам: иначе пришлось бы подменять настройки
    приложения целиком ради проверки одной строки.
    """
    is_sqlite = settings.is_sqlite if sqlite is None else sqlite
    return ddl if is_sqlite else _PG_DDL.get(ddl, ddl)


def _apply_light_migrations() -> None:
    from sqlalchemy import inspect, text

    inspector = inspect(engine)
    existing_tables = set(inspector.get_table_names())
    with engine.begin() as conn:
        for table, columns in _LIGHT_MIGRATIONS.items():
            if table not in existing_tables:
                continue
            present = {c["name"] for c in inspector.get_columns(table)}
            for name, ddl in columns.items():
                if name not in present:
                    # Имена таблиц, колонок и DDL берутся только из константы
                    # _LIGHT_MIGRATIONS выше, пользовательского ввода здесь нет.
                    # nosemgrep: kroshka-sql-string-interpolation
                    conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {name} {_ddl(ddl)}"))

        # twofa_method больше не используется: резервные коды перестали быть
        # самостоятельным способом входа. Колонку убираем, если СУБД позволяет.
        if "users" in existing_tables:
            present = {c["name"] for c in inspector.get_columns("users")}
            if "twofa_method" in present:
                try:
                    conn.execute(text("ALTER TABLE users DROP COLUMN twofa_method"))
                except Exception:  # pragma: no cover - SQLite < 3.35 или ограничение СУБД
                    pass

            # Уникальность e-mail теперь держится на слепом индексе: у шифротекста
            # уникальности нет (один и тот же адрес шифруется по-разному).
            # NULL-значения индекс пропускает — старые строки не мешают.
            conn.execute(
                text("CREATE UNIQUE INDEX IF NOT EXISTS ix_users_email_hash ON users(email_hash)")
            )
            # До появления должностей у всех администраторов был один уровень.
            # Сохраняем его как superadmin, а не оставляем NULL (fail-open был бы
            # недопустим для неизвестной должности).
            conn.execute(
                text(
                    "UPDATE users SET staff_role = 'superadmin' "
                    "WHERE role = 'admin' AND staff_role IS NULL"
                )
            )
            # Владелец ровно один: частичный уникальный индекс не даёт создать
            # второго администратора даже в обход приложения. На чистой базе
            # индекс уже создан из модели, здесь — доводим существующие.
            conn.execute(
                text(
                    "CREATE UNIQUE INDEX IF NOT EXISTS ux_users_single_admin "
                    "ON users(role) WHERE role = 'admin'"
                )
            )
        if "audit_log" in existing_tables:
            conn.execute(
                text(
                    "CREATE INDEX IF NOT EXISTS ix_audit_log_entry_hash "
                    "ON audit_log(entry_hash)"
                )
            )


def _migrate_totp_secrets() -> None:
    """Доводит секреты, сохранённые до включения шифрования, до формата `v1.`.

    Признак старого формата — отсутствие префикса: значение лежит открытым
    base32. Миграция идемпотентна и дешёвая; без неё у таких пользователей
    второй фактор молча перестал бы работать.
    """
    from sqlalchemy import select

    from .crypto import encrypt_secret, is_encrypted
    from .models import User

    with SessionLocal() as db:
        rows = db.scalars(select(User).where(User.totp_secret.is_not(None))).all()
        changed = 0
        for user in rows:
            if user.totp_secret and not is_encrypted(user.totp_secret):
                user.totp_secret = encrypt_secret(user.totp_secret, str(user.id))
                changed += 1
        if changed:
            db.commit()


def _migrate_pii() -> None:
    """Доводит персональные данные до шифрованного вида. Идемпотентно.

    Зачем на старте, а не «когда-нибудь скриптом»: незашифрованная строка —
    это дыра, которая тихо живёт в базе и попадает в бэкапы. Поэтому любой
    старт приложения сначала лечит данные, и только потом начинает обслуживать
    запросы.

    Что делает:
      * users  — считает `email_hash` и шифрует `email` + `display_name`;
      * orders — шифрует `comment`;
      * audit_log — шифрует `actor_email` и `ip`;
      * sessions, security_logs — шифруют `ip`;
      * login_attempts — чистит: там лежали ключи вида `acct:<e-mail>`
        открытым текстом. Данные живут 15 минут и нужны только для счётчика,
        так что удалить их безопаснее, чем переносить.
    """
    from sqlalchemy import delete, select

    from .crypto import PII_PREFIX
    from .models import AuditLog, LoginAttempt, Order, SecurityLog, User, UserSession
    from .pii import email_index, encrypt_field, ip_index, normalize_email

    def plain(column):
        """«Колонка ещё не шифрована» — фильтр на стороне БД, а не в Python."""
        return column.is_not(None) & ~column.like(PII_PREFIX + "%")

    changed = 0
    with SessionLocal() as db:
        # --- users -------------------------------------------------------
        for user in db.scalars(select(User).where(plain(User.email))).all():
            normalized = normalize_email(user.email)
            user.email_hash = email_index(normalized)
            user.email = encrypt_field(normalized, user.email_hash, field="email")
            changed += 1

        for user in db.scalars(select(User).where(plain(User.display_name))).all():
            if not user.email_hash:  # без индекса AAD не собрать — такую строку пропускаем
                continue
            user.display_name = encrypt_field(user.display_name, user.email_hash, field="display_name")
            changed += 1

        # --- orders ------------------------------------------------------
        for order in db.scalars(select(Order).where(plain(Order.comment))).all():
            if order.comment:
                order.set_comment(order.comment)
                changed += 1

        # --- audit_log ---------------------------------------------------
        for row in db.scalars(select(AuditLog).where(plain(AuditLog.actor_email))).all():
            row.actor_email = encrypt_field(row.actor_email, row._owner, field="actor_email")
            changed += 1
        for row in db.scalars(select(AuditLog).where(plain(AuditLog.ip))).all():
            if row.ip:
                row.ip = encrypt_field(row.ip, row._owner, field="ip")
                changed += 1

        # Старые строки писали IP ещё и в текст: `detail='ip=1.2.3.4'`,
        # `target='reg:1.2.3.4'`. Колонка теперь шифруется, а текст остался бы
        # открытым — заменяем адрес на его слепой отпечаток.
        for row in db.scalars(
            select(AuditLog).where(AuditLog.detail.like("ip=%") | AuditLog.target.like("reg:%"))
        ).all():
            if row.detail.startswith("ip="):
                row.detail = f"ip#{ip_index(row.detail[3:])[:8]}"
                changed += 1
            if row.target.startswith("reg:"):
                row.target = f"reg:{ip_index(row.target[4:])[:16]}"
                changed += 1

        # --- sessions ----------------------------------------------------
        for sess in db.scalars(select(UserSession).where(plain(UserSession.ip))).all():
            if sess.ip:
                sess.set_ip(sess.ip)
                changed += 1

        for sess in db.scalars(select(UserSession).where(plain(UserSession.user_agent))).all():
            if sess.user_agent:
                sess.set_user_agent(sess.user_agent)
                changed += 1

        for row in db.scalars(select(AuditLog).where(plain(AuditLog.user_agent))).all():
            if row.user_agent:
                row.user_agent = encrypt_field(row.user_agent, row._owner, field="user_agent")
                changed += 1

        # --- security_logs ----------------------------------------------
        for log in db.scalars(select(SecurityLog).where(plain(SecurityLog.ip_address))).all():
            if log.ip_address:
                log.set_ip(log.ip_address)
                changed += 1

        for log in db.scalars(select(SecurityLog).where(plain(SecurityLog.user_agent))).all():
            if log.user_agent:
                log.set_user_agent(log.user_agent)
                changed += 1

        if changed:
            db.commit()

        # --- login_attempts ---------------------------------------------
        # Ключи вида `acct:<e-mail>` — открытый текст. Живут 15 минут и нужны
        # только счётчику, поэтому чистим, а не переносим.
        db.execute(delete(LoginAttempt))
        db.commit()


def _migrate_legacy_reservation_ids() -> None:
    """Перевыпускает старые короткие номера броней с перешифрованием PII.

    Раньше номер был 24-битным и служил единственным «ключом» к странице с
    именем и телефоном. Длина здесь — часть защиты, поэтому старые ссылки
    перестают работать. AAD шифрования привязан к номеру, поэтому поля
    необходимо расшифровать старым номером и заново зашифровать новым;
    простое UPDATE public_id испортило бы данные.
    """
    from sqlalchemy import select

    from .crypto import decrypt_pii, encrypt_pii, is_pii_encrypted
    from .models import Reservation

    strong = re.compile(r"^ST-[0-9A-F]{16}$")
    with SessionLocal() as db:
        changed = 0
        skipped = 0
        for row in db.scalars(select(Reservation)).all():
            if strong.fullmatch(row.public_id or ""):
                continue
            old = row.public_id
            name = decrypt_pii(row.name, old)
            phone = decrypt_pii(row.phone, old)
            comment = decrypt_pii(row.comment, old)
            # Если ключ шифрования не тот, расшифровка молча вернёт пустоту.
            # Переписывать такие строки было бы разрушительно — оставляем их
            # администратору и сообщаем в лог.
            if (is_pii_encrypted(row.name) and not name) or (
                is_pii_encrypted(row.phone) and not phone
            ):
                skipped += 1
                continue
            new = "ST-" + secrets.token_hex(8).upper()
            row.name = encrypt_pii(name, new)
            row.phone = encrypt_pii(phone, new)
            row.comment = encrypt_pii(comment, new)
            row.public_id = new
            changed += 1
        if changed or skipped:
            db.commit()
            log.warning(
                "booking ids: reissued %s legacy ids, skipped %s unreadable rows",
                changed,
                skipped,
            )


def init_db() -> None:
    """Готовит схему к работе. Повторяет попытку, если база временно занята.

    На хостинге новый процесс может стартовать раньше, чем умрёт старый,
    и поймать `database is locked` на ALTER TABLE. Ждать 15 секунд внутри
    SQLite недостаточно: лок держит не транзакция, а второй процесс.
    Три попытки с паузой снимают эту гонку и не превращают рестарт в падение.
    """
    from . import models  # noqa: F401  (регистрация метаданных)

    for attempt in range(1, 4):
        try:
            Base.metadata.create_all(bind=engine)
            _apply_light_migrations()
            _migrate_totp_secrets()
            _migrate_pii()
            _migrate_legacy_reservation_ids()
            return
        except OperationalError:
            if attempt == 3:
                raise
            log.warning("db busy on startup (attempt %s/3), retrying", attempt)
            time.sleep(1.5 * attempt)
