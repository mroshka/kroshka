"""Подключение к БД. Только ORM/параметризованные запросы — конкатенации строк нет нигде."""
from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from sqlalchemy import create_engine, event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from .config import settings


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
    },
    "sessions": {
        "verified": "BOOLEAN DEFAULT 1 NOT NULL",
    },
}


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
                    conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {name} {ddl}"))

        # twofa_method больше не используется: резервные коды перестали быть
        # самостоятельным способом входа. Колонку убираем, если СУБД позволяет.
        if "users" in existing_tables:
            present = {c["name"] for c in inspector.get_columns("users")}
            if "twofa_method" in present:
                try:
                    conn.execute(text("ALTER TABLE users DROP COLUMN twofa_method"))
                except Exception:  # pragma: no cover - SQLite < 3.35 или ограничение СУБД
                    pass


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


def init_db() -> None:
    from . import models  # noqa: F401  (регистрация метаданных)

    Base.metadata.create_all(bind=engine)
    _apply_light_migrations()
    _migrate_totp_secrets()
