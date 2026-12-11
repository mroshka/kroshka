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
_LIGHT_MIGRATIONS: dict[str, dict[str, str]] = {
    "users": {
        "totp_secret": "VARCHAR(64)",
        "totp_enabled": "BOOLEAN DEFAULT 0 NOT NULL",
        "totp_confirmed_at": "DATETIME",
        "totp_last_step": "INTEGER",
        "twofa_method": "VARCHAR(16)",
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

        # Дозаполнение данных. У тех, кто включил 2FA до появления выбора способа,
        # способ был единственным — TOTP.
        if "users" in existing_tables:
            conn.execute(
                text(
                    "UPDATE users SET twofa_method = 'totp' "
                    "WHERE totp_enabled = 1 AND twofa_method IS NULL"
                )
            )


def init_db() -> None:
    from . import models  # noqa: F401  (регистрация метаданных)

    Base.metadata.create_all(bind=engine)
    _apply_light_migrations()
