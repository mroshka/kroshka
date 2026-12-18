"""Атомарная одноразовость второго фактора.

Последовательные тесты в `test_2fa.py` доказывают запрет повторного входа, но
не гонку: два запроса, успевшие прочитать ещё не погашенный шаг/код, оба
повысили бы сессию. Здесь проверяется именно условное UPDATE: выигрывает ровно
одна транзакция.

Для настоящей проверки нужен Postgres — только он даёт блокировку строки и
перечитывание условия после COMMIT другой транзакции. Без `TEST_POSTGRES_URL`
тесты пропускаются: SQLite сериализует запись на уровне файла и не моделирует
этот случай.
"""
from __future__ import annotations

import os
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from app import crypto, twofa
from app.auth import claim_totp_step, consume_backup_code
from app.db import Base
from app.models import BackupCode, User, utcnow
from app.security import hash_password

pytestmark = pytest.mark.skipif(
    not os.getenv("TEST_POSTGRES_URL"),
    reason="нужен TEST_POSTGRES_URL с отдельной тестовой базой Postgres",
)


@pytest.fixture()
def pg():
    url = os.environ["TEST_POSTGRES_URL"]
    engine = create_engine(url, future=True)
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    factory = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)
    yield factory
    Base.metadata.drop_all(bind=engine)
    engine.dispose()


def _admin(factory) -> int:
    with factory() as db:
        user = User.build(
            email="atomic@bakery.test",
            password_hash=hash_password("Atomic-Str0ng-Passphrase-9"),
            display_name="Гонка",
            role="admin",
            is_active=True,
        )
        db.add(user)
        db.flush()
        secret = twofa.new_secret()
        user.totp_secret = crypto.encrypt_secret(secret, str(user.id))
        user.totp_enabled = True
        user.totp_confirmed_at = utcnow()
        db.commit()
        return int(user.id)


def test_concurrent_totp_step_claims_once(pg) -> None:
    user_id = _admin(pg)
    step = 12345678
    barrier = threading.Barrier(2)

    def attempt() -> bool:
        with pg() as db:
            target = db.get(User, user_id)
            barrier.wait(timeout=15)
            result = claim_totp_step(db, target, step)
            db.commit()
            return result

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: attempt(), range(2)))

    assert sorted(results) == [False, True]

    with pg() as db:
        assert db.get(User, user_id).totp_last_step == step


def test_concurrent_backup_code_consumed_once(pg) -> None:
    user_id = _admin(pg)
    raw = twofa.new_backup_codes()[0]
    with pg() as db:
        db.add(BackupCode(user_id=user_id, code_hash=twofa.backup_code_hash(raw)))
        db.commit()

    barrier = threading.Barrier(2)

    def attempt() -> bool:
        with pg() as db:
            target = db.get(User, user_id)
            barrier.wait(timeout=15)
            result = consume_backup_code(db, target, raw)
            db.commit()
            return result

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: attempt(), range(2)))

    assert sorted(results) == [False, True]

    with pg() as db:
        rows = db.scalars(select(BackupCode).where(BackupCode.user_id == user_id)).all()
        assert len(rows) == 1 and rows[0].used_at is not None
