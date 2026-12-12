"""Отзыв сессий и доверенных устройств — «выкинуть всех» одной командой.

Зачем: при подозрении на угон cookie самое быстрое действие — погасить все
живые сессии. Ждать, пока истечёт TTL, нельзя: админская живёт 60 минут,
обычная — 12 часов.

Запуск:
    .venv/bin/python -m scripts.revoke_sessions --all
    .venv/bin/python -m scripts.revoke_sessions --admins
    .venv/bin/python -m scripts.revoke_sessions --user admin@bakery.local
    .venv/bin/python -m scripts.revoke_sessions --all --devices

`--devices` заодно снимает доверие со всех устройств (Steam-Guard cookie):
после этого каждый вход снова спрашивает второй фактор.

Сессии не удаляются, а помечаются `revoked_at`: журнал должен пережить
инцидент, иначе разбор «кто когда входил» станет невозможен.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sqlalchemy import select, update  # noqa: E402

from app.auth import find_user_by_email  # noqa: E402
from app.db import SessionLocal, init_db  # noqa: E402
from app.models import ROLE_ADMIN, TrustedDevice, User, UserSession, utcnow  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="Отозвать сессии и доверенные устройства")
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--all", action="store_true", help="все активные сессии")
    target.add_argument("--admins", action="store_true", help="только сессии администраторов")
    target.add_argument("--user", metavar="EMAIL", help="сессии одного аккаунта")
    parser.add_argument("--devices", action="store_true", help="снять доверие со всех устройств")
    parser.add_argument("--dry-run", action="store_true", help="только показать, что будет отозвано")
    args = parser.parse_args()

    init_db()
    now = utcnow()

    with SessionLocal() as db:
        query = select(UserSession).where(UserSession.revoked_at.is_(None), UserSession.expires_at > now)
        label = "все активные"

        if args.admins:
            admin_ids = [row.id for row in db.scalars(select(User).where(User.role == ROLE_ADMIN)).all()]
            if not admin_ids:
                print("Администраторов нет — отзывать нечего.")
                return 0
            query = query.where(UserSession.user_id.in_(admin_ids))
            label = "админские"

        if args.user:
            user = find_user_by_email(db, args.user)
            if user is None:
                print(f"Пользователь {args.user} не найден.")
                return 1
            query = query.where(UserSession.user_id == user.id)
            label = f"сессии {args.user}"

        sessions = list(db.scalars(query).all())
        if args.dry_run:
            print(f"Будет отозвано: {len(sessions)} ({label}).")
            for sess in sessions:
                print(f"  {sess.id[:8]}… user_id={sess.user_id} admin={sess.is_admin}")
            return 0

        for sess in sessions:
            sess.revoked_at = now
        revoked = len(sessions)
        db.flush()

        devices = 0
        if args.devices:
            result = db.execute(
                update(TrustedDevice)
                .where(TrustedDevice.revoked_at.is_(None))
                .values(revoked_at=now)
            )
            devices = int(result.rowcount or 0)

        db.commit()

    print(f"Отозвано сессий: {revoked} ({label}).")
    if args.devices:
        print(f"Снято доверие с устройств: {devices}.")
    print("Все живые cookie теперь недействительны — потребуется повторный вход.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
