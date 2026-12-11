"""Сброс второго фактора для пользователя, потерявшего доступ.

Зачем нужен: если человек выбрал вход по списку кодов и потерял список
(или истратил все коды), войти он уже не сможет — второй фактор сработает
против него самого. Этот скрипт отключает 2FA, требует доступа к серверу и БД,
то есть работает как «звонок администратору».

Запуск:
    .venv/bin/python -m scripts.reset_2fa --email guest@bakery.local
    .venv/bin/python -m scripts.reset_2fa --email guest@bakery.local --yes
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sqlalchemy import select  # noqa: E402

from app.db import SessionLocal, init_db  # noqa: E402
from app.models import AuditLog, BackupCode, User, UserSession, utcnow  # noqa: E402
from app.security import normalize_email  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="Отключить второй фактор пользователю")
    parser.add_argument("--email", required=True, help="e-mail пользователя")
    parser.add_argument("--yes", action="store_true", help="не спрашивать подтверждение")
    args = parser.parse_args()

    init_db()
    email = normalize_email(args.email)

    with SessionLocal() as db:
        user = db.scalar(select(User).where(User.email == email))
        if user is None:
            print(f"пользователь {email} не найден", file=sys.stderr)
            return 2

        if not user.totp_enabled:
            print(f"у {email} второй фактор и так выключен")
            return 0

        method = user.twofa_kind
        if not args.yes:
            print(f"у {email} включён второй фактор ({method}).")
            print("После сброса вход будет только по паролю.")
            answer = input("Продолжить? [y/N] ").strip().lower()
            if answer not in ("y", "yes", "д", "да"):
                print("отменено")
                return 1

        user.totp_enabled = False
        user.twofa_method = None
        user.totp_secret = None
        user.totp_last_step = None
        user.totp_confirmed_at = None

        for row in db.scalars(select(BackupCode).where(BackupCode.user_id == user.id)):
            db.delete(row)

        # Сбрасываем и сессии: неизвестно, кто ещё мог войти.
        revoked = 0
        for sess in db.scalars(
            select(UserSession).where(UserSession.user_id == user.id, UserSession.revoked_at.is_(None))
        ):
            sess.revoked_at = utcnow()
            revoked += 1

        db.add(
            AuditLog(
                event="2fa.reset_cli",
                outcome="ok",
                actor_user_id=None,
                actor_email="cli",
                ip="local",
                user_agent="scripts/reset_2fa",
                target=f"user:{user.id}",
                detail=f"method={method}",
                request_id="",
            )
        )
        db.commit()

    print(f"готово: второй фактор отключён ({method}), сессий отозвано: {revoked}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
