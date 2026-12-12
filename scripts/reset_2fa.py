"""Сброс второго фактора для пользователя, потерявшего доступ.

Зачем нужен: если человек потерял телефон вместе с приложением-аутентификатором
и истратил резервные коды, войти он уже не сможет — второй фактор сработает
против него самого. Этот скрипт отключает 2FA, требует доступа к серверу и БД,
то есть работает как «звонок администратору».

Что делает: стирает зашифрованный секрет, удаляет резервные коды, снимает
блокировку перебора и гасит все сессии пользователя. Событие пишется и в
`audit_log` (для админа), и в `security_logs` (для владельца аккаунта).

Запуск:
    .venv/bin/python -m scripts.reset_2fa --email guest@bakery.local
    .venv/bin/python -m scripts.reset_2fa --email guest@bakery.local --yes
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sqlalchemy import delete, select  # noqa: E402

from app.auth import find_user_by_email  # noqa: E402
from app.db import SessionLocal, init_db  # noqa: E402
from app.models import (  # noqa: E402
    AuditLog,
    BackupCode,
    LoginAttempt,
    SecurityLog,
    User,
    UserSession,
    utcnow,
)
from app.security import normalize_email  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="Отключить второй фактор пользователю")
    parser.add_argument("--email", required=True, help="e-mail пользователя")
    parser.add_argument("--yes", action="store_true", help="не спрашивать подтверждение")
    args = parser.parse_args()

    init_db()
    email = normalize_email(args.email)

    with SessionLocal() as db:
        user = find_user_by_email(db, email)
        if user is None:
            print(f"пользователь {email} не найден", file=sys.stderr)
            return 2

        if not user.totp_enabled:
            print(f"у {email} второй фактор и так выключен")
            return 0

        if not args.yes:
            print(f"у {email} включён второй фактор (TOTP).")
            print("После сброса вход будет только по паролю.")
            answer = input("Продолжить? [y/N] ").strip().lower()
            if answer not in ("y", "yes", "д", "да"):
                print("отменено")
                return 1

        user.totp_enabled = False
        user.totp_secret = None
        user.totp_last_step = None
        user.totp_confirmed_at = None

        for row in db.scalars(select(BackupCode).where(BackupCode.user_id == user.id)):
            db.delete(row)

        # Снимаем блокировку перебора: иначе человек снова упрётся в «15 минут».
        db.execute(delete(LoginAttempt).where(LoginAttempt.key == f"2fablock:{user.id}"))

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
                detail="method=totp",
                request_id="",
            )
        )
        # Дублируем в журнал владельца: он должен видеть, что второй фактор
        # отключили не он, а администратор через сервер.
        db.add(
            SecurityLog(
                user_id=user.id,
                event_type="two_fa_disabled",
                ip_address="local",
                user_agent="scripts/reset_2fa",
            )
        )
        db.commit()

    print(f"готово: второй фактор отключён, сессий отозвано: {revoked}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
