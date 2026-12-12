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
    TrustedDevice,
    User,
    UserSession,
    utcnow,
)
from app.pii import encrypt_field  # noqa: E402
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

        # И доверенные устройства: иначе после повторного включения Guard
        # старые браузеры снова проходили бы вход без кода.
        untrusted = 0
        for device in db.scalars(
            select(TrustedDevice).where(
                TrustedDevice.user_id == user.id, TrustedDevice.revoked_at.is_(None)
            )
        ):
            device.revoked_at = utcnow()
            untrusted += 1

        audit_row = AuditLog(
            event="2fa.reset_cli",
            outcome="ok",
            actor_user_id=None,
            target=f"user:{user.id}",
            detail="method=totp",
            request_id="",
        )
        # IP и User-Agent в журналах шифруются: пишем их через тот же слой,
        # что и приложение, иначе админка покажет прочерк вместо значения.
        audit_row.ip = encrypt_field("local", audit_row._owner, field="ip")
        audit_row.user_agent = encrypt_field(
            "scripts/reset_2fa", audit_row._owner, field="user_agent"
        )
        db.add(audit_row)

        # Дублируем в журнал владельца: он должен видеть, что второй фактор
        # отключили не он, а администратор через сервер.
        log_row = SecurityLog(user_id=user.id, event_type="two_fa_disabled", created_at=utcnow())
        log_row.set_ip("local")
        log_row.set_user_agent("scripts/reset_2fa")
        db.add(log_row)
        db.commit()

    print(f"готово: второй фактор отключён, сессий отозвано: {revoked}, устройств: {untrusted}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
