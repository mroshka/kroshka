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

from app.auth import (  # noqa: E402
    find_user_by_email,
    queue_security_alert,
    seal_audit_entry,
)
from app.db import SessionLocal, init_db  # noqa: E402
from app.models import (  # noqa: E402
    AuditLog,
    BackupCode,
    LoginAttempt,
    Passkey,
    SecurityLog,
    TrustedDevice,
    User,
    UserSession,
    utcnow,
)
from app.pii import encrypt_field  # noqa: E402
from app.security import clean_text, normalize_email  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="Отключить второй фактор пользователю")
    parser.add_argument("--email", required=True, help="e-mail пользователя")
    parser.add_argument("--reason", required=True, help="причина сброса (для аудита)")
    parser.add_argument("--ticket", required=True, help="номер заявки/обращения")
    parser.add_argument("--verified-by", required=True, help="кто проверил личность сотрудника")
    parser.add_argument(
        "--approved-by",
        default="",
        help="второе лицо, одобрившее сброс администратору (обязательно для role=admin)",
    )
    parser.add_argument("--yes", action="store_true", help="не спрашивать подтверждение")
    args = parser.parse_args()

    init_db()
    email = normalize_email(args.email)

    with SessionLocal() as db:
        user = find_user_by_email(db, email)
        if user is None:
            print(f"пользователь {email} не найден", file=sys.stderr)
            return 2

        has_passkeys = (
            db.scalar(select(Passkey.id).where(Passkey.user_id == user.id).limit(1)) is not None
        )
        if not user.totp_enabled and not has_passkeys:
            print(f"у {email} второй фактор и так выключен")
            return 0

        verified_by = clean_text(args.verified_by, 80)
        approved_by = clean_text(args.approved_by, 80)
        ticket = clean_text(args.ticket, 80)
        reason = clean_text(args.reason, 160)
        if not verified_by or not ticket or not reason:
            print("нужны непустые --reason, --ticket и --verified-by", file=sys.stderr)
            return 2
        if user.role == "admin" and (not approved_by or approved_by == verified_by):
            print(
                "для администратора нужен --approved-by: второе лицо, не совпадающее с --verified-by",
                file=sys.stderr,
            )
            return 2

        if not args.yes:
            print(f"у {email} включён второй фактор (TOTP).")
            print("После сброса вход будет только по паролю; passkey также будут удалены.")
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

        # Passkey — тоже второй фактор. При полной потере доступа удаляем и его,
        # иначе пароль+passkey обошли бы сброс TOTP.
        passkeys_removed = 0
        for key in db.scalars(select(Passkey).where(Passkey.user_id == user.id)):
            db.delete(key)
            passkeys_removed += 1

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
            ts=utcnow(),
            event="2fa.reset_cli",
            outcome="ok",
            actor_user_id=None,
            target=f"user:{user.id}",
            detail=(
                f"method=totp+passkeys reason={reason} ticket={ticket} "
                f"verified_by={verified_by} approved_by={approved_by or '-'}"
            )[:500],
            request_id="cli",
        )
        # IP и User-Agent в журналах шифруются: пишем их через тот же слой,
        # что и приложение, иначе админка покажет прочерк вместо значения.
        audit_row.ip = encrypt_field("local", audit_row._owner, field="ip")
        audit_row.user_agent = encrypt_field(
            "scripts/reset_2fa", audit_row._owner, field="user_agent"
        )
        seal_audit_entry(db, audit_row)
        db.add(audit_row)
        queue_security_alert(db, audit_row)

        # Дублируем в журнал владельца: он должен видеть, что второй фактор
        # отключили не он, а администратор через сервер.
        log_row = SecurityLog(user_id=user.id, event_type="two_fa_disabled", created_at=utcnow())
        log_row.set_ip("local")
        log_row.set_user_agent("scripts/reset_2fa")
        db.add(log_row)
        db.commit()

    print(
        f"готово: второй фактор отключён, сессий отозвано: {revoked}, "
        f"устройств: {untrusted}, passkey удалено: {passkeys_removed}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
