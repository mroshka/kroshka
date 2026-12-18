"""Ротация скомпрометированных учёток демо-администратора.

Зачем: пароль и TOTP-секрет демо-админа попадали в логи старта (render.yaml
вызывал `demo_setup --public-demo`). Одной правки кода недостаточно — старые
факторы оставались действующими. Скрипт меняет оба фактора, перевыпускает
резервные коды и отзывает всё, что позволяло войти без них.

Что делает:
  * новый случайный пароль и новый зашифрованный TOTP-секрет;
  * 10 новых резервных кодов (в БД — только Argon2id-хеши);
  * сброс `totp_last_step` и блокировок перебора;
  * отзыв всех сессий и доверенных устройств;
  * запечатанная запись в `audit_log` + внешний webhook-алерт.

Новые секреты НЕ печатаются: они пишутся в файл с правами 600, который
передаётся ответственному человеку отдельно от логов и репозитория.

Запуск:
    .venv/bin/python -m scripts.rotate_demo_admin \
      --email admin@bakery.local --reason "secrets in startup logs" \
      --ticket SEC-42 --verified-by ivanov --approved-by petrov --yes
"""
from __future__ import annotations

import argparse
import secrets
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sqlalchemy import delete, select  # noqa: E402

from app import crypto, twofa  # noqa: E402
from app.auth import find_user_by_email, queue_security_alert, seal_audit_entry  # noqa: E402
from app.db import SessionLocal, init_db  # noqa: E402
from app.models import (  # noqa: E402
    AuditLog,
    BackupCode,
    LoginAttempt,
    TrustedDevice,
    UserSession,
    utcnow,
)
from app.pii import encrypt_field  # noqa: E402
from app.security import clean_text, hash_password, normalize_email  # noqa: E402

OUT_FILE = Path(__file__).resolve().parent.parent / "ДОСТУП-АДМИНА-НОВЫЙ.txt"


def main() -> int:
    parser = argparse.ArgumentParser(description="Ротация учётки демо-администратора")
    parser.add_argument("--email", required=True)
    parser.add_argument("--reason", required=True, help="причина ротации (для аудита)")
    parser.add_argument("--ticket", required=True, help="номер заявки/инцидента")
    parser.add_argument("--verified-by", required=True, help="кто проверил личность")
    parser.add_argument("--approved-by", required=True, help="второе лицо (не совпадает с verified-by)")
    parser.add_argument("--yes", action="store_true", help="не спрашивать подтверждение")
    args = parser.parse_args()

    verified_by = clean_text(args.verified_by, 80)
    approved_by = clean_text(args.approved_by, 80)
    ticket = clean_text(args.ticket, 80)
    reason = clean_text(args.reason, 160)
    if not all((verified_by, approved_by, ticket, reason)) or verified_by == approved_by:
        print("нужны непустые --reason/--ticket/--verified-by/--approved-by, новые люди", file=sys.stderr)
        return 2

    init_db()
    email = normalize_email(args.email)
    password = "Adm-" + secrets.token_urlsafe(24)
    secret = twofa.new_secret()
    codes = twofa.new_backup_codes()

    with SessionLocal() as db:
        user = find_user_by_email(db, email)
        if user is None:
            print(f"пользователь {email} не найден", file=sys.stderr)
            return 2
        if user.role != "admin":
            print("ротация демо-админа возможна только для role=admin", file=sys.stderr)
            return 2
        if not args.yes:
            print(f"Будут заменены пароль, TOTP и коды у {email}; все сессии отозваны.")
            if input("Продолжить? [y/N] ").strip().lower() not in ("y", "yes", "д", "да"):
                print("отменено")
                return 1

        user.password_hash = hash_password(password)
        user.password_changed_at = utcnow()
        user.totp_secret = crypto.encrypt_secret(secret, str(user.id))
        user.totp_enabled = True
        user.totp_confirmed_at = utcnow()
        user.totp_last_step = None
        user.failed_logins = 0
        user.locked_until = None

        db.execute(delete(BackupCode).where(BackupCode.user_id == user.id))
        for value in codes:
            db.add(BackupCode(user_id=user.id, code_hash=twofa.backup_code_hash(value)))

        db.execute(delete(LoginAttempt).where(LoginAttempt.key == f"2fablock:{user.id}"))
        sessions = db.execute(
            delete(UserSession).where(UserSession.user_id == user.id)
        ).rowcount
        devices = db.execute(
            delete(TrustedDevice).where(TrustedDevice.user_id == user.id)
        ).rowcount

        row = AuditLog(
            ts=utcnow(),
            event="admin.credentials_rotated",
            outcome="ok",
            actor_user_id=None,
            target=f"user:{user.id}",
            detail=(
                f"reason={reason} ticket={ticket} verified_by={verified_by} "
                f"approved_by={approved_by} sessions={sessions} devices={devices}"
            )[:500],
            request_id="cli",
        )
        row.ip = encrypt_field("local", row._owner, field="ip")
        row.user_agent = encrypt_field("scripts/rotate_demo_admin", row._owner, field="user_agent")
        seal_audit_entry(db, row)
        db.add(row)
        queue_security_alert(db, row)
        db.commit()

    OUT_FILE.write_text(
        "Новые учётки демо-администратора — передать ответственному лично\n"
        f"  e-mail: {email}\n"
        f"  пароль: {password}\n"
        f"  TOTP-секрет: {secret}\n"
        f"  резервные коды: {', '.join(codes)}\n"
        "\nНе копируйте в репозиторий, чаты и логи. Файл создан с правами 600.\n",
        encoding="utf-8",
    )
    OUT_FILE.chmod(0o600)
    print(f"Учётки обновлены, сессий отозвано: {sessions}, устройств: {devices}.")
    print(f"Новые секреты записаны в {OUT_FILE.name} (права 600), в лог ничего не выведено.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
