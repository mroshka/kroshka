"""Отчёт безопасности за период + тревоги. То, что смотрят утром.

Зачем отдельный скрипт, а не только дашборд: дашборд видит админ, который
в панель уже вошёл. А этот отчёт запускается по cron/systemd-timer и отвечает
на вопрос «что происходило, пока я спал», не требуя открывать панель.

Запуск:
    .venv/bin/python -m scripts.security_report
    .venv/bin/python -m scripts.security_report --hours 168
    .venv/bin/python -m scripts.security_report --alerts-only

Код возврата 1 — есть тревоги. Это позволяет повесить отчёт на мониторинг:
`0 9 * * * ... || send-alert`.

Что считается тревогой:
  * вход в админку с IP, которого не было в журнале за 90 дней;
  * всплеск неудачных входов с одного адреса;
  * отказы периметра админки (кто-то ищет панель снаружи);
  * серия отказов step-up (угнанная сессия пытается менять данные).
"""
from __future__ import annotations

import argparse
import sys
from collections import Counter, defaultdict
from datetime import timedelta

from sqlalchemy import select

from app.db import SessionLocal, init_db
from app.models import AuditLog, BlockedIP, Passkey, TrustedDevice, User, UserSession, utcnow

ADMIN_LOGIN_EVENTS = {"login.admin_ok", "login.admin_passkey_ok"}
FAIL_EVENTS = {"login.fail", "login.admin_locked", "login.account_locked", "login.passkey_failed"}


def mask_ip(ip: str) -> str:
    """В отчёте (он уходит в чат/почту) полный адрес не нужен."""
    if not ip:
        return "—"
    if ":" in ip:  # IPv6
        return ip.rsplit(":", 2)[0] + ":*"
    parts = ip.split(".")
    if len(parts) == 4:
        return ".".join(parts[:3]) + ".*"
    return ip


def safe_ip(row: AuditLog) -> str:
    try:
        return row.ip_plain or ""
    except Exception:  # noqa: BLE001 - ключ сменили, старые строки не читаются
        return ""


def build_report(hours: int) -> tuple[list[str], list[str]]:
    since = utcnow() - timedelta(hours=hours)
    lookback = utcnow() - timedelta(days=90)
    lines: list[str] = []
    alerts: list[str] = []

    with SessionLocal() as db:
        rows = list(
            db.scalars(select(AuditLog).where(AuditLog.ts >= since).order_by(AuditLog.ts.asc())).all()
        )
        old_admin_logins = list(
            db.scalars(
                select(AuditLog).where(
                    AuditLog.event.in_(ADMIN_LOGIN_EVENTS),
                    AuditLog.ts < since,
                    AuditLog.ts >= lookback,
                )
            ).all()
        )
        users = db.scalar(select(User).where(User.role == "admin")) is not None
        active_admin_sessions = db.query(UserSession).filter(
            UserSession.is_admin.is_(True),
            UserSession.revoked_at.is_(None),
            UserSession.expires_at > utcnow(),
        ).count()
        blocked = db.query(BlockedIP).filter(BlockedIP.until > utcnow()).count()
        devices = db.query(TrustedDevice).filter(TrustedDevice.created_at >= since).count()
        keys = db.query(Passkey).count()

    successes = sum(1 for r in rows if r.event in {"login.ok", "login.passkey_ok"} or r.event in ADMIN_LOGIN_EVENTS)
    admin_logins = [r for r in rows if r.event in ADMIN_LOGIN_EVENTS]
    failures = [r for r in rows if r.event in FAIL_EVENTS]
    perimeter = [r for r in rows if r.event.startswith("admin.perimeter.")]
    sudo_denied = [r for r in rows if r.event == "admin.sudo_required"]

    lines.append(f"Период: последние {hours} ч")
    lines.append(f"Входы: успешных {successes}, неудачных {len(failures)}")
    lines.append(
        f"Входы в админку: {len(admin_logins)} "
        f"(пароль {sum(1 for r in admin_logins if r.event == 'login.admin_ok')}, "
        f"passkey {sum(1 for r in admin_logins if r.event == 'login.admin_passkey_ok')})"
    )
    lines.append(f"Активные админ-сессии: {active_admin_sessions}")
    lines.append(f"Новые доверенные устройства: {devices}")
    lines.append(f"Привязано passkeys: {keys}")
    lines.append(f"IP в бане сейчас: {blocked}")
    lines.append(f"Отказов периметра админки: {len(perimeter)}")
    lines.append(f"Отказов step-up: {len(sudo_denied)}")

    # --- тревоги -------------------------------------------------------
    if not users:
        alerts.append("в системе нет ни одного администратора")

    known_ips = {safe_ip(r) for r in old_admin_logins if safe_ip(r)}
    for row in admin_logins:
        ip = safe_ip(row)
        if ip and ip not in known_ips:
            alerts.append(
                f"вход в админку с нового IP {mask_ip(ip)} ({row.ts:%d.%m %H:%M})"
            )
            known_ips.add(ip)  # один и тот же новый адрес не повторяем

    fails_by_ip: dict[str, int] = defaultdict(int)
    for row in failures:
        ip = safe_ip(row)
        if ip:
            fails_by_ip[ip] += 1
    for ip, count in fails_by_ip.items():
        if count >= 10:
            alerts.append(f"{count} неудачных входов с {mask_ip(ip)}")

    if perimeter:
        by_reason = Counter(r.event.rsplit(".", 1)[-1] for r in perimeter)
        detail = ", ".join(f"{reason}: {count}" for reason, count in by_reason.items())
        alerts.append(f"панель искали снаружи периметра ({detail})")

    if len(sudo_denied) >= 3:
        alerts.append(f"{len(sudo_denied)} отказов step-up — похоже на угнанную сессию")

    return lines, alerts


def main() -> int:
    parser = argparse.ArgumentParser(description="Отчёт безопасности за период")
    parser.add_argument("--hours", type=int, default=24, help="глубина отчёта в часах (по умолчанию 24)")
    parser.add_argument("--alerts-only", action="store_true", help="печатать только тревоги")
    args = parser.parse_args()

    # На свежей базе таблиц ещё нет — создаём, чтобы отчёт не падал стектрейсом.
    init_db()
    lines, alerts = build_report(max(1, args.hours))

    if not args.alerts_only:
        print("Отчёт безопасности")
        print("=" * 52)
        for line in lines:
            print("  " + line)
        print()

    if alerts:
        print("ТРЕВОГИ:")
        for alert in alerts:
            print(f"  ! {alert}")
        return 1

    print("Тревог нет.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
