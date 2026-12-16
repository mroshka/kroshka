#!/usr/bin/env python3
"""Сводка по безопасности стенда за последние сутки.

Читает журналы в базе стенда (Neon) и печатает короткий отчёт:
что происходило, были ли подозрительные события.

    .venv/bin/python -m scripts.security_digest            # за 24 часа
    .venv/bin/python -m scripts.security_digest --hours 72

Настройки подключения берутся из .stand.env в корне проекта (файл в
.gitignore, в репозиторий не попадает). Код возврата 1 — есть на что
посмотреть, 0 — тихо.
"""
from __future__ import annotations

import argparse
import os
import sys
from datetime import timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _load_stand_env() -> None:
    path = ROOT / ".stand.env"
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip())


def main() -> int:
    ap = argparse.ArgumentParser(description="Сводка безопасности стенда")
    ap.add_argument("--hours", type=int, default=24, help="за сколько часов (по умолчанию 24)")
    args = ap.parse_args()

    _load_stand_env()
    if not os.getenv("DATABASE_URL", "").startswith("postgresql"):
        print("нет DATABASE_URL стенда — заполните .stand.env", file=sys.stderr)
        return 2

    from sqlalchemy import func, select

    from app.db import SessionLocal
    from app.models import AuditLog, BlockedIP, IntrusionStrike, SecurityLog, utcnow

    since = utcnow() - timedelta(hours=args.hours)
    with SessionLocal() as db:
        total = db.scalar(select(func.count(AuditLog.id)).where(AuditLog.ts >= since)) or 0
        events = db.execute(
            select(AuditLog.event, AuditLog.outcome, func.count(AuditLog.id))
            .where(AuditLog.ts >= since)
            .group_by(AuditLog.event, AuditLog.outcome)
            .order_by(func.count(AuditLog.id).desc())
        ).all()
        strikes = db.scalars(select(IntrusionStrike).where(IntrusionStrike.ts >= since)).all()
        blocked = db.scalar(select(func.count(BlockedIP.id))) or 0
        sec_total = db.scalar(select(func.count(SecurityLog.id)).where(SecurityLog.created_at >= since)) or 0

    print(f"Сводка безопасности стенда за {args.hours} ч")
    print(f"  событий в аудите: {total}, записей в security_logs: {sec_total}")
    print(f"  страйков приманок: {len(strikes)}, заблокированных IP: {blocked}")

    for event, outcome, n in events:
        print(f"    {event:26} {outcome:5} {n}")

    alerts: list[str] = []
    fails = sum(n for e, o, n in events if o in ("fail", "deny") and e.startswith("login"))
    if fails:
        alerts.append(f"неудачных попыток входа: {fails}")
    if strikes:
        paths = sorted({s.path for s in strikes})
        alerts.append(f"обращений к приманкам: {len(strikes)} ({', '.join(paths[:5])})")
    if blocked:
        alerts.append(f"заблокированных IP: {blocked}")
    other = [f"{e} ({o}) x{n}" for e, o, n in events if e.startswith(("admin.", "passkey.", "order.")) and o != "ok"]
    if other:
        alerts.append("прочие отказы: " + ", ".join(other))

    if alerts:
        print("\nЕсть на что посмотреть:")
        for a in alerts:
            print("  !", a)
        return 1

    print("\nПодозрительной активности нет.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
