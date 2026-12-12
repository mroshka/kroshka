"""Разбан адресов, попавших в honeypot Admin Shield.

Сканер, перебравший `/wp-admin`, `/.env` и подобные пути, уходит в бан на
30 минут. Иногда под бан попадает живой человек (например, весь класс за одним
NAT). Этот скрипт показывает список и снимает баны.

Запуск:
    .venv/bin/python -m scripts.unblock_ips
    .venv/bin/python -m scripts.unblock_ips --all
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.admin_shield import blocked_ips, unblock_all  # noqa: E402
from app.db import SessionLocal, init_db  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="Баны Admin Shield")
    parser.add_argument("--all", action="store_true", help="снять все баны")
    args = parser.parse_args()

    init_db()
    with SessionLocal() as db:
        if args.all:
            count = unblock_all(db)
            print(f"снято банов: {count}")
            return 0

        rows = blocked_ips(db)
        if not rows:
            print("забаненных адресов нет")
            return 0
        print(f"забанено: {len(rows)}")
        for row in rows:
            print(
                f"  {row.ip_hash[:12]}…  попаданий: {row.hits}  "
                f"причина: {row.reason}  до: {row.until:%d.%m.%Y %H:%M}"
            )
        print("\nснять все: python -m scripts.unblock_ips --all")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
