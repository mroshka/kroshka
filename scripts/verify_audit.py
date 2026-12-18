#!/usr/bin/env python3
"""Проверка целостности журнала аудита по ключевой цепочке HMAC.

Запуск:
    .venv/bin/python -m scripts.verify_audit

Код возврата 1 — найдена изменённая/удалённая/переставленная запись.
Проверяются только записи нового формата (entry_hash заполнен). Старые
записи до миграции остаются доступными в журнале, но не входят в цепочку.
Удаление последних записей цепочки без внешнего якоря не обнаруживается —
поэтому критичные события дополнительно отправляются во внешний webhook.
"""
from __future__ import annotations

import sys

from app.auth import verify_audit_chain
from app.db import SessionLocal


def main() -> int:
    with SessionLocal() as db:
        ok, checked, bad_id = verify_audit_chain(db)
    if ok:
        print(f"Журнал аудита цел: проверено запечатанных записей {checked}.")
        return 0
    print(
        f"ЦЕЛОСТНОСТЬ ЖУРНАЛА НАРУШЕНА: запись id={bad_id}, до неё проверено {checked}.",
        file=sys.stderr,
    )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
