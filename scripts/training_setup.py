"""Учебный стенд на ОТДЕЛЬНОЙ базе: случайная разовая учётка, без логов с секретами.

Зачем отдельный скрипт: `demo_setup` работает с DATABASE_URL приложения, то
есть при неосторожности селил бы демо-админа в боевую базу. Здесь база
подменяется ДО импорта приложения, поэтому `app.config` и `app.db`
вообще не видят рабочий DATABASE_URL.

Запуск:
    .venv/bin/python -m scripts.training_setup
    TRAINING_DB_PATH=/tmp/my-training.db .venv/bin/python -m scripts.training_setup

Учётки и TOTP пишутся в ДОСТУП-УЧЕБНЫЙ.txt (права 600). передавать только
преподавателю, не в репозиторий и не в логи.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

_raw = os.getenv("TRAINING_DB_PATH", str(ROOT / "bakery-training.db")).strip()
_db = Path(_raw).expanduser().resolve()
if _db.name in {"bakery.db", "app.db"} or _db.suffix != ".db":
    raise SystemExit(
        "TRAINING_DB_PATH должен указывать на отдельный .db-файл, "
        "не на рабочую базу приложения."
    )

os.environ["TRAINING_DB_PATH"] = str(_db)
os.environ["DATABASE_URL"] = f"sqlite:///{_db}"
os.environ["APP_ENV"] = "dev"

from scripts.demo_setup import main  # noqa: E402  (после подмены DATABASE_URL)

if __name__ == "__main__":
    raise SystemExit(main(["--training"]))
