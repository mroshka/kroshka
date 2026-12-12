"""Аварийный замок админ-панели.

Зачем: если началась атака (или просто «на защите все ломятся в админку»),
панель можно закрыть одной командой. Пока замок включён, все админ-маршруты
отвечают 404 — даже с верным паролем и живой сессией. Витрина работает.

Замок — это файл `.admin-lock` в корне проекта (его видно в `ls -a`), а не
запись в БД: файл нельзя изменить через веб-уязвимость, только с сервера.

Запуск:
    .venv/bin/python -m scripts.admin_lock status
    .venv/bin/python -m scripts.admin_lock on
    .venv/bin/python -m scripts.admin_lock off
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.admin_shield import LOCK_FILE, is_locked, set_lock  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="Аварийный замок админ-панели")
    parser.add_argument("action", choices=("on", "off", "status"), help="что сделать")
    args = parser.parse_args()

    if args.action == "status":
        print(f"панель: {'ЗАКРЫТА' if is_locked() else 'открыта'}")
        print(f"файл замка: {LOCK_FILE} — {'есть' if LOCK_FILE.exists() else 'нет'}")
        return 0

    want = args.action == "on"
    now_locked = set_lock(want)
    if want and now_locked:
        print("панель закрыта: все админ-страницы отвечают 404")
        print("снять: python -m scripts.admin_lock off")
    elif not want and not now_locked:
        print("замок снят: панель снова доступна администратору")
    else:
        print(f"не удалось изменить состояние (сейчас: {'закрыта' if now_locked else 'открыта'})")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
