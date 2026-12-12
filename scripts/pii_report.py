"""Проверка «в базе нет открытых персональных данных».

Запуск:
    .venv/bin/python -m scripts.pii_report

Что делает: читает СЫРЫЕ байты файла БД (и WAL) и ищет там то, чего быть не
должно: адреса e-mail, телефоны, IPv4, а также любые строки, не начинающиеся
с префикса шифротекста `p1.`, в колонках, где ожидается шифротекст.

Зачем отдельный скрипт, если есть тест: тест проверяет свежую тестовую базу,
а этот скрипт — настоящую, с настоящими данными. Его можно запускать перед
показом проекта и прикладывать вывод к отчёту.

Код возврата: 0 — чисто, 1 — найдено что-то открытое (утечка).
"""
from __future__ import annotations

import re
import sqlite3
import sys
from pathlib import Path

from app.config import BASE_DIR
from app.db import engine

EMAIL_RE = re.compile(rb"[A-Za-z0-9._%+-]{2,}@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}")
PHONE_RE = re.compile(rb"\+375\d{9}")
IPV4_RE = re.compile(rb"\b(?:\d{1,3}\.){3}\d{1,3}\b")

# Колонки, которые ОБЯЗАНЫ быть шифротекстом (`p1.…`).
ENCRYPTED_COLUMNS: dict[str, tuple[str, ...]] = {
    "users": ("email", "display_name"),
    "orders": ("comment",),
    "reservations": ("name", "phone", "comment"),
    "audit_log": ("actor_email", "ip", "user_agent"),
    "sessions": ("ip", "user_agent"),
    "security_logs": ("ip_address", "user_agent"),
    "trusted_devices": ("label",),
}

# Разрешённые «ложные срабатывания»: служебные строки, которые не являются PII.
ALLOWED_EMAILS = {
    b"admin@example.com",  # встречается в текстах подсказок/документации
}


def _db_path() -> Path:
    raw = engine.url.database or str(BASE_DIR / "bakery.db")
    return Path(raw)


def scan_raw(path: Path) -> list[str]:
    problems: list[str] = []
    for suffix in ("", "-wal"):
        file = Path(str(path) + suffix)
        if not file.exists() or file.stat().st_size == 0:
            continue
        raw = file.read_bytes()
        for match in set(EMAIL_RE.findall(raw)):
            if match in ALLOWED_EMAILS:
                continue
            problems.append(f"{file.name}: открытый e-mail «{match.decode('utf-8', 'replace')}»")
        for match in set(PHONE_RE.findall(raw)):
            problems.append(f"{file.name}: открытый телефон «{match.decode()}»")
        for match in set(IPV4_RE.findall(raw)):
            problems.append(f"{file.name}: открытый IPv4 «{match.decode()}»")
    return problems


def scan_columns(path: Path) -> list[str]:
    """Проверка на уровне значений: каждая PII-колонка должна быть `p1.…`."""
    problems: list[str] = []
    con = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        tables = {r[0] for r in con.execute("select name from sqlite_master where type='table'")}
        for table, columns in ENCRYPTED_COLUMNS.items():
            if table not in tables:
                continue
            for column in columns:
                rows = con.execute(
                    f"select {column} from {table} "  # noqa: S608 - имена из константы выше
                    f"where {column} is not null and {column} != '' and {column} not like 'p1.%'"
                ).fetchall()
                for (value,) in rows:
                    shown = str(value)[:24]
                    problems.append(f"{table}.{column}: не шифротекст «{shown}…»")
    finally:
        con.close()
    return problems


def main() -> int:
    path = _db_path()
    if not path.exists():
        print(f"база не найдена: {path}", file=sys.stderr)
        return 2

    problems = scan_columns(path) + scan_raw(path)

    print(f"база: {path} ({path.stat().st_size / 1024:.0f} КБ)")
    print(f"проверено колонок: {sum(len(v) for v in ENCRYPTED_COLUMNS.values())}")
    if not problems:
        print("результат: открытых персональных данных не найдено")
        return 0

    print(f"результат: найдено {len(problems)} проблем")
    for item in problems[:40]:
        print("  -", item)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
