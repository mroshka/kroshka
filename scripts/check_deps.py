"""Сверка установленных пакетов с requirements.txt.

Зачем: «обновляйтесь» — совет бесполезный, если непонятно, что реально стоит.
Скрипт отвечает на два вопроса без сети:
  * все ли пакеты из requirements.txt установлены и той же версии;
  * нет ли пакетов, которые стоят, но нигде не зафиксированы (их версия
    «приедет» на сервер случайной при следующем pip install).

Запуск:
    .venv/bin/python -m scripts.check_deps
    .venv/bin/python -m scripts.check_deps --list   # печатать все версии

Код возврата 1 — расхождение. Это то, что можно поставить в CI: сборка,
в которой версии разъехались, не должна считаться успешной.
"""
from __future__ import annotations

import argparse
import re
import sys
from importlib import metadata
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REQUIREMENTS = ROOT / "requirements.txt"

LINE_RE = re.compile(r"^\s*([A-Za-z0-9_.\-]+)\s*(\[[^\]]+\])?\s*(==|>=|<=|~=|>|<)?\s*([^\s#]+)?")


def normalize(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def parse_requirements() -> list[tuple[str, str | None, str | None]]:
    """(имя, оператор, версия). Комментарии и пустые строки пропускаем."""
    items: list[tuple[str, str | None, str | None]] = []
    for raw in REQUIREMENTS.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        match = LINE_RE.match(line)
        if not match:
            continue
        name, _extras, op, version = match.groups()
        items.append((name, op, version))
    return items


def main() -> int:
    parser = argparse.ArgumentParser(description="Сверка версий с requirements.txt")
    parser.add_argument("--list", action="store_true", help="показать все установленные пакеты")
    args = parser.parse_args()

    pinned: dict[str, str | None] = {}
    problems: list[str] = []

    for name, op, version in parse_requirements():
        key = normalize(name)
        pinned[key] = version
        try:
            installed = metadata.version(name)
        except metadata.PackageNotFoundError:
            problems.append(f"{name}: не установлен (в requirements указан {op or ''}{version or ''})")
            continue

        if op == "==" and version and installed != version:
            problems.append(f"{name}: установлен {installed}, в requirements {version}")
        elif op == ">=" and version:
            try:
                if tuple(map(int, installed.split(".")[:3])) < tuple(map(int, version.split(".")[:3])):
                    problems.append(f"{name}: установлен {installed}, требуется >= {version}")
            except ValueError:
                pass

    # Незафиксированные зависимости: их версия не воспроизводится на сервере.
    unpinned: list[str] = []
    for dist in metadata.distributions():
        name = dist.metadata.get("Name")
        if not name:
            continue
        key = normalize(name)
        if key in pinned:
            continue
        # Служебные пакеты pip/setuptools не наши зависимости.
        if key in {"pip", "setuptools", "wheel", "pkg-resources"}:
            continue
        unpinned.append(f"{name}=={dist.version}")

    if args.list:
        print("Установлено:")
        for dist in sorted(metadata.distributions(), key=lambda d: (d.metadata.get("Name") or "").lower()):
            name = dist.metadata.get("Name")
            if name:
                print(f"  {name}=={dist.version}")
        print()

    if problems:
        print("Расхождения с requirements.txt:\n")
        for item in problems:
            print(f"  {item}")
        print()

    if unpinned:
        print("Установлено, но не зафиксировано в requirements.txt (транзитивные или забытые):")
        for item in sorted(unpinned):
            print(f"  {item}")
        print("  Подсказка: pip freeze | grep -i <пакет> — и добавьте нужное в requirements.txt.")

    if problems:
        return 1

    print("Версии соответствуют requirements.txt.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
