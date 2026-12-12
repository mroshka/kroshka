"""Печатает текущий TOTP-код для секрета, сохранённого в файле.

Зачем: демонстрация проходит без телефона с аутентификатором, но код нужен
настоящий — тот, который примет сервер. Секрет берём из файла (по умолчанию
`2fa-секрет.txt` в корне проекта), считаем код по RFC 6238 и показываем,
сколько секунд он ещё жив.

    .venv/bin/python -m scripts.totp_code            # один раз
    .venv/bin/python -m scripts.totp_code --watch    # обновлять вживую
    .venv/bin/python -m scripts.totp_code --secret JBSWY3DPEHPK3PXP

Внимание: файл с секретом рядом с паролем — это демонстрационное упрощение.
В реальной эксплуатации секрет хранят в менеджере паролей или на токене,
а не в домашней папке на том же диске, где лежит база.
"""
from __future__ import annotations

import argparse
import re
import sys
import time
from pathlib import Path

import pyotp

DEFAULT_FILE = Path(__file__).resolve().parent.parent / "2fa-секрет.txt"
BASE32_RE = re.compile(r"[A-Z2-7]{16,}")


def read_secret(path: Path) -> str:
    """Достаёт base32-секрет из файла: годится и строка «секрет: XXX», и просто XXX."""
    text = path.read_text(encoding="utf-8")
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = BASE32_RE.search(stripped.upper().replace(" ", ""))
        if match:
            return match.group(0)
    raise SystemExit(f"в файле {path} не найден base32-секрет")


def main() -> int:
    parser = argparse.ArgumentParser(description="Текущий TOTP-код из файла с секретом")
    parser.add_argument("--file", type=Path, default=DEFAULT_FILE, help="файл с секретом")
    parser.add_argument("--secret", help="секрет строкой вместо файла")
    parser.add_argument("--watch", action="store_true", help="обновлять каждую секунду")
    args = parser.parse_args()

    if args.secret:
        secret = args.secret.strip().replace(" ", "").upper()
    else:
        if not args.file.exists():
            raise SystemExit(f"нет файла {args.file}")
        secret = read_secret(args.file)

    totp = pyotp.TOTP(secret)

    def frame() -> str:
        code = totp.now()
        left = 30 - int(time.time()) % 30
        return f"Код: {code[:3]} {code[3:]}   (осталось {left:2d} с)"

    if not args.watch:
        print(frame())
        return 0

    try:
        while True:
            sys.stdout.write("\r" + frame())
            sys.stdout.flush()
            time.sleep(1)
    except KeyboardInterrupt:
        print()
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
