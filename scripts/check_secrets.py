"""Поиск секретов в репозитории: то, что не должно уехать в git.

Запуск:
    .venv/bin/python -m scripts.check_secrets
    .venv/bin/python -m scripts.check_secrets --all   # включая .env (только отчёт)

Зачем свой сканер, а не gitleaks: нужен один запуск без установки бинарников,
и проверка «.env не в индексе git» — тоже часть задачи. Сканер намеренно
консервативен: лучше пропустить спорное, чем завалить сборку ложными
срабатываниями (после третьего ложного все перестают читать отчёт).

Код возврата 1 — найден секрет. Это позволяет поставить скрипт в pre-commit
и в CI: утечка ключа дороже, чем лишняя минута сборки.
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

SKIP_DIRS = {
    ".git",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    "logs",
    "htmlcov",
}
SKIP_SUFFIXES = {
    ".pyc",
    ".pyo",
    ".jpg",
    ".jpeg",
    ".png",
    ".gif",
    ".webp",
    ".woff",
    ".woff2",
    ".ico",
    ".db",
    ".sqlite",
    ".sqlite3",
    ".zip",
    ".pdf",
}
# Файлы, где «секрет» — это пример, а не секрет.
ALLOWLIST_NAMES = {".env.example", "README.md", "ЗАЩИТА.md", "КАК-ТЕСТИТЬ.md"}

# Маркеры заглушек: если значение содержит их, это не утечка.
PLACEHOLDER_MARKERS = (
    "change_me",
    "changeme",
    "change-me",
    "change-me".upper(),
    "example",
    "placeholder",
    "your-",
    "your_",
    "xxxx",
    "test-",
    "dev-only",
    "dummy",
    "not-a-real",
    "${",
    "{{",
    "getenv",
    "os.environ",
    "settings.",
    "token_urlsafe",
)

# Имена файлов, которые по определению содержат учётные данные.
# Их проверяем не по содержимому, а по факту попадания в индекс git:
# локально такие файлы жить должны (иначе некуда положить пароль),
# а в репозитории — нет.
CREDENTIAL_NAME_PATTERNS = (
    re.compile(r"^2fa-секрет", re.IGNORECASE),
    re.compile(r"^ДОСТУП-", re.IGNORECASE),
    re.compile(r"^(credentials?|secrets?)[._-]", re.IGNORECASE),
    re.compile(r"[._-](credentials?|secrets?)\.(txt|json|ya?ml|ini|cfg|env)$", re.IGNORECASE),
    re.compile(r"\.(db|sqlite3?|key|pem|p12|pfx)$", re.IGNORECASE),
)

PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("приватный ключ", re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----")),
    ("ключ AWS", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("ключ OpenAI", re.compile(r"\bsk-[A-Za-z0-9]{24,}\b")),
    ("токен GitHub", re.compile(r"\bghp_[A-Za-z0-9]{30,}\b")),
    ("токен Telegram", re.compile(r"\b\d{8,10}:[A-Za-z0-9_-]{30,}\b")),
    (
        # \b здесь не работает: в ADMIN_PASSWORD перед PASSWORD стоит «_»,
        # а это \w, то есть границы слова нет. Именно из-за этого раньше
        # пропускалось присвоение вида ADMIN_PASSWORD = "...".
        "пароль/ключ в коде",
        re.compile(
            r"""(?ix)
            [\w]*(?:api[_-]?key|secret|access[_-]?token|auth[_-]?token|
                  password|passwd|db[_-]?password)[\w]*
            \s*[:=]\s*
            ["']([^"'\n]{12,})["']
            """
        ),
    ),
    (
        # Русские подписи в файлах доступов: «пароль: …», «секрет: …».
        # Раньше сканер их не видел и пропустил файл с паролем и TOTP-секретом.
        # Хвост (?![A-Za-z0-9_\-=]) отсекает ложное срабатывание на подсказку
        # «пароль: ADMIN_PASSWORD='...'», где вместо значения стоит имя переменной.
        "пароль/секрет (рус.) в коде",
        re.compile(
            r"""(?ix)
            (?:пароль|секрет|токен|ключ)\s*[:=]\s*
            ([A-Za-z0-9+/_\-]{12,})(?![A-Za-z0-9_\-=])
            """
        ),
    ),
]

# Проверяем и .env: он не должен быть в индексе git, но локально секреты в нём
# есть — поэтому по умолчанию он исключён, а с --all попадает в отчёт.
ENV_FILES = {".env"}


def tracked_by_git(path: Path) -> bool | None:
    """True/False, если это git-репозиторий; None — если git недоступен."""
    try:
        result = subprocess.run(
            ["git", "-C", str(ROOT), "ls-files", "--error-unmatch", str(path.relative_to(ROOT))],
            capture_output=True,
            text=True,
        )
    except (OSError, ValueError):
        return None
    if result.returncode == 0:
        return True
    if "not a git repository" in (result.stderr or "").lower():
        return None
    return False


def git_tracked_files() -> list[str] | None:
    """Все пути из индекса git. None — git недоступен или это не репозиторий."""
    try:
        result = subprocess.run(
            ["git", "-C", str(ROOT), "ls-files", "-z"],
            capture_output=True,
            text=True,
        )
    except (OSError, ValueError):
        return None
    if result.returncode != 0:
        return None
    return [item for item in result.stdout.split("\0") if item]


def credential_like(name: str) -> bool:
    """Файл с учётными данными по имени (не по содержимому).

    Пароли, TOTP-секреты и дампы базы определяются именно именем: содержимое
    у них разное, а роль одна — их нельзя коммитить.
    """
    return any(pattern.search(name) for pattern in CREDENTIAL_NAME_PATTERNS)


def iter_files(include_env: bool):
    for path in ROOT.rglob("*"):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.suffix.lower() in SKIP_SUFFIXES:
            continue
        if path.name in ENV_FILES and not include_env:
            continue
        if path.stat().st_size > 2 * 1024 * 1024:
            continue
        yield path


def is_placeholder(value: str) -> bool:
    low = value.lower()
    return any(marker in low for marker in PLACEHOLDER_MARKERS)


def scan_text(text: str) -> list[tuple[int, str, str]]:
    """Ищет секреты в тексте. Отдельно от файла — так проще тестировать."""
    findings: list[tuple[int, str, str]] = []
    for number, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        # Явная пометка «это тестовый вектор, не секрет» — иначе пришлось бы
        # держать список исключений по файлам и он бы гнил.
        if "noqa: secret" in line:
            continue
        for label, pattern in PATTERNS:
            match = pattern.search(line)
            if not match:
                continue
            value = match.group(match.lastindex or 0) if match.lastindex else match.group(0)
            if is_placeholder(str(value)):
                continue
            findings.append((number, label, stripped[:110]))
            break
    return findings


def scan_file(path: Path) -> list[tuple[int, str, str]]:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    return scan_text(text)


def main() -> int:
    parser = argparse.ArgumentParser(description="Поиск секретов в проекте")
    parser.add_argument("--all", action="store_true", help="включить .env в проверку")
    parser.add_argument("--quiet", action="store_true", help="печатать только проблемы")
    args = parser.parse_args()

    problems: list[str] = []
    for path in iter_files(include_env=args.all):
        if path.name in ALLOWLIST_NAMES:
            continue
        # Файлы с учётными данными проверяются по имени и по индексу git,
        # а не по содержимому: локально они обязаны существовать.
        if credential_like(path.name):
            continue
        for number, label, snippet in scan_file(path):
            problems.append(f"{path.relative_to(ROOT)}:{number}: {label} → {snippet}")

    # Файлы с паролями и ключами не должны попадать в индекс git вовсе.
    # Проверяем индекс, а не диск: файл мог быть удалён с диска, но остаться
    # в репозитории — тогда утечка уже произошла.
    tracked = git_tracked_files()
    if tracked is not None:
        for item in tracked:
            name = Path(item).name
            if item in {".env"} or credential_like(name):
                problems.append(
                    f"{item}: файл с учётными данными в индексе git — "
                    "уберите из индекса (git rm --cached) и смените секреты"
                )

    # .env в индексе git — это утечка всех ключей сразу.
    env_path = ROOT / ".env"
    if env_path.exists():
        env_tracked = tracked_by_git(env_path)
        if env_tracked and not any(p.startswith(".env:") for p in problems):
            problems.append(".env: файл в индексе git — удалите из индекса и смените все ключи")

    if problems:
        print("Найдены потенциальные секреты:\n")
        for item in problems:
            print(f"  {item}")
        print(f"\nВсего: {len(problems)}. Секреты храните в окружении, не в коде.")
        return 1

    if not args.quiet:
        print("Секретов в репозитории не найдено.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
