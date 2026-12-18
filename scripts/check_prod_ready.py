"""Проверка готовности к публикации: что включить, что закрыть перед хостингом.

Скрипт ничего не меняет — только читает `.env`, базу и файлы, и печатает
список: критично / желательно / ок. Запускать перед выкладкой и после смены
конфигурации.

    .venv/bin/python -m scripts.check_prod_ready

Секреты не печатаются: проверяется только длина, наличие и формат.
"""
from __future__ import annotations

import os
import re
import stat
import sys
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
ENV_FILE = BASE / ".env"
DB_FILE = BASE / "bakery.db"

CRITICAL: list[str] = []
WARN: list[str] = []
OK: list[str] = []


def crit(message: str) -> None:
    CRITICAL.append(message)


def warn(message: str) -> None:
    WARN.append(message)


def ok(message: str) -> None:
    OK.append(message)


def read_env() -> dict[str, str]:
    values: dict[str, str] = {}
    if not ENV_FILE.exists():
        return values
    for line in ENV_FILE.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        values[key.strip()] = value.strip()
    return values


def check_env_mode(env: dict[str, str]) -> None:
    mode = env.get("APP_ENV", "dev").lower()
    if mode != "prod":
        crit(f"APP_ENV={mode} — на боевом сервере нужно APP_ENV=prod (иначе cookie без Secure, нет __Host-, отладка разрешена)")
    else:
        ok("APP_ENV=prod")

    if env.get("DEBUG", "false").lower() in ("1", "true", "yes"):
        crit("DEBUG включён — трассировки и внутренние детали утекут пользователю")


def check_keys(env: dict[str, str]) -> None:
    secret = env.get("SECRET_KEY", "")
    if not secret:
        crit("SECRET_KEY не задан — в проде приложение не стартует")
    elif len(secret) < 43:
        crit(f"SECRET_KEY короче 43 символов ({len(secret)}) — слабый ключ подписи")
    else:
        ok("SECRET_KEY нужной длины")

    for name, hint in (
        ("TOTP_ENCRYPTION_KEY", "секреты TOTP"),
        ("PII_ENCRYPTION_KEY", "персональные данные"),
    ):
        value = env.get(name, "")
        if not value:
            crit(f"{name} не задан — в проде {hint} останутся без своего ключа (fail-closed: не стартует)")
        elif len(value) < 40:
            warn(f"{name} подозрительно короткий")
        else:
            ok(f"{name} задан")


def check_hosts(env: dict[str, str]) -> None:
    raw = env.get("TRUSTED_HOSTS", "")
    hosts = [h.strip() for h in raw.split(",") if h.strip()]
    if not hosts:
        crit("TRUSTED_HOSTS пуст — в проде приложение не стартует")
        return

    wildcard = [h for h in hosts if h.startswith("*.")]
    tunnels = [h for h in hosts if any(t in h for t in ("trycloudflare", "ngrok", "loca.lt", "lhr.life", "localhost.run"))]
    local = [h for h in hosts if h in ("localhost", "127.0.0.1", "testserver")]

    if wildcard:
        crit("TRUSTED_HOSTS содержит шаблоны " + ", ".join(wildcard) + " — любой поддомен пройдёт проверку Host")
    if tunnels:
        crit("TRUSTED_HOSTS содержит туннели (" + ", ".join(tunnels[:3]) + ") — домен, который может занять кто угодно")
    if local:
        warn("TRUSTED_HOSTS содержит localhost/127.0.0.1 — на боевом домене это лишнее")
    if not (wildcard or tunnels):
        ok("TRUSTED_HOSTS — только свои домены")


def check_admin_perimeter(env: dict[str, str]) -> None:
    if not env.get("ADMIN_ALLOWED_NETWORKS", "").strip():
        crit("ADMIN_ALLOWED_NETWORKS пуст — админка отвечает всему интернету")
    else:
        ok("ADMIN_ALLOWED_NETWORKS задан")

    if not env.get("ADMIN_HOST", "").strip():
        warn("ADMIN_HOST не задан — панель на том же домене, что витрина")
    else:
        ok("ADMIN_HOST задан")

    if env.get("ADMIN_BASE_PATH", "/admin") in ("/admin", "/administrator", "/wp-admin"):
        warn("ADMIN_BASE_PATH стандартный — сканеры пробуют его первым")
    else:
        ok("ADMIN_BASE_PATH нестандартный")

    if env.get("REQUIRE_ADMIN_2FA", "false").lower() not in ("1", "true", "yes"):
        warn("REQUIRE_ADMIN_2FA выключен — админ без второго фактора сможет открыть панель")
    else:
        ok("REQUIRE_ADMIN_2FA включён")

    if env.get("TRUST_PROXY", "").lower() not in ("1", "true", "yes") and env.get("APP_ENV") == "prod":
        warn("TRUST_PROXY выключен, но в проде обычно есть прокси — либо включите, либо проверьте IP-адресацию")


def check_files() -> None:
    for path, name in ((ENV_FILE, ".env"), (DB_FILE, "bakery.db")):
        if not path.exists():
            continue
        mode = stat.S_IMODE(path.stat().st_mode)
        if mode & 0o077:
            crit(f"{name} доступен группе/другим (права {oct(mode)}) — нужно 600")
        else:
            ok(f"{name} права {oct(mode)}")

    backups = sorted((BASE / "backups").glob("*.enc")) if (BASE / "backups").exists() else []
    if not backups:
        warn("нет ни одной резервной копии в backups/ — восстановиться будет не из чего")
    else:
        newest = max(backups, key=lambda p: p.stat().st_mtime)
        ok(f"резервные копии есть: {len(backups)}, свежая — {newest.name}")

    if (BASE / "ДОСТУП-АДМИНА.txt").exists():
        warn("рядом с сайтом лежит файл с паролем админа (ДОСТУП-АДМИНА.txt) — на боевом сервере его быть не должно")


def check_database() -> None:
    try:
        from app.config import settings  # noqa: F401
        from app.db import SessionLocal
        from app.models import STAFF_ROLE_SUPERADMIN, STAFF_ROLES, User
    except Exception as exc:  # noqa: BLE001
        warn(f"не удалось открыть базу: {exc}")
        return

    from sqlalchemy import select

    from app import passkeys
    from app.security import verify_password

    # Пароли, которые опубликованы в документации (README, demo_setup) и потому
    # заведомо не годятся для боевого сайта. Своих реальных паролей здесь нет:
    # они читаются из файла доступов ниже.
    demo_passwords = ["Kroshka-Demo-2026"]
    access = BASE / "ДОСТУП-АДМИНА.txt"
    if access.exists():
        match = re.search(r"пароль:\s*(\S+)", access.read_text(encoding="utf-8"))
        if match:
            demo_passwords.append(match.group(1))

    with SessionLocal() as db:
        admins = db.scalars(select(User).where(User.role == "admin")).all()
        if not admins:
            crit("в базе нет ни одного администратора — панель недоступна")
            return
        superadmins = [
            a for a in admins if (a.staff_role or STAFF_ROLE_SUPERADMIN) == STAFF_ROLE_SUPERADMIN
        ]
        if len(superadmins) > 2:
            warn(f"суперадминистраторов больше двух ({len(superadmins)}) — оставьте одного-двух")
        ok(f"сотрудников: {len(admins)}, из них суперадминистраторов: {len(superadmins)}")

        for admin in admins:
            email = admin.email_plain or "?"
            if admin.staff_role not in STAFF_ROLES:
                crit(f"у сотрудника {email} неизвестная должность {admin.staff_role!r} — прав не будет")
            if any(verify_password(p, admin.password_hash)[0] for p in demo_passwords if p):
                crit(f"пароль админа {email} — демонстрационный из файла/истории; на боевом сайте сменить")
            if not admin.totp_enabled:
                has_key = passkeys.AVAILABLE and passkeys.count_for_user(db, admin.id) > 0
                if not has_key:
                    crit(f"у админа {email} нет второго фактора (ни TOTP, ни passkey)")
                else:
                    ok(f"у админа {email} второй фактор — passkey")
            else:
                ok(f"у админа {email} второй фактор — TOTP")


def main() -> int:
    env = read_env()
    check_env_mode(env)
    check_keys(env)
    check_hosts(env)
    check_admin_perimeter(env)
    check_files()
    check_database()

    print("КРИТИЧНО — без этого не выкладывать:")
    if CRITICAL:
        for item in CRITICAL:
            print("  ✗", item)
    else:
        print("  ✓ критичных проблем нет")
    print("\nЖЕЛАТЕЛЬНО:")
    if WARN:
        for item in WARN:
            print("  ·", item)
    else:
        print("  · замечаний нет")
    print("\nВ ПОРЯДКЕ:")
    for item in OK:
        print("  ✓", item)

    print(f"\nИтог: критично {len(CRITICAL)}, предупреждений {len(WARN)}")
    return 1 if CRITICAL else 0


if __name__ == "__main__":
    sys.exit(main())
