#!/usr/bin/env python3
"""Оценка защищённости по методике 7К (см. docs/МЕТОДИКА-7К.md).

Скрипт ничего не меняет: только читает репозиторий и дёргает сайт.
Каждая проверка — это факт, а не мнение: код ответа, заголовок, результат
поиска. Оценка контура = доля пройденных проверок × 10, итог — среднее
по семи контурам.

    .venv/bin/python -m scripts.security_score
    .venv/bin/python -m scripts.security_score --base https://example.com

Для проверок, требующих входа (флаги cookie, панель за вторым фактором),
задайте переменные:
    SCORE_ADMIN_EMAIL, SCORE_ADMIN_PASSWORD, SCORE_TOTP_SECRET
"""
from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parent.parent
BASE_DEFAULT = "https://kroshka.onrender.com"

CONTOURS = [
    ("К1", "Аутентификация и сессии"),
    ("К2", "Доступ и роли"),
    ("К3", "Ввод и вывод"),
    ("К4", "Данные"),
    ("К5", "Сеть и транспорт"),
    ("К6", "Устойчивость"),
    ("К7", "Эксплуатация"),
]


@dataclass
class Result:
    contour: str
    title: str
    ok: bool | None  # None — не проверялось (нет данных)
    note: str = ""


@dataclass
class Audit:
    base: str
    results: list[Result] = field(default_factory=list)

    def add(self, contour: str, title: str, ok: bool | None, note: str = "") -> None:
        self.results.append(Result(contour, title, ok, note))

    def score(self) -> list[tuple[str, str, int, int, float]]:
        out = []
        for code, name in CONTOURS:
            rows = [r for r in self.results if r.contour == code and r.ok is not None]
            passed = sum(1 for r in rows if r.ok)
            out.append((code, name, len(rows), passed, round(10 * passed / len(rows), 1) if rows else 0.0))
        return out

    def overall(self) -> float:
        """Среднее только по контурам с применимыми проверками.

        Контур, который целиком пропущен из-за отсутствия учётных данных, —
        «не измерен», а не провал. Иначе отчёт искусственно занижал результат.
        """
        applicable = [score for _code, _name, total, _passed, score in self.score() if total]
        return round(sum(applicable) / len(applicable), 1) if applicable else 0.0


def _client(base: str) -> httpx.Client:
    return httpx.Client(timeout=40, follow_redirects=False, headers={"User-Agent": "7k-audit/1.0"})


def check_repo(audit: Audit) -> None:
    """Проверки по локальному репозиторию: код, конфиги, тесты."""
    templates = list((ROOT / "app" / "templates").rglob("*.html"))
    joined = "\n".join(p.read_text(encoding="utf-8") for p in templates)

    audit.add("К3", "В шаблонах нет |safe и Markup", "|safe" not in joined and "Markup" not in joined)

    bad = []
    for m in re.finditer(r"(<form\b[^>]*>)(.*?)</form>", joined, re.S | re.I):
        opening, body = m.group(1).lower(), m.group(2).lower()
        has_secret = 'type="password"' in body or 'name="password"' in body
        if has_secret and 'method="post"' not in opening:
            bad.append(opening[:60])
    audit.add("К3", "Ни одна форма с паролем не отправляется GET", not bad, f"нарушений: {len(bad)}")

    gitignore = (ROOT / ".gitignore").read_text(encoding="utf-8")
    audit.add("К4", ".env, база и файлы доступов в .gitignore",
              ".env" in gitignore and (".db" in gitignore) and "ДОСТУП" in gitignore)

    audit.add("К7", "Есть политика раскрытия (SECURITY.md)", (ROOT / "SECURITY.md").exists())
    audit.add("К7", "Автообновление зависимостей (dependabot.yml)", (ROOT / ".github" / "dependabot.yml").exists())
    audit.add("К7", "Мониторинг доступности (health.yml)", (ROOT / ".github" / "workflows" / "health.yml").exists())
    audit.add("К7", "API описан (openapi.yaml/json)",
              (ROOT / "openapi.yaml").exists() and (ROOT / "openapi.json").exists())


def check_live(audit: Audit, base: str, creds: dict[str, str] | None) -> None:
    c = _client(base)

    # --- К5: сеть и транспорт ---
    r = c.get(base + "/")
    h = {k.lower(): v for k, v in r.headers.items()}
    audit.add("К5", "HTTPS отвечает 200", r.status_code == 200, f"код {r.status_code}")
    audit.add("К5", "HSTS", "strict-transport-security" in h, h.get("strict-transport-security", "нет"))
    csp = h.get("content-security-policy", "")
    audit.add("К5", "CSP с nonce", "nonce-" in csp and "default-src" in csp)
    audit.add("К5", "X-Frame-Options: DENY", h.get("x-frame-options", "").upper() == "DENY")
    audit.add("К5", "X-Content-Type-Options: nosniff", h.get("x-content-type-options", "") == "nosniff")
    audit.add("К5", "Referrer-Policy задан", "referrer-policy" in h)
    audit.add("К5", "Permissions-Policy задан", "permissions-policy" in h)
    audit.add("К5", "Схема API не отдаётся", c.get(base + "/docs").status_code == 404 and c.get(base + "/openapi.json").status_code == 404)
    audit.add("К5", "robots.txt закрывает индексацию", "Disallow: /" in c.get(base + "/robots.txt").text)

    # --- К2: доступ ---
    audit.add("К2", "Панель анониму отдаёт 404", c.get(base + "/admin").status_code == 404)
    audit.add("К2", "Кабинет анониму не открывается", c.get(base + "/account").status_code in (303, 404))
    audit.add("К2", "Заявка без входа не создаётся", c.post(base + "/orders", data={"qty_1": "1"}).status_code in (303, 401, 403))

    # --- К3: ввод ---
    login = c.get(base + "/login")
    tok = re.search(r'name="csrf_token" value="([^"]+)"', login.text)
    r_no_csrf = c.post(base + "/login", data={"email": "a@b.c", "password": "x"})
    audit.add("К3", "POST без CSRF-токена отклоняется", r_no_csrf.status_code == 403, f"код {r_no_csrf.status_code}")
    audit.add("К3", "Форма входа содержит CSRF-токен", tok is not None)

    # --- К6: устойчивость ---
    r = c.get(base + "/wp-admin")
    audit.add("К6", "Чужие админ-пути отдают 404", r.status_code == 404)

    # --- К1: аутентификация (нужны учётные данные) ---
    if not creds:
        audit.add("К1", "Флаги cookie сессии", None, "нужны SCORE_ADMIN_* для входа")
        audit.add("К1", "Второй фактор обязателен для админа", None, "нужны SCORE_ADMIN_*")
        audit.add("К1", "Панель доступна только после второго фактора", None, "нужны SCORE_ADMIN_*")
        return

    s = httpx.Client(timeout=40, follow_redirects=False)
    t = re.search(r'name="csrf_token" value="([^"]+)"', s.get(base + "/login").text).group(1)
    r = s.post(base + "/login", data={"csrf_token": t, "email": creds["email"], "password": creds["password"]})
    audit.add("К1", "Вход по паролю ведёт на второй фактор", r.status_code == 303 and "/login/2fa" in (r.headers.get("location") or ""),
              f"код {r.status_code}")

    page = s.get(base + "/login/2fa")
    t2 = re.search(r'name="csrf_token" value="([^"]+)"', page.text)
    if t2 and creds.get("totp"):
        import pyotp

        code = pyotp.TOTP(creds["totp"]).now()
        r = s.post(base + "/login/2fa", data={"csrf_token": t2.group(1), "code": code, "next": "/admin/"})
        cookie = "; ".join(v for k, v in r.headers.multi_items() if k.lower() == "set-cookie")
        low = cookie.lower()
        audit.add("К1", "Cookie: Secure + HttpOnly + SameSite", "secure" in low and "httponly" in low and "samesite" in low)
        audit.add("К1", "Префикс cookie __Host-", "__host-" in low, cookie[:40])
        audit.add("К1", "После второго фактора панель открывается", s.get(base + "/admin/").status_code == 200)


def main() -> int:
    ap = argparse.ArgumentParser(description="Оценка защищённости по методике 7К")
    ap.add_argument("--base", default=BASE_DEFAULT, help="адрес сайта")
    ap.add_argument("--json", action="store_true", help="вывести результат в JSON")
    args = ap.parse_args()

    import os

    creds = None
    if os.getenv("SCORE_ADMIN_EMAIL") and os.getenv("SCORE_ADMIN_PASSWORD"):
        creds = {
            "email": os.environ["SCORE_ADMIN_EMAIL"],
            "password": os.environ["SCORE_ADMIN_PASSWORD"],
            "totp": os.getenv("SCORE_TOTP_SECRET", ""),
        }

    audit = Audit(base=args.base)
    check_repo(audit)
    check_live(audit, args.base, creds)

    rows = audit.score()
    print(f"\nОценка защищённости — {args.base}\n")
    print(f"{'Контур':34} {'Проверок':>9} {'Пройдено':>9} {'Оценка':>7}")
    print("-" * 62)
    for code, name, n, ok, sc in rows:
        shown = f"{sc:.1f}" if n else "н/д"
        print(f"{code + '. ' + name:34} {n:>9} {ok:>9} {shown:>7}")
    overall = audit.overall()
    print("-" * 62)
    print(f"{'ИТОГО':34} {'':>9} {'':>9} {overall:>7.1f} / 10\n")
    print("Это автоматическая часть: проверки, которые можно сделать кодом.")
    print("Остальные пункты методики (бэкапы, периметр по IP, passkey) требуют")
    print("ручной оценки — см. docs/ЗАЩИТА-ПРОЕКТА.md.\n")

    failed = [r for r in audit.results if r.ok is False]
    if failed:
        print("Не пройдено:")
        for r in failed:
            print(f"  - [{r.contour}] {r.title}" + (f" — {r.note}" if r.note else ""))
        print()

    skipped = [r for r in audit.results if r.ok is None]
    if skipped:
        print("Не проверялось автоматически (нужны учётные данные):")
        for r in skipped:
            print(f"  - [{r.contour}] {r.title}")
        print()

    return 0 if overall >= 8.0 else 1


if __name__ == "__main__":
    sys.exit(main())
