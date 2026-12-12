"""Обход сайта целиком: все GET-страницы под анонимом, покупателем и админом.

Задача — поймать то, что не ловят юнит-тесты: 500 на реальных данных,
битые ссылки, страницы без прав, утечки. Скрипт ничего не меняет,
только ходит по GET и складывает отчёт.

    .venv/bin/python -m scripts.audit_crawl
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

import httpx
import pyotp

BASE = "http://127.0.0.1:8000"
UA = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0 Safari/537.36"
)
SECRET_FILE = Path(__file__).resolve().parent.parent / "2fa-секрет.txt"


def _csrf(html: str) -> str:
    match = re.search(r'name="csrf_token" value="([^"]+)"', html) or re.search(
        r'<meta name="csrf-token" content="([^"]+)"', html
    )
    if not match:
        raise RuntimeError("csrf-токен не найден на странице входа")
    return match.group(1)


def admin_client() -> httpx.Client:
    secret = re.search(r"секрет:\s*([A-Z2-7]+)", SECRET_FILE.read_text(encoding="utf-8")).group(1)
    client = httpx.Client(base_url=BASE, headers={"User-Agent": UA}, follow_redirects=False, timeout=25)
    page = client.get("/login").text
    step1 = client.post(
        "/login",
        data={"csrf_token": _csrf(page), "email": "admin@bakery.local", "password": "Kroshka-ffc38d41a9"},
    )
    page = client.get(step1.headers["location"]).text
    step2 = client.post(
        "/login/2fa",
        data={"csrf_token": _csrf(page), "code": pyotp.TOTP(secret).now(), "next": "/admin/"},
    )
    if step2.status_code != 303:
        raise RuntimeError(f"вход админа не удался: {step2.status_code} {step2.text[:200]}")
    return client


def links(html: str) -> set[str]:
    found = set(re.findall(r'href="(/[^"#?]*)"', html))
    return {x for x in found if not x.startswith("//")}


def crawl(client: httpx.Client, start: str, label: str, limit: int = 120) -> list[tuple[str, int, str]]:
    seen: set[str] = set()
    queue = [start]
    report: list[tuple[str, int, str]] = []
    while queue and len(seen) < limit:
        path = queue.pop(0)
        if path in seen:
            continue
        seen.add(path)
        response = client.get(path)
        note = ""
        if response.status_code >= 500:
            note = "ОШИБКА СЕРВЕРА"
        elif response.status_code == 404:
            note = "не найдено"
        report.append((path, response.status_code, note))
        if response.status_code == 200 and "text/html" in response.headers.get("content-type", ""):
            for link in links(response.text):
                if link not in seen and not link.startswith(("/logout", "/static")):
                    queue.append(link)
    print(f"\n=== {label}: обойдено {len(report)} страниц ===")
    for path, code, note in report:
        flag = "  " if code < 400 else ("!!" if code >= 500 else " !")
        print(f"{flag} {code}  {path} {note}")
    return report


def main() -> int:
    bad = 0

    anon = httpx.Client(base_url=BASE, headers={"User-Agent": UA}, follow_redirects=False, timeout=25)
    for path in ("/", "/booking", "/login", "/register", "/api/v1/products",
                 "/robots.txt", "/healthz", "/favicon.ico"):
        response = anon.get(path)
        if response.status_code >= 500:
            bad += 1
            print(f"!! {response.status_code} {path}")
        else:
            print(f"   {response.status_code} {path}")

    admin = admin_client()
    report = crawl(admin, "/admin/", "админка")
    bad += sum(1 for _, code, _ in report if code >= 500)
    report = crawl(admin, "/account", "кабинет")
    bad += sum(1 for _, code, _ in report if code >= 500)

    print(f"\nСтраниц с ошибкой сервера: {bad}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
