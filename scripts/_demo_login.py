"""Общий вход админа для скриптов аудита: пароль + TOTP с учётом анти-повтора.

Зачем отдельный модуль: сервер запрещает предъявлять один и тот же код дважды
в пределах 30-секундного окна (`totp_last_step`). Скрипты аудита логинятся
подряд, поэтому второй вход тем же кодом законно отклоняется. Здесь это
обрабатывается ожиданием следующего окна, а не отключением защиты.
"""
from __future__ import annotations

import os
import re
import time
from pathlib import Path

import httpx
import pyotp

BASE = "http://127.0.0.1:8000"
UA = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0 Safari/537.36"
)
ROOT = Path(__file__).resolve().parent.parent
SECRET_FILE = ROOT / "2fa-секрет.txt"
CREDENTIALS_FILE = ROOT / "ДОСТУП-АДМИНА.txt"

DEFAULT_ADMIN_EMAIL = "admin@bakery.local"


def _from_credentials_file() -> tuple[str, str]:
    """E-mail и пароль из `ДОСТУП-АДМИНА.txt`, если файл есть.

    Пароля в коде нет намеренно: раньше он был зашит строкой, то есть лежал
    в репозитории открытым текстом и переживал смену пароля. Файл создаётся
    `setup.sh`/`scripts.demo_setup` с правами 600 и в git не попадает.
    """
    if not CREDENTIALS_FILE.exists():
        return "", ""
    text = CREDENTIALS_FILE.read_text(encoding="utf-8")
    email = re.search(r"e-mail:\s*(\S+)", text)
    password = re.search(r"пароль:\s*(\S+)", text)
    return (email.group(1) if email else "", password.group(1) if password else "")


def admin_credentials() -> tuple[str, str]:
    """Порядок: переменные окружения → файл доступов → понятная ошибка.

    Ошибка вместо «молча дефолтный пароль»: скрипт аудита, который логинится
    неизвестно под кем, хуже, чем скрипт, который честно остановился.
    """
    file_email, file_password = _from_credentials_file()
    email = os.getenv("ADMIN_EMAIL", "").strip() or file_email or DEFAULT_ADMIN_EMAIL
    password = os.getenv("ADMIN_PASSWORD", "").strip() or file_password
    if not password:
        raise RuntimeError(
            "нет пароля админа: задайте ADMIN_PASSWORD или создайте ДОСТУП-АДМИНА.txt "
            "(./setup.sh либо python -m scripts.demo_setup)"
        )
    return email, password


def csrf(html: str) -> str:
    match = re.search(r'name="csrf_token" value="([^"]+)"', html) or re.search(
        r'<meta name="csrf-token" content="([^"]+)"', html
    )
    if not match:
        raise RuntimeError("csrf-токен не найден")
    return match.group(1)


def admin_secret() -> str:
    text = SECRET_FILE.read_text(encoding="utf-8")
    match = re.search(r"секрет:\s*([A-Z2-7]+)", text)
    if not match:
        raise RuntimeError(f"в {SECRET_FILE} нет секрета TOTP")
    return match.group(1)


def client() -> httpx.Client:
    return httpx.Client(base_url=BASE, headers={"User-Agent": UA}, follow_redirects=False, timeout=25)


def login_admin(c: httpx.Client | None = None, attempts: int = 3) -> httpx.Client:
    """Возвращает клиент с админской сессией. Ждёт новое окно TOTP при повторе."""
    client_ = c or client()
    secret = admin_secret()
    email, password = admin_credentials()

    step1 = client_.post(
        "/login",
        data={"csrf_token": csrf(client_.get("/login").text),
              "email": email, "password": password},
    )
    if step1.status_code != 303:
        raise RuntimeError(f"пароль админа не принят: {step1.status_code}")

    location = step1.headers["location"]
    for attempt in range(attempts):
        page = client_.get(location).text
        step2 = client_.post(
            "/login/2fa",
            data={"csrf_token": csrf(page), "code": pyotp.TOTP(secret).now(), "next": "/admin/"},
        )
        if step2.status_code == 303:
            return client_
        if step2.status_code == 429:
            raise RuntimeError("проверка кодов заблокирована: слишком много неудач")
        # Код уже израсходован в этом окне — ждём следующее.
        time.sleep(31 - int(time.time()) % 30)
        client_.get("/login")

    raise RuntimeError("не удалось войти админу: код отклоняется")
