"""Сетевые помощники: «чей это IP» и «входит ли он в доверенный периметр».

Один модуль на всё приложение, потому что от правильного ответа зависит
сразу три вещи: лимиты попыток, список сетей админки и проверка origin
для passkey. Если каждый модуль читает X-Forwarded-For по-своему, рано или
поздно один из них начнёт верить подделке.
"""
from __future__ import annotations

import ipaddress
from collections.abc import Sequence

from fastapi import Request

from .config import settings

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


def client_ip(request: Request) -> str:
    """IP клиента.

    X-Forwarded-For читаем ТОЛЬКО при TRUST_PROXY=1, т.е. когда приложение
    стоит за прокси.

    Берём адрес с КОНЦА заголовка, а не с начала. Причина проверена на живом
    Render: прокси дописывает настоящий адрес клиента в конец, сохраняя то,
    что прислал клиент. То есть заголовок выглядит как
    «203.0.113.9, <настоящий IP>», где первый элемент подделывается одним
    curl-запросом. Читая начало, мы позволяли выбирать себе IP произвольно,
    а вместе с ним обходить лимиты по адресу и сетевой периметр админки.

    `TRUST_PROXY_HOPS` — сколько прокси дописывают заголовок (по умолчанию 1).
    Если прокси перезаписывает заголовок, как наш nginx (`$remote_addr`),
    в нём остаётся ровно один элемент, и результат тот же.
    """
    if settings.trust_proxy:
        xff = request.headers.get("x-forwarded-for")
        if xff:
            parts = [chunk.strip() for chunk in xff.split(",") if chunk.strip()]
            if parts:
                hops = max(1, settings.trust_proxy_hops)
                # -1 — последний (один прокси), -2 — предпоследний (два прокси).
                index = -hops if len(parts) >= hops else 0
                return parts[index][:45]
    return (request.client.host if request.client else "")[:45]


def parse_ip(value: str) -> IPAddress | None:
    try:
        return ipaddress.ip_address((value or "").strip())
    except ValueError:
        return None


def ip_allowed(ip: str, networks: Sequence[IPNetwork]) -> bool:
    """Пустой список = периметр не настроен, пускаем всех.

    Это осознанный компромисс: локальная разработка и демо должны работать
    без настройки. В проде список задаётся, и тогда чужой адрес получает 404.
    """
    if not networks:
        return True
    address = parse_ip(ip)
    if address is None:
        return False
    # IPv4-адрес, пришедший как ::ffff:1.2.3.4, сравниваем в исходном виде:
    # ipaddress сам приводит mapped-адрес к IPv4 при проверке.
    return any(address in network for network in networks)


def request_host(request: Request) -> str:
    """Host без порта, в нижнем регистре. Уже проверен TrustedHostMiddleware."""
    raw = (request.headers.get("host") or "").strip().lower()
    if raw.startswith("["):  # IPv6 в скобках: [::1]:8000
        return raw.split("]", 1)[0].lstrip("[")
    return raw.split(":", 1)[0]


def request_origin(request: Request) -> str:
    """Схема + хост + порт: ровно то, что браузер пришлёт в clientDataJSON.origin.

    Порт обязателен: на `http://localhost:8000` браузер пришлёт origin с портом,
    и сравнение со строкой без порта провалило бы каждую церемонию.
    """
    if settings.webauthn_origin:
        return settings.webauthn_origin
    scheme = request.url.scheme
    if settings.trust_proxy:
        proto = (request.headers.get("x-forwarded-proto") or "").split(",")[0].strip().lower()
        if proto in ("http", "https"):
            scheme = proto
    # В проде TLS почти всегда снимает прокси, и до приложения доходит http.
    # Без этой поправки origin получился бы `http://…`, а браузер присылает
    # `https://…` — и каждая церемония passkey падала бы на проверке origin.
    if settings.is_prod and scheme == "http":
        scheme = "https"
    raw_host = (request.headers.get("host") or "").strip().lower()
    if not raw_host:
        raw_host = request_host(request)
    return f"{scheme}://{raw_host}"


def rp_id(request: Request) -> str:
    """Relying Party ID для WebAuthn: домен без схемы и порта."""
    return settings.webauthn_rp_id or request_host(request)
