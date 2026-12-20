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
from markupsafe import escape
from urllib.parse import urlsplit, urlunsplit

from .config import settings

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


def _public(value: str) -> IPAddress | None:
    """Адрес, если он публичный. None для внутренних и служебных диапазонов."""
    address = parse_ip(value)
    if address is None:
        return None
    if address.is_private or address.is_loopback or address.is_link_local:
        return None
    if address.is_reserved or address.is_multicast or address.is_unspecified:
        return None
    return address


# Сколько хопов просматриваем справа налево, прежде чем сдаться.
_MAX_PROXY_HOPS = 3


def client_ip(request: Request) -> str:
    """IP клиента.

    X-Forwarded-For читаем ТОЛЬКО при TRUST_PROXY=1, т.е. когда приложение
    стоит за прокси.

    Адрес ищем СПРАВА налево и берём первый публичный. Почему не первый
    элемент и не последний — оба варианта проверены на живом Render:

      * первый элемент целиком принадлежит клиенту: прислав
        `X-Forwarded-For: 203.0.113.9`, любой выбирает себе IP, а с ним
        обходит лимиты по адресу и периметр админки;
      * последний элемент — внутренний адрес платформы (`10.29.152.133`),
        по нему нельзя ни ограничивать, ни расследовать.

    Настоящий адрес клиента прокси дописывает сам, и он оказывается правее
    всего, что прислал клиент, но левее внутренних хопов. Отсюда правило:
    идём справа налево, пропускаем приватные и служебные диапазоны, берём
    первый публичный. Подделанное клиентом значение остаётся левее и в ответ
    не попадает.

    Ограничение: если перед приложением несколько прокси с публичными
    адресами (CDN + сервер), вернётся адрес ближайшего — адрес CDN.
    """
    if settings.trust_proxy:
        xff = request.headers.get("x-forwarded-for")
        if xff:
            parts = [chunk.strip() for chunk in xff.split(",") if chunk.strip()]
            for value in reversed(parts[-_MAX_PROXY_HOPS:]):
                public = _public(value)
                if public is not None:
                    return str(public)
            if parts:
                # Все хопы приватные: берём последний, но только если это
                # действительно IP-адрес (строка из заголовка — недоверенный ввод).
                try:
                    return str(ipaddress.ip_address(parts[-1]))
                except ValueError:
                    return ""
    client = request.client
    raw = client.host if client else ""
    try:
        return str(ipaddress.ip_address(raw))
    except ValueError:
        return ""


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
    # markupsafe.escape — стандартный санитайзер: валидный хост (буквы, цифры,
    # точка, дефис, двоеточие) не меняется, спецсимволы экранируются.
    clean = str(escape(raw))
    if clean.startswith("["):  # IPv6 в скобках: [::1]:8000
        return clean.split("]", 1)[0].lstrip("[")
    return clean.split(":", 1)[0]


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
    # urlunsplit собирает origin из проверенных частей: схема — только http/https,
    # хост прошёл TrustedHostMiddleware и escape, порт — из того же Host.
    return urlunsplit((scheme, raw_host, "", "", ""))


def rp_id(request: Request) -> str:
    """Relying Party ID для WebAuthn: домен без схемы и порта."""
    # Хост берём из уже собранного origin: там схема и хост прошли проверку.
    return settings.webauthn_rp_id or urlsplit(request_origin(request)).hostname or ""
