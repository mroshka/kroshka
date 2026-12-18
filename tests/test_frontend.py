"""Живая корзина: app.js отдаётся, подключён с nonce, разметка на месте.

Скрипт не обязателен для работы сайта (форма отправляется и без него),
поэтому проверяем ровно три вещи: файл доступен, подключён с одноразовым
nonce из CSP, и в разметке витрины есть то, за что он цепляется.
"""
from __future__ import annotations

import re

from tests.conftest import make_product


def test_app_js_is_served(client):
    r = client.get("/static/app.js")
    assert r.status_code == 200
    assert "javascript" in r.headers.get("content-type", "")
    assert "data-cart-bar" in r.text
    assert "is-selected" in r.text


def test_app_js_is_linked_with_csp_nonce(client):
    r = client.get("/")
    nonce = r.headers["content-security-policy"].split("script-src 'nonce-")[1].split("'")[0]
    tags = re.findall(r"<script[^>]*>", r.text)
    linked = [t for t in tags if 'src="/static/app.js"' in t]
    assert linked, "app.js не подключён в base.html"
    assert f'nonce="{nonce}"' in linked[0], "у внешнего скрипта должен быть nonce из CSP"


def test_menu_markup_has_stepper_and_cart_bar(client):
    make_product()
    r = client.get("/")
    assert 'class="qty-btn"' in r.text
    assert 'data-step="-1"' in r.text and 'data-step="1"' in r.text
    assert "data-cart-bar" in r.text and "data-cart-text" in r.text
    assert "data-cart-error" in r.text
    assert 'data-price="' in r.text
