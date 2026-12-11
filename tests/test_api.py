"""JSON API каталога: только чтение, но границы проверяем как у обычного API."""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from tests.conftest import make_product


def test_list_returns_json(client: TestClient) -> None:
    make_product("hleb", "Хлеб", 245, 40)
    make_product("baget", "Багет", 195, 60)

    response = client.get("/api/v1/products")

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("application/json")
    body = response.json()
    assert body["total"] == 2
    assert [item["slug"] for item in body["items"]] == ["hleb", "baget"]
    assert body["items"][0]["price_cents"] == 245
    assert body["items"][0]["currency"] == "BYN"


def test_inactive_product_is_hidden(client: TestClient, db) -> None:
    from app.models import Product

    make_product("hleb", "Хлеб", 245, 40)
    db.query(Product).filter(Product.slug == "hleb").update({"is_active": False})
    db.commit()

    assert client.get("/api/v1/products").json()["total"] == 0
    assert client.get("/api/v1/products/hleb").status_code == 404


def test_single_product(client: TestClient) -> None:
    make_product("hleb", "Хлеб", 245, 40)

    response = client.get("/api/v1/products/hleb")

    assert response.status_code == 200
    body = response.json()
    assert body["name"] == "Хлеб"
    assert body["in_stock"] is True


def test_unknown_slug_is_404(client: TestClient) -> None:
    response = client.get("/api/v1/products/no-such-product")

    assert response.status_code == 404
    assert response.json()["error"] == "not_found"


@pytest.mark.parametrize("query", ["limit=abc", "limit=0", "limit=101", "offset=-1", "limit=1e3"])
def test_bad_pagination_is_400_without_pydantic_dump(client: TestClient, query: str) -> None:
    response = client.get(f"/api/v1/products?{query}")

    assert response.status_code == 400
    body = response.json()
    assert body["error"] == "invalid_parameter"
    # Никаких простыней pydantic: ни loc, ни type, ни input.
    assert "loc" not in body and "input" not in body


def test_pagination_slices(client: TestClient) -> None:
    for index in range(5):
        make_product(f"tovar-{index}", f"Товар {index}", 100 + index, 10)

    page = client.get("/api/v1/products?limit=2&offset=2").json()

    assert page["total"] == 5
    assert [item["slug"] for item in page["items"]] == ["tovar-2", "tovar-3"]


def test_api_needs_no_session(client: TestClient) -> None:
    """Публичное чтение не должно требовать cookie — иначе API бесполезен для клиентов."""
    make_product("hleb", "Хлеб", 245, 40)

    response = client.get("/api/v1/products", headers={"Cookie": ""})

    assert response.status_code == 200


def test_api_is_cacheable(client: TestClient) -> None:
    make_product("hleb", "Хлеб", 245, 40)

    response = client.get("/api/v1/products")

    assert "max-age" in response.headers.get("cache-control", "")
    assert response.headers["x-content-type-options"] == "nosniff"
