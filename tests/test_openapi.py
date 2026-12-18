"""Спецификация OpenAPI не должна разъезжаться с кодом.

Проверяем в обе стороны:
  * каждый реальный маршрут приложения описан в openapi.json;
  * в спецификации нет «фантомных» эндпоинтов, которых нет в коде;
  * все `$ref` разрешаются;
  * каждый POST документирует `csrf_token` — иначе спецификация врала бы
    о том, что форму можно отправить без токена.

Если тест упал после добавления маршрута — не правьте json руками,
перегенерируйте: `.venv/bin/python -m scripts.dump_openapi`.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parent.parent
SPEC_PATH = ROOT / "openapi.json"
HTTP_METHODS = {"get", "post", "put", "patch", "delete"}


@pytest.fixture(scope="module")
def spec() -> dict[str, Any]:
    assert SPEC_PATH.is_file(), "openapi.json отсутствует — запустите scripts.dump_openapi"
    return json.loads(SPEC_PATH.read_text(encoding="utf-8"))


def _norm(path: str) -> str:
    """`/admin` и `/admin/` — один и тот же маршрут."""
    return path.rstrip("/") or "/"


def _iter_routes(routes, prefix: str = ""):
    """Starlette 1.x хранит include_router как отложенные обёртки — заходим внутрь."""
    from starlette.routing import Router

    for route in routes:
        yield route, prefix
        nested = getattr(route, "original_router", None)
        if nested is not None and isinstance(nested, Router):
            context = getattr(route, "include_context", None)
            child_prefix = prefix + (getattr(context, "prefix", "") or "")
            yield from _iter_routes(nested.routes, child_prefix)


def _app_endpoints() -> set[tuple[str, str]]:
    from app.main import app

    found: set[tuple[str, str]] = set()
    for route, prefix in _iter_routes(app.routes):
        methods = getattr(route, "methods", None)
        if not methods:
            continue  # Mount('/static') и прочее без методов
        # Starlette 1.x отдаёт строку ('GET'), старые версии — множество.
        if isinstance(methods, str):
            methods = {methods}
        for method in methods:
            if method.lower() not in HTTP_METHODS:
                continue
            found.add((method.lower(), _norm(prefix + route.path)))
    return found


def _spec_endpoints(spec: dict[str, Any]) -> set[tuple[str, str]]:
    found: set[tuple[str, str]] = set()
    for path, operations in spec["paths"].items():
        for method in operations:
            if method.lower() in HTTP_METHODS:
                found.add((method.lower(), _norm(path)))
    return found


def test_every_route_is_documented(spec: dict[str, Any]) -> None:
    missing = _app_endpoints() - _spec_endpoints(spec)
    assert not missing, (
        "эти маршруты есть в приложении, но не описаны в openapi.json: "
        f"{sorted(missing)}. Перегенерируйте: python -m scripts.dump_openapi"
    )


def test_no_phantom_endpoints(spec: dict[str, Any]) -> None:
    extra = _spec_endpoints(spec) - _app_endpoints()
    assert not extra, f"в openapi.json описаны несуществующие маршруты: {sorted(extra)}"


def test_all_refs_resolve(spec: dict[str, Any]) -> None:
    """Ни одна ссылка не должна вести в пустоту — иначе файл не откроется в Swagger."""
    def walk(node: Any, where: str) -> None:
        if isinstance(node, dict):
            ref = node.get("$ref")
            if isinstance(ref, str):
                assert ref.startswith("#/"), f"внешняя ссылка не поддерживается: {ref}"
                target: Any = spec
                for part in ref[2:].split("/"):
                    assert part in target, f"битая ссылка {ref} в {where}"
                    target = target[part]
            for key, value in node.items():
                walk(value, f"{where}/{key}")
        elif isinstance(node, list):
            for index, value in enumerate(node):
                walk(value, f"{where}/{index}")

    walk(spec, "#")


def test_every_post_documents_csrf(spec: dict[str, Any]) -> None:
    """Все изменяющие операции обязаны требовать csrf_token.

    Формы присылают его полем `csrf_token`, JSON-эндпоинты (passkeys) —
    заголовком `X-CSRF-Token`: fetch не умеет «поле формы». Проверяем, что
    в спецификации есть хотя бы один из двух вариантов, иначе она врёт.
    """
    problems: list[str] = []
    for path, operations in spec["paths"].items():
        post = operations.get("post")
        if post is None:
            continue
        headers = {
            p.get("name", "").lower()
            for p in post.get("parameters", [])
            if p.get("in") == "header"
        }
        body = post.get("requestBody", {}).get("content", {})
        form = body.get("application/x-www-form-urlencoded", {}).get("schema", {})
        ref = form.get("$ref", "")
        schema = spec["components"]["schemas"].get(ref.rsplit("/", 1)[-1], {})
        if "csrf_token" in schema.get("properties", {}):
            continue
        if "x-csrf-token" in headers:
            continue
        problems.append(f"{path}: нет ни csrf_token в теле, ни заголовка X-CSRF-Token")
    assert not problems, problems


def test_admin_routes_are_not_public(spec: dict[str, Any]) -> None:
    """Ни один админский маршрут не должен быть помечен как публичный."""
    problems: list[str] = []
    for path, operations in spec["paths"].items():
        if not path.startswith("/admin"):
            continue
        for method, op in operations.items():
            if method.lower() not in HTTP_METHODS:
                continue
            if not op.get("security"):
                problems.append(f"{method.upper()} {path}")
    assert not problems, f"админские маршруты без требования аутентификации: {problems}"


def test_spec_has_server_and_description(spec: dict[str, Any]) -> None:
    assert spec["openapi"].startswith("3.")
    assert spec["info"]["title"]
    assert spec["info"]["description"].strip()
    assert spec["servers"], "нужен хотя бы один server — иначе Swagger не знает адрес"
    assert spec["servers"][0]["url"].startswith("http")


def test_committed_files_match_generator() -> None:
    """Файлы в репозитории совпадают с тем, что генерирует код.

    Проверка набора путей (выше) ловит только новые/удалённые маршруты.
    А вот изменение описания, кода ответа или ограничений поля так не поймать:
    спецификация осталась бы с устаревшим текстом. Здесь сравниваем результат
    генератора с файлом целиком — расхождение означает, что файл забыли
    перегенерировать.
    """
    from scripts.dump_openapi import OUT_JSON, OUT_YAML, _yaml_dump, build_spec

    generated = build_spec()
    # Через JSON: в структуре есть кортежи (`enum`), в файле они уже списки.
    # Сравнивать надо то, что реально записано, а не питоновские типы.
    normalized = json.loads(json.dumps(generated))
    on_disk = json.loads(OUT_JSON.read_text(encoding="utf-8"))
    assert on_disk == normalized, (
        "openapi.json устарел: перегенерируйте `python -m scripts.dump_openapi`"
    )
    assert OUT_YAML.read_text(encoding="utf-8") == _yaml_dump(generated), (
        "openapi.yaml устарел: перегенерируйте `python -m scripts.dump_openapi`"
    )
