"""Скорость отдачи: сжатие текста и кэш для статики.

Две вещи, из-за которых страница «тяжёлая» на медленном канале:

1. HTML и CSS уходили как есть. 35 КБ стилей и 18 КБ разметки сжимаются
   в 5–8 раз, а браузер распаковывает их на своей стороне бесплатно.
2. У `/static` не было `Cache-Control`. Формально работал ETag, но браузер
   всё равно переспрашивал каждый файл при каждом переходе — на канале
   с задержкой в секунды это заметно.

Сжимаем только текст. JPEG и WOFF2 уже сжаты: гонять их через gzip —
это тратить процессор песочницы и ничего не выигрывать.
"""

from __future__ import annotations

import gzip

from starlette.types import ASGIApp, Message, Receive, Scope, Send

# Что имеет смысл сжимать. Всё остальное (jpeg, woff2, ico) отдаём как есть.
COMPRESSIBLE = (
    b"text/",
    b"application/json",
    b"application/javascript",
    b"application/xml",
    b"image/svg+xml",
)

MIN_SIZE = 800  # мельче — заголовки дороже выигрыша
STATIC_CACHE = "public, max-age=3600"


class PerfMiddleware:
    """Сжатие текстовых ответов + заголовок кэша для статики."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path: str = scope.get("path", "")
        is_static = path.startswith("/static/")
        is_head = scope.get("method") == "HEAD"

        accepts_gzip = False
        for name, value in scope.get("headers", []):
            if name == b"accept-encoding":
                accepts_gzip = b"gzip" in value.lower()
                break

        state: dict[str, object] = {"compress": False}

        async def send_wrapper(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = list(message.get("headers", []))

                if is_static:
                    headers = [(k, v) for k, v in headers if k.lower() != b"cache-control"]
                    headers.append((b"cache-control", STATIC_CACHE.encode()))

                content_type = b""
                encoded = False
                for name, value in headers:
                    lowered = name.lower()
                    if lowered == b"content-type":
                        content_type = value.lower()
                    elif lowered == b"content-encoding":
                        encoded = True

                texty = any(marker in content_type for marker in COMPRESSIBLE)
                if accepts_gzip and texty and not encoded and not is_head:
                    state["compress"] = True

                message["headers"] = headers
                state["start"] = message
                if state["compress"]:
                    return  # стартовый пакет отправим после сжатия
                await send(message)
                return

            if message["type"] != "http.response.body":
                await send(message)
                return

            if not state["compress"]:
                await send(message)
                return

            buffer: bytearray = state.setdefault("buffer", bytearray())  # type: ignore[assignment]
            buffer.extend(message.get("body", b""))
            if message.get("more_body"):
                return

            raw = bytes(buffer)
            start = state["start"]
            assert isinstance(start, dict)

            if len(raw) < MIN_SIZE:
                # Мелкий ответ: сжатие не окупается, отдаём исходный размер.
                await send(start)
                await send({"type": "http.response.body", "body": raw, "more_body": False})
                return

            packed = gzip.compress(raw, compresslevel=6)
            headers = [
                (k, v)
                for k, v in start.get("headers", [])
                if k.lower() not in (b"content-length", b"content-encoding")
            ]
            headers.append((b"content-encoding", b"gzip"))
            headers.append((b"content-length", str(len(packed)).encode()))
            headers.append((b"vary", b"Accept-Encoding"))

            await send(
                {
                    "type": "http.response.start",
                    "status": start["status"],
                    "headers": headers,
                }
            )
            await send({"type": "http.response.body", "body": packed, "more_body": False})

        await self.app(scope, receive, send_wrapper)
