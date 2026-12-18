"""Ограничение размера тела запроса (DoS / «залил 50 МБ в форму»).

Зачем: `python-multipart` и парсер форм читают тело целиком в память. Без лимита
один запрос с `Content-Length: 52428800` на `/register` съедает 50 МБ RSS, а
десяток параллельных — валит процесс. Это не «взлом», но именно так локальная
LLM-атака и выглядит: не нашла дырку — залила мусором.

Что делаем:
  * быстрый отказ по заголовку `Content-Length` — тело даже не читаем;
  * для потоковой передачи без `Content-Length` (chunked) считаем байты в
    обёрнутом `receive` и обрываем чтение, как только превысили лимит.

Ответ — `413 Payload Too Large`. Никаких подробностей наружу: ни лимита, ни
стека, чтобы не подсказывать атакующему, где граница.

Лимит 1 МиБ с запасом покрывает наши формы: самая большая — заявка на несколько
позиций, это единицы килобайт.
"""
from __future__ import annotations

from starlette.responses import PlainTextResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

MAX_BODY_BYTES = 1024 * 1024  # 1 МиБ
_REJECT = PlainTextResponse("Payload Too Large", status_code=413)


class _TooLarge(Exception):
    """Внутренний сигнал: тело больше лимита. Наружу превращается в 413."""


class BodyLimitMiddleware:
    """Чистый ASGI-middleware: не мешает ни стримингу, ни статике."""

    def __init__(self, app: ASGIApp, max_bytes: int = MAX_BODY_BYTES) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        declared = self._content_length(scope)
        if declared is not None and declared > self.max_bytes:
            await _REJECT(scope, receive, send)
            return

        total = 0
        response_started = False

        async def limited_receive() -> Message:
            nonlocal total
            message = await receive()
            if message["type"] == "http.request":
                total += len(message.get("body", b""))
                if total > self.max_bytes:
                    raise _TooLarge
            return message

        async def tracking_send(message: Message) -> None:
            nonlocal response_started
            if message["type"] == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, limited_receive, tracking_send)
        except _TooLarge:
            # Тело начали читать уже внутри обработчика, но ответ ещё не ушёл —
            # значит, честно отвечаем 413 и ЗАВЕРШАЕМ запрос. Повторный raise после
            # отправки ответа создавал бы ложный 500/traceback в серверном журнале.
            if response_started:
                raise
            await _REJECT(scope, receive, send)
            return

    @staticmethod
    def _content_length(scope: Scope) -> int | None:
        for key, value in scope["headers"]:
            if key == b"content-length":
                try:
                    return int(value)
                except ValueError:
                    return None  # кривой заголовок — пусть разбирается парсер
        return None
