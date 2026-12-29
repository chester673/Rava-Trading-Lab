"""Request body size limiting middleware."""
from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any

from starlette.datastructures import Headers
from starlette.exceptions import HTTPException


class RequestSizeLimitMiddleware:
    """Reject request bodies before they can be fully buffered by the app."""

    def __init__(self, app: Callable[..., Awaitable[Any]], max_bytes: int) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: dict[str, Any], receive: Callable[..., Awaitable[Any]], send: Callable[..., Awaitable[Any]]) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        content_length = Headers(raw=scope.get("headers", [])).get("content-length")
        if content_length is not None:
            try:
                declared_length = int(content_length)
            except ValueError:
                await self._send_json(send, 400, "invalid content length")
                return
            if declared_length > self.max_bytes:
                await self._send_json(send, 413, "request body too large")
                return

        received_bytes = 0

        async def limited_receive() -> dict[str, Any]:
            nonlocal received_bytes
            message = await receive()
            if message.get("type") == "http.request":
                chunk = message.get("body", b"")
                received_bytes += len(chunk)
                if received_bytes > self.max_bytes:
                    raise HTTPException(status_code=413, detail="request body too large")
            return message

        await self.app(scope, limited_receive, send)

    @staticmethod
    async def _send_json(send: Callable[..., Awaitable[Any]], status_code: int, detail: str) -> None:
        body = ('{"detail":"' + detail + '"}').encode("ascii")
        await send(
            {
                "type": "http.response.start",
                "status": status_code,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode("ascii")),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})
