"""Pure ASGI Bearer-token authentication middleware (SSE / Streamable HTTP safe)."""

from __future__ import annotations

import hmac
import json
from typing import Any


class BearerAuthMiddleware:
    """Enforces Authorization: Bearer <key> on all HTTP requests except /health.

    Implemented as a raw ASGI middleware (never BaseHTTPMiddleware) so that
    long-lived Streamable HTTP / SSE responses are never buffered or cancelled.
    """

    def __init__(self, app: Any, *, api_key: str) -> None:
        if not api_key or len(api_key) < 16:
            raise ValueError("Refusing to start HTTP auth with missing or short API key.")
        self.app = app
        self._api_key = api_key

    async def _send_json(self, send: Any, status: int, payload: dict[str, Any], extra_headers: list[tuple[bytes, bytes]] | None = None) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers = [
            (b"content-type", b"application/json; charset=utf-8"),
            (b"content-length", str(len(body)).encode("ascii")),
            (b"cache-control", b"no-store"),
        ]
        if extra_headers:
            headers.extend(extra_headers)
        await send({"type": "http.response.start", "status": status, "headers": headers})
        await send({"type": "http.response.body", "body": body})

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path") or ""
        if path == "/health" and scope.get("method") in ("GET", "HEAD"):
            await self._send_json(
                send,
                200,
                {"status": "ok", "service": "muse-software-control"},
            )
            return

        auth_header = ""
        for k, v in scope.get("headers") or []:
            if k.lower() == b"authorization":
                auth_header = v.decode("latin-1").strip()
                break

        token = ""
        if auth_header.lower().startswith("bearer "):
            token = auth_header[7:].strip()

        if not token or not hmac.compare_digest(token.encode("utf-8"), self._api_key.encode("utf-8")):
            await self._send_json(
                send,
                401,
                {"error": "unauthorized", "message": "Valid Authorization: Bearer token required."},
                extra_headers=[(b"www-authenticate", b"Bearer")],
            )
            return

        await self.app(scope, receive, send)
