"""Bounded HTTP body ingestion before FastAPI parses form fields or uploads.

FastAPI dependency injection resolves Form/File before endpoint CSRF/size checks.
Starlette's multipart parser may otherwise spool an arbitrarily large chunked
body when Content-Length is absent or dishonest. This outermost ASGI wrapper
rejects oversized requests BEFORE handing them to the form parser.

Bodies are spooled at 256 KiB so accepted multi-megabyte .eml uploads do not
consume equivalent in-memory buffers. The spool is closed on every exit path.
Never copy request contents to application logs, database, or audit trails.
"""
from __future__ import annotations

import asyncio
import tempfile
from collections.abc import Awaitable, Callable
from typing import Any

from .analysis import MAX_TOTAL_BYTES

# Preserve the existing 10 MiB sample budget and allowance for multipart
# boundaries/CSRF fields. Other endpoints accept only small forms/callbacks.
MAX_UPLOAD_REQUEST_BYTES = MAX_TOTAL_BYTES + 150_000
MAX_OTHER_REQUEST_BYTES = 256 * 1024
MAX_REQUEST_HEADER_BYTES = 32 * 1024
MAX_REQUEST_HEADERS = 128
STREAM_CHUNK_BYTES = 64 * 1024
MAX_UPLOAD_SECONDS = 120
MAX_OTHER_SECONDS = 30

Scope = dict[str, Any]
Receive = Callable[[], Awaitable[dict[str, Any]]]
Send = Callable[[dict[str, Any]], Awaitable[None]]


async def _error(send: Send, status: int, message: bytes) -> None:
    headers = [
        (b"content-type", b"text/plain; charset=utf-8"),
        (b"content-length", str(len(message)).encode("ascii")),
        (b"cache-control", b"no-store"),
        (b"x-content-type-options", b"nosniff"),
        (b"x-frame-options", b"DENY"),
        (b"content-security-policy", b"default-src 'none'"),
    ]
    await send({"type": "http.response.start", "status": status,
                "headers": headers})
    await send({"type": "http.response.body", "body": message,
                "more_body": False})


class RequestBodyLimitMiddleware:
    """Fail closed on huge/indefinite HTTP bodies, including chunked requests.

    GET/HEAD/OPTIONS/DELETE have no body-consuming routes in Filter Vision.
    Reject declared bodies on these methods and let the inner app handle the
    ordinary bodyless requests without buffering. All POST/PUT/PATCH requests
    are bounded before parser-dependent FastAPI route dispatch.
    """

    def __init__(self, app: Any):
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        method = scope.get("method", "GET").upper()
        headers = scope.get("headers", [])
        if (len(headers) > MAX_REQUEST_HEADERS
                or sum(len(k) + len(v) for k, v in headers) > MAX_REQUEST_HEADER_BYTES):
            await _error(send, 431, b"Request headers too large")
            return

        hosts = [value for name, value in headers if name.lower() == b"host"]
        # Never choose the first of several inconsistent Host values.
        # The downstream allowlist and origin checks must see one identity.
        if len(hosts) != 1 or not hosts[0] or len(hosts[0]) > 255:
            await _error(send, 400, b"Invalid Host header")
            return
        lengths = [value for name, value in headers if name.lower() == b"content-length"]
        encodings = [value for name, value in headers if name.lower() == b"transfer-encoding"]
        if len(lengths) > 1 or (lengths and encodings):
            await _error(send, 400, b"Ambiguous request framing")
            return
        declared = None
        if lengths:
            if (not lengths[0] or len(lengths[0]) > 20
                    or not lengths[0].isascii() or not lengths[0].isdigit()):
                await _error(send, 400, b"Invalid Content-Length")
                return
            declared = int(lengths[0])

        mutating_with_body = method in ("POST", "PUT", "PATCH")
        if not mutating_with_body:
            if (declared and declared > 0) or encodings:
                await _error(send, 413, b"Request body not supported")
            else:
                await self.app(scope, receive, send)
            return

        upload = (method == "POST" and scope.get("path") in (
            "/analyze", "/analyze/headers/controls"))
        limit = MAX_UPLOAD_REQUEST_BYTES if upload else MAX_OTHER_REQUEST_BYTES
        deadline = MAX_UPLOAD_SECONDS if upload else MAX_OTHER_SECONDS
        if declared is not None and declared > limit:
            await _error(send, 413, b"Request too large")
            return

        # Store no more than the bounded request body; the multipart parser
        # only receives the replay after size checks finish successfully.
        with tempfile.SpooledTemporaryFile(max_size=256 * 1024, mode="w+b") as spool:
            consumed = 0
            try:
                async with asyncio.timeout(deadline):
                    while True:
                        message = await receive()
                        if message["type"] == "http.disconnect":
                            return
                        if message["type"] != "http.request":
                            await _error(send, 400, b"Invalid request body")
                            return
                        chunk = message.get("body", b"")
                        consumed += len(chunk)
                        if consumed > limit:
                            await _error(send, 413, b"Request too large")
                            return
                        spool.write(chunk)
                        if not message.get("more_body", False):
                            break
            except TimeoutError:
                await _error(send, 408, b"Request body timed out")
                return
            if declared is not None and consumed != declared:
                await _error(send, 400, b"Content-Length mismatch")
                return
            spool.seek(0)
            replay_finished = False

            async def replay() -> dict[str, Any]:
                nonlocal replay_finished
                if not replay_finished:
                    chunk = spool.read(STREAM_CHUNK_BYTES)
                    if not chunk or spool.tell() == consumed:
                        replay_finished = True
                    return {"type": "http.request", "body": chunk,
                            "more_body": not replay_finished}
                # Comply with ASGI once request body is consumed: block or
                # wait for the actual disconnect; do not busy-loop on empty
                # http.request messages.
                return await receive()

            await self.app(scope, replay, send)
