import json
import math
import threading
import time
from collections import defaultdict, deque

from voiceguard.config import get_max_request_bytes, get_rate_limit_config


class _PayloadTooLargeError(Exception):
    """Raised internally when streamed request body exceeds max allowed bytes."""


async def _send_json_response(
    send,
    status_code: int,
    payload: dict,
    extra_headers: list[tuple[bytes, bytes]] | None = None,
) -> None:
    body = json.dumps(payload).encode("utf-8")
    headers = [
        (b"content-type", b"application/json"),
        (b"content-length", str(len(body)).encode("ascii")),
    ]
    if extra_headers:
        headers.extend(extra_headers)

    await send(
        {"type": "http.response.start", "status": status_code, "headers": headers}
    )
    await send({"type": "http.response.body", "body": body})


class RequestSizeLimitMiddleware:
    """Pure ASGI middleware rejecting payloads exceeding the configured byte limit."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        max_bytes = get_max_request_bytes()
        headers = dict(scope.get("headers", ()))
        content_length = headers.get(b"content-length")

        if content_length is not None:
            try:
                if int(content_length.decode("ascii")) > max_bytes:
                    await _send_json_response(
                        send,
                        413,
                        {"detail": "Request payload exceeds maximum allowed size."},
                    )
                    return
            except (UnicodeDecodeError, ValueError):
                await _send_json_response(
                    send,
                    400,
                    {"detail": "Invalid Content-Length header."},
                )
                return

        if scope.get("method") not in {"POST", "PUT", "PATCH"}:
            await self.app(scope, receive, send)
            return

        received_bytes = 0
        response_started = False

        async def tracked_receive():
            nonlocal received_bytes
            message = await receive()
            if message["type"] == "http.request":
                received_bytes += len(message.get("body", b""))
                if received_bytes > max_bytes:
                    raise _PayloadTooLargeError()
            return message

        async def tracked_send(message):
            nonlocal response_started
            if message["type"] == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, tracked_receive, tracked_send)
        except _PayloadTooLargeError:
            if not response_started:
                await _send_json_response(
                    send,
                    413,
                    {"detail": "Request payload exceeds maximum allowed size."},
                )


class RateLimitMiddleware:
    """Thread-safe single-process sliding-window ASGI rate limiter."""

    def __init__(self, app):
        self.app = app
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = defaultdict(deque)

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        limit, window_seconds = get_rate_limit_config()
        if limit <= 0 or scope.get("path") == "/health":
            await self.app(scope, receive, send)
            return

        client = scope.get("client")
        client_ip = client[0] if client else "unknown"
        now = time.monotonic()
        cutoff = now - window_seconds

        with self._lock:
            bucket = self._buckets[client_ip]
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(bucket) >= limit:
                retry_after = max(1, math.ceil(window_seconds - (now - bucket[0])))
                await _send_json_response(
                    send,
                    429,
                    {"detail": "Rate limit exceeded. Please retry later."},
                    extra_headers=[(b"retry-after", str(retry_after).encode("ascii"))],
                )
                return

            bucket.append(now)

        await self.app(scope, receive, send)
