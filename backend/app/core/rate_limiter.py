"""In-memory sliding-window rate limiter and request size limit middleware."""

from __future__ import annotations

import threading
import time
from collections import defaultdict, deque
from typing import Deque, Dict, Tuple

from fastapi import Request
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from app.core.config import get_settings


class SlidingWindowRateLimiter:
    """Thread-safe per-client sliding-window rate limiter."""

    def __init__(self) -> None:
        self._hits: Dict[str, Deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()

    def check(self, key: str, limit: int, window_seconds: int) -> Tuple[bool, int, int]:
        """Return (allowed, remaining, retry_after_seconds)."""
        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            q = self._hits[key]
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= limit:
                retry_after = max(1, int(window_seconds - (now - q[0])) + 1)
                return False, 0, retry_after
            q.append(now)
            remaining = max(0, limit - len(q))
            return True, remaining, 0


rate_limiter = SlidingWindowRateLimiter()


class RequestGuardMiddleware(BaseHTTPMiddleware):
    """Enforces maximum payload size limits and sliding-window rate limiting."""

    async def dispatch(self, request: Request, call_next):
        settings = get_settings()

        # 0. Optional API key authentication (when CIPHERON_API_KEY is configured)
        expected_key = settings.cipheron_api_key.strip()
        if (
            expected_key
            and request.method != "OPTIONS"
            and not request.url.path.endswith(("/health", "/docs", "/openapi.json"))
        ):
            provided = request.headers.get("x-api-key", "").strip()
            if not provided:
                auth_header = request.headers.get("authorization", "").strip()
                if auth_header.lower().startswith("bearer "):
                    provided = auth_header[7:].strip()
            if provided != expected_key:
                return JSONResponse(
                    status_code=401,
                    content={
                        "error": "Unauthorized",
                        "detail": "Missing or invalid CIPHERON API key.",
                        "status_code": 401,
                    },
                )

        # 1. Request size limit check
        max_bytes = settings.cipheron_max_request_bytes
        content_length = request.headers.get("content-length")
        if content_length is not None:
            try:
                if int(content_length) > max_bytes:
                    return JSONResponse(
                        status_code=413,
                        content={
                            "error": "Payload Too Large",
                            "detail": f"Request body exceeds maximum allowed size of {max_bytes} bytes.",
                            "status_code": 413,
                        },
                    )
            except ValueError:
                return JSONResponse(
                    status_code=400,
                    content={
                        "error": "Bad Request",
                        "detail": "Invalid Content-Length header.",
                        "status_code": 400,
                    },
                )

        if request.method in ("POST", "PUT", "PATCH"):
            body = await request.body()
            if len(body) > max_bytes:
                return JSONResponse(
                    status_code=413,
                    content={
                        "error": "Payload Too Large",
                        "detail": f"Request body exceeds maximum allowed size of {max_bytes} bytes.",
                        "status_code": 413,
                    },
                )

        # 2. Sliding-window rate limit check (skip health probe so monitoring never blocks)
        if settings.cipheron_rate_limit_enabled and not request.url.path.endswith("/health"):
            client_ip = request.client.host if request.client else "unknown"
            allowed, remaining, retry_after = rate_limiter.check(
                client_ip,
                settings.cipheron_rate_limit_requests,
                settings.cipheron_rate_limit_window_seconds,
            )
            if not allowed:
                return JSONResponse(
                    status_code=429,
                    headers={"Retry-After": str(retry_after)},
                    content={
                        "error": "Too Many Requests",
                        "detail": (
                            f"Rate limit exceeded ({settings.cipheron_rate_limit_requests} requests "
                            f"per {settings.cipheron_rate_limit_window_seconds}s). Retry in {retry_after}s."
                        ),
                        "status_code": 429,
                    },
                )
            response = await call_next(request)
            response.headers["X-RateLimit-Limit"] = str(settings.cipheron_rate_limit_requests)
            response.headers["X-RateLimit-Remaining"] = str(remaining)
            response.headers["X-Content-Type-Options"] = "nosniff"
            response.headers["X-Frame-Options"] = "DENY"
            response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
            response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
            response.headers["Cache-Control"] = "no-store"
            return response

        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Cache-Control"] = "no-store"
        return response
