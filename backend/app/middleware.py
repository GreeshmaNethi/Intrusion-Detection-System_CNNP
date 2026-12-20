import time
from collections import defaultdict, deque
from fastapi import Request
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from app.config import settings


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Attach standard browser/API security headers to every HTTP response."""

    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        if settings.ENVIRONMENT == "production":
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        if request.url.path.startswith("/api/auth"):
            response.headers["Cache-Control"] = "no-store"
        return response


class RateLimitMiddleware(BaseHTTPMiddleware):
    """Sliding-window in-memory rate limiter per client IP and route bucket."""

    def __init__(self, app):
        super().__init__(app)
        self._hits: dict[tuple[str, str], deque[float]] = defaultdict(deque)

    async def dispatch(self, request: Request, call_next):
        client_host = request.client.host if request.client else "unknown"
        path = request.url.path

        if path == "/api/health" or client_host == "testclient":
            return await call_next(request)

        if path.startswith("/api/auth"):
            bucket = "auth"
            limit = settings.AUTH_RATE_LIMIT_PER_MIN
        elif path.startswith("/api/datasets/upload") or path.startswith("/api/detection/predict-csv"):
            bucket = "upload"
            limit = 25
        else:
            bucket = "api"
            limit = settings.RATE_LIMIT_PER_MIN

        now = time.monotonic()
        window = 60.0
        key = (client_host, bucket)
        q = self._hits[key]
        while q and (now - q[0]) > window:
            q.popleft()

        if len(q) >= limit:
            return JSONResponse(
                status_code=429,
                content={"detail": "Rate limit exceeded. Please wait a moment and try again."},
                headers={"Retry-After": "60"},
            )

        q.append(now)
        return await call_next(request)
