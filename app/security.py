"""Security hardening helpers: configurable rate limiting and request size guards."""

from __future__ import annotations

import os
import re
import threading
import time
from collections import OrderedDict, deque
from typing import Callable

from fastapi import HTTPException, Request, Response, status

_RATE_SPEC_RE = re.compile(r"^\s*(\d+)\s*/\s*(second|sec|s|minute|min|m|hour|hr|h)\s*$", re.IGNORECASE)
_UNIT_SECONDS = {
    "s": 1.0,
    "sec": 1.0,
    "second": 1.0,
    "m": 60.0,
    "min": 60.0,
    "minute": 60.0,
    "h": 3600.0,
    "hr": 3600.0,
    "hour": 3600.0,
}


def parse_rate_limit(spec: str, default_count: int, default_window: float) -> tuple[int, float]:
    """Parse '<count>/<unit>' rate limit specs safely, falling back on invalid values."""
    match = _RATE_SPEC_RE.match(spec or "")
    if not match:
        return default_count, default_window
    count = max(1, int(match.group(1)))
    unit = _UNIT_SECONDS[match.group(2).lower()]
    return count, unit


def get_max_request_body_bytes() -> int:
    """Return configured maximum HTTP request body size in bytes (default 32 KiB)."""
    raw = os.getenv("PHISHING_MAX_REQUEST_BODY_BYTES", "32768").strip()
    try:
        return max(1024, int(raw))
    except ValueError:
        return 32768


def is_rate_limiting_enabled() -> bool:
    """Return True unless PHISHING_RATE_LIMIT_ENABLED is explicitly disabled."""
    val = os.getenv("PHISHING_RATE_LIMIT_ENABLED", "true").strip().lower()
    return val not in {"0", "false", "no", "off"}


class SlidingWindowRateLimiter:
    """Thread-safe bounded in-memory sliding-window rate limiter."""

    def __init__(self, max_buckets: int = 10000) -> None:
        self.max_buckets = max(100, int(max_buckets))
        self._buckets: OrderedDict[str, deque[float]] = OrderedDict()
        self._lock = threading.Lock()

    def clear(self) -> None:
        """Reset all rate-limit tracking buckets (useful in tests)."""
        with self._lock:
            self._buckets.clear()

    def check(self, key: str, limit: int, window_seconds: float) -> tuple[bool, int, int]:
        """Record a hit if allowed.

        Returns:
            (allowed, remaining, retry_after_seconds)
        """
        now = time.monotonic()
        cutoff = now - window_seconds

        with self._lock:
            bucket = self._buckets.get(key)
            if bucket is None:
                while len(self._buckets) >= self.max_buckets:
                    self._buckets.popitem(last=False)
                bucket = deque()
                self._buckets[key] = bucket
            else:
                self._buckets.move_to_end(key)

            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(bucket) >= limit:
                oldest = bucket[0]
                retry_after = max(1, int(window_seconds - (now - oldest)) + 1)
                return False, 0, retry_after

            bucket.append(now)
            remaining = max(0, limit - len(bucket))
            return True, remaining, 0


def rate_limit_dependency(
    scope: str,
    env_var: str,
    default_spec: str,
    default_count: int,
    default_window: float,
) -> Callable[[Request, Response], None]:
    """Create a FastAPI dependency enforcing configurable per-IP rate limits."""

    def _enforce(request: Request, response: Response) -> None:
        if not is_rate_limiting_enabled():
            return

        limiter: SlidingWindowRateLimiter | None = getattr(request.app.state, "rate_limiter", None)
        if limiter is None:
            limiter = SlidingWindowRateLimiter()
            request.app.state.rate_limiter = limiter

        spec = os.getenv(env_var, default_spec)
        limit, window_seconds = parse_rate_limit(spec, default_count, default_window)
        client_host = request.client.host if request.client and request.client.host else "unknown"
        bucket_key = f"{scope}:{client_host}"

        allowed, remaining, retry_after = limiter.check(bucket_key, limit, window_seconds)
        response.headers["X-RateLimit-Limit"] = str(limit)
        response.headers["X-RateLimit-Remaining"] = str(remaining)

        if not allowed:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=f"Rate limit exceeded for {scope} ({spec}). Try again in {retry_after}s.",
                headers={
                    "Retry-After": str(retry_after),
                    "X-RateLimit-Limit": str(limit),
                    "X-RateLimit-Remaining": "0",
                },
            )

    return _enforce
