"""Admin authentication helpers supporting X-Admin-Key headers and HttpOnly session cookies."""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import time

from fastapi import Cookie, HTTPException, Security, status
from fastapi.security import APIKeyHeader

SESSION_COOKIE_NAME = "phishing_admin_session"
SESSION_TTL_SECONDS = 86400  # 24 hours

_ADMIN_KEY_HEADER = APIKeyHeader(name="X-Admin-Key", auto_error=False)


def get_configured_admin_key() -> str:
    """Return the configured PHISHING_ADMIN_KEY or empty string if disabled."""
    return os.getenv("PHISHING_ADMIN_KEY", "").strip()


def verify_admin_secret(candidate: str | None) -> bool:
    """Constant-time comparison against PHISHING_ADMIN_KEY."""
    configured = get_configured_admin_key()
    if not configured or not candidate:
        return False
    return hmac.compare_digest(candidate, configured)


def create_session_token(secret_key: str, ttl_seconds: int = SESSION_TTL_SECONDS) -> str:
    """Create an HMAC-signed, time-limited admin session token."""
    expires_at = int(time.time()) + ttl_seconds
    nonce = secrets.token_hex(16)
    payload = f"{expires_at}:{nonce}"
    signature = hmac.new(
        secret_key.encode("utf-8"),
        payload.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return f"{payload}.{signature}"


def verify_session_token(token: str | None, secret_key: str) -> bool:
    """Verify HMAC signature and expiration of an admin session cookie token."""
    if not token or not secret_key or "." not in token:
        return False

    payload, provided_sig = token.rsplit(".", 1)
    expected_sig = hmac.new(
        secret_key.encode("utf-8"),
        payload.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    if not hmac.compare_digest(provided_sig, expected_sig):
        return False

    try:
        expires_str, _nonce = payload.split(":", 1)
        expires_at = int(expires_str)
    except ValueError:
        return False

    return int(time.time()) < expires_at


def is_admin_authenticated(
    api_key: str | None = None,
    session_cookie: str | None = None,
) -> bool:
    """Return True if either X-Admin-Key or the HttpOnly session cookie is valid."""
    configured = get_configured_admin_key()
    if not configured:
        return False
    if api_key and hmac.compare_digest(api_key, configured):
        return True
    if session_cookie and verify_session_token(session_cookie, configured):
        return True
    return False


def require_admin_key(
    api_key: str | None = Security(_ADMIN_KEY_HEADER),
    session_cookie: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
) -> None:
    """Protect administrative endpoints via X-Admin-Key or signed HttpOnly session cookie."""
    configured = get_configured_admin_key()
    if not configured:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Admin write endpoints are disabled because PHISHING_ADMIN_KEY is not configured.",
        )

    if api_key is not None:
        if hmac.compare_digest(api_key, configured):
            return
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid admin API key.",
        )

    if session_cookie and verify_session_token(session_cookie, configured):
        return

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Missing X-Admin-Key header or valid admin session.",
    )
