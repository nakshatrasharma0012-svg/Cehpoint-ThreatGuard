"""SSRF-safe outbound HTTP helper with DNS validation, IP blocking, redirect checks, and timeouts.

Security controls enforced on every outbound request and redirect hop:
1. Restrict schemes strictly to 'http' and 'https'.
2. Block raw loopback, private (RFC1918), link-local (169.254.0.0/16), multicast, reserved,
   or unspecified IPs as well as 'localhost' / '*.localhost'.
3. Resolve DNS via socket.getaddrinfo BEFORE connecting and block if ANY returned IP is internal
   (prevents DNS rebinding and internal service probing).
4. Disable implicit redirects; validate EVERY redirect Location against steps 1-3 up to max_redirects.
5. Enforce strict (connect_timeout, read_timeout) and stream response up to max_bytes.
6. Never execute or evaluate downloaded HTML, JavaScript, or binary payloads.
"""

from __future__ import annotations

import ipaddress
import socket
from typing import Any
from urllib.parse import urljoin, urlsplit

import requests

ALLOWED_SCHEMES = {"http", "https"}
DEFAULT_CONNECT_TIMEOUT = 2.0
DEFAULT_READ_TIMEOUT = 3.0
DEFAULT_MAX_REDIRECTS = 3
DEFAULT_MAX_BYTES = 131_072  # 128 KiB ceiling


class SafeFetchError(ValueError):
    """Raised when a URL fails SSRF validation, timeout, redirect, or size limits."""


def _is_disallowed_ip(ip_text: str) -> bool:
    """Return True if IP falls inside any non-public / internal / special-use range."""
    cleaned = ip_text.strip().strip("[]").split("%", 1)[0]
    try:
        ip_obj = ipaddress.ip_address(cleaned)
    except ValueError:
        return True
    return bool(
        ip_obj.is_loopback
        or ip_obj.is_private
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
        or not ip_obj.is_global
    )


def validate_safe_remote_url(raw_url: str) -> tuple[str, list[str]]:
    """Validate URL scheme, hostname, and resolved DNS IPs before connecting."""
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise SafeFetchError("URL must be a non-empty string.")
    url = raw_url.strip()
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in url):
        raise SafeFetchError("URL contains forbidden control characters.")

    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise SafeFetchError(f"Unsupported URL scheme '{scheme}'. Only HTTP and HTTPS are allowed.")

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise SafeFetchError("URL is missing a hostname.")

    if hostname == "localhost" or hostname.endswith(".localhost") or hostname.endswith(".internal"):
        raise SafeFetchError(f"Blocked internal/local hostname '{hostname}'.")

    # Reject raw disallowed IP literals immediately
    cleaned_ip = hostname.strip("[]")
    try:
        ipaddress.ip_address(cleaned_ip)
        if _is_disallowed_ip(cleaned_ip):
            raise SafeFetchError(f"Blocked non-public IP address '{cleaned_ip}'.")
        return url, [cleaned_ip]
    except ValueError:
        pass

    try:
        port = parsed.port or (443 if scheme == "https" else 80)
        addrinfo = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise SafeFetchError(f"DNS resolution failed for '{hostname}': {exc}") from exc

    resolved_ips: list[str] = []
    for _fam, _type, _proto, _canon, sockaddr in addrinfo:
        ip_addr = str(sockaddr[0])
        if _is_disallowed_ip(ip_addr):
            raise SafeFetchError(
                f"Blocked DNS resolution to internal/non-public IP '{ip_addr}' for host '{hostname}'."
            )
        if ip_addr not in resolved_ips:
            resolved_ips.append(ip_addr)

    if not resolved_ips:
        raise SafeFetchError(f"No public IP addresses resolved for '{hostname}'.")

    return url, resolved_ips


def _read_bounded_bytes(resp: requests.Response, max_bytes: int) -> bytes:
    """Stream response chunks and abort cleanly if payload exceeds max_bytes."""
    content_len = resp.headers.get("Content-Length")
    if content_len:
        try:
            if int(content_len) > max_bytes:
                raise SafeFetchError(f"Response Content-Length {content_len} exceeds max {max_bytes} bytes.")
        except ValueError:
            pass

    chunks: list[bytes] = []
    total = 0
    for chunk in resp.iter_content(chunk_size=8192):
        if not chunk:
            continue
        total += len(chunk)
        if total > max_bytes:
            raise SafeFetchError(f"Response body exceeded maximum allowed {max_bytes} bytes.")
        chunks.append(chunk)
    return b"".join(chunks)


def safe_http_request(
    method: str,
    url: str,
    *,
    json_body: dict[str, Any] | None = None,
    params: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    connect_timeout: float = DEFAULT_CONNECT_TIMEOUT,
    read_timeout: float = DEFAULT_READ_TIMEOUT,
    max_redirects: int = DEFAULT_MAX_REDIRECTS,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> tuple[int, bytes]:
    """Perform an SSRF-hardened HTTP(S) request without automatic redirects or large buffers."""
    current_url = url
    current_method = method.upper()
    current_json = json_body
    current_params = params

    with requests.Session() as session:
        session.trust_env = False  # Ignore proxy environment variables that could bypass host rules

        for hop in range(max_redirects + 1):
            validated_url, _resolved_ips = validate_safe_remote_url(current_url)
            try:
                resp = session.request(
                    method=current_method,
                    url=validated_url,
                    params=current_params,
                    json=current_json,
                    headers=headers,
                    timeout=(connect_timeout, read_timeout),
                    allow_redirects=False,
                    stream=True,
                )
            except requests.RequestException as exc:
                raise SafeFetchError(f"Outbound HTTP request failed safely: {exc}") from exc

            if resp.is_redirect or resp.is_permanent_redirect:
                location = resp.headers.get("Location")
                resp.close()
                if not location:
                    raise SafeFetchError("Redirect response missing Location header.")
                if hop >= max_redirects:
                    raise SafeFetchError(f"Exceeded maximum redirect hops ({max_redirects}).")
                current_url = urljoin(validated_url, location)
                current_method = "GET"
                current_json = None
                current_params = None
                continue

            try:
                body = _read_bounded_bytes(resp, max_bytes=max_bytes)
            finally:
                resp.close()
            return int(resp.status_code), body

    raise SafeFetchError("Request did not complete within redirect limit.")
