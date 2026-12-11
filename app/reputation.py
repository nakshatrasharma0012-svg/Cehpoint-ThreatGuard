"""Optional, privacy-preserving external URL reputation lookup.

Configuration (via environment variables):
- PHISHING_ENABLE_EXTERNAL_REPUTATION: 'true' to enable (default: 'false').
- PHISHING_REPUTATION_PROVIDER: 'google_safe_browsing' or 'none' (default: 'none').
- PHISHING_SAFE_BROWSING_API_KEY: API key for Google Safe Browsing v4 lookup.
- PHISHING_EXTERNAL_TIMEOUT_SECONDS: strict connect/read timeout ceiling (default: 3.0s).

Privacy & safety guarantees:
- Disabled by default so submitted URLs are NEVER transmitted off-machine unless explicitly opted in.
- Loopback and private LAN URLs are NEVER sent to external reputation APIs.
- Outbound calls use safe_http_request (strict HTTPS, DNS IP validation, no unsafe redirects,
  strict connect/read timeouts, bounded response bytes, never executes payloads).
- Credentials are read strictly from environment variables and never exposed to the frontend.
"""

from __future__ import annotations

import json
import os
from typing import Any

from app.features import classify_network_scope, extract_hostname
from app.safe_fetch import SafeFetchError, safe_http_request

GOOGLE_SAFE_BROWSING_ENDPOINT = "https://safebrowsing.googleapis.com/v4/threatMatches:find"


def _get_external_timeout(explicit: float | None = None) -> float:
    if explicit is not None:
        return min(max(float(explicit), 0.5), 10.0)
    raw = os.getenv("PHISHING_EXTERNAL_TIMEOUT_SECONDS", "3.0").strip()
    try:
        return min(max(float(raw), 0.5), 10.0)
    except ValueError:
        return 3.0


def check_url_reputation(normalized_url: str, timeout: float | None = None) -> dict[str, Any]:
    """Query configured threat intelligence provider if enabled and safe to send."""
    enabled = os.getenv("PHISHING_ENABLE_EXTERNAL_REPUTATION", "false").strip().lower() in {
        "1",
        "true",
        "yes",
    }
    provider = os.getenv("PHISHING_REPUTATION_PROVIDER", "none").strip().lower()

    if not enabled or provider in {"", "none"}:
        return {
            "enabled": False,
            "provider": "none",
            "status": "disabled",
            "matched_threat": None,
        }

    hostname = extract_hostname(normalized_url)
    if classify_network_scope(hostname) != "public":
        return {
            "enabled": True,
            "provider": provider,
            "status": "skipped_private_host",
            "matched_threat": None,
        }

    if provider == "google_safe_browsing":
        api_key = os.getenv("PHISHING_SAFE_BROWSING_API_KEY", "").strip()
        if not api_key:
            return {
                "enabled": True,
                "provider": provider,
                "status": "unconfigured_key",
                "matched_threat": None,
            }

        payload = {
            "client": {"clientId": "cehpoint-phishing-checker", "clientVersion": "0.3.0"},
            "threatInfo": {
                "threatTypes": [
                    "MALWARE",
                    "SOCIAL_ENGINEERING",
                    "UNWANTED_SOFTWARE",
                    "POTENTIALLY_HARMFUL_APPLICATION",
                ],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": normalized_url}],
            },
        }
        effective_timeout = _get_external_timeout(timeout)
        try:
            status_code, raw_body = safe_http_request(
                "POST",
                GOOGLE_SAFE_BROWSING_ENDPOINT,
                params={"key": api_key},
                json_body=payload,
                connect_timeout=min(effective_timeout, 2.0),
                read_timeout=effective_timeout,
                max_redirects=0,
                max_bytes=65_536,
            )
            if status_code == 429:
                return {
                    "enabled": True,
                    "provider": provider,
                    "status": "rate_limited",
                    "matched_threat": None,
                }
            if status_code >= 400:
                return {
                    "enabled": True,
                    "provider": provider,
                    "status": "unavailable",
                    "matched_threat": None,
                }
            data = json.loads(raw_body.decode("utf-8"))
            matches = data.get("matches") or []
            if matches:
                threat_type = str(matches[0].get("threatType") or "SOCIAL_ENGINEERING")
                return {
                    "enabled": True,
                    "provider": provider,
                    "status": "flagged",
                    "matched_threat": threat_type,
                }
            return {
                "enabled": True,
                "provider": provider,
                "status": "clean",
                "matched_threat": None,
            }
        except (SafeFetchError, ValueError, json.JSONDecodeError):
            return {
                "enabled": True,
                "provider": provider,
                "status": "unavailable",
                "matched_threat": None,
            }

    return {
        "enabled": True,
        "provider": provider,
        "status": "unsupported_provider",
        "matched_threat": None,
    }
