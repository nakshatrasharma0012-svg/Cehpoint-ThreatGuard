"""Allowlist and blocklist policy validation and safe domain/URL matching.

Policy precedence rules:
1. ALLOWLIST is checked first: matching entries always return SAFE.
2. BLOCKLIST is checked second: matching entries return PHISHING unless allowlisted.
3. Matching is boundary-safe: `example.com` matches `example.com` and `sub.example.com`,
   but never matches `notexample.com` or `example.com.evil.org`.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal
from urllib.parse import parse_qsl, urlsplit

from app.features import (
    SUSPICIOUS_FILE_EXTENSIONS,
    _is_valid_hostname,
    classify_network_scope,
    extract_features,
    extract_hostname,
    validate_and_normalize_url,
)

# Strictly audited, exact-host HTTPS authentication & identity endpoints.
# Matched ONLY by exact hostname equality (never wildcard subdomains or substrings).
TRUSTED_HTTPS_AUTH_HOSTS: frozenset[str] = frozenset(
    {
        "accounts.google.com",
        "oauth2.googleapis.com",
        "github.com",
        "login.microsoftonline.com",
        "login.live.com",
        "appleid.apple.com",
        "auth.atlassian.com",
    }
)

_UNSAFE_EMBEDDED_SCHEMES: tuple[str, ...] = ("javascript:", "data:", "vbscript:", "file:", "ftp:")


@dataclass(frozen=True)
class PolicyMatch:
    """Represents a matched allowlist or blocklist entry."""

    list_type: Literal["ALLOWLIST", "BLOCKLIST"]
    pattern: str
    reason: str | None
    entry_id: int


def normalize_policy_pattern(raw_pattern: str) -> str:
    """Validate and normalize a domain or HTTP/HTTPS URL pattern for policy lists.

    Supports:
    - Domain names: `example.com`, `sub.example.com`, `*.example.com` (normalized to `example.com`)
    - Full HTTP/HTTPS URLs: `https://example.com/login`
    """
    if not isinstance(raw_pattern, str):
        raise ValueError("Policy pattern must be a string.")

    cleaned = raw_pattern.strip()
    if not cleaned:
        raise ValueError("Policy pattern must not be empty.")

    if "://" in cleaned:
        return validate_and_normalize_url(cleaned)

    domain = cleaned.lower().rstrip(".")
    if domain.startswith("*."):
        domain = domain[2:]

    if "/" in domain or any(ch.isspace() for ch in domain):
        raise ValueError(
            "Domain policy pattern must be a valid hostname (or include http(s):// for full URLs)."
        )

    if not _is_valid_hostname(domain):
        raise ValueError(f"Invalid hostname pattern: '{raw_pattern}'.")

    return domain


def matches_policy_pattern(normalized_url: str, pattern: str) -> bool:
    """Safely check whether normalized_url matches a normalized domain or URL pattern."""
    if "://" in pattern:
        if normalized_url == pattern:
            return True
        # Allow subpath matching when a URL prefix is specified (e.g. https://host/path -> /path/sub)
        prefix = pattern.rstrip("/")
        return normalized_url.startswith(prefix + "/")

    hostname = (urlsplit(normalized_url).hostname or "").lower().rstrip(".")
    if not hostname:
        return False

    return hostname == pattern or hostname.endswith("." + pattern)


def evaluate_policy(
    normalized_url: str,
    entries: list[dict[str, Any]],
) -> PolicyMatch | None:
    """Evaluate ALLOWLIST and BLOCKLIST entries with ALLOWLIST precedence."""
    allowlist_entries = [e for e in entries if e["list_type"] == "ALLOWLIST"]
    for entry in allowlist_entries:
        if matches_policy_pattern(normalized_url, entry["pattern"]):
            return PolicyMatch(
                list_type="ALLOWLIST",
                pattern=entry["pattern"],
                reason=entry.get("reason"),
                entry_id=int(entry["id"]),
            )

    blocklist_entries = [e for e in entries if e["list_type"] == "BLOCKLIST"]
    for entry in blocklist_entries:
        if matches_policy_pattern(normalized_url, entry["pattern"]):
            return PolicyMatch(
                list_type="BLOCKLIST",
                pattern=entry["pattern"],
                reason=entry.get("reason"),
                entry_id=int(entry["id"]),
            )

    return None


def _inspect_embedded_redirect_targets(
    query: str,
    blocklist_entries: list[dict[str, Any]] | None = None,
) -> tuple[bool, str | None]:
    """Validate any URLs embedded in OAuth query parameters (e.g. redirect_uri, continue)."""
    if not query:
        return True, None

    for _param_key, param_val in parse_qsl(query, keep_blank_values=True):
        val = (param_val or "").strip()
        if not val:
            continue
        low = val.lower()
        if any(low.startswith(scheme) for scheme in _UNSAFE_EMBEDDED_SCHEMES):
            return (
                False,
                "Query parameter contains a dangerous non-HTTP(S) redirect URI scheme.",
            )
        if not (low.startswith("http://") or low.startswith("https://")):
            continue

        try:
            embedded_url = validate_and_normalize_url(val)
        except ValueError:
            return (
                False,
                "Query parameter contains a malformed redirect destination URL.",
            )

        dest_parsed = urlsplit(embedded_url)
        dest_host = extract_hostname(embedded_url)
        if dest_parsed.scheme.lower() != "https":
            return (
                False,
                f"Authentication redirect destination '{dest_host}' uses unencrypted HTTP.",
            )
        if classify_network_scope(dest_host) != "public":
            return (
                False,
                f"Authentication redirect destination '{dest_host}' targets a local or private network address.",
            )

        dest_features = extract_features(embedded_url)
        if (
            int(dest_features.get("has_ip_address", 0)) == 1
            or int(dest_features.get("has_punycode", 0)) == 1
            or int(dest_features.get("brand_in_subdomain", 0)) == 1
            or int(dest_features.get("has_free_hosting_suffix", 0)) == 1
            or int(dest_features.get("has_unusual_hostname", 0)) == 1
            or int(dest_features.get("has_suspicious_file_ext", 0)) == 1
        ):
            return (
                False,
                f"Authentication redirect parameter targets a suspicious or impersonated destination ('{dest_host}').",
            )

        if blocklist_entries:
            for entry in blocklist_entries:
                if entry.get("list_type") == "BLOCKLIST" and matches_policy_pattern(
                    embedded_url, entry["pattern"]
                ):
                    return (
                        False,
                        f"Authentication redirect destination matches BLOCKLIST rule '{entry['pattern']}'.",
                    )

    return True, None


def evaluate_trusted_https_auth_host(
    normalized_url: str,
    features: dict[str, float | int] | None = None,
    blocklist_entries: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Evaluate strict exact-host trust for verified HTTPS authentication endpoints.

    Security boundaries:
    - Exact host match only (`hostname in TRUSTED_HTTPS_AUTH_HOSTS`), zero substring or
      wildcard subdomain matching (`accounts.google.com.attacker.com` never matches).
    - Requires HTTPS, standard port, no '@' userinfo, and no executable/archive payload.
    - Validates embedded OAuth redirect destinations so open-redirect abuse is never blindly trusted.
    """
    parsed = urlsplit(normalized_url)
    hostname = (parsed.hostname or "").lower().rstrip(".")
    if hostname not in TRUSTED_HTTPS_AUTH_HOSTS:
        return {"matched": False, "trusted": False, "hostname": hostname}

    if parsed.scheme.lower() != "https":
        return {
            "matched": True,
            "trusted": False,
            "hostname": hostname,
            "unsafe_reason": f"Authentication host '{hostname}' accessed over unencrypted HTTP instead of HTTPS.",
        }

    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        return {
            "matched": True,
            "trusted": False,
            "hostname": hostname,
            "unsafe_reason": "URL contains '@' userinfo credentials obfuscating the destination.",
        }

    try:
        port = parsed.port
    except ValueError:
        port = -1
    if port not in (None, 443):
        return {
            "matched": True,
            "trusted": False,
            "hostname": hostname,
            "unsafe_reason": f"Non-standard port specified for HTTPS host '{hostname}'.",
        }

    lower_path = (parsed.path or "").lower()
    has_bad_ext = (features is not None and int(features.get("has_suspicious_file_ext", 0)) == 1) or any(
        lower_path.endswith(ext) for ext in SUSPICIOUS_FILE_EXTENSIONS
    )
    if has_bad_ext:
        return {
            "matched": True,
            "trusted": False,
            "hostname": hostname,
            "unsafe_reason": f"URL on '{hostname}' points directly to a downloadable executable, script, or archive file.",
        }

    clean_redirects, redirect_reason = _inspect_embedded_redirect_targets(
        parsed.query, blocklist_entries=blocklist_entries
    )
    if not clean_redirects:
        return {
            "matched": True,
            "trusted": False,
            "unsafe_embedded_redirect": True,
            "hostname": hostname,
            "unsafe_reason": redirect_reason,
        }

    return {
        "matched": True,
        "trusted": True,
        "hostname": hostname,
        "reason": (
            f"Verified exact-host HTTPS authentication domain ('{hostname}') with boundary validation, "
            "no URL deception indicators, and clean redirect parameters."
        ),
    }
