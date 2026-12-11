"""URL validation and URL-only lexical feature extraction.

Important security rule:
- This module NEVER performs DNS lookups, HTTP requests, or website visits.
- All features are computed purely from the URL string itself.
"""

from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from urllib.parse import parse_qsl, urlsplit

# Canonical feature order shared by dataset preparation, model training, and inference.
FEATURE_NAMES: list[str] = [
    # Day 1 baseline features (preserved)
    "url_length",
    "hostname_length",
    "num_dots",
    "num_hyphens",
    "num_digits",
    "num_special_chars",
    "is_https",
    "has_ip_address",
    "has_punycode",
    "suspicious_keyword_count",
    "url_entropy",
    # Day 2 lexical & structural features (preserved)
    "num_subdomains",
    "path_depth",
    "num_query_params",
    "query_length",
    "has_fragment",
    "has_suspicious_file_ext",
    "has_non_standard_port",
    "encoded_char_count",
    "tld_length",
    "has_unusual_hostname",
    # Day 3 generalization features (hostname vs path separation & structural signals)
    "hostname_digits",
    "hostname_hyphens",
    "hostname_entropy",
    "path_length",
    "path_digits",
    "path_entropy",
    "has_uuid_in_path",
    "has_free_hosting_suffix",
    "brand_in_subdomain",
    "is_local_or_private_host",
]

# Special characters frequently used in obfuscated paths, query parameters, and redirects.
SPECIAL_CHARS: set[str] = set("@?=&%_/\\~+!$;:,()*[]'#")

# Common phishing-related keywords checked case-insensitively against the URL string.
SUSPICIOUS_KEYWORDS: tuple[str, ...] = (
    "login",
    "signin",
    "sign-in",
    "verify",
    "verification",
    "update",
    "secure",
    "security",
    "account",
    "banking",
    "confirm",
    "password",
    "credential",
    "wallet",
    "paypal",
    "microsoft",
    "apple",
    "amazon",
    "support",
    "suspended",
    "unlock",
    "recover",
    "webscr",
    "auth",
    "token",
)

# Brand and trust-impersonation tokens checked specifically inside subdomain/impersonation labels.
BRAND_IMPERSONATION_TOKENS: tuple[str, ...] = (
    "paypal",
    "microsoft",
    "apple",
    "amazon",
    "google",
    "whatsapp",
    "chatgpt",
    "openai",
    "facebook",
    "instagram",
    "netflix",
    "chase",
    "wellsfargo",
    "citibank",
    "bankofamerica",
    "icloud",
    "office365",
    "outlook",
    "coinbase",
    "binance",
    "dropbox",
    "docusign",
    "steam",
    "roblox",
    "linkedin",
    "apache",
    "github",
)

# Multi-tenant / free hosting & temporary tunnel suffixes commonly abused for phishing subdomains.
FREE_HOSTING_SUFFIXES: tuple[str, ...] = (
    "blogspot.com",
    "wordpress.com",
    "weebly.com",
    "wixsite.com",
    "github.io",
    "gitlab.io",
    "pages.dev",
    "web.app",
    "firebaseapp.com",
    "webwave.dev",
    "000webhostapp.com",
    "netlify.app",
    "vercel.app",
    "herokuapp.com",
    "workers.dev",
    "r2.dev",
    "trycloudflare.com",
    "ngrok.io",
    "ngrok-free.app",
    "duckdns.org",
    "myportfolio.com",
    "flazio.online",
    "webcindario.com",
    "sites.google.com",
    "appspot.com",
    "glitch.me",
    "replit.dev",
    "render.com",
)

# Executable, script, and archive file extensions frequently abused in malicious links.
SUSPICIOUS_FILE_EXTENSIONS: tuple[str, ...] = (
    ".exe",
    ".scr",
    ".bat",
    ".cmd",
    ".ps1",
    ".vbs",
    ".hta",
    ".apk",
    ".msi",
    ".jar",
    ".zip",
    ".rar",
    ".7z",
    ".iso",
)

# Common second-level suffixes (used to estimate registrable apex boundaries lexically).
_SECOND_LEVEL_PUBLIC_LABELS: set[str] = {
    "ac",
    "co",
    "com",
    "edu",
    "gov",
    "gouv",
    "mil",
    "net",
    "org",
    "or",
    "ne",
}

_HOSTNAME_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$", re.IGNORECASE)
_WHITESPACE_RE = re.compile(r"\s")
_PERCENT_ENCODED_RE = re.compile(r"%[0-9a-fA-F]{2}")
_UUID_RE = re.compile(
    r"(?:^|/)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?:/|$)",
    re.IGNORECASE,
)


def _is_ip_address(hostname: str) -> bool:
    """Return True if hostname is a valid IPv4 or IPv6 literal."""
    if not hostname:
        return False
    cleaned = hostname.strip("[]")
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        return False


def is_local_or_loopback_host(hostname: str) -> bool:
    """Return True for localhost, *.localhost, 127.0.0.0/8, or ::1."""
    cleaned = (hostname or "").strip().lower().rstrip(".").strip("[]")
    if not cleaned:
        return False
    if cleaned == "localhost" or cleaned.endswith(".localhost"):
        return True
    try:
        ip_obj = ipaddress.ip_address(cleaned)
        return bool(ip_obj.is_loopback)
    except ValueError:
        return False


def is_private_or_reserved_ip(hostname: str) -> bool:
    """Return True if hostname is a private/RFC1918, link-local, or unspecified IP address."""
    cleaned = (hostname or "").strip().lower().strip("[]")
    if not cleaned:
        return False
    try:
        ip_obj = ipaddress.ip_address(cleaned)
        return bool(
            ip_obj.is_private
            or ip_obj.is_link_local
            or ip_obj.is_unspecified
            or ip_obj.is_reserved
            or ip_obj.is_loopback
        )
    except ValueError:
        return False


def classify_network_scope(hostname: str) -> str:
    """Classify a hostname purely lexically as 'loopback', 'private_ip', or 'public'."""
    if is_local_or_loopback_host(hostname):
        return "loopback"
    if _is_ip_address(hostname) and is_private_or_reserved_ip(hostname):
        return "private_ip"
    return "public"


def _is_valid_hostname(hostname: str) -> bool:
    """Validate that a hostname is either a valid IP, localhost, or a dotted domain name."""
    if not hostname or len(hostname) > 253:
        return False
    if _is_ip_address(hostname):
        return True

    normalized = hostname.lower().rstrip(".")
    if normalized == "localhost" or normalized.endswith(".localhost"):
        labels = normalized.split(".")
        return all(bool(_HOSTNAME_LABEL_RE.match(label)) for label in labels)

    if "." not in normalized:
        return False

    labels = normalized.split(".")
    if any(not _HOSTNAME_LABEL_RE.match(label) for label in labels):
        return False

    tld = labels[-1]
    if tld.isdigit() or len(tld) < 2:
        return False

    return True


def validate_and_normalize_url(raw_url: str) -> str:
    """Validate URL syntax and return a trimmed URL string.

    Raises:
        ValueError: If the URL is empty, contains whitespace, uses a non-HTTP(S) scheme,
                    or has a missing/invalid hostname or port.
    """
    if not isinstance(raw_url, str):
        raise ValueError("URL must be a string.")

    url = raw_url.strip()
    if not url:
        raise ValueError("URL must not be empty.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in url):
        raise ValueError("URL must not contain control characters.")
    if _WHITESPACE_RE.search(url):
        raise ValueError("URL must not contain whitespace characters.")

    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise ValueError("URL scheme must be 'http' or 'https'.")

    if not parsed.netloc:
        raise ValueError("URL must include a valid network location (hostname).")

    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("URL contains an invalid port number.") from exc

    if port is not None and not (1 <= port <= 65535):
        raise ValueError("URL port must be between 1 and 65535.")

    hostname = parsed.hostname or ""
    if not _is_valid_hostname(hostname):
        raise ValueError("URL hostname is invalid.")

    # Canonicalize scheme/hostname casing and ensure bare origin URLs have '/' path
    # so `https://ant.apache.org` and `https://ant.apache.org/` share identical identity & features.
    if parsed.path == "" and not parsed.query and not parsed.fragment:
        port_part = f":{port}" if port is not None else ""
        return f"{scheme}://{hostname.lower().rstrip('.')}{port_part}/"

    return url


def extract_hostname(raw_url: str) -> str:
    """Extract canonical lowercase hostname without trailing dot."""
    normalized = validate_and_normalize_url(raw_url)
    return (urlsplit(normalized).hostname or "").lower().rstrip(".")


def is_valid_url(raw_url: str) -> bool:
    """Return True if raw_url passes URL validation, False otherwise."""
    try:
        validate_and_normalize_url(raw_url)
        return True
    except ValueError:
        return False


def calculate_shannon_entropy(text: str) -> float:
    """Calculate the Shannon entropy (in bits per character) of a string."""
    if not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    entropy = -sum((count / length) * math.log2(count / length) for count in counts.values())
    return round(entropy, 6)


def _split_registrable_and_subdomains(labels: list[str]) -> tuple[list[str], list[str]]:
    """Lexically split DNS labels into (subdomain_labels, apex_labels)."""
    if len(labels) <= 2:
        return [], labels
    # Handle common 2-level public suffixes such as .co.uk, .com.br, .gov.au
    if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in _SECOND_LEVEL_PUBLIC_LABELS:
        return labels[:-3], labels[-3:]
    return labels[:-2], labels[-2:]


def _has_brand_impersonation(hostname: str, labels: list[str]) -> int:
    """Detect brand tokens masquerading in subdomains or lookalike concatenated apex labels."""
    if not labels:
        return 0
    sub_labels, apex_labels = _split_registrable_and_subdomains(labels)
    sub_text = ".".join(sub_labels)
    apex_sld = apex_labels[0] if apex_labels else ""

    for token in BRAND_IMPERSONATION_TOKENS:
        # Case 1: Known brand/service appears inside subdomains (e.g. chatgpt.com.evil.example)
        if sub_text and token in sub_text and token != apex_sld:
            return 1
        # Case 2: Concatenated/hyphenated lookalike apex domain (e.g. whatsappzoeiras or paypal-login)
        if apex_sld != token and token in apex_sld and len(apex_sld) > len(token) + 2:
            if "-" in apex_sld or any(
                extra in apex_sld for extra in ("login", "verify", "secure", "update", "cloud", "online", "support")
            ):
                return 1
    return 0


def _has_free_hosting_suffix(hostname: str) -> int:
    """Return 1 if hostname is a tenant subdomain of a commonly abused free-hosting suffix."""
    for suffix in FREE_HOSTING_SUFFIXES:
        if hostname.endswith("." + suffix):
            return 1
    return 0


def extract_features(raw_url: str) -> dict[str, float | int]:
    """Extract lexical URL features without making any network request.

    Args:
        raw_url: A valid HTTP/HTTPS URL string.

    Returns:
        Dictionary mapping each feature name in FEATURE_NAMES to its numeric value.
    """
    url = validate_and_normalize_url(raw_url)
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    hostname = (parsed.hostname or "").lower().rstrip(".")
    lowered_url = url.lower()

    has_ip = 1 if _is_ip_address(hostname) else 0
    labels = [label for label in hostname.split(".") if label] if hostname and not has_ip else []

    has_punycode = 1 if any(label.startswith("xn--") for label in labels) else 0
    suspicious_count = sum(1 for keyword in SUSPICIOUS_KEYWORDS if keyword in lowered_url)

    num_subdomains = max(len(labels) - 2, 0) if labels else 0
    tld_length = len(labels[-1]) if labels else 0

    path_str = parsed.path or ""
    path_segments = [seg for seg in path_str.split("/") if seg]
    path_depth = len(path_segments)

    query_params = parse_qsl(parsed.query, keep_blank_values=True) if parsed.query else []
    num_query_params = len(query_params)
    query_length = len(parsed.query)
    has_fragment = 1 if parsed.fragment else 0

    last_segment = path_segments[-1].lower() if path_segments else ""
    has_suspicious_file_ext = (
        1 if any(last_segment.endswith(ext) for ext in SUSPICIOUS_FILE_EXTENSIONS) else 0
    )

    try:
        port = parsed.port
    except ValueError:
        port = None
    has_non_standard_port = (
        1
        if (
            port is not None
            and ((scheme == "http" and port != 80) or (scheme == "https" and port != 443))
        )
        else 0
    )

    encoded_char_count = len(_PERCENT_ENCODED_RE.findall(url))

    has_userinfo_at = parsed.username is not None or parsed.password is not None or "@" in parsed.netloc
    hostname_digits = sum(1 for ch in hostname if ch.isdigit())
    hostname_hyphens = hostname.count("-")
    has_unusual_hostname = (
        1
        if (
            has_userinfo_at
            or hostname_hyphens >= 3
            or (not has_ip and hostname_digits >= 6)
            or num_subdomains >= 3
        )
        else 0
    )

    # Hostname-only vs Path-only lexical separation (for unseen domain & SaaS UUID generalization)
    path_and_query = path_str + (f"?{parsed.query}" if parsed.query else "")
    has_uuid_in_path = 1 if _UUID_RE.search(path_str) else 0
    free_hosting = _has_free_hosting_suffix(hostname) if labels else 0
    brand_sub = _has_brand_impersonation(hostname, labels)
    local_or_private = 1 if classify_network_scope(hostname) != "public" else 0

    features: dict[str, float | int] = {
        "url_length": len(url),
        "hostname_length": len(hostname),
        "num_dots": url.count("."),
        "num_hyphens": url.count("-"),
        "num_digits": sum(1 for ch in url if ch.isdigit()),
        "num_special_chars": sum(1 for ch in url if ch in SPECIAL_CHARS),
        "is_https": 1 if scheme == "https" else 0,
        "has_ip_address": has_ip,
        "has_punycode": has_punycode,
        "suspicious_keyword_count": suspicious_count,
        "url_entropy": calculate_shannon_entropy(url),
        "num_subdomains": num_subdomains,
        "path_depth": path_depth,
        "num_query_params": num_query_params,
        "query_length": query_length,
        "has_fragment": has_fragment,
        "has_suspicious_file_ext": has_suspicious_file_ext,
        "has_non_standard_port": has_non_standard_port,
        "encoded_char_count": encoded_char_count,
        "tld_length": tld_length,
        "has_unusual_hostname": has_unusual_hostname,
        "hostname_digits": hostname_digits,
        "hostname_hyphens": hostname_hyphens,
        "hostname_entropy": calculate_shannon_entropy(hostname),
        "path_length": len(path_str),
        "path_digits": sum(1 for ch in path_and_query if ch.isdigit()),
        "path_entropy": calculate_shannon_entropy(path_and_query),
        "has_uuid_in_path": has_uuid_in_path,
        "has_free_hosting_suffix": free_hosting,
        "brand_in_subdomain": brand_sub,
        "is_local_or_private_host": local_or_private,
    }
    return features


def extract_feature_vector(raw_url: str) -> list[float | int]:
    """Extract features as an ordered list matching FEATURE_NAMES."""
    features = extract_features(raw_url)
    return [features[name] for name in FEATURE_NAMES]
