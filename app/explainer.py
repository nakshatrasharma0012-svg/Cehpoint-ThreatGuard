"""Plain-English local explanation generator for URL predictions.

Explanation method:
- Uses an approximate, model-weighted local heuristic approach rather than exact SHAP values
  (clearly labeled as `model_weighted_local_heuristics`).
- Ranks candidate reasons using the trained model's global feature importances and deviation
  from benign training-set means, while strictly verifying that every returned reason is
  supported by the URL's actual extracted feature values.
- Never claims that a single URL feature definitively proves phishing.
"""

from __future__ import annotations

from typing import Any

EXPLANATION_METHOD = "model_weighted_local_heuristics"


def _importance(feature_importances: dict[str, float], name: str, fallback: float = 0.05) -> float:
    return float(feature_importances.get(name, fallback))


def _benign_mean(train_feature_means: dict[str, dict[str, float]], name: str, default: float) -> float:
    return float(train_feature_means.get("benign_0", {}).get(name, default))


def generate_explanations(
    features: dict[str, float | int],
    verdict: str,
    feature_importances: dict[str, float] | None = None,
    train_feature_means: dict[str, dict[str, float]] | None = None,
    max_reasons: int = 4,
) -> list[str]:
    """Generate plain-English reasons grounded strictly in extracted URL features.

    Args:
        features: Extracted lexical features for a single URL.
        verdict: Model prediction ('SAFE' or 'PHISHING').
        feature_importances: Model feature importances from model_metadata.json.
        train_feature_means: Training-set class averages from model_metadata.json.
        max_reasons: Maximum number of reasons to return.

    Returns:
        List of concise, human-readable explanation strings.
    """
    importances = feature_importances or {}
    means = train_feature_means or {}

    risk_candidates: list[tuple[float, str]] = []

    if int(features.get("brand_in_subdomain", 0)) == 1:
        score = _importance(importances, "brand_in_subdomain", 0.08) + 0.42
        risk_candidates.append(
            (
                score,
                "The hostname contains a well-known brand or service name inside a look-alike domain or subdomain.",
            )
        )

    if int(features.get("has_free_hosting_suffix", 0)) == 1:
        score = _importance(importances, "has_free_hosting_suffix", 0.15) + 0.32
        risk_candidates.append(
            (
                score,
                "The link is hosted on a multi-tenant free-hosting or temporary tunnel subdomain commonly abused in phishing.",
            )
        )

    if int(features.get("has_ip_address", 0)) == 1:
        score = _importance(importances, "has_ip_address", 0.05) + 0.40
        risk_candidates.append(
            (
                score,
                "The hostname uses a raw IP address instead of a domain name, which is often seen in deceptive links.",
            )
        )

    if int(features.get("has_punycode", 0)) == 1:
        score = _importance(importances, "has_punycode", 0.05) + 0.35
        risk_candidates.append(
            (
                score,
                "The hostname uses Punycode (xn--), which can be used to create look-alike domain names.",
            )
        )

    if int(features.get("has_unusual_hostname", 0)) == 1:
        score = _importance(importances, "has_unusual_hostname", 0.05) + 0.30
        risk_candidates.append(
            (
                score,
                "The hostname has an unusual structure (such as many hyphens, digits, deep subdomains, or '@' credentials).",
            )
        )

    kw_count = int(features.get("suspicious_keyword_count", 0))
    if kw_count >= 1:
        score = _importance(importances, "suspicious_keyword_count", 0.05) + 0.25 + min(kw_count, 4) * 0.03
        risk_candidates.append(
            (
                score,
                "The URL contains suspicious account- or login-related keywords (such as login, verify, or account).",
            )
        )

    num_subdomains = int(features.get("num_subdomains", 0))
    if num_subdomains >= 2:
        score = _importance(importances, "num_subdomains", 0.05) + 0.20 + min(num_subdomains, 5) * 0.02
        risk_candidates.append(
            (
                score,
                f"The hostname contains multiple subdomains ({num_subdomains}), a pattern sometimes used to imitate trusted sites.",
            )
        )

    if int(features.get("is_https", 1)) == 0:
        score = _importance(importances, "is_https", 0.05) + 0.22
        risk_candidates.append(
            (
                score,
                "The URL uses unencrypted HTTP rather than HTTPS.",
            )
        )

    if int(features.get("has_non_standard_port", 0)) == 1:
        score = _importance(importances, "has_non_standard_port", 0.03) + 0.25
        risk_candidates.append(
            (
                score,
                "The URL specifies a non-standard network port, which is uncommon for typical websites.",
            )
        )

    if int(features.get("has_suspicious_file_ext", 0)) == 1:
        score = _importance(importances, "has_suspicious_file_ext", 0.03) + 0.28
        risk_candidates.append(
            (
                score,
                "The URL path ends with a potentially risky executable, script, or archive file extension.",
            )
        )

    query_length = int(features.get("query_length", 0))
    num_query_params = int(features.get("num_query_params", 0))
    if query_length >= 30 or num_query_params >= 3:
        score = _importance(importances, "query_length", 0.03) + 0.18
        risk_candidates.append(
            (
                score,
                f"The URL contains an unusually long or multi-parameter query string ({query_length} characters).",
            )
        )

    encoded_chars = int(features.get("encoded_char_count", 0))
    if encoded_chars >= 3:
        score = _importance(importances, "encoded_char_count", 0.02) + 0.15
        risk_candidates.append(
            (
                score,
                f"The URL includes multiple percent-encoded characters ({encoded_chars}), which can obscure the target path.",
            )
        )

    hostname_length = int(features.get("hostname_length", 0))
    benign_host_mean = _benign_mean(means, "hostname_length", 15.0)
    if hostname_length >= max(26, benign_host_mean * 1.6):
        score = _importance(importances, "hostname_length", 0.10) + 0.12
        risk_candidates.append(
            (
                score,
                f"The hostname is longer than typical benign domains ({hostname_length} characters).",
            )
        )

    url_length = int(features.get("url_length", 0))
    benign_url_mean = _benign_mean(means, "url_length", 42.0)
    if url_length >= max(75, benign_url_mean * 1.7):
        score = _importance(importances, "url_length", 0.09) + 0.10
        risk_candidates.append(
            (
                score,
                f"The overall URL length ({url_length} characters) is noticeably longer than typical safe URLs.",
            )
        )

    num_digits = int(features.get("num_digits", 0))
    if num_digits >= 6:
        score = _importance(importances, "num_digits", 0.08) + 0.12
        risk_candidates.append(
            (
                score,
                f"The URL contains many numeric digits ({num_digits}), which is common in generated phishing links.",
            )
        )

    entropy = float(features.get("url_entropy", 0.0))
    if entropy >= 4.4:
        score = _importance(importances, "url_entropy", 0.10) + 0.08
        risk_candidates.append(
            (
                score,
                f"The URL has high character randomness (entropy {entropy:.2f}), which can appear in obfuscated links.",
            )
        )

    path_depth = int(features.get("path_depth", 0))
    if path_depth >= 4:
        score = _importance(importances, "path_depth", 0.10) + 0.07
        risk_candidates.append(
            (
                score,
                f"The URL has a deep path hierarchy ({path_depth} segments).",
            )
        )

    # Sort descending by approximate model-weighted importance score
    risk_candidates.sort(key=lambda item: item[0], reverse=True)

    if verdict == "PHISHING":
        reasons = [msg for _, msg in risk_candidates[:max_reasons]]
        if not reasons:
            reasons.append(
                "The overall combination of URL length, hostname structure, and character patterns resembles phishing links in the training set."
            )
        return reasons

    # SAFE verdict: provide accurate neutral/positive reasons grounded in extracted features
    safe_reasons: list[str] = []
    if int(features.get("is_https", 0)) == 1:
        safe_reasons.append("The URL uses HTTPS encryption.")
    if (
        int(features.get("has_ip_address", 0)) == 0
        and int(features.get("has_punycode", 0)) == 0
        and int(features.get("has_unusual_hostname", 0)) == 0
    ):
        safe_reasons.append(
            "The hostname follows a standard domain structure without an IP address, Punycode, or unusual obfuscation."
        )
    if int(features.get("suspicious_keyword_count", 0)) == 0:
        safe_reasons.append("No common phishing-related keywords were detected in the URL.")
    if int(features.get("query_length", 0)) == 0 and int(features.get("encoded_char_count", 0)) == 0:
        safe_reasons.append("The URL does not contain long query strings or percent-encoded obfuscation.")

    # If a SAFE URL still triggered a minor neutral note (e.g., deep path on Wikipedia/docs), note it transparently
    if len(safe_reasons) < max_reasons and path_depth >= 2:
        safe_reasons.append(
            f"Although the URL includes {path_depth} path segments, its overall lexical profile aligns with benign links."
        )

    if not safe_reasons:
        safe_reasons.append(
            "The overall lexical profile aligns more closely with benign links than phishing links in the training data."
        )

    return safe_reasons[:max_reasons]
