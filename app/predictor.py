"""Model loading, risk calibration, and layered URL phishing prediction logic."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import joblib
import pandas as pd

from app.explainer import EXPLANATION_METHOD, generate_explanations
from app.features import (
    FEATURE_NAMES,
    classify_network_scope,
    extract_features,
    extract_hostname,
    validate_and_normalize_url,
)
from app.policy import _inspect_embedded_redirect_targets, evaluate_trusted_https_auth_host

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_MODEL_PATH = PROJECT_ROOT / "models" / "phishing_model.joblib"
DEFAULT_METADATA_PATH = PROJECT_ROOT / "models" / "model_metadata.json"

_HIGH_RISK_HOSTNAME_ACTIONS: tuple[str, ...] = (
    "login",
    "signin",
    "verify",
    "wallet",
    "credential",
    "password",
    "webscr",
    "suspended",
    "unlock",
)


class ModelNotFoundError(FileNotFoundError):
    """Raised when the trained model artifact cannot be found on disk."""


def count_corroborating_deception_signals(features: dict[str, float | int], hostname: str) -> int:
    """Count independent hostname/structural phishing indicators (excluding query length/encoding alone)."""
    signals = 0
    if int(features.get("has_ip_address", 0)) == 1:
        signals += 1
    if int(features.get("has_punycode", 0)) == 1:
        signals += 1
    if int(features.get("has_free_hosting_suffix", 0)) == 1:
        signals += 1
    if int(features.get("brand_in_subdomain", 0)) == 1:
        signals += 1
    if int(features.get("has_unusual_hostname", 0)) == 1:
        signals += 1
    if int(features.get("has_suspicious_file_ext", 0)) == 1:
        signals += 1
    if int(features.get("is_https", 1)) == 0:
        signals += 1
    if int(features.get("has_non_standard_port", 0)) == 1:
        signals += 1
    if int(features.get("hostname_digits", 0)) >= 4 or int(features.get("hostname_hyphens", 0)) >= 2:
        signals += 1
    lowered_host = (hostname or "").lower()
    if any(tok in lowered_host for tok in _HIGH_RISK_HOSTNAME_ACTIONS):
        signals += 1
    return signals


_STANDARD_AUTH_PATHS: set[str] = {
    "/login",
    "/login/",
    "/signin",
    "/signin/",
    "/sign-in",
    "/sign-in/",
    "/auth",
    "/auth/",
    "/account",
    "/account/",
}

_STANDARD_PUBLIC_TLDS: set[str] = {
    "com",
    "org",
    "net",
    "edu",
    "gov",
    "io",
    "dev",
    "co",
    "uk",
    "in",
    "de",
    "fr",
    "jp",
    "au",
    "ca",
    "me",
}

_HIGH_RISK_LURE_KEYWORDS: tuple[str, ...] = (
    "paypal",
    "webscr",
    "credential",
    "password",
    "wallet",
    "suspended",
    "unlock",
    "banking",
    "verify",
    "verification",
    "confirm",
    "recover",
    "microsoft",
    "apple",
    "amazon",
)


def is_uncorroborated_standard_auth_path(
    normalized_url: str,
    features: dict[str, float | int],
    hostname: str,
    corroborating: int,
) -> bool:
    """Return True when only a standard auth path (/login) triggered ML without host deception."""
    if not normalized_url or corroborating != 0:
        return False
    if int(features.get("is_https", 0)) != 1:
        return False
    if int(features.get("hostname_digits", 0)) != 0 or int(features.get("hostname_hyphens", 0)) != 0:
        return False
    if int(features.get("num_subdomains", 0)) > 1 or int(features.get("hostname_length", 0)) > 25:
        return False
    if int(features.get("query_length", 0)) != 0 or int(features.get("encoded_char_count", 0)) != 0:
        return False
    tld = (hostname.rsplit(".", 1)[-1] if "." in hostname else "").lower()
    if tld not in _STANDARD_PUBLIC_TLDS:
        return False
    path_low = (urlsplit(normalized_url).path or "/").lower()
    return path_low in _STANDARD_AUTH_PATHS


def is_uncorroborated_lexical_query_or_auth_url(
    normalized_url: str,
    features: dict[str, float | int],
    hostname: str,
    corroborating: int,
) -> bool:
    """Return True when an HTTPS unknown host triggered ML only from login/query/encoding/entropy."""
    if not normalized_url or corroborating != 0:
        return False
    if int(features.get("is_https", 0)) != 1:
        return False
    if int(features.get("hostname_digits", 0)) != 0 or int(features.get("hostname_hyphens", 0)) > 1:
        return False
    if int(features.get("num_subdomains", 0)) > 2 or int(features.get("hostname_length", 0)) > 32:
        return False
    tld = (hostname.rsplit(".", 1)[-1] if "." in hostname else "").lower()
    if tld not in _STANDARD_PUBLIC_TLDS:
        return False

    lowered_url = normalized_url.lower()
    for lure in _HIGH_RISK_LURE_KEYWORDS:
        if lure in lowered_url and lure not in (hostname or "").lower():
            return False

    clean_redirects, _reason = _inspect_embedded_redirect_targets(urlsplit(normalized_url).query)
    if not clean_redirects:
        return False

    return True


def calibrate_ml_risk(
    phishing_prob: float,
    features: dict[str, float | int],
    hostname: str,
    normalized_url: str = "",
    blocklist_entries: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Derive calibrated classification, risk level, and review flag from ML + URL evidence."""
    corroborating = count_corroborating_deception_signals(features, hostname)
    network_scope = classify_network_scope(hostname)
    auth_host_trust = (
        evaluate_trusted_https_auth_host(
            normalized_url,
            features=features,
            blocklist_entries=blocklist_entries,
        )
        if normalized_url
        else {"matched": False, "trusted": False}
    )

    if auth_host_trust.get("trusted"):
        return {
            "classification": "SAFE",
            "risk_level": "LOW",
            "review_required": False,
            "corroborating_signals": corroborating,
            "network_scope": network_scope,
            "auth_downgrade": False,
            "lexical_downgrade": False,
            "trusted_auth_host": True,
            "trusted_auth_reason": auth_host_trust.get("reason"),
            "unsafe_trusted_host_reason": None,
            "unsafe_embedded_redirect": False,
        }

    if auth_host_trust.get("matched") and not auth_host_trust.get("trusted"):
        unsafe_redirect = bool(auth_host_trust.get("unsafe_embedded_redirect"))
        unsafe_reason = auth_host_trust.get("unsafe_reason")
        if unsafe_redirect or phishing_prob >= 0.50:
            return {
                "classification": "PHISHING",
                "risk_level": "HIGH",
                "review_required": False,
                "corroborating_signals": max(corroborating, 1),
                "network_scope": network_scope,
                "auth_downgrade": False,
                "lexical_downgrade": False,
                "trusted_auth_host": False,
                "trusted_auth_reason": None,
                "unsafe_trusted_host_reason": unsafe_reason,
                "unsafe_embedded_redirect": unsafe_redirect,
            }
        # e.g. executable release binary on an otherwise recognized host
        return {
            "classification": "SUSPICIOUS",
            "risk_level": "MEDIUM",
            "review_required": True,
            "corroborating_signals": max(corroborating, 1),
            "network_scope": network_scope,
            "auth_downgrade": False,
            "lexical_downgrade": False,
            "trusted_auth_host": False,
            "trusted_auth_reason": None,
            "unsafe_trusted_host_reason": unsafe_reason,
            "unsafe_embedded_redirect": False,
        }

    auth_downgrade = (
        phishing_prob >= 0.50
        and network_scope == "public"
        and is_uncorroborated_standard_auth_path(normalized_url, features, hostname, corroborating)
    )
    lexical_downgrade = (
        not auth_downgrade
        and phishing_prob >= 0.50
        and network_scope == "public"
        and is_uncorroborated_lexical_query_or_auth_url(
            normalized_url, features, hostname, corroborating
        )
    )

    # Borderline ML probabilities [0.40, 0.65] always indicate uncertainty
    if auth_downgrade or lexical_downgrade:
        classification = "SUSPICIOUS"
        risk_level = "MEDIUM"
        review_required = True
    elif 0.40 <= phishing_prob <= 0.65:
        classification = "SUSPICIOUS"
        risk_level = "MEDIUM"
        review_required = True
    elif (
        0.50 <= phishing_prob < 0.80
        and corroborating == 0
        and int(features.get("is_https", 0)) == 1
    ):
        # Single-layer moderate probability without hostname deception signals -> uncertain / review
        classification = "SUSPICIOUS"
        risk_level = "MEDIUM"
        review_required = True
    elif network_scope == "private_ip" and phishing_prob < 0.50:
        # Never silently label a private LAN IP as completely safe without inspection
        classification = "SUSPICIOUS"
        risk_level = "MEDIUM"
        review_required = True
    elif phishing_prob >= 0.50:
        classification = "PHISHING"
        risk_level = "HIGH"
        review_required = False
    else:
        classification = "SAFE"
        risk_level = "LOW"
        review_required = False

    return {
        "classification": classification,
        "risk_level": risk_level,
        "review_required": review_required,
        "corroborating_signals": corroborating,
        "network_scope": network_scope,
        "auth_downgrade": auth_downgrade,
        "lexical_downgrade": lexical_downgrade,
        "trusted_auth_host": False,
        "trusted_auth_reason": None,
        "unsafe_trusted_host_reason": None,
        "unsafe_embedded_redirect": False,
    }


class PhishingPredictor:
    """Loads the trained Scikit-learn model and predicts SAFE vs PHISHING for URLs."""

    def __init__(
        self,
        model_path: Path | str | None = None,
        metadata_path: Path | str | None = None,
    ) -> None:
        self.model_path = self._resolve_path(
            model_path, env_var="PHISHING_MODEL_PATH", default=DEFAULT_MODEL_PATH
        )
        self.metadata_path = self._resolve_path(
            metadata_path, env_var="PHISHING_MODEL_META_PATH", default=DEFAULT_METADATA_PATH
        )
        self.model: Any = None
        self.feature_names: list[str] = list(FEATURE_NAMES)
        self.model_version: str | None = None
        self.feature_importances: dict[str, float] = {}
        self.train_feature_means: dict[str, dict[str, float]] = {}

    @staticmethod
    def _resolve_path(
        explicit: Path | str | None, env_var: str, default: Path
    ) -> Path:
        if explicit is not None:
            return Path(explicit)
        env_value = os.getenv(env_var)
        if env_value:
            return Path(env_value)
        return default

    @property
    def is_loaded(self) -> bool:
        """Return True if the model object is loaded in memory."""
        return self.model is not None

    def load(self) -> None:
        """Load the Joblib model and optional metadata JSON from disk."""
        if not self.model_path.exists():
            raise ModelNotFoundError(
                f"Trained model file not found at '{self.model_path}'. "
                "Run `python scripts/train_model.py` to generate it."
            )

        self.model = joblib.load(self.model_path)

        if self.metadata_path.exists():
            metadata = json.loads(self.metadata_path.read_text(encoding="utf-8"))
            self.feature_names = list(metadata.get("feature_names") or FEATURE_NAMES)
            self.model_version = metadata.get("version_name")
            self.feature_importances = dict(metadata.get("feature_importances") or {})
            self.train_feature_means = dict(metadata.get("train_feature_means") or {})
        else:
            self.feature_names = list(FEATURE_NAMES)
            self.model_version = "unknown"
            self.feature_importances = {}
            self.train_feature_means = {}

    def predict(
        self,
        raw_url: str,
        blocklist_entries: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Validate a URL, extract lexical features, and return prediction + calibrated risk."""
        if not self.is_loaded:
            self.load()

        normalized_url = validate_and_normalize_url(raw_url)
        hostname = extract_hostname(normalized_url)
        features = extract_features(normalized_url)
        feature_df = pd.DataFrame([features], columns=self.feature_names)

        probabilities = self.model.predict_proba(feature_df)[0]
        classes = list(self.model.classes_)
        phishing_index = classes.index(1)
        safe_index = classes.index(0)

        raw_phishing_prob = float(probabilities[phishing_index])
        safe_prob = float(probabilities[safe_index])

        if raw_phishing_prob >= 0.5:
            raw_verdict = "PHISHING"
            raw_confidence = raw_phishing_prob
        else:
            raw_verdict = "SAFE"
            raw_confidence = safe_prob

        calibration = calibrate_ml_risk(
            raw_phishing_prob,
            features,
            hostname,
            normalized_url=normalized_url,
            blocklist_entries=blocklist_entries,
        )

        verdict = raw_verdict
        confidence = raw_confidence
        calibrated_phishing_prob = raw_phishing_prob

        if calibration.get("trusted_auth_host"):
            verdict = "SAFE"
            confidence = max(safe_prob, 0.92)
            calibrated_phishing_prob = min(raw_phishing_prob, 0.08)
        elif calibration.get("unsafe_embedded_redirect"):
            verdict = "PHISHING"
            confidence = max(raw_phishing_prob, 0.90)
            calibrated_phishing_prob = max(raw_phishing_prob, 0.90)
        elif calibration.get("auth_downgrade") or calibration.get("lexical_downgrade"):
            # Do not falsely hard-block clean HTTPS domains triggered only by auth/query/entropy signals
            verdict = "SAFE"
            confidence = max(safe_prob, 0.58)
            calibrated_phishing_prob = min(raw_phishing_prob, 0.55)
        elif calibration["classification"] == "SUSPICIOUS" and raw_verdict == "PHISHING":
            # Single-layer borderline score without deception -> mark cautious SUSPICIOUS without blocking
            verdict = "SAFE"
            confidence = max(safe_prob, 0.55)
            calibrated_phishing_prob = min(raw_phishing_prob, 0.55)

        reasons = generate_explanations(
            features=features,
            verdict=verdict,
            feature_importances=self.feature_importances,
            train_feature_means=self.train_feature_means,
        )

        if calibration.get("trusted_auth_host") and calibration.get("trusted_auth_reason"):
            reasons = [
                str(calibration["trusted_auth_reason"]),
                "OAuth/sign-in query parameters and HTTPS transport checked with zero URL deception signals.",
            ]
        elif calibration.get("unsafe_trusted_host_reason"):
            reasons.insert(0, str(calibration["unsafe_trusted_host_reason"]))
        elif calibration["classification"] == "SUSPICIOUS":
            if calibration.get("auth_downgrade"):
                reasons.insert(
                    0,
                    "Standard authentication path (/login or /signin) on a clean HTTPS domain with zero hostname deception signals; downgraded from confirmed phishing to cautious review (SUSPICIOUS).",
                )
            elif calibration.get("lexical_downgrade"):
                reasons.insert(
                    0,
                    "Clean HTTPS domain triggered lexical risk only from login/query parameters, percent encoding, or URL entropy; downgraded to cautious review (SUSPICIOUS) instead of confirmed phishing.",
                )
            elif calibration["network_scope"] == "private_ip":
                reasons.insert(
                    0,
                    "Private LAN IP address — cannot be verified externally; confirm this internal host before entering credentials.",
                )
            elif calibration["corroborating_signals"] == 0 and raw_phishing_prob >= 0.50:
                reasons.insert(
                    0,
                    "Moderate ML score without strong hostname deception signals — marked suspicious / review recommended rather than confirmed phishing.",
                )

        return {
            "url": normalized_url,
            "normalized_hostname": hostname,
            "verdict": verdict,
            "raw_verdict": raw_verdict,
            "classification": calibration["classification"],
            "risk_level": calibration["risk_level"],
            "review_required": calibration["review_required"],
            "is_local_or_private": int(features.get("is_local_or_private_host", 0)) == 1,
            "confidence": round(confidence, 4),
            "phishing_probability": round(calibrated_phishing_prob, 4),
            "raw_phishing_probability": round(raw_phishing_prob, 4),
            "raw_confidence": round(raw_confidence, 4),
            "model_version": self.model_version,
            "features": features,
            "reasons": reasons,
            "explanation_method": EXPLANATION_METHOD,
        }
