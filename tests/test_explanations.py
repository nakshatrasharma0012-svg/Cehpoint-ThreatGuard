"""Unit tests for plain-English local prediction explanations."""

from app.explainer import EXPLANATION_METHOD, generate_explanations
from app.features import extract_features


def test_phishing_explanations_match_actual_url_features():
    url = "http://192.168.1.50/login/verify-paypal-account?token=998877&next=https%3A%2F%2Fevil.test%2Fabc"
    features = extract_features(url)
    reasons = generate_explanations(features=features, verdict="PHISHING")

    assert len(reasons) >= 2
    joined = " ".join(reasons).lower()
    assert "ip address" in joined
    assert "keyword" in joined or "http" in joined
    # Must never fabricate reasons that are false for this URL (no punycode, no suspicious .exe extension)
    assert "punycode" not in joined
    assert "file extension" not in joined
    assert "definitively proves" not in joined


def test_safe_explanations_are_neutral_and_accurate():
    url = "https://google.com/"
    features = extract_features(url)
    reasons = generate_explanations(features=features, verdict="SAFE")

    assert len(reasons) >= 2
    joined = " ".join(reasons).lower()
    assert "https" in joined
    assert "no common phishing-related keywords" in joined
    assert "ip address, punycode" in joined
    assert "long query" in joined


def test_explanation_method_is_honestly_labeled():
    assert "shap" not in EXPLANATION_METHOD.lower()
    assert "heuristic" in EXPLANATION_METHOD.lower()


def test_explanations_never_invent_unsupported_subdomains_or_queries():
    url = "http://phish.example.com/"
    features = extract_features(url)
    reasons = generate_explanations(features=features, verdict="PHISHING")

    joined = " ".join(reasons).lower()
    assert "query" not in joined
    assert "ip address" not in joined
    assert "punycode" not in joined
