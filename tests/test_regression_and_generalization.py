"""Regression & internet-wide generalization tests for Cehpoint ThreatGuard.

Covers:
1. Confirmed false positives resolved purely via ML generalization (zero allowlist overrides).
2. Unseen domains across diverse TLDs (.com, .org, .edu, .gov, .uk, .in, .me), subdomains, and paths.
3. Controlled phishing / brand-impersonation / private-IP lure URLs.
4. Audited trusted-domain policy precedence and DNS-label spoof protection.
5. Localhost / private network handling & uncertainty calibration.
6. Admin diagnostics endpoint (raw ML vs final policy inspection).
7. Privacy-safe optional external reputation check degradation.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.database import get_connection
from app.main import app
from app.predictor import calibrate_ml_risk
from app.reputation import check_url_reputation
from scripts.seed_trusted_domains import seed_verified_allowlist


@pytest.mark.parametrize(
    "legit_url",
    [
        "https://google.com/",
        "https://web.whatsapp.com/",
        "https://chatgpt.com/",
        "https://chatgpt.com/c/6b1954b4-5610-83e8-a1ce-35b98f7d903a",
        "https://ant.apache.org",
        "https://ant.apache.org/",
        "https://github.com/",
        "https://microsoft.com/",
        "https://example.com/",
        # Diverse unseen public URLs across TLDs, subdomains, paths, and queries
        "https://docs.python.org/3/library/ipaddress.html",
        "https://spark.apache.org/",
        "https://portal.mit.edu/research?term=ai",
        "https://service.gov.uk/",
        "https://www.amazon.in/dp/B0F9FVP3Q3?ref=sr_1_1",
        "https://mail.proton.me/",
    ],
)
def test_legitimate_and_unseen_urls_safe_without_allowlist(tmp_path, monkeypatch, legit_url: str):
    """Generalized ML model (with NO allowlist entries) must classify these legitimate URLs as SAFE."""
    monkeypatch.setenv("PHISHING_DB_PATH", str(tmp_path / "gen_legit.db"))

    with TestClient(app) as client:
        resp = client.post("/predict", json={"url": legit_url})

    assert resp.status_code == 200
    data = resp.json()
    assert data["verdict"] == "SAFE"
    assert data["verdict_source"] == "ML_MODEL"
    assert data["phishing_probability"] < 0.50


@pytest.mark.parametrize(
    "malicious_url",
    [
        "http://192.168.1.50/login/verify-paypal-account?token=998877",
        "https://chatgpt.com.evil.example/login",
        "https://web.whatsapp.com.evil.example/login",
        "https://secure-paypal-verify-account.evil.example/signin",
        "http://login-microsoft-online-verify.blogspot.com/auth",
    ],
)
def test_controlled_phishing_and_impersonation_urls_flagged(tmp_path, monkeypatch, malicious_url: str):
    monkeypatch.setenv("PHISHING_DB_PATH", str(tmp_path / "gen_phish.db"))

    with TestClient(app) as client:
        resp = client.post("/predict", json={"url": malicious_url})

    assert resp.status_code == 200
    data = resp.json()
    assert data["verdict"] == "PHISHING"
    assert data["phishing_probability"] >= 0.65


def test_audited_trusted_domain_policy_and_spoof_boundaries(tmp_path, monkeypatch):
    test_db = tmp_path / "trusted_policy.db"
    monkeypatch.setenv("PHISHING_DB_PATH", str(test_db))
    monkeypatch.setenv("PHISHING_ADMIN_KEY", "diag-admin-secret")

    with TestClient(app) as client:
        with get_connection(test_db) as conn:
            seeded = seed_verified_allowlist(conn)
            conn.commit()
        assert len(seeded) == 3

        # Trusted allowlisted domains resolve with verdict_source=ALLOWLIST
        for url in (
            "https://web.whatsapp.com/",
            "https://chatgpt.com/c/6b1954b4-5610-83e8-a1ce-35b98f7d903a",
            "https://ant.apache.org",
        ):
            r = client.post("/predict", json={"url": url})
            assert r.status_code == 200
            body = r.json()
            assert body["verdict"] == "SAFE"
            assert body["verdict_source"] == "ALLOWLIST"
            assert body["policy_override"]["list_type"] == "ALLOWLIST"

        # DNS boundary spoofs MUST NEVER match allowlist and MUST still be flagged PHISHING
        for spoof_url in (
            "https://chatgpt.com.evil.example/login",
            "https://web.whatsapp.com.evil.example/login",
        ):
            r_spoof = client.post("/predict", json={"url": spoof_url})
            assert r_spoof.status_code == 200
            spoof_body = r_spoof.json()
            assert spoof_body["verdict"] == "PHISHING"
            assert spoof_body["verdict_source"] == "ML_MODEL"

        # Allowlist precedence over conflicting blocklist entry
        blk = client.post(
            "/admin/lists",
            headers={"X-Admin-Key": "diag-admin-secret"},
            json={"list_type": "BLOCKLIST", "pattern": "chatgpt.com", "reason": "Conflict test"},
        )
        assert blk.status_code == 201
        r_conflict = client.post("/predict", json={"url": "https://chatgpt.com/"})
        assert r_conflict.json()["verdict"] == "SAFE"
        assert r_conflict.json()["verdict_source"] == "ALLOWLIST"


def test_local_and_private_network_handling(tmp_path, monkeypatch):
    monkeypatch.setenv("PHISHING_DB_PATH", str(tmp_path / "local_net.db"))

    with TestClient(app) as client:
        # Local admin console URL should NOT be classified as public internet phishing
        admin_res = client.post(
            "/predict",
            json={"url": "http://127.0.0.1:8000/admin/index.html#overview"},
        ).json()
        assert admin_res["verdict"] == "SAFE"
        assert admin_res["verdict_source"] == "LOCAL_NETWORK"
        assert admin_res["classification"] == "LOCAL_NETWORK"
        assert admin_res["is_local_or_private"] is True
        assert any("loopback" in r.lower() for r in admin_res["reasons"])

        localhost_res = client.post("/predict", json={"url": "http://localhost:8000/"}).json()
        assert localhost_res["verdict"] == "SAFE"
        assert localhost_res["classification"] == "LOCAL_NETWORK"

        # Private LAN IP without explicit lure is NEVER blindly low-risk SAFE
        lan_bare = client.post("/predict", json={"url": "http://192.168.1.1/"}).json()
        assert lan_bare["is_local_or_private"] is True
        assert lan_bare["classification"] in {"SUSPICIOUS", "PHISHING"}

        # Private LAN IP WITH credential phishing path remains PHISHING
        lan_phish = client.post(
            "/predict",
            json={"url": "http://192.168.1.50/login/verify-paypal-account?token=998877"},
        ).json()
        assert lan_phish["verdict"] == "PHISHING"


def test_uncertainty_calibration_flags_ambiguous_or_uncorroborated_urls():
    # Borderline 0.52 score without corroborating deception signals -> SUSPICIOUS
    clean_features = {
        "has_ip_address": 0,
        "has_punycode": 0,
        "has_free_hosting_suffix": 0,
        "brand_in_subdomain": 0,
        "has_unusual_hostname": 0,
        "has_suspicious_file_ext": 0,
        "is_https": 1,
        "hostname_digits": 0,
        "hostname_hyphens": 0,
        "encoded_char_count": 0,
        "query_length": 0,
        "is_local_or_private_host": 0,
    }
    res_mid = calibrate_ml_risk(0.54, clean_features, "portal.example.org")
    assert res_mid["classification"] == "SUSPICIOUS"
    assert res_mid["review_required"] is True

    # Moderate uncorroborated score 0.72 on clean HTTPS host -> SUSPICIOUS instead of confirmed phishing
    res_uncorroborated = calibrate_ml_risk(0.72, clean_features, "cloud.example.com")
    assert res_uncorroborated["classification"] == "SUSPICIOUS"
    assert res_uncorroborated["review_required"] is True


def test_clean_login_urls_not_false_positived_while_suspicious_login_remains_flagged(
    tmp_path, monkeypatch
):
    """Ensure clean HTTPS auth paths aren't confirmed phishing, without blindly whitelisting 'login'."""
    monkeypatch.setenv("PHISHING_DB_PATH", str(tmp_path / "login_reg.db"))

    with TestClient(app) as client:
        for clean_auth_url in (
            "https://example.com/login",
            "https://github.com/login",
            "https://portal.mit.edu/login",
            "https://accounts.google.com/signin",
        ):
            r = client.post("/predict", json={"url": clean_auth_url}).json()
            assert r["verdict"] == "SAFE"
            assert r["classification"] in {"SAFE", "SUSPICIOUS"}
            assert r["verdict_source"] == "ML_MODEL"

        for malicious_login_url in (
            "https://chatgpt.com.evil.example/login",
            "https://web.whatsapp.com.evil.example/login",
            "http://example.com/login",
            "https://secure-paypal-verify-account.evil.example/signin",
            "https://login-portal-test.example.com/login",
        ):
            r_bad = client.post("/predict", json={"url": malicious_login_url}).json()
            assert r_bad["verdict"] == "PHISHING"


def test_admin_diagnostics_endpoint_and_reputation_privacy(tmp_path, monkeypatch):
    test_db = tmp_path / "admin_diag.db"
    monkeypatch.setenv("PHISHING_DB_PATH", str(test_db))
    monkeypatch.setenv("PHISHING_ADMIN_KEY", "diag-secret")

    with TestClient(app) as client:
        with get_connection(test_db) as conn:
            seed_verified_allowlist(conn)
            conn.commit()

        # Unauthenticated request rejected
        unauthed = client.post("/admin/diagnostics", json={"url": "https://web.whatsapp.com/"})
        assert unauthed.status_code == 401

        assert client.post("/admin/login", json={"admin_key": "diag-secret"}).status_code == 200
        diag = client.post("/admin/diagnostics", json={"url": "https://web.whatsapp.com/"})
        assert diag.status_code == 200
        body = diag.json()
        assert body["normalized_hostname"] == "web.whatsapp.com"
        assert body["final_verdict"] == "SAFE"
        assert body["decision_source"] == "ALLOWLIST"
        assert body["applied_rule"]["pattern"] == "web.whatsapp.com"
        # Raw ML verdict and score are still transparently exposed for diagnostics
        assert body["raw_ml_verdict"] in {"SAFE", "PHISHING"}
        assert isinstance(body["raw_ml_probability"], float)
        assert len(body["features"]) == 31

    # Reputation privacy guarantee: never sends localhost/private IP externally
    monkeypatch.setenv("PHISHING_ENABLE_EXTERNAL_REPUTATION", "true")
    monkeypatch.setenv("PHISHING_REPUTATION_PROVIDER", "google_safe_browsing")
    monkeypatch.setenv("PHISHING_SAFE_BROWSING_API_KEY", "dummy-key")
    priv_rep = check_url_reputation("http://127.0.0.1:8000/admin/index.html")
    assert priv_rep["status"] == "skipped_private_host"


def test_oauth_trusted_https_hosts_and_boundary_security(tmp_path, monkeypatch):
    """Verify legitimate Google/GitHub OAuth flows succeed without trusting spoofs or unsafe redirects."""
    test_db = tmp_path / "oauth_regression.db"
    monkeypatch.setenv("PHISHING_DB_PATH", str(test_db))
    monkeypatch.setenv("PHISHING_ADMIN_KEY", "oauth-admin-secret")

    oauth_chooser = (
        "https://accounts.google.com/v3/signin/accountchooser"
        "?continue=https%3A%2F%2Fgithub.com%2Flogin%3Freturn_to%3Dhttps%253A%252F%252Fgithub.com%252F"
        "&flowName=GlifWebSignIn&dsh=S-123456%3A7890&client_id=123456.apps.googleusercontent.com"
    )
    github_oauth = (
        "https://github.com/login/oauth/authorize"
        "?client_id=12345&redirect_uri=https%3A%2F%2Fapp.example.org%2Fcallback&scope=read%3Auser"
    )

    with TestClient(app) as client:
        # 1. Legitimate Google & GitHub auth / OAuth URLs must resolve as SAFE
        for safe_auth_url in (
            "https://accounts.google.com/",
            oauth_chooser,
            "https://github.com/",
            github_oauth,
        ):
            r = client.post("/predict", json={"url": safe_auth_url})
            assert r.status_code == 200
            body = r.json()
            assert body["verdict"] == "SAFE"
            assert body["classification"] == "SAFE"
            assert body["risk_level"] == "LOW"
            assert body["review_required"] is False
            assert body["phishing_probability"] < 0.25

        # 2. Lookalike spoofs on attacker domains MUST NEVER match trusted auth hosts
        for spoof_url in (
            "https://accounts.google.com.attacker.com/",
            "https://accounts.google.com.attacker.com/v3/signin/accountchooser?flowName=GlifWebSignIn",
        ):
            r_spoof = client.post("/predict", json={"url": spoof_url})
            assert r_spoof.status_code == 200
            spoof_body = r_spoof.json()
            assert spoof_body["verdict"] == "PHISHING"
            assert spoof_body["classification"] == "PHISHING"
            assert spoof_body["phishing_probability"] >= 0.90

        # 3. Compromised schemes, dangerous downloads, or unsafe redirect destinations MUST NOT be trusted
        for compromised_url in (
            "http://accounts.google.com/v3/signin/accountchooser",
            "https://accounts.google.com/v3/signin/accountchooser?continue=http://192.168.1.50/verify-paypal",
            "https://accounts.google.com/v3/signin/accountchooser?continue=https://accounts.google.com.attacker.com/login",
            "https://github.com/attacker/repo/releases/download/v1.0/installer.exe",
        ):
            r_bad_host = client.post("/predict", json={"url": compromised_url})
            assert r_bad_host.status_code == 200
            assert r_bad_host.json()["verdict"] == "PHISHING"

        # 4. Unknown clean HTTPS domain with long OAuth query / encoding -> cautious SUSPICIOUS (not hard PHISHING block)
        r_unknown_oauth = client.post(
            "/predict",
            json={
                "url": (
                    "https://sso.companyportal.com/oauth/signin"
                    "?client_id=xyz&redirect_uri=https%3A%2F%2Fapp.companyportal.com%2Fauth&state=abcdef123456"
                )
            },
        )
        assert r_unknown_oauth.status_code == 200
        unk_body = r_unknown_oauth.json()
        assert unk_body["verdict"] == "SAFE"
        assert unk_body["classification"] == "SUSPICIOUS"
        assert unk_body["review_required"] is True

        # 5. Genuinely suspicious login URLs on unknown domains MUST still be flagged PHISHING
        for hostile_unknown_url in (
            "https://secure-login-verify.unknown-site.com/signin",
            "https://verify-account-login.unknown-portal.example/signin",
            "http://unknown-portal.example/login/verify-credentials?session=9911",
            "https://unknown-portal.xyz/login/verify-password",
        ):
            r_hostile = client.post("/predict", json={"url": hostile_unknown_url})
            assert r_hostile.status_code == 200
            assert r_hostile.json()["verdict"] == "PHISHING"

        # 6. Admin diagnostics must transparently expose raw untouched ML score alongside calibrated SAFE outcome
        assert client.post("/admin/login", json={"admin_key": "oauth-admin-secret"}).status_code == 200
        diag_resp = client.post("/admin/diagnostics", json={"url": oauth_chooser})
        assert diag_resp.status_code == 200
        diag = diag_resp.json()
        assert diag["final_verdict"] == "SAFE"
        assert diag["final_classification"] == "SAFE"
        assert diag["raw_ml_verdict"] == "PHISHING"
        assert diag["raw_ml_probability"] >= 0.50


def test_extension_oauth_redirect_and_suspicious_handling():
    """Verify background.js handles SUSPICIOUS verdicts and OAuth tab-redirect races safely."""
    from pathlib import Path

    bg_path = Path(__file__).resolve().parent.parent / "browser-extension" / "background.js"
    bg_js = bg_path.read_text(encoding="utf-8")
    assert 'apiData.classification === "SUSPICIOUS"' in bg_js
    assert "stillOnSameUrl" in bg_js
    assert "chrome.tabs.get(tabId)" in bg_js
