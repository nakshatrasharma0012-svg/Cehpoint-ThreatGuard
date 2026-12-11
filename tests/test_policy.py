"""Tests for allowlist/blocklist policy overrides, domain matching, and admin auth."""

from fastapi.testclient import TestClient

from app.main import app
from app.policy import matches_policy_pattern, normalize_policy_pattern


def test_domain_matching_boundaries():
    pattern = normalize_policy_pattern("*.Example.COM.")
    assert pattern == "example.com"

    # Exact and subdomain matches
    assert matches_policy_pattern("https://example.com/", pattern) is True
    assert matches_policy_pattern("https://sub.example.com/login", pattern) is True
    assert matches_policy_pattern("http://a.b.example.com:8080/path", pattern) is True

    # Must NOT match partial or suffix-spoofed domains
    assert matches_policy_pattern("https://notexample.com/", pattern) is False
    assert matches_policy_pattern("https://example.com.attacker.org/", pattern) is False


def test_admin_endpoints_enforce_api_key(tmp_path, monkeypatch):
    test_db = tmp_path / "policy_auth.db"
    monkeypatch.setenv("PHISHING_DB_PATH", str(test_db))
    monkeypatch.delenv("PHISHING_ADMIN_KEY", raising=False)

    with TestClient(app) as client:
        # Unconfigured admin key -> 503 fail-closed
        resp_unconfigured = client.post(
            "/lists/allowlist",
            json={"pattern": "trusted.org", "reason": "Verified partner"},
        )
        assert resp_unconfigured.status_code == 503

        monkeypatch.setenv("PHISHING_ADMIN_KEY", "super-secret-admin-key")

        # Missing header -> 401
        resp_missing = client.post(
            "/lists/allowlist",
            json={"pattern": "trusted.org", "reason": "Verified partner"},
        )
        assert resp_missing.status_code == 401

        # Wrong header -> 403
        resp_wrong = client.post(
            "/lists/allowlist",
            headers={"X-Admin-Key": "wrong-key"},
            json={"pattern": "trusted.org", "reason": "Verified partner"},
        )
        assert resp_wrong.status_code == 403


def test_allowlist_blocklist_precedence_and_crud(tmp_path, monkeypatch):
    test_db = tmp_path / "policy_crud.db"
    monkeypatch.setenv("PHISHING_DB_PATH", str(test_db))
    monkeypatch.setenv("PHISHING_ADMIN_KEY", "test-admin-secret")
    headers = {"X-Admin-Key": "test-admin-secret"}

    with TestClient(app) as client:
        # 1. Add blocklist entry for risky-domain.org
        block_resp = client.post(
            "/lists/blocklist",
            headers=headers,
            json={"pattern": "risky-domain.org", "reason": "Reported credential harvesting"},
        )
        assert block_resp.status_code == 201
        block_entry = block_resp.json()
        assert block_entry["list_type"] == "BLOCKLIST"
        assert block_entry["pattern"] == "risky-domain.org"
        assert block_entry["created_at"]

        # Subdomain of blocklisted domain -> PHISHING override
        sub_block_pred = client.post(
            "/predict", json={"url": "https://portal.risky-domain.org/home"}
        )
        assert sub_block_pred.status_code == 200
        sub_block_data = sub_block_pred.json()
        assert sub_block_data["verdict"] == "PHISHING"
        assert sub_block_data["verdict_source"] == "BLOCKLIST"
        assert sub_block_data["policy_override"]["pattern"] == "risky-domain.org"
        assert sub_block_data["ml_prediction"] is None
        assert "BLOCKLIST" in sub_block_data["reasons"][0]

        # Partial non-matching domain must NOT be caught by blocklist
        partial_pred = client.post(
            "/predict", json={"url": "https://notrisky-domain.org/"}
        )
        assert partial_pred.status_code == 200
        assert partial_pred.json()["verdict_source"] == "ML_MODEL"

        # 2. Add conflicting ALLOWLIST entry for risky-domain.org -> ALLOWLIST must win!
        allow_resp = client.post(
            "/lists/allowlist",
            headers=headers,
            json={"pattern": "risky-domain.org", "reason": "False positive verified safe"},
        )
        assert allow_resp.status_code == 201
        allow_entry = allow_resp.json()

        conflict_pred = client.post(
            "/predict",
            json={"url": "http://192.168.1.1/"} if False else {"url": "http://login.risky-domain.org/signin?verify=1"},
        )
        assert conflict_pred.status_code == 200
        conflict_data = conflict_pred.json()
        assert conflict_data["verdict"] == "SAFE"
        assert conflict_data["verdict_source"] == "ALLOWLIST"
        assert conflict_data["policy_override"]["list_type"] == "ALLOWLIST"
        assert conflict_data["ml_prediction"] is None

        # 3. List existing entries
        list_all = client.get("/lists")
        assert list_all.status_code == 200
        assert len(list_all.json()) == 2

        list_allow = client.get("/lists", params={"list_type": "ALLOWLIST"})
        assert list_allow.status_code == 200
        assert len(list_allow.json()) == 1

        # 4. Delete allowlist entry -> blocklist should immediately take effect again
        del_resp = client.delete(f"/lists/{allow_entry['id']}", headers=headers)
        assert del_resp.status_code == 200
        assert del_resp.json() == {"deleted": True, "id": allow_entry["id"]}

        after_del_pred = client.post(
            "/predict", json={"url": "https://portal.risky-domain.org/home"}
        )
        assert after_del_pred.status_code == 200
        assert after_del_pred.json()["verdict"] == "PHISHING"
        assert after_del_pred.json()["verdict_source"] == "BLOCKLIST"

        # Delete remaining blocklist entry
        del_block = client.delete(f"/lists/{block_entry['id']}", headers=headers)
        assert del_block.status_code == 200
