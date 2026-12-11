"""Integration tests for Day 3 Admin Console auth, history, reports, model endpoints, and migrations."""

import json
import sqlite3
from pathlib import Path

from fastapi.testclient import TestClient

from app.database import get_connection, init_db
from app.main import app


def test_admin_cookie_auth_and_invalid_credentials(tmp_path, monkeypatch):
    test_db = tmp_path / "day3_auth.db"
    monkeypatch.setenv("PHISHING_DB_PATH", str(test_db))
    monkeypatch.delenv("PHISHING_ADMIN_KEY", raising=False)

    with TestClient(app) as client:
        # Unconfigured PHISHING_ADMIN_KEY -> 503
        disabled_resp = client.post("/admin/login", json={"admin_key": "anything"})
        assert disabled_resp.status_code == 503

        monkeypatch.setenv("PHISHING_ADMIN_KEY", "day3-admin-secret")

        # Unauthenticated session check -> 401
        unauthed_session = client.get("/admin/session")
        assert unauthed_session.status_code == 401

        # Public checker is accessible at / and /checker without admin auth
        public_home = client.get("/", follow_redirects=False)
        assert public_home.status_code == 200
        assert "Check URL" in public_home.text
        assert "/admin/login.html" in public_home.text
        assert "day3-admin-secret" not in public_home.text

        # Protected admin pages redirect unauthenticated browser requests to login
        admin_redir = client.get("/admin", follow_redirects=False)
        assert admin_redir.status_code == 302
        assert "/admin/login.html" in admin_redir.headers["location"]

        login_page = client.get("/admin/login.html")
        assert login_page.status_code == 200
        assert "Admin Access Key" in login_page.text
        assert "Admin API Key" not in login_page.text

        unauthed_page = client.get("/model", follow_redirects=False)
        assert unauthed_page.status_code == 302
        assert "/admin/login.html" in unauthed_page.headers["location"]

        # Wrong key -> 403
        bad_login = client.post("/admin/login", json={"admin_key": "wrong-secret"})
        assert bad_login.status_code == 403

        # Valid login sets HttpOnly cookie
        good_login = client.post("/admin/login", json={"admin_key": "day3-admin-secret"})
        assert good_login.status_code == 200
        assert good_login.json() == {"authenticated": True, "auth_method": "cookie"}
        set_cookie_hdr = good_login.headers.get("set-cookie", "").lower()
        assert "httponly" in set_cookie_hdr

        # Authenticated session and protected /model page succeed
        sess_resp = client.get("/admin/session")
        assert sess_resp.status_code == 200
        assert sess_resp.json()["authenticated"] is True

        model_page = client.get("/model", follow_redirects=False)
        assert model_page.status_code == 200

        # Logout clears cookie and revokes access
        logout_resp = client.post("/admin/logout")
        assert logout_resp.status_code == 200
        assert client.get("/admin/session").status_code == 401


def test_history_and_dashboard_stats_endpoints(tmp_path, monkeypatch):
    test_db = tmp_path / "day3_history.db"
    monkeypatch.setenv("PHISHING_DB_PATH", str(test_db))
    monkeypatch.setenv("PHISHING_ADMIN_KEY", "day3-admin-secret")

    with TestClient(app) as client:
        # Unauthenticated access to /history and /admin/stats must be rejected
        assert client.get("/history").status_code == 401
        assert client.get("/admin/stats").status_code == 401

        # Generate real predictions
        r_safe = client.post("/predict", json={"url": "https://google.com/"})
        r_phish = client.post(
            "/predict",
            json={"url": "http://192.168.1.50/login/verify-paypal-account?token=998877"},
        )
        assert r_safe.status_code == 200
        assert r_phish.status_code == 200

        # Authenticate via cookie
        assert client.post("/admin/login", json={"admin_key": "day3-admin-secret"}).status_code == 200

        stats = client.get("/admin/stats").json()
        assert stats["total_urls_checked"] == 2
        assert stats["unique_urls_checked"] == 2
        assert stats["total_safe"] == 1
        assert stats["total_phishing"] == 1
        assert stats["active_model_version"] is not None
        assert len(stats["recent_checks"]) == 2

        # History retrieval, search, filter, and pagination
        all_hist = client.get("/history", params={"page": 1, "page_size": 1}).json()
        assert all_hist["total"] == 2
        assert len(all_hist["items"]) == 1

        safe_hist = client.get("/history", params={"verdict": "SAFE", "search": "google.com"}).json()
        assert safe_hist["total"] == 1
        assert safe_hist["items"][0]["verdict"] == "SAFE"
        assert safe_hist["items"][0]["domain"] == "google.com"
        assert len(safe_hist["items"][0]["reasons"]) >= 1

        phish_hist = client.get("/history", params={"verdict": "PHISHING"}).json()
        assert phish_hist["total"] == 1
        assert phish_hist["items"][0]["verdict"] == "PHISHING"


def test_admin_lists_endpoints_and_allowlist_precedence(tmp_path, monkeypatch):
    test_db = tmp_path / "day3_lists.db"
    monkeypatch.setenv("PHISHING_DB_PATH", str(test_db))
    monkeypatch.setenv("PHISHING_ADMIN_KEY", "day3-admin-secret")

    with TestClient(app) as client:
        assert client.get("/admin/lists").status_code == 401
        assert client.post("/admin/login", json={"admin_key": "day3-admin-secret"}).status_code == 200

        # Add blocklist & allowlist via /admin/lists
        blk = client.post(
            "/admin/lists",
            json={"list_type": "BLOCKLIST", "pattern": "example.org", "reason": "Test block"},
        )
        assert blk.status_code == 201

        alw = client.post(
            "/admin/lists",
            json={"list_type": "ALLOWLIST", "pattern": "example.org", "reason": "Allow overrides block"},
        )
        assert alw.status_code == 201

        entries = client.get("/admin/lists").json()
        assert len(entries) == 2

        # Allowlisted URL must NEVER be blocked
        pred = client.post("/predict", json={"url": "https://sub.example.org/login"})
        assert pred.status_code == 200
        assert pred.json()["verdict"] == "SAFE"
        assert pred.json()["verdict_source"] == "ALLOWLIST"

        # Delete allowlist entry -> blocklist takes effect
        del_resp = client.delete(f"/admin/lists/{alw.json()['id']}")
        assert del_resp.status_code == 200
        pred_after = client.post("/predict", json={"url": "https://sub.example.org/login"})
        assert pred_after.json()["verdict"] == "PHISHING"
        assert pred_after.json()["verdict_source"] == "BLOCKLIST"


def test_staff_report_submission_and_admin_review(tmp_path, monkeypatch):
    test_db = tmp_path / "day3_reports.db"
    monkeypatch.setenv("PHISHING_DB_PATH", str(test_db))
    monkeypatch.setenv("PHISHING_ADMIN_KEY", "day3-admin-secret")

    with TestClient(app) as client:
        # Public/staff submission does NOT require admin key
        sub = client.post(
            "/reports",
            json={
                "url": "https://suspicious-portal.example.com/auth",
                "reported_label": "PHISHING",
                "reporter_name": "SOC Analyst A",
                "reporter_note": "Forwarded from employee email.",
            },
        )
        assert sub.status_code == 201
        rep = sub.json()
        assert rep["status"] == "PENDING"
        assert rep["reporter_name"] == "SOC Analyst A"

        # Reading & reviewing reports requires admin authentication
        assert client.get("/admin/reports").status_code == 401
        assert (
            client.patch(
                f"/admin/reports/{rep['id']}",
                json={"status": "RESOLVED", "admin_notes": "Added to blocklist"},
            ).status_code
            == 401
        )

        # Authenticate and review
        assert client.post("/admin/login", json={"admin_key": "day3-admin-secret"}).status_code == 200
        listed = client.get("/admin/reports", params={"status": "PENDING", "search": "Analyst"}).json()
        assert listed["total"] == 1
        assert listed["items"][0]["id"] == rep["id"]

        reviewed = client.patch(
            f"/admin/reports/{rep['id']}",
            json={"status": "RESOLVED", "admin_notes": "Verified phishing; added to blocklist."},
        )
        assert reviewed.status_code == 200
        rev_data = reviewed.json()
        assert rev_data["status"] == "RESOLVED"
        assert rev_data["admin_notes"] == "Verified phishing; added to blocklist."
        assert rev_data["reviewed_at"] is not None


def test_model_metadata_and_versions_endpoints(tmp_path, monkeypatch):
    test_db = tmp_path / "day3_model.db"
    monkeypatch.setenv("PHISHING_DB_PATH", str(test_db))
    monkeypatch.setenv("PHISHING_ADMIN_KEY", "day3-admin-secret")

    with TestClient(app) as client:
        assert client.get("/admin/model").status_code == 401
        assert client.get("/admin/model/versions").status_code == 401

        assert client.post("/admin/login", json={"admin_key": "day3-admin-secret"}).status_code == 200

        model_info = client.get("/admin/model")
        assert model_info.status_code == 200
        info = model_info.json()
        assert info["model_name"] == "phishing_model.joblib"
        assert info["num_features"] == 31
        assert isinstance(info["accuracy"], float)
        assert isinstance(info["f1_score"], float)
        assert info["confusion_matrix"]["tn"] >= 0
        assert len(info["versions"]) >= 1
        assert info["versions"][0]["is_active"] == 1

        versions = client.get("/admin/model/versions")
        assert versions.status_code == 200
        assert len(versions.json()) >= 1


def test_safe_migration_preserves_day1_reports_rows(tmp_path):
    legacy_db = tmp_path / "legacy_day1.db"
    conn = sqlite3.connect(str(legacy_db))
    conn.execute("CREATE TABLE urls (id INTEGER PRIMARY KEY AUTOINCREMENT, url TEXT NOT NULL UNIQUE, hostname TEXT NOT NULL, source TEXT NOT NULL DEFAULT 'api', created_at TEXT NOT NULL DEFAULT (CURRENT_TIMESTAMP), updated_at TEXT NOT NULL DEFAULT (CURRENT_TIMESTAMP));")
    conn.execute("CREATE TABLE reports (id INTEGER PRIMARY KEY AUTOINCREMENT, url_id INTEGER NOT NULL, reported_label TEXT NOT NULL CHECK (reported_label IN ('SAFE', 'PHISHING')), reporter_note TEXT, status TEXT NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'REVIEWED', 'DISMISSED')), created_at TEXT NOT NULL DEFAULT (CURRENT_TIMESTAMP), FOREIGN KEY (url_id) REFERENCES urls (id) ON DELETE CASCADE);")
    conn.execute("INSERT INTO urls (url, hostname) VALUES ('https://legacy.example/', 'legacy.example');")
    conn.execute("INSERT INTO reports (url_id, reported_label, reporter_note, status) VALUES (1, 'PHISHING', 'Legacy Day 1 note', 'PENDING');")
    conn.commit()
    conn.close()

    init_db(legacy_db)
    with get_connection(legacy_db) as migrated:
        row = migrated.execute("SELECT * FROM reports WHERE id = 1;").fetchone()
        assert row is not None
        assert row["reporter_note"] == "Legacy Day 1 note"
        # Verify new RESOLVED status works after safe migration
        migrated.execute(
            "UPDATE reports SET status = 'RESOLVED', admin_notes = 'Handled' WHERE id = 1;"
        )
        migrated.commit()
        updated = migrated.execute("SELECT status, admin_notes FROM reports WHERE id = 1;").fetchone()
        assert updated["status"] == "RESOLVED"
        assert updated["admin_notes"] == "Handled"


def test_cors_and_extension_manifest_integrity(tmp_path, monkeypatch):
    test_db = tmp_path / "day3_cors.db"
    monkeypatch.setenv("PHISHING_DB_PATH", str(test_db))

    with TestClient(app) as client:
        ext_origin = "chrome-extension://abcdefghijklmnopqrstuvwxyzabcdef"
        preflight = client.options(
            "/predict",
            headers={
                "Origin": ext_origin,
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "Content-Type",
            },
        )
        assert preflight.status_code == 200
        assert preflight.headers.get("access-control-allow-origin") == ext_origin
        assert preflight.headers.get("access-control-allow-origin") != "*"

    ext_dir = Path(__file__).resolve().parent.parent / "browser-extension"
    manifest = json.loads((ext_dir / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["manifest_version"] == 3
    assert "cookies" not in manifest["permissions"]
    assert "<all_urls>" not in manifest.get("host_permissions", [])
    for icon_path in manifest["icons"].values():
        assert (ext_dir / icon_path).exists()

    # Verify public checker frontend never references admin secrets or admin-login endpoints
    pub_dir = Path(__file__).resolve().parent.parent / "public-checker"
    pub_html = (pub_dir / "index.html").read_text(encoding="utf-8")
    pub_js = (pub_dir / "js" / "checker.js").read_text(encoding="utf-8")
    assert "PHISHING_ADMIN_KEY" not in pub_html
    assert "PHISHING_ADMIN_KEY" not in pub_js
    assert "X-Admin-Key" not in pub_js
    assert "/admin/login" not in pub_js
