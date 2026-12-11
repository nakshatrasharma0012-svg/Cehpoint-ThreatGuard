"""Day 4 security hardening, rate limiting, SSRF, packaging, and promotion workflow tests."""

from __future__ import annotations

import json
import socket
import zipfile
from pathlib import Path

import pytest
import requests
from fastapi.testclient import TestClient

from app.main import app
from app.safe_fetch import SafeFetchError, safe_http_request, validate_safe_remote_url
from scripts.package_extension import build_extension_zip, validate_extension_directory
from scripts.train_model import promote_candidate_artifacts

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def test_rate_limiting_predict_reports_and_login(tmp_path, monkeypatch):
    monkeypatch.setenv("PHISHING_DB_PATH", str(tmp_path / "ratelimit.db"))
    monkeypatch.setenv("PHISHING_ADMIN_KEY", "rate-limit-secret")
    monkeypatch.setenv("PHISHING_RATE_LIMIT_ENABLED", "true")
    monkeypatch.setenv("PHISHING_RATE_LIMIT_PREDICT", "3/minute")
    monkeypatch.setenv("PHISHING_RATE_LIMIT_REPORTS", "2/minute")
    monkeypatch.setenv("PHISHING_RATE_LIMIT_LOGIN", "2/minute")

    with TestClient(app) as client:
        # 1. /predict allows 3 requests and rejects 4th with 429
        for i in range(3):
            r = client.post("/predict", json={"url": f"https://example{i}.com/"})
            assert r.status_code == 200
            assert r.headers.get("x-ratelimit-limit") == "3"

        r_over = client.post("/predict", json={"url": "https://example.com/"})
        assert r_over.status_code == 429
        assert "Rate limit exceeded" in r_over.json()["detail"]
        assert int(r_over.headers["retry-after"]) >= 1

        # 2. /reports allows 2 requests and rejects 3rd with 429
        for i in range(2):
            rep = client.post(
                "/reports",
                json={"url": f"https://rep{i}.example.com/", "reported_label": "PHISHING"},
            )
            assert rep.status_code == 201
        rep_over = client.post(
            "/reports",
            json={"url": "https://rep-over.example.com/", "reported_label": "PHISHING"},
        )
        assert rep_over.status_code == 429

        # 3. /admin/login allows 2 requests and rejects 3rd with 429
        assert client.post("/admin/login", json={"admin_key": "wrong-1"}).status_code == 403
        assert client.post("/admin/login", json={"admin_key": "rate-limit-secret"}).status_code == 200
        login_over = client.post("/admin/login", json={"admin_key": "wrong-2"})
        assert login_over.status_code == 429

        # 4. Authenticated /admin/stats & /health remain accessible without throttling
        assert client.get("/health").status_code == 200
        assert client.get("/admin/stats", headers={"X-Admin-Key": "rate-limit-secret"}).status_code == 200


def test_oversized_body_control_chars_and_security_headers(tmp_path, monkeypatch):
    monkeypatch.setenv("PHISHING_DB_PATH", str(tmp_path / "hardening.db"))
    monkeypatch.setenv("PHISHING_ADMIN_KEY", "hardening-secret-key")
    monkeypatch.setenv("PHISHING_MAX_REQUEST_BODY_BYTES", "2048")

    with TestClient(app) as client:
        # Standard response carries security headers and never exposes admin key
        health = client.get("/health")
        assert health.status_code == 200
        assert health.headers.get("x-content-type-options") == "nosniff"
        assert health.headers.get("x-frame-options") == "DENY"
        assert "hardening-secret-key" not in health.text

        # Control characters inside URL rejected as 422
        ctrl_resp = client.post("/predict", json={"url": "https://example.com/\x00admin"})
        assert ctrl_resp.status_code == 422

        # Oversized body (> 2048 bytes) rejected cleanly with 413
        oversized_payload = {"url": "https://example.com/" + ("a" * 3000)}
        big_resp = client.post("/predict", json=oversized_payload)
        assert big_resp.status_code == 413
        assert "too large" in big_resp.json()["detail"].lower()


@pytest.mark.parametrize(
    "blocked_url",
    [
        "file:///etc/passwd",
        "ftp://example.com/resource",
        "http://127.0.0.1:8000/admin/stats",
        "http://localhost:8000/",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.5/",
        "http://192.168.1.1/",
        "http://0.0.0.0:8000/",
        "http://[::1]:8000/",
    ],
)
def test_ssrf_blocks_disallowed_schemes_and_internal_addresses(blocked_url: str):
    with pytest.raises(SafeFetchError):
        validate_safe_remote_url(blocked_url)


def test_ssrf_blocks_dns_rebinding_redirects_and_oversized_responses(monkeypatch):
    # 1. Mocked DNS resolving to internal loopback IP must fail pre-connect
    def fake_getaddrinfo_internal(host, port, type=0):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo_internal)
    with pytest.raises(SafeFetchError, match="internal/non-public IP"):
        validate_safe_remote_url("https://rebind-attack.example/api")

    # 2. Mocked public DNS + HTTP redirect into AWS metadata / loopback must be blocked
    def fake_getaddrinfo_public(host, port, type=0):
        if host == "169.254.169.254":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", port))]
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo_public)

    class _FakeResp:
        def __init__(self, status_code: int, headers: dict | None = None, chunks: list[bytes] | None = None):
            self.status_code = status_code
            self.headers = headers or {}
            self._chunks = chunks or []
            self.is_redirect = status_code in {301, 302, 303, 307, 308}
            self.is_permanent_redirect = status_code in {301, 308}

        def iter_content(self, chunk_size: int = 8192):
            return iter(self._chunks)

        def close(self):
            return None

    def fake_session_redirect(self, method, url, **kwargs):
        return _FakeResp(302, headers={"Location": "http://169.254.169.254/latest/meta-data/"})

    monkeypatch.setattr(requests.Session, "request", fake_session_redirect)
    with pytest.raises(SafeFetchError, match="non-public IP|internal"):
        safe_http_request("GET", "https://public-open-redirect.example/go")

    # 3. Oversized streaming response must abort safely
    def fake_session_large(self, method, url, **kwargs):
        return _FakeResp(200, headers={}, chunks=[b"x" * 2048, b"y" * 2048])

    monkeypatch.setattr(requests.Session, "request", fake_session_large)
    with pytest.raises(SafeFetchError, match="exceeded maximum"):
        safe_http_request("GET", "https://example.com/", max_bytes=3000)

    # 4. Timeout exception cleanly raises SafeFetchError
    def fake_session_timeout(self, method, url, **kwargs):
        raise requests.ReadTimeout("Timed out")

    monkeypatch.setattr(requests.Session, "request", fake_session_timeout)
    with pytest.raises(SafeFetchError, match="failed safely"):
        safe_http_request("GET", "https://example.com/")


def test_extension_release_zip_complete_and_extractable(tmp_path):
    files = validate_extension_directory()
    assert any(p.name == "manifest.json" for p in files)

    out_zip = tmp_path / "Cehpoint-ThreatGuard-Extension.zip"
    build_extension_zip(output_zip=out_zip)
    assert out_zip.exists()

    # Confirm default dist archive also exists and passes integrity check
    dist_zip = PROJECT_ROOT / "dist" / "Cehpoint-ThreatGuard-Extension.zip"
    assert dist_zip.exists()

    extract_dir = tmp_path / "unpacked_ext"
    with zipfile.ZipFile(dist_zip, "r") as zf:
        assert zf.testzip() is None
        names = set(zf.namelist())
        assert "manifest.json" in names
        assert "background.js" in names
        assert "popup.html" in names
        assert "warning.html" in names
        assert ".env" not in names
        zf.extractall(extract_dir)

    manifest = json.loads((extract_dir / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["manifest_version"] == 3
    assert (extract_dir / manifest["background"]["service_worker"]).is_file()
    assert (extract_dir / manifest["action"]["default_popup"]).is_file()


def test_docker_files_enforce_non_root_and_no_baked_secrets():
    dockerfile = (PROJECT_ROOT / "Dockerfile").read_text(encoding="utf-8")
    dockerfile_admin = (PROJECT_ROOT / "Dockerfile.admin").read_text(encoding="utf-8")
    dockerignore = (PROJECT_ROOT / ".dockerignore").read_text(encoding="utf-8")
    compose = (PROJECT_ROOT / "docker-compose.yml").read_text(encoding="utf-8")

    assert "USER appuser" in dockerfile
    assert "HEALTHCHECK" in dockerfile
    assert "nginx-unprivileged" in dockerfile_admin
    assert ".env" in dockerignore
    assert "PHISHING_ADMIN_KEY" not in dockerfile
    assert "threatguard_db:" in compose


def test_promotion_refuses_leaky_candidate_model(tmp_path):
    leaky_dir = tmp_path / "leaky_cand"
    leaky_dir.mkdir()
    (leaky_dir / "phishing_model.joblib").write_bytes(b"stub")
    (leaky_dir / "model_metadata.json").write_text(
        json.dumps({"version_name": "v_leaky", "algorithm": "Test", "scikit_learn_version": "1.9.1"}),
        encoding="utf-8",
    )
    (leaky_dir / "metrics.json").write_text(
        json.dumps({"overlap_verification": {"train_test_hostname_overlap": 5}}),
        encoding="utf-8",
    )
    with pytest.raises(RuntimeError, match="overlap"):
        promote_candidate_artifacts(leaky_dir, models_dir=tmp_path)
