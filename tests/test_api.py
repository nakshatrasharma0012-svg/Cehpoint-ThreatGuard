"""Integration tests for FastAPI endpoints (/health and /predict) and model compatibility."""

import json
import warnings
from pathlib import Path

import joblib
import sklearn
from fastapi.testclient import TestClient

from app.database import get_connection
from app.main import app


def test_health_endpoint_with_loaded_model(tmp_path, monkeypatch):
    test_db = tmp_path / "api_health.db"
    monkeypatch.setenv("PHISHING_DB_PATH", str(test_db))

    with TestClient(app) as client:
        response = client.get("/health")

    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "ok"
    assert data["model_loaded"] is True
    assert data["database_ready"] is True
    assert data["model_version"] is not None


def test_predict_endpoint_valid_urls(tmp_path, monkeypatch):
    test_db = tmp_path / "api_predict.db"
    monkeypatch.setenv("PHISHING_DB_PATH", str(test_db))

    with TestClient(app) as client:
        safe_resp = client.post("/predict", json={"url": "https://google.com/"})
        phish_resp = client.post(
            "/predict",
            json={"url": "http://192.168.1.50/login/verify-paypal-account?token=998877"},
        )

    assert safe_resp.status_code == 200
    safe_data = safe_resp.json()
    assert safe_data["url"] == "https://google.com/"
    assert safe_data["verdict"] == "SAFE"
    assert safe_data["verdict_source"] == "ML_MODEL"
    assert 0.0 <= safe_data["confidence"] <= 1.0
    assert 0.0 <= safe_data["phishing_probability"] <= 1.0
    assert "url_length" in safe_data["features"]
    assert isinstance(safe_data["reasons"], list) and len(safe_data["reasons"]) >= 1
    assert safe_data["explanation_method"] == "model_weighted_local_heuristics"

    assert phish_resp.status_code == 200
    phish_data = phish_resp.json()
    assert phish_data["verdict"] == "PHISHING"
    assert phish_data["verdict_source"] == "ML_MODEL"
    assert 0.0 <= phish_data["confidence"] <= 1.0
    assert isinstance(phish_data["reasons"], list) and len(phish_data["reasons"]) >= 1
    assert any("ip address" in r.lower() for r in phish_data["reasons"])

    # Confirm predictions were logged in SQLite
    with get_connection(test_db) as conn:
        url_count = conn.execute("SELECT COUNT(*) FROM urls;").fetchone()[0]
        verdict_count = conn.execute("SELECT COUNT(*) FROM verdicts;").fetchone()[0]
    assert url_count == 2
    assert verdict_count == 2


def test_predict_endpoint_invalid_url_returns_422(tmp_path, monkeypatch):
    test_db = tmp_path / "api_invalid.db"
    monkeypatch.setenv("PHISHING_DB_PATH", str(test_db))

    with TestClient(app) as client:
        resp1 = client.post("/predict", json={"url": "not-a-valid-url"})
        resp2 = client.post("/predict", json={"url": "ftp://example.com/file"})
        resp3 = client.post("/predict", json={"url": ""})

    assert resp1.status_code == 422
    assert resp2.status_code == 422
    assert resp3.status_code == 422


def test_missing_model_file_handled_gracefully(tmp_path, monkeypatch):
    test_db = tmp_path / "api_missing_model.db"
    missing_model = tmp_path / "does_not_exist.joblib"
    monkeypatch.setenv("PHISHING_DB_PATH", str(test_db))
    monkeypatch.setenv("PHISHING_MODEL_PATH", str(missing_model))

    with TestClient(app) as client:
        health_resp = client.get("/health")
        predict_resp = client.post("/predict", json={"url": "https://example.com/"})

    assert health_resp.status_code == 200
    health_data = health_resp.json()
    assert health_data["status"] == "degraded"
    assert health_data["model_loaded"] is False
    assert health_data["database_ready"] is True

    assert predict_resp.status_code == 503
    assert "Trained model file not found" in predict_resp.json()["detail"]


def test_saved_model_loads_without_sklearn_version_warnings():
    project_root = Path(__file__).resolve().parent.parent
    model_path = project_root / "models" / "phishing_model.joblib"
    metadata_path = project_root / "models" / "model_metadata.json"

    assert model_path.exists()
    assert metadata_path.exists()

    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    assert metadata.get("scikit_learn_version") == sklearn.__version__
    assert metadata.get("train_test_hostname_overlap") == 0
    assert metadata.get("train_test_url_overlap") == 0
    overlaps = metadata.get("overlap_verification", {})
    assert overlaps.get("train_val_hostname_overlap") == 0
    assert overlaps.get("val_test_hostname_overlap") == 0
    assert overlaps.get("train_val_url_overlap") == 0
    assert overlaps.get("val_test_url_overlap") == 0

    with warnings.catch_warnings(record=True) as caught_warnings:
        warnings.simplefilter("always")
        loaded_model = joblib.load(model_path)

    assert loaded_model is not None
    sklearn_version_warnings = [
        w for w in caught_warnings if "InconsistentVersionWarning" in type(w.message).__name__
    ]
    assert sklearn_version_warnings == []

