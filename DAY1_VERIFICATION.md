# Day 1 Verification Report — Phishing Link Checker Service

**Verification Date:** 2026-12-08  
**Runtime Interpreter:** `.venv\Scripts\python.exe` (`Python 3.12.16`)  
**Pinned ML Library:** `scikit-learn==1.9.1`

---

## 1. Completed Day 1 Requirements

| Area | Status | Verified Artifacts |
| :--- | :--- | :--- |
| Project Structure & Docs | Complete | `requirements.txt`, `README.md`, `.gitignore`, `app/`, `scripts/`, `tests/`, `data/`, `models/` |
| Safe Data Collection & Prep | Complete | `scripts/collect_data.py`, `scripts/prepare_dataset.py`, `data/raw/*`, `data/processed/urls.csv` |
| URL-Only Feature Extraction | Complete | `app/features.py` (11 lexical features + syntactic URL validation; zero network requests) |
| SQLite Database Schema | Complete | `app/database.py` (5 tables: `urls`, `verdicts`, `lists`, `reports`, `model_versions` + 6 indexes; auto-initialized) |
| Baseline ML Model | Complete | `scripts/train_model.py`, `models/phishing_gb_model.joblib`, `models/model_metadata.json`, `models/metrics.json` |
| FastAPI REST API | Complete | `app/main.py`, `app/schemas.py`, `app/predictor.py` (`GET /health`, `POST /predict`) |
| Automated Test Suite | Complete | `tests/test_features.py`, `tests/test_database.py`, `tests/test_api.py` |

---

## 2. Dataset, Schema, and Model Verification

- **Dataset Files Verified:**
  - `data/raw/openphish_feed.txt` (`15,547` bytes; `300` phishing URLs)
  - `data/raw/tranco_top1m.csv` (`22,694,393` bytes; `1,000,000` top domains)
  - `data/raw/collection_metadata.json` (`973` bytes; collection timestamp `2026-12-06T18:26:09.796272+00:00`)
  - `data/processed/urls.csv` (`38,236` bytes; `900` rows, columns `['url', 'label', 'source']`: `600` benign `tranco`, `300` phishing `openphish`)
  - `data/processed/dataset_metadata.json` (`860` bytes)
- **Model Loading & Metadata Verified:**
  - `models/phishing_gb_model.joblib` (`140,328` bytes) loaded via `PhishingPredictor.load()` with `warnings.simplefilter("error")` and produced **zero warnings**.
  - `models/model_metadata.json` (`2,428` bytes): `version_name = "gb_baseline_20261207_150856"`, `algorithm = "GradientBoostingClassifier"`, `scikit_learn_version = "1.9.1"`, `random_state = 42`, and `11` canonical `feature_names`.
  - `models/metrics.json` (`1,327` bytes) held-out test metrics (`180` samples: `120` benign, `60` phishing):
    - Accuracy: `0.9722`
    - Precision: `0.9825`
    - Recall: `0.9333`
    - F1 Score: `0.9573`
    - Confusion Matrix: `TN=119`, `FP=1`, `FN=4`, `TP=56`
- **SQLite Auto-Initialization Verified:**
  - Starting Uvicorn automatically created and initialized all 5 tables (`lists`, `model_versions`, `reports`, `urls`, `verdicts`) and 6 indexes (`idx_lists_type_pattern`, `idx_model_versions_is_active`, `idx_reports_url_id_status`, `idx_urls_hostname`, `idx_verdicts_model_version_id`, `idx_verdicts_url_id_checked_at`), and persisted scanned URLs and verdicts.

---

## 3. Automated Pytest Results

Command executed: `.\.venv\Scripts\python.exe -B -m pytest -v -p no:cacheprovider`

- **Result:** `24 passed, 1 warning in 8.80s`
  - `tests/test_api.py`: `5 passed` (`GET /health`, `POST /predict` SAFE/PHISHING assertions, invalid URL `422`, missing model `503`, zero Scikit-learn `InconsistentVersionWarning`)
  - `tests/test_database.py`: `2 passed` (tables/indexes creation, foreign-key enforcement & persistence)
  - `tests/test_features.py`: `17 passed` (11 lexical features, valid/invalid URL validation)

---

## 4. Live FastAPI Endpoint Checks (`.venv` Uvicorn)

- `GET /health` -> **HTTP `200`**: `{"status": "ok", "model_loaded": true, "model_version": "gb_baseline_20261207_150856", "database_ready": true}`
- `POST /predict` (`"https://google.com/"`) -> **HTTP `200`**: `verdict = "SAFE"`, `confidence = 0.9985`, `phishing_probability = 0.0015`
- `POST /predict` (`"http://192.168.1.50/login/verify-paypal-account?token=998877"`) -> **HTTP `200`**: `verdict = "PHISHING"`, `confidence = 0.9994`, `phishing_probability = 0.9994`
- `POST /predict` (`"not-a-valid-url"`) -> **HTTP `422`** (Pydantic validation rejection)

---

## 5. Known Issues & Warning Analysis

- **Starlette / `httpx` Warning (`StarletteDeprecationWarning`):**
  - Inspected `.venv/Lib/site-packages/starlette/testclient.py` (lines 28–44). Starlette `1.10.0` tries `import httpx2` and falls back to `import httpx`, emitting `Using httpx with starlette.testclient is deprecated; install httpx2 instead.`
  - This affects only `TestClient` during automated testing (not live Uvicorn serving) and does not break any test or endpoint. Upgrading or replacing `httpx` with `httpx2` is unnecessary for Day 1 and avoids risky dependency changes.
- **`.venv` Package Manager Note:**
  - `.venv` was provisioned with `uv` (`Python 3.12.16`) and does not contain `pip` inside `.venv` (`No module named pip`); packages are managed externally via `uv` or installed cleanly with `pip` when creating a standard `venv`.

---

## 6. Remaining Limitations (Pre-Day 2 Baseline)

1. **PhishTank Rate Limiting:** Unauthenticated requests to PhishTank returned HTTP `429 Too Many Requests`, so phishing samples come solely from OpenPhish (`300` active URLs).
2. **Small Dataset & Benign Root-URL Bias:** The `900`-URL dataset pairs OpenPhish full URLs with Tranco root homepage URLs (`https://<domain>/`), giving `url_length` `0.817111` feature importance. Held-out metrics likely overestimate real-world precision on legitimate deep-link URLs until multi-page benign URLs are added.
3. **Lexical-Only Scope:** Day 1 inspects URL strings only (no HTML, WHOIS, DNS, or TLS certificate features).
4. **Deferred Features (Day 2+):** `lists` and `reports` SQLite tables are initialized, while policy override endpoints, admin dashboard, and browser extension remain out of Day 1 scope.
