# Day 4 Implementation & Verification Report

**Project:** Cehpoint ThreatGuard — Phishing Link Checker Service  
**Date:** 2026-12-11  
**Environment:** `.venv\Scripts\python.exe` (`Python 3.12.16`, `scikit-learn==1.9.1`), Docker Desktop (`api` + `admin-console` containers healthy)

---

## 1. Files Created or Modified

### Created
- [Dockerfile](file:///C:/Users/admin/Desktop/Cehpoint-Phishing-Checker/Dockerfile) — Non-root (`appuser`) `python:3.12-slim` FastAPI service with persistent runtime DB path (`/app/data/runtime/phishing_checker.db`) and `/health` healthcheck.
- [Dockerfile.admin](file:///C:/Users/admin/Desktop/Cehpoint-Phishing-Checker/Dockerfile.admin) & [nginx/admin-console.conf](file:///C:/Users/admin/Desktop/Cehpoint-Phishing-Checker/nginx/admin-console.conf) — Non-root `nginxinc/nginx-unprivileged:1.27-alpine` static Admin Console & reverse proxy (`http://localhost:8080/` redirects directly to `/admin`; serves `/admin/login.html`, `/admin/css/`, `/admin/js/`, returns `204` on `/favicon.ico`, and proxies `/admin/*`, `/model`, `/history`, `/reports`, `/lists`, `/predict`, `/health`, `/docs` to `http://api:8000`).
- [docker-compose.yml](file:///C:/Users/admin/Desktop/Cehpoint-Phishing-Checker/docker-compose.yml) — Runs `api` (`8000`) and `admin-console` (`8080`) with persistent `threatguard_db` volume, `./models:/app/models`, healthchecks, and runtime `.env` injection.
- [.dockerignore](file:///C:/Users/admin/Desktop/Cehpoint-Phishing-Checker/.dockerignore) — Excludes `.env`, `.venv`, `dist/`, `*.zip`, raw/processed datasets, runtime databases, and caches from image builds.
- [.env.example](file:///C:/Users/admin/Desktop/Cehpoint-Phishing-Checker/.env.example) — Secret-free configuration template.
- [app/security.py](file:///C:/Users/admin/Desktop/Cehpoint-Phishing-Checker/app/security.py) — Bounded sliding-window per-IP rate limiter (`HTTP 429` + `Retry-After`) and body-size configuration helpers.
- [app/safe_fetch.py](file:///C:/Users/admin/Desktop/Cehpoint-Phishing-Checker/app/safe_fetch.py) — SSRF-hardened outbound HTTP client (HTTP/HTTPS only, pre-connect DNS validation, private/loopback/metadata IP blocking, per-hop redirect validation, strict connect/read timeouts, streamed response byte cap).
- [scripts/package_extension.py](file:///C:/Users/admin/Desktop/Cehpoint-Phishing-Checker/scripts/package_extension.py) & [dist/Cehpoint-ThreatGuard-Extension.zip](file:///C:/Users/admin/Desktop/Cehpoint-Phishing-Checker/dist/Cehpoint-ThreatGuard-Extension.zip) — Manifest V3 validator and release ZIP builder (`14,811` bytes, `11` files).
- [tests/test_day4_security_and_packaging.py](file:///C:/Users/admin/Desktop/Cehpoint-Phishing-Checker/tests/test_day4_security_and_packaging.py) — Security hardening, rate-limit, payload-limit, SSRF/DNS rebinding, extension ZIP, Docker config, and model promotion safety tests.

### Modified
- [requirements.txt](file:///C:/Users/admin/Desktop/Cehpoint-Phishing-Checker/requirements.txt) — Pinned runtime dependency versions matching `.venv` (`scikit-learn==1.9.1`, `fastapi==0.165.2`, `uvicorn==0.56.0`, etc.).
- [app/features.py](file:///C:/Users/admin/Desktop/Cehpoint-Phishing-Checker/app/features.py) — Rejects ASCII control characters (`ord < 32` or `127`) during URL validation.
- [app/predictor.py](file:///C:/Users/admin/Desktop/Cehpoint-Phishing-Checker/app/predictor.py) — Added `is_uncorroborated_standard_auth_path()` risk calibration so clean HTTPS domains on standard auth paths (`/login`, `/signin`, `/account`, `/auth`) with zero hostname deception signals downgrade from high-confidence `PHISHING` to `verdict="SAFE"`, `classification="SUSPICIOUS"` (`review_required=True`) without blindly whitelisting `login`.
- [app/reputation.py](file:///C:/Users/admin/Desktop/Cehpoint-Phishing-Checker/app/reputation.py) — Routes optional threat-intelligence lookups (disabled by default) through `safe_http_request`.
- [app/main.py](file:///C:/Users/admin/Desktop/Cehpoint-Phishing-Checker/app/main.py) — Added HTTP body size middleware (`413`), global security headers (`nosniff`, `DENY`, `Referrer-Policy`), and configurable rate limits on `/predict`, `/reports`, and `/admin/login`.
- [scripts/train_model.py](file:///C:/Users/admin/Desktop/Cehpoint-Phishing-Checker/scripts/train_model.py) — Defaults to saving new candidates separately under `models/candidates/<version_name>/` without overwriting production `models/`; adds `--promote` and `--promote-from` with automatic backup to `models/backups/<prev_version>/` and overlap checks.
- [tests/test_regression_and_generalization.py](file:///C:/Users/admin/Desktop/Cehpoint-Phishing-Checker/tests/test_regression_and_generalization.py) — Added clean-auth vs malicious-`/login` regression tests (`example.com/login`, `github.com/login`, `portal.mit.edu/login`, `accounts.google.com/signin` vs impersonation/HTTP `/login` URLs).
- [README.md](file:///C:/Users/admin/Desktop/Cehpoint-Phishing-Checker/README.md) — Updated with Docker, security, rate-limit, extension ZIP, and safe retraining docs.

---

## 2. Live Root-Cause Investigations & Fixes Completed

1. **`https://example.com/login` False Positive Investigation (`app/predictor.py`):**
   - **Root Cause:** In `data/processed/urls.csv`, `16/16` (`100%`) of exact `/login` URLs and `79/82` (`96.3%`) of URLs containing `login` were labeled PHISHING (`1`), while Wikipedia/Tranco/OpenAlex/PyPI benign URLs did not include `/login` paths. Sensitivity analysis showed `path_entropy` (`2.585 -> 0` shifted `-0.501`) + `suspicious_keyword_count = 1` pushed `https://example.com/login` from `0.0406` (`https://example.com/`) to `0.9582`.
   - **Fix Applied:** Added `is_uncorroborated_standard_auth_path()` in `calibrate_ml_risk()` without retraining/replacing the model or whitelisting all `login` URLs. Clean HTTPS standard-TLD domains on exact auth paths (`/login`, `/signin`, `/account`, `/auth`) with zero hostname digits/hyphens, zero query/encoding, and zero deception signals return `verdict="SAFE"`, `classification="SUSPICIOUS"`, `review_required=True` while preserving `phishing_probability=0.9582` for diagnostics. Malicious `/login` URLs (`https://chatgpt.com.evil.example/login`, `http://example.com/login`, `https://login-portal-test.example.com/login`, `http://192.168.1.50/login/verify-paypal-account?token=998877`) still evaluate to `PHISHING`. On the `2,795`-URL untouched test split, calibrated metrics remain nearly identical (`F1 = 0.9257`, `Prec = 0.9436`).

2. **Admin Console `http://localhost:8080` Loading Investigation (`nginx/admin-console.conf`):**
   - **Root Cause:** Opening `http://localhost:8080` (`GET /`) proxied directly to FastAPI's public homepage (`public-checker/index.html`) rather than `/admin`, making it look like the Admin Console had not loaded when browsing port `8080`.
   - **Fix Applied:** Updated `nginx/admin-console.conf` so `location = /` issues `302 /admin` (leading directly to `/admin/login.html` or `/admin/index.html`) and `/favicon.ico` returns `204`. Rebuilt containers (`docker compose up -d --build --wait`) and verified in Chrome: visiting `http://localhost:8080/` lands directly on `/admin/login.html` (`rgb(7, 11, 20)` dark theme), authenticates with `HttpOnly` cookie, loads Dashboard Overview, URL History (`15` rows), Allowlist/Blocklist & Cache stats, and `/model` (`Accuracy: 92.74%`) with `0` JS exceptions and `0` unexpected HTTP errors.

---

## 3. Live Docker Verification Results

- **Docker Compose Services (`docker compose ps`):**
  - `cehpoint-threatguard-api` -> `http://127.0.0.1:8000` (`Up`, `(healthy)` — `GET /health`: `200`, `model_loaded: true`, `database_ready: true`, version `day3_day3_hist_gradient_boosting_20261209_193608`)
  - `cehpoint-threatguard-admin` -> `http://127.0.0.1:8080` (`Up`, `(healthy)` — `GET /nginx-health`: `200`, `status: ok`)
- **Live Functional Checks Against Docker Containers:**
  - **Policy Overrides & Boundaries:** Temporary `BLOCKLIST` `d4-policy-verify.example` forced `PHISHING` (`BLOCKLIST`) on `sub.d4-policy-verify.example`, ignored spoof `d4-policy-verify.example.evil.org` (`ML_MODEL`), and conflicting `ALLOWLIST` forced `SAFE` (`ALLOWLIST`). Temporary test entries removed after verification.
  - **Local / Private Network Handling:** `http://localhost:8000/` & `http://127.0.0.1/` -> `SAFE`, `classification: "LOCAL_NETWORK"`, `verdict_source: "LOCAL_NETWORK"`, `is_local_or_private: true`; `http://192.168.1.1/` and `http://192.168.1.50/login/verify-paypal-account?token=998877` -> `PHISHING`, `is_local_or_private: true` (never silently SAFE).
  - **TTL Cache:** First check returned `cached: false`; repeated check returned `cached: true` (expiration & LRU eviction verified in `tests/test_cache.py`).
  - **SQLite Persistence Across Container Restart:** Check written to SQLite in `threatguard_db` volume, retrieved via `GET http://localhost:8080/history`, persisted (`found_before_restart=2`, `found_after_restart=2`) after `docker compose restart api`.

---

## 4. Chrome Extension Verification

- **Unpacked Folder Path (`Load unpacked` in `chrome://extensions`):**
  `C:\Users\admin\Desktop\Cehpoint-Phishing-Checker\browser-extension`
  *(or extract [dist/Cehpoint-ThreatGuard-Extension.zip](file:///C:/Users/admin/Desktop/Cehpoint-Phishing-Checker/dist/Cehpoint-ThreatGuard-Extension.zip) — `14,811` bytes, `11` files at archive root — and select the extracted folder)*
- **Verified Manifest & Endpoint Configuration:** `manifest_version: 3`, all referenced files (`background.js`, `popup.html`, `icons/icon16.png`, `icons/icon48.png`, `icons/icon128.png`) plus `warning.html`/CSS/JS verified present; `DEFAULT_API_BASE_URL` in `browser-extension/background.js` is `http://127.0.0.1:8000` with `host_permissions` covering `http://127.0.0.1/*` and `http://localhost/*`; zero `.env` or secret strings present.

---

## 5. Complete Pytest Suite & Safe Retraining Command

- **Pytest Command & Result:**
  ```powershell
  .\.venv\Scripts\python.exe -B -m pytest -v -p no:cacheprovider
  ```
  **Result:** **`84 passed, 1 warning`** (`0` failed, `0` skipped; single upstream `StarletteDeprecationWarning` from `fastapi/testclient.py`).
- **Safe Retraining Command (Active Model Preserved Untouched):**
  ```powershell
  .\.venv\Scripts\python.exe scripts/train_model.py
  # Inspect candidate under models/candidates/<version_name>/metrics.json, then promote explicitly:
  .\.venv\Scripts\python.exe scripts/train_model.py --promote-from models\candidates\<version_name>
  ```
- **Docker Startup / Shutdown Commands:**
  ```powershell
  docker compose up --build -d
  docker compose ps
  docker compose down
  ```

---

## 6. Remaining Limitations & Manual Steps

- **Live Extension UI Test in Interactive Chrome Window:** Extension packaging, manifest, API URL defaults, and ZIP extraction are verified programmatically; manual loading in `chrome://extensions` (Developer mode -> Load unpacked) remains a manual browser step.
- **Docker Volume Database Lists Note:** The Docker container uses its isolated `threatguard_db` volume (seeded at runtime as checks run), whereas `data/phishing_checker.db` on disk holds local non-Docker DB state. To seed audited allowlist entries (`web.whatsapp.com`, `chatgpt.com`, `ant.apache.org`) into the live Docker API container if desired, run `docker compose exec api python scripts/seed_trusted_domains.py`.
- **Rate Limiter & Outbound Pinning:** `SlidingWindowRateLimiter` stores buckets in memory per API process; Python `requests` inside `safe_fetch.py` validates DNS pre-connect rather than custom `urllib3` socket IP pinning.
