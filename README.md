# Cehpoint ThreatGuard — Phishing Link Checker Service
LIVE PROJECT LINK:- https://cehpoint-threatguard.onrender.com

ADMIN KEY DASHBOARD:- 
F1LnIFeZD7KUJKdNBt3exOZgz6trI7KNnp3fg34/vnXm7GJMMfhJOnyPlMFAYoU5

A full-stack **Phishing Link Checker Service** built across Days 1–5 for the Cehpoint AI Engineering Intern assessment, featuring a Scikit-learn URL classification model, FastAPI REST backend with policy overrides, bounded TTL caching, and security hardening, a Chromium Manifest V3 browser extension, a separated Public Checker & Admin Web Console, and Docker Compose packaging.

- **Changelog:** [CHANGELOG.md](file:///C:/Users/admin/Desktop/Cehpoint-Phishing-Checker/CHANGELOG.md)
- **Model Card:** [MODEL_CARD.md](file:///C:/Users/admin/Desktop/Cehpoint-Phishing-Checker/MODEL_CARD.md)
- **Milestone Reports:** [DAY1_VERIFICATION.md](file:///C:/Users/admin/Desktop/Cehpoint-Phishing-Checker/DAY1_VERIFICATION.md) | [DAY2_REPORT.md](file:///C:/Users/admin/Desktop/Cehpoint-Phishing-Checker/DAY2_REPORT.md) | [DAY3_REPORT.md](file:///C:/Users/admin/Desktop/Cehpoint-Phishing-Checker/DAY3_REPORT.md) | [DAY4_REPORT.md](file:///C:/Users/admin/Desktop/Cehpoint-Phishing-Checker/DAY4_REPORT.md) | [DAY5_AUDIT_REPORT.md](file:///C:/Users/admin/Desktop/Cehpoint-Phishing-Checker/DAY5_AUDIT_REPORT.md)

---

## 1. Implementation Summary (Days 1–5)

- **Day 1 (Data, Schema, Baseline & API):** Safe public URL feed collection (`OpenPhish`, `PhishTank`, `Tranco`), SQLite 5-table schema (`urls`, `verdicts`, `lists`, `reports`, `model_versions`), `GradientBoostingClassifier` baseline, and FastAPI `/health` & `/predict`.
- **Day 2 & Generalization Upgrade (Features, Leak-Free Model, Multi-Layer Risk & Policy):**
  - `31` deterministic URL-only lexical & structural features ([app/features.py](file:///C:/Users/admin/Desktop/Cehpoint-Phishing-Checker/app/features.py)), separating hostname-level metrics (`hostname_digits`, `hostname_hyphens`, `hostname_entropy`, `brand_in_subdomain`, `has_free_hosting_suffix`, `is_local_or_private_host`) from path metrics (`path_length`, `path_digits`, `path_entropy`, `has_uuid_in_path`).
  - Hostname-grouped 3-way split (`StratifiedGroupKFold`, `0` URL/hostname overlap across Train/Val/Test) over `13,975` URLs (`11,219` unique hostnames) selecting `HistGradientBoostingClassifier` (`Acc = 0.9274, Prec = 0.9436, Rec = 0.9092, F1 = 0.9261, FPR = 0.0544, FNR = 0.0908` on `2,795` untouched test URLs).
  - Layered decision pipeline: Audited Allowlist/Blocklist precedence ([app/policy.py](file:///C:/Users/admin/Desktop/Cehpoint-Phishing-Checker/app/policy.py), [scripts/seed_trusted_domains.py](file:///C:/Users/admin/Desktop/Cehpoint-Phishing-Checker/scripts/seed_trusted_domains.py)) -> Exact-host HTTPS auth trust (`TRUSTED_HTTPS_AUTH_HOSTS`, validating embedded OAuth redirect destinations without wildcard/substring matching) -> Explicit Loopback/Private-IP scope (`LOCAL_NETWORK`) -> Bounded LRU+TTL cache ([app/cache.py](file:///C:/Users/admin/Desktop/Cehpoint-Phishing-Checker/app/cache.py)) -> Calibrated ML + `SUSPICIOUS` uncertainty handling for uncorroborated login/query/entropy signals ([app/predictor.py](file:///C:/Users/admin/Desktop/Cehpoint-Phishing-Checker/app/predictor.py)) -> Optional privacy-safe external reputation hook ([app/reputation.py](file:///C:/Users/admin/Desktop/Cehpoint-Phishing-Checker/app/reputation.py), disabled by default).
  - Plain-English explanations ([app/explainer.py](file:///C:/Users/admin/Desktop/Cehpoint-Phishing-Checker/app/explainer.py), `model_weighted_local_heuristics`).
- **Day 3 (Browser Extension, Public Checker & Admin Console):**
  - **Chromium Manifest V3 Extension (`browser-extension/`):** Automatic active-tab URL checking via `POST /predict`, cybersecurity popup (`popup.html`), phishing warning screen (`warning.html`) with return-to-safety, report submission, and loop-free 10-minute proceed bypass, plus settings (`apiBaseUrl`, auto-protect toggle, manual scan).
  - **Public Checker (`public-checker/`) & Protected Admin Console (`admin-console/`):** Unauthenticated public scanner at `/` & `/checker`, separated from `Admin Access Key` (`HttpOnly` signed cookie) protected Admin Dashboard (`GET /admin/stats`), searchable/paginated URL history (`GET /history`), URL diagnostics (`POST /admin/diagnostics`), Allowlist/Blocklist & Cache controls (`/admin/lists`, `/cache/stats`, `/cache`), public report submission (`POST /reports`) separate from admin review (`GET /admin/reports`, `PATCH /admin/reports/{id}`), and dedicated `/model` metrics & version registry (`GET /admin/model`, `GET /admin/model/versions`).
- **Day 4 (Docker Packaging, Security Hardening & Calibration):**
  - Non-root multi-service Docker Compose (`api` + `admin-console` Nginx reverse proxy), `.dockerignore` secret exclusion, `SlidingWindowRateLimiter` (`HTTP 429` + `Retry-After`), request body caps (`HTTP 413`), security headers (`nosniff`, `DENY`, `Referrer-Policy`), SSRF-hardened [app/safe_fetch.py](file:///C:/Users/admin/Desktop/Cehpoint-Phishing-Checker/app/safe_fetch.py), uncorroborated HTTPS auth-path risk calibration (`/login`), candidate-safe retraining (`models/candidates/` + `--promote-from`), and verified extension ZIP packager ([scripts/package_extension.py](file:///C:/Users/admin/Desktop/Cehpoint-Phishing-Checker/scripts/package_extension.py)).
- **Day 5 (Finalization, Documentation & Release Packaging):**
  - Pre-release audit ([DAY5_AUDIT_REPORT.md](file:///C:/Users/admin/Desktop/Cehpoint-Phishing-Checker/DAY5_AUDIT_REPORT.md)), [CHANGELOG.md](file:///C:/Users/admin/Desktop/Cehpoint-Phishing-Checker/CHANGELOG.md), [MODEL_CARD.md](file:///C:/Users/admin/Desktop/Cehpoint-Phishing-Checker/MODEL_CARD.md), clean versioned release archive generator ([scripts/package_release.py](file:///C:/Users/admin/Desktop/Cehpoint-Phishing-Checker/scripts/package_release.py)), and clean-directory installation verification ([DAY5_FINALIZATION_REPORT.md](file:///C:/Users/admin/Desktop/Cehpoint-Phishing-Checker/DAY5_FINALIZATION_REPORT.md)).

---

## 2. Prerequisites & Configuration

- **Python:** `3.11+` (verified on `Python 3.12.16` in `.venv`)
- **Scikit-learn:** Pinned to **`1.9.1`** in [requirements.txt](file:///C:/Users/admin/Desktop/Cehpoint-Phishing-Checker/requirements.txt)
- **Optional Containers:** Docker Desktop / Docker Engine with `docker compose` v2+

Copy [`.env.example`](file:///C:/Users/admin/Desktop/Cehpoint-Phishing-Checker/.env.example) to `.env` for local or Docker runtime configuration (never commit `.env` or include it inside archives):

| Variable | Default | Description |
| :--- | :--- | :--- |
| `PHISHING_ADMIN_KEY` | *(unset — admin disabled)* | Required for `/admin/login`, `X-Admin-Key`, and all admin console endpoints/pages. |
| `PHISHING_CACHE_TTL_SECONDS` | `300` | TTL (seconds) for cached ML predictions. |
| `PHISHING_CACHE_MAX_SIZE` | `1000` | Maximum entries in the bounded LRU prediction cache. |
| `PHISHING_DB_PATH` | `data/phishing_checker.db` | SQLite database file path (auto-created and migrated on startup). |
| `PHISHING_MODEL_PATH` | `models/phishing_model.joblib` | Trained Joblib model artifact path. |
| `PHISHING_MODEL_META_PATH` | `models/model_metadata.json` | Model metadata JSON path. |
| `PHISHING_METRICS_PATH` | `models/metrics.json` | Evaluation metrics JSON path. |
| `PHISHING_RATE_LIMIT_ENABLED` | `true` | Enable sliding-window HTTP `429` rate limiting on public/auth endpoints. |
| `PHISHING_RATE_LIMIT_PREDICT` | `60/minute` | Per-IP rate limit for `POST /predict`. |
| `PHISHING_RATE_LIMIT_REPORTS` | `20/minute` | Per-IP rate limit for `POST /reports`. |
| `PHISHING_RATE_LIMIT_LOGIN` | `10/minute` | Per-IP brute-force protection limit for `POST /admin/login`. |
| `PHISHING_MAX_REQUEST_BODY_BYTES` | `32768` | Maximum HTTP request body size (`413` returned when exceeded). |
| `PHISHING_ENABLE_EXTERNAL_REPUTATION` | `false` | Set `true` to enable optional external threat-intel lookup (disabled by default for privacy). |
| `PHISHING_REPUTATION_PROVIDER` | `none` | Optional provider (`google_safe_browsing` or `none`). Loopback/private hosts are never sent externally. |
| `PHISHING_SAFE_BROWSING_API_KEY` | *(unset)* | Optional server-side API key for Google Safe Browsing v4 (never exposed to browser clients). |
| `PHISHING_EXTERNAL_TIMEOUT_SECONDS` | `3.0` | Timeout ceiling (seconds) for optional outbound threat-intel calls. |

---

## 3. Installation & Usage (Local & Docker)

### Option A — Local Python Virtual Environment (Windows PowerShell)
```powershell
# 1. Create and activate Python 3.12 virtual environment
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1

# 2. Install exact pinned dependencies
python -m pip install --upgrade pip
pip install -r requirements.txt

# 3. Configure local runtime secret without editing tracked files
copy .env.example .env
# Set a strong random PHISHING_ADMIN_KEY inside .env (or export $env:PHISHING_ADMIN_KEY)

# 4. Start the FastAPI backend + hosted Public Checker & Admin Console
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```
*(Or run `.\start_server.bat`, which prompts for `PHISHING_ADMIN_KEY` if unset and starts Uvicorn cleanly.)*

### Access URLs
- **Public Phishing Checker (No Auth):** `http://127.0.0.1:8000/` *(or `http://127.0.0.1:8000/checker`)*
- **Admin Login (`Admin Access Key` required):** `http://127.0.0.1:8000/admin/login.html` *(Docker Admin Console port: `http://127.0.0.1:8080/`)*
- **Admin Dashboard:** `http://127.0.0.1:8000/admin/index.html` *(Overview, `#history`, `#lists`, `#reports`)*
- **Model Metrics & Versions:** `http://127.0.0.1:8000/model`
- **Swagger API Docs:** `http://127.0.0.1:8000/docs`
- **Health Check:** `http://127.0.0.1:8000/health`

### Option B — Docker Compose (`api` + `admin-console` Services)
Two non-root containers are defined in [docker-compose.yml](file:///C:/Users/admin/Desktop/Cehpoint-Phishing-Checker/docker-compose.yml):
- `api` ([Dockerfile](file:///C:/Users/admin/Desktop/Cehpoint-Phishing-Checker/Dockerfile)): Non-root `python:3.12-slim` FastAPI container on `http://127.0.0.1:8000` with persistent SQLite volume (`threatguard_db`), `./models:/app/models`, healthcheck, and runtime `.env` injection (`.env` is excluded by `.dockerignore`).
- `admin-console` ([Dockerfile.admin](file:///C:/Users/admin/Desktop/Cehpoint-Phishing-Checker/Dockerfile.admin) + [nginx/admin-console.conf](file:///C:/Users/admin/Desktop/Cehpoint-Phishing-Checker/nginx/admin-console.conf)): Non-root `nginxinc/nginx-unprivileged:1.27-alpine` service on `http://127.0.0.1:8080`, redirecting `/` -> `/admin` and reverse-proxying protected API routes to `http://api:8000`.

```powershell
# Start both containers in background (verified running with Docker Desktop on Windows)
copy .env.example .env
docker compose up --build -d

# Check container status and logs
docker compose ps
docker compose logs -f api admin-console

# Optionally seed audited trusted domains inside Docker volume
docker compose exec api python scripts/seed_trusted_domains.py

# Stop containers while preserving persistent SQLite volume
docker compose down
```

### Release Packaging Commands (Extension & Full Project ZIP)
```powershell
# Build Manifest V3 Chrome extension archive -> dist/Cehpoint-ThreatGuard-Extension.zip
.\.venv\Scripts\python.exe scripts/package_extension.py

# Build clean versioned project submission ZIP (excludes .env, .venv, *.db, caches, legacy model)
.\.venv\Scripts\python.exe scripts/package_release.py
```

---

## 4. Browser Extension Installation (`chrome://extensions`)

1. Ensure the FastAPI backend is running on `http://127.0.0.1:8000` (local Uvicorn or Docker `api`).
2. Extract `dist/Cehpoint-ThreatGuard-Extension.zip` *(or build it via `scripts/package_extension.py`)*, or use the `browser-extension/` directory directly.
3. Open Chrome / Edge / Brave and navigate to `chrome://extensions`.
4. Enable **Developer mode** (top-right toggle).
5. Click **Load unpacked** and select the folder containing `manifest.json`.
6. Pin **Phishing Link Checker** and verify the popup displays **API Connected** (`http://127.0.0.1:8000`).

---

## 5. Controlled Testing (Automated Suite & Manual Checks)

Never visit real live phishing websites during testing.

### Automated Backend, Security & Release Tests
```powershell
.\.venv\Scripts\python.exe -B -m pytest -q -p no:cacheprovider
```

### Controlled Manual Verification Cases
1. **Browser Internal Pages:** Open `chrome://settings` or `about:blank` — extension ignores them (`Internal Page (Ignored)`).
2. **Safe URL Check:** Scan `https://example.com/` — returns Green **Safe** (`risk_level: LOW`).
3. **Controlled Phishing Check (No Live Visit Needed):**
   - Scan `http://192.168.1.50/login/verify-paypal-account?token=998877` via popup Manual Scan or `POST /predict` — returns **PHISHING** with plain-English reasons.
   - Or add `phish-sim.example` to Blocklist via Admin Console and scan `https://sub.phish-sim.example/login`.
4. **Allowlist Precedence Check:** Add `phish-sim.example` to Allowlist alongside Blocklist — `/predict` returns **SAFE** (`verdict_source: ALLOWLIST`).
5. **Backend Offline Check:** Stop the API temporarily and click **Check Again** in the popup — shows Grey **Unable to Check** without crashing or blocking navigation.

---

## 6. Model Summary & Safe Retraining Workflow

Active production model details and full category benchmarks are documented in [MODEL_CARD.md](file:///C:/Users/admin/Desktop/Cehpoint-Phishing-Checker/MODEL_CARD.md):
- **Active Artifact:** `models/phishing_model.joblib` (`day3_day3_hist_gradient_boosting_20261209_193608`, `HistGradientBoostingClassifier`, `31` features, `scikit-learn==1.9.1`).
- **Dataset:** `13,975` unique URLs across `11,219` unique hostnames (`6,977` benign / `6,998` phishing), split via nested hostname-grouped `StratifiedGroupKFold` (`0` overlap across Train `8,385`, Validation `2,795`, Untouched Test `2,795`).
- **Untouched Held-Out Test Metrics:** Accuracy `0.9274`, Precision `0.9436`, Recall `0.9092`, F1 `0.9261` (`TN=1320, FP=76, FN=127, TP=1272`, `FPR=0.0544`, `FNR=0.0908`).

Optionally seed audited trusted domains (`web.whatsapp.com`, `chatgpt.com`, `ant.apache.org`) into local SQLite allowlist:
```powershell
.\.venv\Scripts\python.exe scripts/seed_trusted_domains.py
```

[scripts/train_model.py](file:///C:/Users/admin/Desktop/Cehpoint-Phishing-Checker/scripts/train_model.py) saves candidate models separately under `models/candidates/<version_name>/` by default without overwriting active `models/`:
```powershell
# 1. Train candidate without altering production model
.\.venv\Scripts\python.exe scripts/train_model.py

# 2. Promote verified candidate explicitly (creates backup in models/backups/)
.\.venv\Scripts\python.exe scripts/train_model.py --promote-from models\candidates\<version_name>
```

---

## 7. API Endpoints Summary

- **Public / Extension:** `GET /health`, `POST /predict`, `POST /reports`
- **Admin Auth:** `POST /admin/login`, `POST /admin/logout`, `GET /admin/session`
- **Protected Admin (`X-Admin-Key` or `HttpOnly` cookie):**
  - `GET /admin/stats`, `GET /history`
  - `POST /admin/diagnostics` *(Raw ML probability vs final policy, normalized hostname, network scope, applied rule, and features)*
  - `GET /admin/lists`, `POST /admin/lists`, `DELETE /admin/lists/{entry_id}` *(plus Day 2 `/lists`, `/lists/allowlist`, `/lists/blocklist`, `/lists/{entry_id}`)*
  - `GET /admin/reports`, `PATCH /admin/reports/{report_id}`
  - `GET /admin/model`, `GET /admin/model/versions`
  - `GET /cache/stats`, `DELETE /cache`

---

## 8. Troubleshooting

| Symptom | Likely Cause | Resolution |
| :--- | :--- | :--- |
| **`Admin login returns HTTP 503` or `Admin access is disabled`** | `PHISHING_ADMIN_KEY` is empty or unset in environment / `.env`. | Copy `.env.example` to `.env`, set a strong `PHISHING_ADMIN_KEY`, and restart Uvicorn or run `docker compose up -d`. |
| **`HTTP 403 Invalid admin credentials`** | Key typed into `login.html` does not match `PHISHING_ADMIN_KEY`. | Verify the exact secret in `.env` (no trailing spaces) and ensure `HttpOnly` cookies are not stripped across mismatched `localhost` vs `127.0.0.1` origins. |
| **`Port 8000` or `8080` already in use** | Both local Uvicorn and Docker Compose are trying to bind `127.0.0.1:8000`. | Run **either** local `.venv` Uvicorn **or** Docker Compose (`docker compose ps` / `docker compose down`), or bind local Uvicorn to `--port 8001`. |
| **`HTTP 503 Model not found` on `/predict`** | Missing `models/phishing_model.joblib` or wrong `PHISHING_MODEL_PATH`. | Confirm `models/phishing_model.joblib` exists and `PHISHING_MODEL_PATH` points to it. |
| **`HTTP 429 Rate limit exceeded`** | Rapid automated checks triggered sliding-window rate limits (`60/min` on `/predict`, `10/min` on `/admin/login`). | Wait for `Retry-After` seconds or adjust `PHISHING_RATE_LIMIT_*` values in `.env`. |
| **Scikit-learn `InconsistentVersionWarning` or unpickling failure** | Wrong Python environment or non-`1.9.1` scikit-learn installed. | Recreate `.venv` with Python `3.12` and install pinned versions via `pip install -r requirements.txt`. |
| **`http://localhost:8080` redirects to `/admin/login.html` instead of Public Checker** | Port `8080` (`admin-console` container) intentionally routes `/` directly to `/admin`. | Use `http://127.0.0.1:8000/` for the Public Phishing Checker and `http://127.0.0.1:8080/` for the Admin Console. |
| **Browser Extension shows `Unable to Check` / `API Unavailable`** | Backend stopped, or custom port differs from `http://127.0.0.1:8000`. | Start backend on port `8000`, or update **Backend API Base URL** in the extension popup settings. |

---

## 9. Uninstallation & Cleanup

Follow these steps to cleanly remove runtime containers, browser extension, virtual environment, and local data:

1. **Remove Docker Containers & Persistent DB Volume (if Docker was used):**
   ```powershell
   docker compose down -v --rmi local
   ```
   *(Omitting `-v` stops containers while keeping `threatguard_db` SQLite history; `-v` deletes the container database volume.)*
2. **Remove Chromium Browser Extension:**
   - Open `chrome://extensions`, locate **Phishing Link Checker**, and click **Remove**.
3. **Remove Local Virtual Environment, Caches, Runtime DB & Release Artifacts:**
   ```powershell
   Remove-Item -Recurse -Force .venv, __pycache__, app\__pycache__, scripts\__pycache__, .pytest_cache -ErrorAction SilentlyContinue
   Remove-Item -Force data\phishing_checker.db, .env -ErrorAction SilentlyContinue
   ```
4. **Remove Project Folder (Complete Uninstall):**
   ```powershell
   cd ..
   Remove-Item -Recurse -Force Cehpoint-Phishing-Checker
   ```

---

## 10. Known Limitations

- **URL-Only Detection:** No webpage HTML, DOM, TLS certificate, DNS, or WHOIS age inspection is performed.
- **Approximate Local Explanations:** Explanations use `model_weighted_local_heuristics` rather than exact Shapley (SHAP) attributions.
- **Source-Label & Commercial Bias:** Benign training samples come from Tranco and developer/reference/scholarly sources, while phishing samples come from OpenPhish and PhishTank; authenticated SaaS/banking/e-commerce query URLs remain under-represented.
- **Single-Admin Key Model:** `PHISHING_ADMIN_KEY` authenticates administrators via signed `HttpOnly` cookies (over local HTTP `secure=False` for dev; deploy behind HTTPS in production). Public staff report submission (`POST /reports`) has no separate staff login system and is explicitly separated from protected admin review.
- **In-Memory Rate Limiter:** Sliding-window rate limiting runs per-process in memory ([app/security.py](file:///C:/Users/admin/Desktop/Cehpoint-Phishing-Checker/app/security.py)); multi-worker horizontal deployments should place rate limiting in an external gateway or shared Redis store.
- **Docker Verification Scope:** Both Docker containers (`cehpoint-threatguard-api` and `cehpoint-threatguard-admin`) are built and verified healthy via Docker Desktop; `docker-compose.yml` uses local HTTP defaults suitable for local evaluation behind `127.0.0.1` bindings.
- **Chromium Extension Manual Loading:** Automated `pytest` validates the manifest, ZIP extraction, and backend endpoints; interactive extension UI/navigation verification requires manual loading in `chrome://extensions`.
