# Day 5 Read-Only Project Audit Report

**Project:** Cehpoint ThreatGuard — Phishing Link Checker Service  
**Audit Date:** 2026-12-11  
**Audit Mode:** Strictly Read-Only (no application code modified, no model retrained/replaced, no files deleted, Docker containers untouched, no secrets exposed, no final ZIP created yet)

---

## 1. Completed Items

### A. Project Folder Structure (`C:\Users\admin\Desktop\Cehpoint-Phishing-Checker`)
The workspace is organized cleanly across backend, frontends, ML artifacts, datasets, extension, scripts, and tests:
- **`app/` (`0.29 MB`, 13 `.py` modules + `__pycache__`):** `__init__.py`, `main.py`, `database.py`, `schemas.py`, `features.py`, `predictor.py`, `explainer.py`, `policy.py`, `cache.py`, `auth.py`, `security.py`, `safe_fetch.py`, `reputation.py`.
- **`public-checker/` (`0.03 MB`):** `index.html`, `css/styles.css`, `js/checker.js`.
- **`admin-console/` (`0.09 MB`):** `index.html`, `login.html`, `model.html`, `css/styles.css`, `js/api.js`, `js/dashboard.js`, `js/login.js`, `js/model.js`.
- **`browser-extension/` (`0.04 MB`, Manifest V3):** `manifest.json`, `background.js`, `popup.html`, `popup.css`, `popup.js`, `warning.html`, `warning.css`, `warning.js`, `icons/{icon16,icon48,icon128}.png`.
- **`models/` (`0.86 MB`):** `.gitkeep`, active `phishing_model.joblib` (`741,376` bytes), `model_metadata.json` (`7,669` bytes), `metrics.json` (`8,581` bytes), plus legacy Day 1 `phishing_gb_model.joblib` (`140,328` bytes).
- **`data/` (`31.41 MB`):**
  - `data/raw/`: `.gitkeep`, `tranco_top1m.csv` (`22,694,393` bytes), `phishtank_online_valid.csv` (`8,136,847` bytes), `benign_subdomains_and_saas.csv` (`548,782` bytes), `benign_deep_links.csv` (`434,293` bytes), `openphish_feed_day2.txt` (`15,668` bytes), `openphish_feed.txt` (`15,547` bytes), `collection_metadata.json` (`10,772` bytes).
  - `data/processed/`: `.gitkeep`, `urls.csv` (`976,414` bytes), `dataset_metadata.json` (`2,479` bytes).
  - Runtime DB: `data/phishing_checker.db` (`98,304` bytes).
- **`scripts/` (`0.10 MB` + `__pycache__`):** `collect_data.py`, `prepare_dataset.py`, `train_model.py`, `seed_trusted_domains.py`, `package_extension.py`.
- **`nginx/`:** `admin-console.conf` (`1,831` bytes).
- **`dist/` (`0.01 MB`):** `Cehpoint-ThreatGuard-Extension.zip` (`14,811` bytes).
- **`tests/` (`0.06 MB`, 10 files):** `test_api.py`, `test_cache.py`, `test_database.py`, `test_day3_admin.py`, `test_day4_security_and_packaging.py`, `test_explanations.py`, `test_features.py`, `test_policy.py`, `test_regression_and_generalization.py`, `__init__.py`.
- **Root Config & Day Reports:** `.env`, `.env.example`, `.gitignore`, `.dockerignore`, `requirements.txt`, `Dockerfile`, `Dockerfile.admin`, `docker-compose.yml`, `start_server.bat`, `README.md`, `DAY1_VERIFICATION.md`, `DAY2_REPORT.md`, `DAY3_REPORT.md`, `DAY4_REPORT.md`.

### B. Trained Active Model Artifacts
- **Active Artifact:** `models/phishing_model.joblib` (`741,376` bytes).
- **Version & Runtime:** `day3_day3_hist_gradient_boosting_20261209_193608`, trained `2026-12-09T19:36:08.261535+00:00` with `Python 3.12.16` and `scikit-learn==1.9.1` (`HistGradientBoostingClassifier`, `31` features).
- **Split Integrity:** Nested `StratifiedGroupKFold` grouped by hostname over `13,975` unique URLs (`11,219` unique hostnames; `6,977` benign / `6,998` phishing):
  - Train: `8,385` samples (`6,731` hosts), Validation: `2,795` samples (`2,244` hosts), Untouched Test: `2,795` samples (`2,244` hosts).
  - URL and hostname overlap across all three partitions: `0`.
- **Untouched Held-Out Test Metrics:** Accuracy `0.9274`, Precision `0.9436`, Recall `0.9092`, F1 `0.9261`, FPR `0.0544`, FNR `0.0908` (`TN=1320, FP=76, FN=127, TP=1272`).

### C. Docker Compose & Environment Variables
- **Live Running Containers (`docker compose ps`):**
  - `cehpoint-threatguard-api` -> `Up (healthy)` on `127.0.0.1:8000->8000/tcp` (`GET /health` returned `{"status":"ok","model_loaded":true,"model_version":"day3_day3_hist_gradient_boosting_20261209_193608","database_ready":true,"cache_size":0}`).
  - `cehpoint-threatguard-admin` -> `Up (healthy)` on `127.0.0.1:8080->8080/tcp` (`GET /nginx-health` returned `{"status":"ok","service":"admin-console"}`).
- **Docker Config & Secrets Hygiene:**
  - `docker-compose.yml` uses `env_file: path: .env, required: false`, mounts `threatguard_db:/app/data/runtime` and `./models:/app/models`, runs non-root (`appuser` in `Dockerfile`, `nginxinc/nginx-unprivileged:1.27-alpine` in `Dockerfile.admin`), and defines healthchecks for both services.
  - `.env` contains only `PHISHING_ADMIN_KEY` (value not inspected/exposed); `.env.example` documents all 14 configuration variables without real secrets; `.gitignore` and `.dockerignore` both exclude `.env`.

### D. Chrome Extension Source & ZIP Package
- `browser-extension/manifest.json` (`manifest_version: 3`, `"name": "Phishing Link Checker"`, `"version": "1.0.0"`), all manifest-referenced files (`background.js`, `popup.html`, `icons/icon{16,48,128}.png`) and `warning.{html,css,js}` verified present.
- `background.js` defaults `DEFAULT_API_BASE_URL` to `"http://127.0.0.1:8000"` and ignores browser internal URL prefixes cleanly.
- `scripts/package_extension.py` exists (`3,500` bytes) and produced verified release archive `dist/Cehpoint-ThreatGuard-Extension.zip` (`14,811` bytes, `11` files cleanly rooted at `manifest.json`, no `.env` or secret strings).

### E. Automated Test Suite
- Executed read-only without writing bytecode or `.pytest_cache`:
  - Command: `.\.venv\Scripts\python.exe -B -m pytest -q -p no:cacheprovider`
  - Result: **`84 passed, 1 warning in 48.96s`** (zero failures, zero skipped; single upstream `StarletteDeprecationWarning` in `fastapi/testclient.py`).

### F. Exclusion Scan for Final Release ZIP
Verified presence of runtime/sensitive/cache items that **must be excluded** from the final submission ZIP:
- `.venv/` (`9,048` files, `267.93 MB`)
- `.env` (`63` bytes — holds live `PHISHING_ADMIN_KEY`)
- Non-`.venv` `__pycache__/` directories (`app\__pycache__`, `scripts\__pycache__`)
- `data/phishing_checker.db` (`98,304` bytes — local runtime SQLite database)
- `.pytest_cache/` is currently absent (`False`), though `.pytest_cache/` and `*.pyc` / `dist/*.zip` / `*.log` / `*.tmp` should remain excluded by any release packager.

---

## 2. Missing Items

1. **`CHANGELOG.md` is missing:** No `CHANGELOG.md` exists at the repository root to summarize progressive milestones across Day 1 through Day 5.
2. **`MODEL_CARD.md` is missing:** Model architecture, training split guarantees, evaluation metrics, feature importance/means, calibrated uncertainty behavior (`is_uncorroborated_standard_auth_path`), and limitations exist in `models/model_metadata.json`, `models/metrics.json`, and Day reports, but there is no standalone `MODEL_CARD.md`.
3. **General Project Release Packaging Script is missing:** `scripts/package_extension.py` packages only `browser-extension/` into `dist/Cehpoint-ThreatGuard-Extension.zip`. There is currently no `scripts/package_release.py` (or equivalent reproducible script) to build a clean final project submission ZIP with strict exclusion rules (`.venv`, `.env`, `__pycache__`, `*.pyc`, `.pytest_cache`, runtime `*.db`, nested release ZIPs) and optional/explicit raw-dataset handling (`data/raw/` alone is ~`30.4 MB`).
4. **`LICENSE` file is missing:** No root `LICENSE` file is present (optional depending on submission rules, recommended for final repository completeness).

---

## 3. Problems Found

1. **Outdated Statements in `README.md` (`Lines 3, 7, and 194`):**
   - `README.md` Line 3 & Line 7 still describe the project as built across **`Days 1–3`** (`## 1. Implementation Summary (Days 1–3)`), omitting Day 4 security hardening, Docker reverse-proxy routing, calibration, and extension packaging in Section 1.
   - `README.md` Line 194 falsely states under Known Limitations: *"container build/runtime execution could not run locally because Docker Engine is not installed on this Windows machine."* In reality, Docker Desktop is installed and both `cehpoint-threatguard-api` and `cehpoint-threatguard-admin` containers were built, launched, and verified healthy.
   - `README.md` does not yet link to `CHANGELOG.md`, `MODEL_CARD.md`, or `DAY4_REPORT.md` / Day 5 submission instructions.

2. **Stale Legacy Day 1 Model Artifact in `models/`:**
   - `models/phishing_gb_model.joblib` (`140,328` bytes) remains alongside the active production artifact `models/phishing_model.joblib` (`741,376` bytes).
   - Codebase search confirmed no application module (`app/`) loads `phishing_gb_model.joblib` (`PHISHING_MODEL_PATH` defaults to `models/phishing_model.joblib`, and `tests/test_database.py:62` only passes `"models/phishing_gb_model.joblib"` as a synthetic string to `upsert_model_version()`). Leaving the old `.joblib` inside `models/` adds redundant weight and creates ambiguity if someone inspects `models/` during submission review.

3. **Existing Bytecode Caches Outside `.venv`:**
   - Two `__pycache__` folders exist inside source folders (`app\__pycache__` and `scripts\__pycache__`) and must be cleaned or excluded when building the final submission ZIP.

4. **`data/raw/` Size Consideration (`~30.46 MB` uncompressed):**
   - `data/raw/tranco_top1m.csv` (`22.69 MB`) and `data/raw/phishtank_online_valid.csv` (`8.14 MB`) account for ~`96%` of the non-`.venv` workspace size (`data/` = `31.41 MB`, while all code + UI + tests + `models/` combined is `< 1.5 MB`). Submission expectations (include `data/raw/` for full `prepare_dataset.py` reproducibility vs. omit raw feeds) should be decided intentionally before generating the final ZIP.

5. **Minor Exclusion / Hygiene Gaps:**
   - `.dockerignore` excludes `.env`, `.venv/`, `dist/`, `*.zip`, `data/raw/`, `data/processed/`, `*.db`, and caches, which safely prevents secret leakage into Docker images; however, `.gitignore` does not explicitly list `models/candidates/` or `models/backups/` (which `scripts/train_model.py` creates when retraining locally — neither directory exists right now, but adding them to `.gitignore` prevents accidental commit of candidate models).

---

## 4. Exact Recommended Next Steps

1. **Create `CHANGELOG.md` and `MODEL_CARD.md`:**
   - Author `CHANGELOG.md` covering Day 1 -> Day 5 deliverables cleanly.
   - Author `MODEL_CARD.md` directly from verified `models/model_metadata.json`, `models/metrics.json`, and `app/predictor.py` calibration behavior (zero invented numbers).
2. **Update `README.md` (and `.gitignore` cleanly):**
   - Update `README.md` lines `3`, `7`, and `194` to reflect Days 1–5 accurately, fix the outdated Docker Engine limitation note, reference `MODEL_CARD.md` / `CHANGELOG.md` / `DAY4_REPORT.md`, and verify all URLs and commands.
   - Add `models/candidates/` and `models/backups/` to `.gitignore`.
3. **Resolve Legacy Artifact `models/phishing_gb_model.joblib` (with User Approval):**
   - Remove or exclude the stale Day 1 artifact `models/phishing_gb_model.joblib` while keeping active `models/phishing_model.joblib`, `models/model_metadata.json`, and `models/metrics.json` intact (`tests/test_database.py` passes regardless because it only stores a string path in SQLite).
4. **Create a Reproducible Final Release Packager (`scripts/package_release.py`):**
   - Clean `app/__pycache__`, `scripts/__pycache__`, `.pytest_cache` (if created).
   - Strictly exclude `.venv/`, `.env`, `__pycache__/`, `*.pyc`, `.pytest_cache/`, `data/*.db`, `data/phishing_checker.db`, `models/candidates/`, `models/backups/`, temporary files, and nested project ZIPs (`dist/Cehpoint-ThreatGuard-Extension.zip` can remain or be rebuilt before packaging).
   - Confirm whether `data/raw/` (`~30.5 MB`) should remain inside the final submission ZIP for full `prepare_dataset.py` reproducibility or be excluded for a lightweight code+processed-dataset submission.
5. **Final Regression & Submission Verification Gate (After Docs/Script Edits):**
   - Re-run `.\.venv\Scripts\python.exe -B -m pytest -q -p no:cacheprovider` (expect `84 passed`).
   - Verify live Docker endpoints (`http://127.0.0.1:8000/health`, `http://127.0.0.1:8080/nginx-health`).
   - Run `scripts/package_release.py`, inspect archive contents (`zipfile -l` + `testzip()`), and verify `.venv`, `.env`, `*.db`, and `__pycache__` are absent.
