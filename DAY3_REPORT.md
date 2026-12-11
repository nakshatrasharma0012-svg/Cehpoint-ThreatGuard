# Day 3 Implementation & Final Verification Report

**Project:** Cehpoint Phishing Link Checker Service with Browser Extension and Admin Console  
**Date:** 2026-12-09  
**Environment:** `.venv\Scripts\python.exe` (`Python 3.12.16`, `scikit-learn==1.9.1`)

---

## 1. Completed Features

### Part 1 — Chromium Manifest V3 Browser Extension (`browser-extension/`)
- **Automatic URL Checking (`background.js`):** Monitors tab navigations (`chrome.tabs.onUpdated`), ignores internal/extension URLs (`chrome://`, `edge://`, `about:`, `chrome-extension://`, `devtools://`, `file://`), sends **only** the URL string to `POST /predict` (5s timeout), respects backend `ALLOWLIST` (`SAFE`) and `BLOCKLIST` (`PHISHING`) verdicts, redirects `PHISHING` tabs to `warning.html`, and handles offline/timeout errors gracefully without blocking browsing.
- **Cybersecurity Popup (`popup.html`, `popup.css`, `popup.js`):** Displays domain, URL, Green/Red/Yellow/Grey status indicators, API risk score (`phishing_probability` only when provided), prediction source, actual reasons, last checked time, API health badge, **Check Again**, **Report URL** (`POST /reports`), manual URL scanner, API Base URL setting (`http://127.0.0.1:8000` default), and Auto-Protect toggle. No secrets or admin keys exist in extension files.
- **Phishing Warning Screen (`warning.html`, `warning.css`, `warning.js`):** Displays suspicious domain, blocked URL, API reasons, and API risk score (if provided), with **Return to Safety**, **Report False Positive / URL**, and an explicit **Proceed Anyway** action storing a 10-minute per-URL bypass to avoid redirect loops.

### Part 2 & 3 — Public Phishing Checker (`public-checker/`) & Admin Console (`admin-console/`)
- **Public Phishing Checker (`public-checker/index.html`, `css/styles.css`, `js/checker.js`):** Served at `GET /` and `GET /checker` with no admin key required. Visitors paste any URL and click **Check URL** (`POST /predict`) to view the verdict, risk level, risk score, decision source, and explanation reasons, with optional public feedback (`POST /reports`) and a clear link to **Admin Login** (`/admin/login.html`).
- **Admin Authentication (`login.html`, `js/login.js`, `app/auth.py`):** Labels the login secret **Admin Access Key** (not "Admin API Key"), authenticates against `PHISHING_ADMIN_KEY` via `POST /admin/login`, and issues a signed `HttpOnly`, `SameSite=Lax` cookie (`phishing_admin_session`) with zero secrets stored in `localStorage` or URLs. Includes a **Back to Public Phishing Checker** link (`/`).
- **Admin Dashboard (`index.html`, `js/dashboard.js`):** Real SQLite statistics (total URLs checked, unique URLs, phishing, safe, suspicious/uncertain `40%–65%`, pending/total reports, active model version), real verdict breakdown bars, and recent checks/reports.
- **URL History:** Searchable, filterable (`SAFE`, `PHISHING`, `SUSPICIOUS`), paginated view backed by protected `GET /history`.
- **Allowlist & Blocklist + Cache Controls:** Separate panels backed by `/admin/lists`, preserving domain-boundary matching and allowlist precedence, plus live cache stats and clear action.
- **Staff Reports:** Separates public/staff report submission (`POST /reports`) from protected admin triage (`GET /admin/reports`, `PATCH /admin/reports/{id}` with `PENDING`, `REVIEWED`, `RESOLVED`, `REJECTED` statuses and `admin_notes`).
- **Dedicated `/model` Page (`model.html`, `js/model.js`):** Displays active model metadata, held-out evaluation metrics (`Accuracy=0.9116`, `Precision=0.9053`, `Recall=0.9200`, `F1=0.9126`), confusion matrix (`TN=718, FP=77, FN=64, TP=736`), feature importances, documented limitations, and SQLite `model_versions` history.

### Part 4 — Backend, Migrations & Startup Script
- **Safe Non-Destructive SQLite Migrations (`app/database.py`):** Added `phishing_probability`, `verdict_source`, and `reasons_json` to `verdicts`, and migrated `reports` safely to support `reporter_name`, `admin_notes`, `reviewed_at`, and `RESOLVED`/`REJECTED` statuses.
- **Root & Hosted Console Routes (`app/main.py`):** Serves `public-checker/` at `/` and `/checker`, protected Admin Console at `/admin/login.html`, `/admin/index.html`, `/model`, `/admin/model.html`, and static CSS/JS mounts.
- **One-Step Startup (`start_server.bat`):** Prompts for `PHISHING_ADMIN_KEY` if unset, prints all local browser URLs, and starts Uvicorn on `http://127.0.0.1:8000`.

---

## 2. Actual Confirmed Browser URLs (Served on `http://127.0.0.1:8000`)

- **Public Phishing Checker (No Auth):** `http://127.0.0.1:8000/` *(also `http://127.0.0.1:8000/checker`)*
- **Admin Login Page (`Admin Access Key`):** `http://127.0.0.1:8000/admin/login.html`
- **Admin Dashboard (Overview):** `http://127.0.0.1:8000/admin/index.html` (or `http://127.0.0.1:8000/admin`)
- **URL History:** `http://127.0.0.1:8000/admin/index.html#history`
- **Allowlist & Blocklist:** `http://127.0.0.1:8000/admin/index.html#lists`
- **Staff Reports:** `http://127.0.0.1:8000/admin/index.html#reports`
- **Model Metrics & Versions Page:** `http://127.0.0.1:8000/model`
- **FastAPI Swagger Documentation:** `http://127.0.0.1:8000/docs`

---

## 3. Backend Startup & Admin Login Instructions

### Option A — Windows Batch Script
```powershell
.\start_server.bat
```
If `PHISHING_ADMIN_KEY` is not already set in your terminal, the script prompts you to enter your chosen admin key for that session (no hardcoded credentials).

### Option B — PowerShell Manual Start
```powershell
$env:PHISHING_ADMIN_KEY = "your-chosen-admin-secret"
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Then open `http://127.0.0.1:8000/admin/login.html` in your browser and enter the exact `PHISHING_ADMIN_KEY` value you configured.

---

## 4. Chrome Extension Installation (`chrome://extensions`)

1. Ensure the backend server is running at `http://127.0.0.1:8000`.
2. Open Chrome / Edge / Brave and go to `chrome://extensions`.
3. Enable **Developer mode** (top-right toggle).
4. Click **Load unpacked** and select `C:\Users\admin\Desktop\Cehpoint-Phishing-Checker\browser-extension`.
5. Pin **Phishing Link Checker** to the toolbar; click the icon to verify **API Connected** (`http://127.0.0.1:8000` default).

---

## 5. Tests Executed & Actual Results

1. **Automated Pytest Suite (`.\.venv\Scripts\python.exe -B -m pytest -v -p no:cacheprovider`):**
   - **Result:** `68 passed, 1 warning` (single upstream `StarletteDeprecationWarning` from `fastapi/testclient.py`).
   - Covers all 43 Day 1–3 tests plus 25 false-positive regression & internet-wide unseen-domain generalization tests (`web.whatsapp.com`, `chatgpt.com/c/<uuid>`, `ant.apache.org`, `.edu`/`.gov`/`.in`/`.uk`/`.me` unseen domains, lookalike spoofs, loopback/private IPs, uncertainty calibration, and `/admin/diagnostics`).
2. **Live Running Server & Headless Google Chrome Verification (`http://127.0.0.1:8000`):**
   - Verified `GET /health` (`200 OK`), public `/` checker UI (`SAFE`, `PHISHING`, `LOCAL NETWORK`), `Admin Access Key` login & `HttpOnly` cookie, non-destructive dashboard reload persistence (`total=30` preserved across reload), URL History, Allowlist/Blocklist CRUD + cache stats, Staff Reports, Admin URL Diagnostics (`POST /admin/diagnostics` comparing raw ML `SAFE 27.01%` vs `ALLOWLIST` override), `/model` (`Accuracy=92.74%`, `Precision=94.36%`, `Recall=90.92%`, `F1=92.61%`), and `390x844` mobile layout with `0` console errors.

---

## 6. False-Positive Root Causes, Retraining & Generalization Findings

- **Root Cause Analysis:**
  1. **Dataset Subdomain-Homepage Bias (`web.whatsapp.com` 96.5%, `ant.apache.org` 100%):** In the previous `7,973`-URL dataset, 100% of Tranco benign URLs were apex origins (`num_subdomains=0, path_depth=0`), while only 43 benign rows vs 2,039 phishing rows had `num_subdomains >= 1` and `path_depth == 0`. Any legitimate subdomain homepage fell into phishing tree leaves.
  2. **Path-Digit / Entropy Leakage (`chatgpt.com/c/6b1954b4-...` 77.6%):** Whole-URL `num_digits` (`22`) and `url_entropy` (`4.53`) penalized UUID session paths despite the clean apex hostname (`chatgpt.com`).
  3. **Empty-Path Normalization & Loopback Handling:** `https://ant.apache.org` lacked trailing `/` normalization (`path_length=0, special_chars=3`), and `http://127.0.0.1:8000/admin/index.html#overview` had no loopback local-network handling.
- **Remediation & Before/After Metrics:**
  - Expanded `app/features.py` from `21` to `31` lexical features separating hostname vs path structure (`hostname_digits`, `hostname_hyphens`, `hostname_entropy`, `path_length`, `path_digits`, `path_entropy`, `has_uuid_in_path`, `has_free_hosting_suffix`, `brand_in_subdomain`, `is_local_or_private_host`) and canonicalized bare origins (`https://ant.apache.org` -> `https://ant.apache.org/`).
  - Collected additional genuine benign subdomain roots and diverse deep/scholarly/doc URLs (`13,975` total URLs, `11,219` unique hostnames) and retrained via hostname-grouped nested `StratifiedGroupKFold` (`0` overlap across Train `8,385` / Val `2,795` / Test `2,795`).
  - **Before (`7,973` URLs, 21 features):** `Acc=0.9116, Prec=0.9053, Rec=0.9200, F1=0.9126` (`TN=718, FP=77, FN=64, TP=736`).
  - **After (`13,975` URLs, 31 features):** `Acc=0.9274, Prec=0.9436, Rec=0.9092, F1=0.9261` (`TN=1320, FP=76, FN=127, TP=1272`, `FPR=0.0544`, `FNR=0.0908`), classifying all regression legitimate URLs and unseen `.org`/`.edu`/`.gov`/`.uk`/`.in`/`.me` samples as `SAFE` purely in ML (`0` allowlist entries needed) while catching all controlled phishing/lookalike/private-IP-lure tests.
  - Added audited allowlist entries (`web.whatsapp.com`, `chatgpt.com`, `ant.apache.org`) via `scripts/seed_trusted_domains.py`, explicit `LOCAL_NETWORK` loopback scope, `SUSPICIOUS` uncertainty calibration, optional disabled-by-default reputation check (`app/reputation.py`), and `POST /admin/diagnostics` + dashboard persistence hardening.

---

## 7. Known Limitations & Pending Manual Verification

### Known Limitations
- **URL-Only Detection:** Without an optional external threat-intel key (`PHISHING_ENABLE_EXTERNAL_REPUTATION=true`), no webpage HTML/WHOIS/DNS/TLS checks are performed; compromised legitimate domains hosting malicious subpaths cannot be detected from URL syntax alone.
- **Category Recall / Keyword FPR Tradeoffs:** On unseen untouched test URLs, `apex_homepages` (`n=576`, `67` phishing) had `FNR=0.5373` because bare legitimate-looking phishing root domains without deceptive host tokens resemble normal homepages lexically; `keyword_bearing_urls` (`n=160`) had `FPR=0.3333`.
- **Approximate Local Explanations:** Explanations use `model_weighted_local_heuristics` rather than exact SHAP values.
- **Single-Admin Key Model & Extension Manual Loading:** `PHISHING_ADMIN_KEY` uses signed `HttpOnly` cookies (`secure=False` for local HTTP); automated `chrome://extensions` UI interaction still requires manual browser verification in Chrome.

### Features Requiring Manual Browser Verification
1. Loading `browser-extension/` unpacked via `chrome://extensions` and interactively testing popup & `warning.html` on controlled local tabs (`https://example.com/`, blocklisted `https://sub.phish-sim.example/login`, and server offline).
