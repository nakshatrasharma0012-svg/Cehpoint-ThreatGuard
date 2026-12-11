# Changelog

All notable project milestones for **Cehpoint ThreatGuard — Phishing Link Checker Service** across Days 1–5 are documented below.

---

## [1.4.0] — Day 5 (2026-12-11) — Finalization, OAuth False-Positive Fix & Submission Release
- **OAuth / HTTPS Authentication False-Positive Fix (`app/policy.py`, `app/predictor.py`, `app/main.py`, `browser-extension/background.js`):**
  - Added exact-host HTTPS authentication trust (`TRUSTED_HTTPS_AUTH_HOSTS`, including `accounts.google.com` and `github.com`) with strict DNS-boundary equality (rejecting `accounts.google.com.attacker.com`), HTTPS/standard-port/`@` checks, executable-download checks, and embedded OAuth `continue`/`redirect_uri` destination validation while preserving raw ML scores for `/admin/diagnostics`.
  - Removed long-query/percent-encoding inflation from host deception corroboration (`count_corroborating_deception_signals`) and added `is_uncorroborated_lexical_query_or_auth_url` calibration so unknown clean HTTPS domains downgrade uncorroborated login/query/entropy flags to cautious `SUSPICIOUS` review rather than false hard-blocking, while hostile login URLs stay `PHISHING`.
  - Updated `browser-extension/background.js` to respect `classification === "SUSPICIOUS"` / `review_required` and guard tab warning redirects against fast OAuth redirect races (`chrome.tabs.get(tabId)`).
- **Documentation & Model Governance:**
  - Performed a full read-only pre-release audit ([DAY5_AUDIT_REPORT.md](file:///C:/Users/admin/Desktop/Cehpoint-Phishing-Checker/DAY5_AUDIT_REPORT.md)).
  - Added [CHANGELOG.md](file:///C:/Users/admin/Desktop/Cehpoint-Phishing-Checker/CHANGELOG.md) and [MODEL_CARD.md](file:///C:/Users/admin/Desktop/Cehpoint-Phishing-Checker/MODEL_CARD.md).
  - Updated [README.md](file:///C:/Users/admin/Desktop/Cehpoint-Phishing-Checker/README.md) with complete installation, configuration, usage, troubleshooting, and clean uninstall instructions across Days 1–5, and corrected the outdated Docker limitation note.
  - Updated [.gitignore](file:///C:/Users/admin/Desktop/Cehpoint-Phishing-Checker/.gitignore) to ignore `models/candidates/` and `models/backups/`.
- **Reproducible Release Packaging & Clean Install Verification:**
  - Added [scripts/package_release.py](file:///C:/Users/admin/Desktop/Cehpoint-Phishing-Checker/scripts/package_release.py) and test coverage in [tests/test_day5_release.py](file:///C:/Users/admin/Desktop/Cehpoint-Phishing-Checker/tests/test_day5_release.py).
  - Packaged the clean versioned submission archive strictly excluding `.env`, `.venv/`, SQLite database files (`*.db`), Python caches (`__pycache__/`, `*.pyc`, `.pytest_cache/`), legacy `models/phishing_gb_model.joblib`, temporary candidate/backup models, and nested release ZIPs while preserving all original workspace files.
  - Verified clean extraction and fresh virtual-environment installation in an isolated directory ([DAY5_FINALIZATION_REPORT.md](file:///C:/Users/admin/Desktop/Cehpoint-Phishing-Checker/DAY5_FINALIZATION_REPORT.md)).

---

## [1.3.0] — Day 4 (2026-12-11) — Container Packaging, Security Hardening & Packaging
- **Docker Packaging (`Dockerfile`, `Dockerfile.admin`, `docker-compose.yml`, `nginx/admin-console.conf`, `.dockerignore`):**
  - Containerized the FastAPI backend (`appuser`, non-root) and Admin Console (`nginxinc/nginx-unprivileged:1.27-alpine`, reverse proxy) with persistent SQLite volume (`threatguard_db`), read/mounted `models/`, healthchecks, and runtime `.env` injection (`.env` excluded from build contexts).
- **Security Hardening (`app/security.py`, `app/safe_fetch.py`, `app/reputation.py`, `app/main.py`, `app/features.py`):**
  - Added configurable sliding-window rate limits on `POST /predict`, `POST /reports`, and `POST /admin/login` (`HTTP 429` + `Retry-After`).
  - Added request body size limits (`HTTP 413`), global security response headers (`nosniff`, `DENY`, `Referrer-Policy`), control-character URL rejection (`HTTP 422`), and SSRF-hardened outbound requests (`safe_http_request` with pre-connect DNS validation, private/loopback/metadata IP blocking, per-hop redirect validation, strict timeouts, and byte limits).
- **Auth-Path Risk Calibration (`app/predictor.py`):**
  - Investigated and resolved the `https://example.com/login` false positive via `is_uncorroborated_standard_auth_path()`, downgrading uncorroborated HTTPS auth paths on standard TLDs to `SAFE` + `SUSPICIOUS` (`review_required=True`) without whitelisting all `login` URLs or breaking malicious `/login` detection.
- **Extension Release ZIP & Safe Retraining (`scripts/package_extension.py`, `scripts/train_model.py`):**
  - Built and verified `dist/Cehpoint-ThreatGuard-Extension.zip` (`14,811` bytes, `11` files, no secrets).
  - Updated `scripts/train_model.py` to output candidate models under `models/candidates/<version_name>/` by default with explicit promotion (`--promote-from`) and overlap safety checks (`tests/test_day4_security_and_packaging.py`).

---

## [1.2.0] — Day 3 (2026-12-09) — Browser Extension, Public/Admin UI Separation & Unseen Generalization
- **Chromium Manifest V3 Extension (`browser-extension/`):**
  - Implemented `background.js`, `popup.{html,css,js}`, `warning.{html,css,js}`, and icons for active-tab URL scanning (`POST /predict`), green/red/yellow/grey popup status, phishing warning interstitial with 10-minute proceed bypass, internal URL ignoring, and settings.
- **Public Checker & Cybersecurity Admin Console (`public-checker/`, `admin-console/`):**
  - Separated public visitor checker (`/`, `/checker`) from `Admin Access Key` authenticated console (`/admin/login.html`, `/admin/index.html`, `/model`) using HMAC-signed `HttpOnly` cookies (`app/auth.py`).
  - Added protected `GET /admin/stats`, `GET /history`, `POST /admin/diagnostics`, `GET/POST/PATCH /admin/reports`, and `GET /admin/model` endpoints with safe non-destructive SQLite migrations.
- **False-Positive Root-Cause Fix & 31-Feature Generalization (`app/features.py`, `app/predictor.py`, `scripts/train_model.py`):**
  - Separated hostname features from path features (`31` total features), fixed bare-origin normalization (`https://ant.apache.org` -> `https://ant.apache.org/`), added explicit `LOCAL_NETWORK` scope handling for loopback/private IPs, collected diverse benign subdomain/deep URLs (`13,975` unique URLs across `11,219` hosts), and trained active model `day3_day3_hist_gradient_boosting_20261209_193608` (`F1 = 0.9261` on untouched test set) plus `scripts/seed_trusted_domains.py` and regression suite (`tests/test_regression_and_generalization.py`).

---

## [1.1.0] — Day 2 (2026-12-08) — Lexical Feature Expansion, Policy Overrides, Explanations & Cache
- **Feature Engineering & Leak-Free Split:** Expanded URL features from `11` to `21`; replaced row split with nested hostname-grouped `StratifiedGroupKFold` (`Train/Val/Untouched Test`, `0` hostname/URL overlap).
- **Policy Overrides & Caching (`app/policy.py`, `app/cache.py`, `app/explainer.py`):** Implemented boundary-safe `ALLOWLIST > BLOCKLIST > ML_MODEL` overrides in SQLite, bounded thread-safe LRU + TTL cache, and plain-English `model_weighted_local_heuristics` explanations.

---

## [1.0.0] — Day 1 (2026-12-08) — Data Collection, SQLite Schema, Baseline ML & Minimal API
- Built safe public URL collection (`scripts/collect_data.py`, `scripts/prepare_dataset.py`), 11 URL-only features (`app/features.py`), 5-table SQLite schema (`app/database.py`), `GradientBoostingClassifier` baseline (`phishing_gb_model.joblib`, `scikit-learn==1.9.1`), FastAPI `GET /health` & `POST /predict` (`app/main.py`), and initial `pytest` suite (`24` tests).
