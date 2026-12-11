# Model Card — Cehpoint ThreatGuard URL Phishing Classifier

## 1. Model Details
- **Model Name / Version:** `day3_day3_hist_gradient_boosting_20261209_193608`
- **Artifact Path:** `models/phishing_model.joblib` (`741,376` bytes)
- **Algorithm:** `HistGradientBoostingClassifier` (`scikit-learn==1.9.1`, `Python 3.12.16`)
- **Trained At (UTC):** `2026-12-09T19:36:08.261535+00:00`
- **Key Hyperparameters:** `loss="log_loss"`, `learning_rate=0.08`, `max_iter=200`, `max_leaf_nodes=31`, `min_samples_leaf=25`, `l2_regularization=1.0`, `max_bins=255`, `early_stopping="auto"`, `random_state=42`
- **Labels:** `0 = SAFE`, `1 = PHISHING`
- **Input Features:** `31` deterministic URL-only lexical and structural features (`app/features.py`, zero network fetching)

---

## 2. Intended Use & Scope
- **Primary Use:** Real-time binary risk scoring and plain-English diagnostic explanation for HTTP/HTTPS URLs submitted via the Cehpoint ThreatGuard FastAPI backend, Public Checker, Admin Console, and Chromium Manifest V3 extension.
- **Layered Runtime Decisions (`app/predictor.py`, `app/policy.py`):**
  1. Explicit **SQLite Policy Override** (`ALLOWLIST > BLOCKLIST`, DNS-label boundary matching, plus inspection of embedded OAuth redirect parameters against `BLOCKLIST`) takes precedence over ML predictions.
  2. Explicit **Network Scope** (`LOCAL_NETWORK` for `localhost`/`127.0.0.1` -> `SAFE`; private/internal IP `network_scope="private_ip"` with raw `phishing_prob < 0.50` -> `SUSPICIOUS` rather than silently `SAFE`).
  3. **Exact-Host HTTPS Authentication Trust (`TRUSTED_HTTPS_AUTH_HOSTS` in `app/policy.py`):** Strictly exact-host HTTPS matching (zero wildcard subdomain or substring matching) for audited OAuth/SSO endpoints (`accounts.google.com`, `oauth2.googleapis.com`, `github.com`, `login.microsoftonline.com`, `login.live.com`, `appleid.apple.com`, `auth.atlassian.com`). Trust is denied whenever scheme is non-HTTPS, `@` userinfo is present, port is non-standard, executable/archive extensions appear, or query parameters redirect toward HTTP, private/loopback hosts, suspicious domains, or `BLOCKLIST` targets. Raw ML scores remain preserved in `ml_prediction` and `/admin/diagnostics`.
  4. **ML Classification + Calibration (`calibrate_ml_risk`):**
     - Corroborating deception signals require actual host, transport (`http://`, non-standard port), or executable-payload anomalies rather than long OAuth queries or percent encoding alone.
     - Borderline probabilities `0.40 <= phishing_prob <= 0.65` -> `classification="SUSPICIOUS"`, `risk_level="MEDIUM"`, `review_required=True`.
     - Single-layer `0.50 <= phishing_prob < 0.80` on HTTPS with `0` corroborating host-deception signals -> `verdict="SAFE"`, `classification="SUSPICIOUS"` (`review_required=True`).
     - Clean HTTPS standard-TLD origins on auth paths or uncorroborated OAuth/query/encoding/entropy URLs (`is_uncorroborated_standard_auth_path`, `is_uncorroborated_lexical_query_or_auth_url`) with `0` deception signals and clean redirect targets -> `verdict="SAFE"`, `classification="SUSPICIOUS"`, `review_required=True` (keeping suspicious review active for unknown domains without hard blocking).
     - Otherwise `phishing_prob >= 0.50` -> `PHISHING` (`HIGH`), `phishing_prob < 0.50` -> `SAFE` (`LOW`).
- **Out-of-Scope / Never Used For:** Webpage HTML/JS inspection, TLS/certificate verification, WHOIS domain-age lookup, or autonomous credential/sandbox bypass.

---

## 3. Training Data & Leakage-Free Split Methodology
- **Dataset (`data/processed/urls.csv`):** `13,975` unique normalized URLs across `11,219` unique hostnames (`6,977` benign `0` / `6,998` phishing `1`), capped per hostname to reduce single-site dominance.
- **Benign Sources:** `tranco` (`2,865`), `wikipedia_vetted_extlinks_d3` (`1,684`), `wikipedia_vetted_subdomain_roots` (`851`), Wikimedia external-link batches `b1`–`b10` (`1,468`), `apache_projects_directory` (`55`), plus developer/scholarly sources (`pypi_top_packages`, `stackexchange_*`, `common_crawl_*`, `wikipedia_api`, `python_docs_nav`, `openalex_works`, `mdn_sitemap`, `github_events`, `huggingface_api`, `archive_org_items`, `youtube_rss_*`).
- **Phishing Sources:** `phishtank` (`6,402`) and `openphish` (`596`).
- **Splitting Strategy:** Nested `StratifiedGroupKFold` grouped by hostname:
  - **Train:** `8,385` samples (`6,731` unique hostnames; `4,185` benign, `4,200` phishing)
  - **Validation (model selection only):** `2,795` samples (`2,244` unique hostnames; `1,396` benign, `1,399` phishing)
  - **Untouched Held-Out Test (evaluated once on validation winner):** `2,795` samples (`2,244` unique hostnames; `1,396` benign, `1,399` phishing)
  - **Overlap Checks (`metrics.json` & `model_metadata.json`):** `0` URL overlap and `0` hostname overlap across all three partitions (`Train/Val`, `Train/Test`, `Val/Test`).

---

## 4. Candidate Comparison & Untouched Held-Out Metrics

### Validation Comparison (31 Features vs 11-Feature Baseline; Fitted on Train Only)
| Model | Features | Accuracy | Precision | Recall | F1 Score |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `GradientBoostingClassifier` (Day 1 features) | 11 | 0.8701 | 0.8854 | 0.8506 | 0.8677 |
| `GradientBoostingClassifier` | 31 | 0.9159 | 0.9484 | 0.8799 | 0.9129 |
| `RandomForestClassifier` | 31 | 0.9263 | 0.9550 | 0.8949 | 0.9240 |
| **`HistGradientBoostingClassifier` (Selected Winner)** | **31** | **0.9270** | **0.9530** | **0.8985** | **0.9249** |

### Final Untouched Test Set Evaluation (`2,795` URLs / `2,244` Unseen Hostnames)
- **Accuracy:** `0.9274`
- **Precision (Phishing):** `0.9436`
- **Recall (Phishing):** `0.9092`
- **F1 Score (Phishing):** `0.9261`
- **False Positive Rate (FPR):** `0.0544` (`FP = 76`, `TN = 1320`)
- **False Negative Rate (FNR):** `0.0908` (`FN = 127`, `TP = 1272`)

### Untouched Test Performance by URL Category
| Category | Samples | Benign / Phishing | FPR | FNR | F1 Score |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Apex Homepages | 576 | 509 / 67 | 0.0157 | 0.5373 | 0.5849 |
| Subdomain Homepages | 995 | 237 / 758 | 0.0759 | 0.0633 | 0.9556 |
| Deep Path or Query | 1,265 | 655 / 610 | 0.0809 | 0.0738 | 0.9202 |
| High-Digit / UUID Paths | 524 | 381 / 143 | 0.0210 | 0.1538 | 0.8897 |
| Keyword-Bearing URLs | 160 | 27 / 133 | 0.3333 | 0.0376 | 0.9481 |
| `.com` Domains | 1,172 | 633 / 539 | 0.0395 | 0.1150 | 0.9164 |
| `.org` / `.edu` / `.gov` Domains | 279 | 267 / 12 | 0.0562 | 0.2500 | 0.5000 |
| Other Non-`.com` TLDs | 1,342 | 496 / 846 | 0.0726 | 0.0733 | 0.9412 |

---

## 5. Features & Top Permutation Importances
All `31` features in `FEATURE_NAMES` are extracted strictly from the normalized URL string:
`url_length`, `hostname_length`, `num_dots`, `num_hyphens`, `num_digits`, `num_special_chars`, `is_https`, `has_ip_address`, `has_punycode`, `suspicious_keyword_count`, `url_entropy`, `num_subdomains`, `path_depth`, `num_query_params`, `query_length`, `has_fragment`, `has_suspicious_file_ext`, `has_non_standard_port`, `encoded_char_count`, `tld_length`, `has_unusual_hostname`, `hostname_digits`, `hostname_hyphens`, `hostname_entropy`, `path_length`, `path_digits`, `path_entropy`, `has_uuid_in_path`, `has_free_hosting_suffix`, `brand_in_subdomain`, `is_local_or_private_host`.

Highest train-set feature importances recorded in `models/model_metadata.json`:
- `has_free_hosting_suffix`: `0.237102`
- `path_entropy`: `0.166492`
- `hostname_length`: `0.115192`
- `hostname_digits`: `0.087696`
- `is_https`: `0.062550`
- `url_entropy`: `0.048990`

---

## 6. Known Limitations & Ethical Considerations
1. **Lexical-Only Scope:** Without enabling optional server-side threat-intel lookups (`PHISHING_ENABLE_EXTERNAL_REPUTATION=true`), the service does not fetch HTML, DOM content, DNS records, WHOIS domain age, or TLS certificates. Compromised legitimate sites hosting malicious subpaths may evade lexical scoring.
2. **Source-Label Correlation & Domain Gaps:** Benign URLs originate primarily from Tranco, Wikipedia/Wikimedia external links, Apache/Python/developer/academic portals, while phishing URLs originate from OpenPhish and PhishTank. Commercial SaaS, banking, and authenticated e-commerce portal URLs remain under-represented.
3. **Category Error Tradeoffs:** Bare malicious apex homepages without deceptive host tokens show higher missed detections (`FNR=0.5373` on `apex_homepages`), while benign URLs containing sensitive keywords (`login`, `verify`, `account`) show higher false positives (`FPR=0.3333` on `keyword_bearing_urls`) prior to runtime policy/auth calibration.
4. **Approximate Explanations:** User-facing reasons are produced by `model_weighted_local_heuristics` (`app/explainer.py`) rather than exact Shapley (SHAP) attributions.
5. **Safe Retraining & Governance:** [scripts/train_model.py](file:///C:/Users/admin/Desktop/Cehpoint-Phishing-Checker/scripts/train_model.py) writes candidate models to `models/candidates/<version_name>/` by default and requires explicit review and `--promote-from` promotion with zero-overlap enforcement before replacing the active model.
