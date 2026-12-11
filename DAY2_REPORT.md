# Day 2 Implementation & Corrected Evaluation Report

**Project:** Cehpoint Phishing Link Checker Service  
**Date:** 2026-12-08  
**Environment:** `.venv\Scripts\python.exe` (`Python 3.12.16`, `scikit-learn==1.9.1`)

---

## 1. Summary of Day 2 Implementations

1. **Improved URL Feature Engineering (`app/features.py`):**
   - Preserved all 11 Day 1 features and added 10 deterministic URL-only structural features (`num_subdomains`, `path_depth`, `num_query_params`, `query_length`, `has_fragment`, `has_suspicious_file_ext`, `has_non_standard_port`, `encoded_char_count`, `tld_length`, `has_unusual_hostname`), bringing `FEATURE_NAMES` to `21` features.
2. **Leakage-Free 3-Way Evaluation & Dataset Diversity (`scripts/collect_data.py`, `scripts/prepare_dataset.py`, `scripts/train_model.py`):**
   - **Leakage fixes applied:**
     1) *Hostname leakage:* Replaced row-level splitting with hostname-grouped `StratifiedGroupKFold` and capped URLs per hostname (`MAX_URLS_PER_HOSTNAME = 10`) across `6,718` unique hostnames (`7,973` total unique URLs).
     2) *Model-selection leakage:* Replaced 2-way selection on the test set with a nested 3-way hostname-grouped split (`~60%` Train / `~20%` Validation / `~20%` Untouched Test). Candidate models are fitted on **Train**, selected solely on **Validation**, and the single winner is evaluated **once** on the untouched **Test** set.
   - **3-Way Partition Counts & Class Balance:**
     - **Train:** `4,783` URLs (`4,030` unique hostnames; `benign_0 = 2,383`, `phishing_1 = 2,400`)
     - **Validation:** `1,595` URLs (`1,344` unique hostnames; `benign_0 = 795`, `phishing_1 = 800`)
     - **Untouched Test:** `1,595` URLs (`1,344` unique hostnames; `benign_0 = 795`, `phishing_1 = 800`)
   - **Partition Overlap Verification:**
     - `train_val_hostname_overlap = 0`, `train_test_hostname_overlap = 0`, `val_test_hostname_overlap = 0`
     - `train_val_url_overlap = 0`, `train_test_url_overlap = 0`, `val_test_url_overlap = 0`
   - **Benign Training Structural Coverage:** `1,122` URLs with `path_depth > 0`, `197` URLs with `num_query_params > 0` (`num_query_params` mean `0.2044`, `query_length` mean `3.5208`).
3. **Plain-English Explanations (`app/explainer.py`, `app/predictor.py`):**
   - Generates feature-grounded reasons via `model_weighted_local_heuristics` (documented as approximate local heuristics rather than exact SHAP values).
4. **Allowlist & Blocklist Overrides (`app/policy.py`, `app/database.py`, `app/main.py`):**
   - Uses the SQLite `lists` table with boundary-safe domain/subdomain/URL matching, `ALLOWLIST > BLOCKLIST > ML_MODEL` precedence, separate `policy_override` and `ml_prediction` response fields, and `X-Admin-Key` (`PHISHING_ADMIN_KEY`) access control on write endpoints.
5. **Bounded TTL Prediction Cache (`app/cache.py`, `app/main.py`):**
   - Thread-safe LRU + TTL cache keyed by normalized URL; checks policy before cache lookup and logs every request (including cache hits) to SQLite.

---

## 2. Validation Model Selection & Final Untouched Test Metrics

### Validation Comparison (All Models Fitted on Train Only: 4,783 URLs; Evaluated on Validation: 1,595 URLs)

| Model | Features | Val Accuracy | Val Precision | Val Recall | Val F1 | Validation Confusion Matrix |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| `GradientBoostingClassifier` (Day 1 features) | 11 | 0.8746 | 0.8769 | 0.8725 | 0.8747 | `TN=697, FP=98, FN=102, TP=698` |
| `GradientBoostingClassifier` (Day 2 features) | 21 | 0.9053 | 0.9031 | 0.9087 | 0.9059 | `TN=717, FP=78, FN=73, TP=727` |
| `RandomForestClassifier` (Day 2 features) | 21 | 0.9097 | 0.8961 | 0.9275 | 0.9115 | `TN=706, FP=89, FN=58, TP=742` |
| **`HistGradientBoostingClassifier` (Selected)** | **21** | **0.9229** | **0.9164** | **0.9313** | **0.9237** | **`TN=727, FP=68, FN=55, TP=745`** |

### Final Untouched Held-Out Test Evaluation (Evaluated Once on Selected Winner: 1,595 URLs)

- **Selected Model:** `HistGradientBoostingClassifier` (`version_name: day2_day2_hist_gradient_boosting_20261208_114651`, saved at `models/phishing_model.joblib`)
- **Accuracy:** `0.9116`
- **Precision (Phishing):** `0.9053`
- **Recall (Phishing):** `0.9200`
- **F1 Score (Phishing):** `0.9126`
- **Confusion Matrix (`795` benign, `800` phishing):** `TN=718, FP=77, FN=64, TP=736`
- **Train-Set Permutation Feature Importances:** `hostname_length` (`0.2254`), `path_depth` (`0.1697`), `num_dots` (`0.1227`), `url_entropy` (`0.1220`), `url_length` (`0.0794`), `num_special_chars` (`0.0732`), `is_https` (`0.0382`), `num_digits` (`0.0379`), `num_subdomains` (`0.0322`), `num_hyphens` (`0.0304`), `tld_length` (`0.0299`), `has_unusual_hostname` (`0.0205`).

---

## 3. Automated Test & Verification Results

- **Pinned Scikit-learn check:** `.\.venv\Scripts\python.exe -c "import sklearn; print(sklearn.__version__)"` -> `1.9.1`.
- **Full Pytest Suite (`.\.venv\Scripts\python.exe -m pytest -q`):** `36 passed, 1 warning` across `test_api.py`, `test_cache.py`, `test_database.py`, `test_explanations.py`, `test_features.py`, and `test_policy.py` (including zero `InconsistentVersionWarning` and zero URL/hostname overlap assertions across Train, Validation, and Test).
- **Single Warning:** Upstream `StarletteDeprecationWarning` in `fastapi/testclient.py` regarding `httpx` vs `httpx2` (test client only; does not affect live Uvicorn serving).

---

## 4. Source-Label Bias & Remaining Limitations

1. **Source-Label Correlation:** Benign URLs originate from Tranco, Wikipedia/Wikimedia external links, StackExchange, GitHub, HuggingFace, MDN, YouTube RSS, and Common Crawl top domains, whereas phishing URLs originate solely from OpenPhish and PhishTank. A classifier can still learn subtle source-specific structural tendencies (e.g., phishing shorteners vs developer/encyclopedia paths).
2. **Under-represented Commercial Flows:** Authenticated banking, SaaS login, and e-commerce checkout query URLs remain under-represented among benign samples, so allowlisting known corporate/partner domains remains important in deployment.
3. **Approximate Explanations:** Explanations use `model_weighted_local_heuristics` rather than exact Shapley (SHAP) values.
4. **URL-Only Analysis:** No webpage HTML, WHOIS age, DNS, or TLS certificate inspection is performed.
