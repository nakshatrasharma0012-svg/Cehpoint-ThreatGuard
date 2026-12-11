"""Train and compare phishing URL classifiers with a 3-way hostname-grouped split.

Split protocol (zero hostname leakage and zero URL leakage across all partitions):
1. Outer StratifiedGroupKFold (n_splits=5, grouped by hostname):
   - Fold 0 (~20%) -> Untouched Held-Out Test Set (evaluated ONLY once at the end)
   - Folds 1..4 (~80%) -> Development pool (Train + Validation)
2. Inner StratifiedGroupKFold (n_splits=4, grouped by hostname) on Development pool:
   - Fold 0 (~20% of total) -> Validation Set (used for model selection)
   - Folds 1..3 (~60% of total) -> Training Set (used for model fitting)

Candidate models are fitted ONLY on Training data and compared ONLY on Validation data.
The single winning model is then evaluated ONCE on the completely untouched Test set.
"""

from __future__ import annotations

import argparse
import json
import platform
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import joblib
import pandas as pd
import sklearn
from sklearn.ensemble import (
    GradientBoostingClassifier,
    HistGradientBoostingClassifier,
    RandomForestClassifier,
)
from sklearn.inspection import permutation_importance
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import StratifiedGroupKFold

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.database import get_connection, init_db, upsert_model_version  # noqa: E402
from app.features import FEATURE_NAMES, extract_features  # noqa: E402

DAY1_FEATURE_NAMES: list[str] = [
    "url_length",
    "hostname_length",
    "num_dots",
    "num_hyphens",
    "num_digits",
    "num_special_chars",
    "is_https",
    "has_ip_address",
    "has_punycode",
    "suspicious_keyword_count",
    "url_entropy",
]

# Historical Day 1 metrics (900-URL dataset) preserved for reference comparison.
DAY1_HISTORICAL_BASELINE = {
    "dataset_total_urls": 900,
    "train_samples": 720,
    "test_samples": 180,
    "algorithm": "GradientBoostingClassifier",
    "num_features": 11,
    "accuracy": 0.9722,
    "precision": 0.9825,
    "recall": 0.9333,
    "f1_score": 0.9573,
    "url_length_importance": 0.817111,
}

DATASET_PATH = PROJECT_ROOT / "data" / "processed" / "urls.csv"
DATASET_META_PATH = PROJECT_ROOT / "data" / "processed" / "dataset_metadata.json"
MODELS_DIR = PROJECT_ROOT / "models"

RANDOM_STATE = 42
OUTER_SPLITS = 5  # ~80% train+val, ~20% untouched test
INNER_SPLITS = 4  # splits the ~80% pool into ~60% train and ~20% validation


def _extract_hostname(url: str) -> str:
    return (urlsplit(url).hostname or "").lower().rstrip(".")


def build_feature_dataframe(urls: pd.Series, feature_columns: list[str]) -> pd.DataFrame:
    """Compute lexical features for each URL in exact feature_columns order."""
    rows = [extract_features(url) for url in urls]
    return pd.DataFrame(rows, columns=feature_columns)


def compute_classification_metrics(
    estimator: Any,
    X_eval: pd.DataFrame,
    y_eval: pd.Series,
) -> dict[str, Any]:
    """Compute accuracy, precision, recall, F1, and confusion matrix for an evaluation split."""
    y_pred = estimator.predict(X_eval)
    cm = confusion_matrix(y_eval, y_pred, labels=[0, 1])

    tn, fp, fn, tp = int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1])
    fpr = round(fp / (fp + tn), 4) if (fp + tn) > 0 else 0.0
    fnr = round(fn / (fn + tp), 4) if (fn + tp) > 0 else 0.0

    return {
        "accuracy": round(float(accuracy_score(y_eval, y_pred)), 4),
        "precision": round(float(precision_score(y_eval, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_eval, y_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_eval, y_pred, zero_division=0)), 4),
        "false_positive_rate": fpr,
        "false_negative_rate": fnr,
        "confusion_matrix": {
            "labels": ["benign_0", "phishing_1"],
            "matrix": cm.tolist(),
            "tn": tn,
            "fp": fp,
            "fn": fn,
            "tp": tp,
        },
        "classification_report": classification_report(
            y_eval,
            y_pred,
            target_names=["SAFE (0)", "PHISHING (1)"],
            output_dict=True,
            zero_division=0,
        ),
    }


def compute_generalization_breakdown(
    estimator: Any,
    X_eval: pd.DataFrame,
    y_eval: pd.Series,
    urls_eval: pd.Series,
) -> dict[str, dict[str, Any]]:
    """Evaluate untouched test generalization metrics across distinct URL & domain categories."""
    y_pred = pd.Series(estimator.predict(X_eval), index=X_eval.index)
    tlds = urls_eval.map(lambda u: (_extract_hostname(u).rsplit(".", 1)[-1] if "." in _extract_hostname(u) else ""))

    categories: dict[str, pd.Series] = {
        "apex_homepages": (X_eval["num_subdomains"] == 0) & (X_eval["path_depth"] == 0) & (X_eval["has_ip_address"] == 0),
        "subdomain_homepages": (X_eval["num_subdomains"] >= 1) & (X_eval["path_depth"] == 0) & (X_eval["has_ip_address"] == 0),
        "deep_path_or_query": (X_eval["path_depth"] >= 1) | (X_eval["query_length"] > 0),
        "high_digit_or_uuid_paths": (X_eval["path_digits"] >= 6) | (X_eval["has_uuid_in_path"] == 1),
        "keyword_bearing_urls": X_eval["suspicious_keyword_count"] >= 1,
        "tld_com": tlds == "com",
        "tld_org_edu_gov": tlds.isin({"org", "edu", "gov"}),
        "tld_other_non_com": (~tlds.isin({"com", "org", "edu", "gov"})) & (X_eval["has_ip_address"] == 0),
    }

    report: dict[str, dict[str, Any]] = {}
    for cat_name, mask in categories.items():
        count = int(mask.sum())
        if count == 0:
            report[cat_name] = {"samples": 0}
            continue
        yt = y_eval.loc[mask]
        yp = y_pred.loc[mask]
        cm = confusion_matrix(yt, yp, labels=[0, 1])
        tn, fp, fn, tp = int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1])
        report[cat_name] = {
            "samples": count,
            "benign_0": int((yt == 0).sum()),
            "phishing_1": int((yt == 1).sum()),
            "tn": tn,
            "fp": fp,
            "fn": fn,
            "tp": tp,
            "fpr": round(fp / (fp + tn), 4) if (fp + tn) > 0 else None,
            "fnr": round(fn / (fn + tp), 4) if (fn + tp) > 0 else None,
            "accuracy": round(float(accuracy_score(yt, yp)), 4),
            "precision": round(float(precision_score(yt, yp, zero_division=0)), 4) if (tp + fp) > 0 else None,
            "recall": round(float(recall_score(yt, yp, zero_division=0)), 4) if (tp + fn) > 0 else None,
            "f1_score": round(float(f1_score(yt, yp, zero_division=0)), 4) if (tp > 0) else None,
        }
    return report


def extract_feature_importances(
    estimator: Any,
    feature_names: list[str],
    X_train: pd.DataFrame,
    y_train: pd.Series,
) -> dict[str, float]:
    """Extract normalized feature importances (or train-set permutation importances)."""
    if hasattr(estimator, "feature_importances_"):
        raw = estimator.feature_importances_
        return {name: round(float(val), 6) for name, val in zip(feature_names, raw)}

    perm = permutation_importance(
        estimator,
        X_train,
        y_train,
        n_repeats=5,
        random_state=RANDOM_STATE,
        n_jobs=-1,
    )
    importances = perm.importances_mean.clip(min=0.0)
    total = float(importances.sum())
    if total > 0:
        importances = importances / total
    return {name: round(float(val), 6) for name, val in zip(feature_names, importances)}


def promote_candidate_artifacts(candidate_dir: Path, models_dir: Path = MODELS_DIR) -> str:
    """Validate and promote a candidate model directory into active production artifacts."""
    cand_model = candidate_dir / "phishing_model.joblib"
    cand_meta = candidate_dir / "model_metadata.json"
    cand_metrics = candidate_dir / "metrics.json"
    for req in (cand_model, cand_meta, cand_metrics):
        if not req.exists():
            raise FileNotFoundError(f"Missing candidate artifact required for promotion: {req}")

    metadata = json.loads(cand_meta.read_text(encoding="utf-8"))
    metrics = json.loads(cand_metrics.read_text(encoding="utf-8"))
    overlaps = metrics.get("overlap_verification") or {}
    if any(overlaps.get(k, 0) != 0 for k in overlaps):
        raise RuntimeError(f"Refusing to promote model with partition overlap: {overlaps}")
    if metadata.get("scikit_learn_version") != sklearn.__version__:
        raise RuntimeError(
            f"scikit-learn version mismatch: candidate={metadata.get('scikit_learn_version')} vs runtime={sklearn.__version__}"
        )

    version_name = str(metadata["version_name"])
    algorithm = str(metadata["algorithm"])

    active_model = models_dir / "phishing_model.joblib"
    active_meta = models_dir / "model_metadata.json"
    active_metrics = models_dir / "metrics.json"

    # Back up existing production artifacts before overwriting
    if active_model.exists() and active_meta.exists():
        try:
            prev_ver = json.loads(active_meta.read_text(encoding="utf-8")).get("version_name") or "previous"
        except Exception:
            prev_ver = "previous"
        backup_dir = models_dir / "backups" / str(prev_ver)
        backup_dir.mkdir(parents=True, exist_ok=True)
        for src_file in (active_model, active_meta, active_metrics):
            if src_file.exists():
                shutil.copy2(src_file, backup_dir / src_file.name)

    shutil.copy2(cand_model, active_model)
    shutil.copy2(cand_meta, active_meta)
    shutil.copy2(cand_metrics, active_metrics)

    db_path = init_db()
    with get_connection(db_path) as conn:
        upsert_model_version(
            conn=conn,
            version_name=version_name,
            algorithm=algorithm,
            artifact_path=str(active_model.relative_to(PROJECT_ROOT)),
            metrics=metrics,
            is_active=True,
        )
        conn.commit()
    return version_name


def main() -> None:
    """Train on Train split, select on Validation split, and evaluate once on Untouched Test."""
    parser = argparse.ArgumentParser(
        description="Train, validate, and evaluate phishing URL models (saves candidate artifacts separately by default)."
    )
    parser.add_argument(
        "--candidate",
        action="store_true",
        help="Explicitly keep outputs in candidate directory (this is the safe default).",
    )
    parser.add_argument(
        "--promote",
        action="store_true",
        help="Explicitly promote the newly trained candidate model into active models/ and SQLite.",
    )
    parser.add_argument(
        "--promote-from",
        type=Path,
        default=None,
        help="Promote an existing candidate directory (e.g. models/candidates/<version>) without retraining.",
    )
    args = parser.parse_args()

    if args.promote_from is not None:
        promoted_ver = promote_candidate_artifacts(args.promote_from.resolve())
        print(f"Promoted candidate version '{promoted_ver}' to active production artifacts in {MODELS_DIR}.")
        return

    if not DATASET_PATH.exists():
        raise FileNotFoundError(
            f"Processed dataset not found at {DATASET_PATH}. Run scripts/prepare_dataset.py first."
        )

    df = pd.read_csv(DATASET_PATH)
    if df.empty or not {"url", "label", "source"}.issubset(df.columns):
        raise ValueError("Processed dataset must contain non-empty url, label, source columns.")

    # Deduplicate before splitting so identical URLs never span partitions
    before_dedup = len(df)
    df = df.drop_duplicates(subset=["url"], keep="first").reset_index(drop=True)
    duplicates_removed = before_dedup - len(df)

    hostnames = df["url"].map(_extract_hostname)
    labels = df["label"].astype(int)

    # 1. Outer hostname-grouped split: ~80% development pool vs ~20% untouched test
    outer_sgkf = StratifiedGroupKFold(
        n_splits=OUTER_SPLITS, shuffle=True, random_state=RANDOM_STATE
    )
    dev_idx, test_idx = next(outer_sgkf.split(df["url"], labels, groups=hostnames))

    dev_df = df.iloc[dev_idx].reset_index(drop=True)
    dev_hosts = hostnames.iloc[dev_idx].reset_index(drop=True)
    dev_labels = labels.iloc[dev_idx].reset_index(drop=True)

    # 2. Inner hostname-grouped split on development pool: ~60% train vs ~20% validation
    inner_sgkf = StratifiedGroupKFold(
        n_splits=INNER_SPLITS, shuffle=True, random_state=RANDOM_STATE
    )
    train_rel_idx, val_rel_idx = next(
        inner_sgkf.split(dev_df["url"], dev_labels, groups=dev_hosts)
    )

    urls_train = dev_df["url"].iloc[train_rel_idx].reset_index(drop=True)
    urls_val = dev_df["url"].iloc[val_rel_idx].reset_index(drop=True)
    urls_test = df["url"].iloc[test_idx].reset_index(drop=True)

    y_train = dev_labels.iloc[train_rel_idx].reset_index(drop=True)
    y_val = dev_labels.iloc[val_rel_idx].reset_index(drop=True)
    y_test = labels.iloc[test_idx].reset_index(drop=True)

    hosts_train = dev_hosts.iloc[train_rel_idx]
    hosts_val = dev_hosts.iloc[val_rel_idx]
    hosts_test = hostnames.iloc[test_idx]

    # Verify zero URL and hostname overlap across ALL three partitions
    overlap_checks = {
        "train_val_url_overlap": len(set(urls_train) & set(urls_val)),
        "train_test_url_overlap": len(set(urls_train) & set(urls_test)),
        "val_test_url_overlap": len(set(urls_val) & set(urls_test)),
        "train_val_hostname_overlap": len(set(hosts_train) & set(hosts_val)),
        "train_test_hostname_overlap": len(set(hosts_train) & set(hosts_test)),
        "val_test_hostname_overlap": len(set(hosts_val) & set(hosts_test)),
    }
    if any(v > 0 for v in overlap_checks.values()):
        raise RuntimeError(f"Partition leakage detected: {overlap_checks}")

    # Build feature matrices (features are deterministic per-URL; no dataset-level fitting)
    X_train_day1 = build_feature_dataframe(urls_train, DAY1_FEATURE_NAMES)
    X_val_day1 = build_feature_dataframe(urls_val, DAY1_FEATURE_NAMES)

    X_train_day2 = build_feature_dataframe(urls_train, FEATURE_NAMES)
    X_val_day2 = build_feature_dataframe(urls_val, FEATURE_NAMES)
    X_test_day2 = build_feature_dataframe(urls_test, FEATURE_NAMES)

    # Fit Day 1 11-feature reference baseline on Train and evaluate on Validation ONLY
    day1_ref_estimator = GradientBoostingClassifier(
        n_estimators=100,
        learning_rate=0.1,
        max_depth=3,
        random_state=RANDOM_STATE,
    )
    day1_ref_estimator.fit(X_train_day1, y_train)
    day1_val_metrics = compute_classification_metrics(day1_ref_estimator, X_val_day1, y_val)
    day1_ref_summary = {
        "model_name": "day1_features_gradient_boosting",
        "algorithm": "GradientBoostingClassifier (11 Day 1 features)",
        "num_features": len(DAY1_FEATURE_NAMES),
        **{k: day1_val_metrics[k] for k in ("accuracy", "precision", "recall", "f1_score", "confusion_matrix")},
    }

    # Fit generalized lexical candidate models on Train ONLY, evaluate on Validation ONLY
    candidate_specs = [
        (
            "day3_gradient_boosting",
            "GradientBoostingClassifier",
            GradientBoostingClassifier(
                n_estimators=150,
                learning_rate=0.1,
                max_depth=3,
                random_state=RANDOM_STATE,
            ),
        ),
        (
            "day3_random_forest",
            "RandomForestClassifier",
            RandomForestClassifier(
                n_estimators=200,
                min_samples_leaf=3,
                random_state=RANDOM_STATE,
                n_jobs=-1,
            ),
        ),
        (
            "day3_hist_gradient_boosting",
            "HistGradientBoostingClassifier",
            HistGradientBoostingClassifier(
                max_iter=200,
                learning_rate=0.08,
                min_samples_leaf=25,
                l2_regularization=1.0,
                random_state=RANDOM_STATE,
            ),
        ),
    ]

    fitted_candidates: list[dict[str, Any]] = []
    for key, algo_name, estimator in candidate_specs:
        estimator.fit(X_train_day2, y_train)
        val_metrics = compute_classification_metrics(estimator, X_val_day2, y_val)
        fitted_candidates.append(
            {
                "model_name": key,
                "algorithm": algo_name,
                "num_features": len(FEATURE_NAMES),
                "estimator": estimator,
                "accuracy": val_metrics["accuracy"],
                "precision": val_metrics["precision"],
                "recall": val_metrics["recall"],
                "f1_score": val_metrics["f1_score"],
                "confusion_matrix": val_metrics["confusion_matrix"],
            }
        )

    # Select winning Day 2 model strictly on VALIDATION F1 (tie-break: recall, accuracy)
    winner = max(
        fitted_candidates,
        key=lambda item: (item["f1_score"], item["recall"], item["accuracy"]),
    )
    winning_model = winner["estimator"]

    # Evaluate ONLY the selected winning model ONCE on the completely untouched Test set
    final_test_metrics = compute_classification_metrics(winning_model, X_test_day2, y_test)
    category_breakdown = compute_generalization_breakdown(
        winning_model, X_test_day2, y_test, urls_test
    )

    # Feature importances & class means computed strictly from Training data
    winning_importances = extract_feature_importances(
        winning_model, FEATURE_NAMES, X_train_day2, y_train
    )
    benign_mask = (y_train == 0).to_numpy()
    phishing_mask = (y_train == 1).to_numpy()
    train_feature_means = {
        "benign_0": {
            col: round(float(X_train_day2.loc[benign_mask, col].mean()), 6)
            for col in FEATURE_NAMES
        },
        "phishing_1": {
            col: round(float(X_train_day2.loc[phishing_mask, col].mean()), 6)
            for col in FEATURE_NAMES
        },
    }

    benign_query_urls_train = int((X_train_day2.loc[benign_mask, "num_query_params"] > 0).sum())
    benign_deep_path_urls_train = int((X_train_day2.loc[benign_mask, "path_depth"] > 0).sum())

    trained_at = datetime.now(timezone.utc)
    version_name = f"day3_{winner['model_name']}_{trained_at.strftime('%Y%m%d_%H%M%S')}"

    validation_comparison = [
        day1_ref_summary,
        *[
            {
                "model_name": c["model_name"],
                "algorithm": c["algorithm"],
                "num_features": c["num_features"],
                "accuracy": c["accuracy"],
                "precision": c["precision"],
                "recall": c["recall"],
                "f1_score": c["f1_score"],
                "confusion_matrix": c["confusion_matrix"],
            }
            for c in fitted_candidates
        ],
    ]

    metrics = {
        "evaluated_at_utc": trained_at.isoformat(),
        "split_strategy": (
            "Nested StratifiedGroupKFold (grouped by hostname): "
            "outer 5-fold (~20% untouched test), inner 4-fold (~60% train / ~20% validation)"
        ),
        "selected_model": winner["model_name"],
        "selected_algorithm": winner["algorithm"],
        "selection_criterion": "Highest F1 score on Validation split (fitted on Train only)",
        "random_state": RANDOM_STATE,
        "duplicates_removed_before_split": int(duplicates_removed),
        "overlap_verification": overlap_checks,
        # Keep top-level keys for compatibility with tests and tooling
        "train_test_url_overlap": overlap_checks["train_test_url_overlap"],
        "train_test_hostname_overlap": overlap_checks["train_test_hostname_overlap"],
        "partition_counts": {
            "train_samples": int(len(X_train_day2)),
            "validation_samples": int(len(X_val_day2)),
            "test_samples": int(len(X_test_day2)),
            "train_unique_hostnames": int(hosts_train.nunique()),
            "validation_unique_hostnames": int(hosts_val.nunique()),
            "test_unique_hostnames": int(hosts_test.nunique()),
        },
        "train_samples": int(len(X_train_day2)),
        "validation_samples": int(len(X_val_day2)),
        "test_samples": int(len(X_test_day2)),
        "train_class_distribution": {
            "benign_0": int((y_train == 0).sum()),
            "phishing_1": int((y_train == 1).sum()),
        },
        "validation_class_distribution": {
            "benign_0": int((y_val == 0).sum()),
            "phishing_1": int((y_val == 1).sum()),
        },
        "test_class_distribution": {
            "benign_0": int((y_test == 0).sum()),
            "phishing_1": int((y_test == 1).sum()),
        },
        "benign_train_structural_coverage": {
            "with_deep_path_gt_0": benign_deep_path_urls_train,
            "with_query_params_gt_0": benign_query_urls_train,
        },
        "validation_comparison": validation_comparison,
        "selected_validation_metrics": {
            "accuracy": winner["accuracy"],
            "precision": winner["precision"],
            "recall": winner["recall"],
            "f1_score": winner["f1_score"],
            "confusion_matrix": winner["confusion_matrix"],
        },
        # Final untouched held-out test metrics (reported once for the selected winner)
        "accuracy": final_test_metrics["accuracy"],
        "precision": final_test_metrics["precision"],
        "recall": final_test_metrics["recall"],
        "f1_score": final_test_metrics["f1_score"],
        "false_positive_rate": final_test_metrics["false_positive_rate"],
        "false_negative_rate": final_test_metrics["false_negative_rate"],
        "confusion_matrix": final_test_metrics["confusion_matrix"],
        "classification_report": final_test_metrics["classification_report"],
        "generalization_by_category": category_breakdown,
        "day1_historical_baseline": DAY1_HISTORICAL_BASELINE,
    }

    limitations = [
        "Trained on URL-only lexical features; does not inspect HTML content, WHOIS age, TLS certificates, or DNS records.",
        "Source-label correlation: benign URLs originate from Tranco, Wikipedia/Wikimedia external links, StackExchange, GitHub, HuggingFace, MDN, YouTube RSS, and Common Crawl top domains, whereas phishing URLs originate solely from OpenPhish and PhishTank.",
        "Although genuine benign deep links and query-parameter URLs are included, commercial SaaS, banking, and authenticated e-commerce portal URLs remain under-represented.",
        "Explanations use model_weighted_local_heuristics rather than exact Shapley (SHAP) values.",
    ]

    if DATASET_META_PATH.exists():
        dataset_meta = json.loads(DATASET_META_PATH.read_text(encoding="utf-8"))
        dataset_summary = {
            "total_urls": dataset_meta.get("total_urls"),
            "unique_hostnames": dataset_meta.get("unique_hostnames"),
            "label_counts": dataset_meta.get("label_counts"),
            "source_counts": dataset_meta.get("source_counts"),
            "collection_date_utc": dataset_meta.get("collection_date_utc"),
        }
    else:
        dataset_summary = {"total_urls": int(len(df))}

    model_metadata = {
        "version_name": version_name,
        "trained_at_utc": trained_at.isoformat(),
        "python_version": platform.python_version(),
        "scikit_learn_version": sklearn.__version__,
        "algorithm": winner["algorithm"],
        "split_strategy": metrics["split_strategy"],
        "overlap_verification": overlap_checks,
        "train_test_url_overlap": overlap_checks["train_test_url_overlap"],
        "train_test_hostname_overlap": overlap_checks["train_test_hostname_overlap"],
        "hyperparameters": winning_model.get_params(),
        "feature_names": FEATURE_NAMES,
        "label_mapping": {"0": "SAFE", "1": "PHISHING"},
        "random_state": RANDOM_STATE,
        "dataset_summary": dataset_summary,
        "feature_importances": winning_importances,
        "train_feature_means": train_feature_means,
        "limitations": limitations,
    }

    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    candidate_dir = MODELS_DIR / "candidates" / version_name
    candidate_dir.mkdir(parents=True, exist_ok=True)

    cand_model_path = candidate_dir / "phishing_model.joblib"
    cand_meta_path = candidate_dir / "model_metadata.json"
    cand_metrics_path = candidate_dir / "metrics.json"

    joblib.dump(winning_model, cand_model_path)
    cand_meta_path.write_text(json.dumps(model_metadata, indent=2), encoding="utf-8")
    cand_metrics_path.write_text(json.dumps(metrics, indent=2), encoding="utf-8")

    should_promote = bool(args.promote) and not bool(args.candidate)
    print(f"Candidate model saved to: {cand_model_path}")
    print(f"Candidate metadata saved to: {cand_meta_path}")
    print(f"Candidate metrics saved to: {cand_metrics_path}")

    if should_promote:
        promote_candidate_artifacts(candidate_dir, MODELS_DIR)
        print(f"Promoted '{version_name}' to active production model in {MODELS_DIR} and registered in SQLite.")
    else:
        print(
            "Active production model in models/ was NOT modified. "
            f"Inspect metrics and run `python scripts/train_model.py --promote-from {candidate_dir}` to promote."
        )
    print("\n3-Way Hostname-Grouped Partitions:")
    print(
        f"  Train     : {len(X_train_day2)} URLs ({hosts_train.nunique()} hosts) | "
        f"class={metrics['train_class_distribution']}"
    )
    print(
        f"  Validation: {len(X_val_day2)} URLs ({hosts_val.nunique()} hosts) | "
        f"class={metrics['validation_class_distribution']}"
    )
    print(
        f"  Test      : {len(X_test_day2)} URLs ({hosts_test.nunique()} hosts) | "
        f"class={metrics['test_class_distribution']}"
    )
    print(f"  Overlap checks: {overlap_checks}")
    print("\nValidation Comparison (Models Fitted on Train Only):")
    for row in validation_comparison:
        print(
            f"  - {row['algorithm']:46s} | "
            f"Acc={row['accuracy']:.4f} Prec={row['precision']:.4f} "
            f"Rec={row['recall']:.4f} F1={row['f1_score']:.4f}"
        )
    t_cm = final_test_metrics["confusion_matrix"]
    print(
        f"\nSelected on Validation: {winner['algorithm']} (Val F1={winner['f1_score']:.4f})"
    )
    print(
        f"Final Untouched Test Evaluation (single evaluation): "
        f"Acc={final_test_metrics['accuracy']:.4f} "
        f"Prec={final_test_metrics['precision']:.4f} "
        f"Rec={final_test_metrics['recall']:.4f} "
        f"F1={final_test_metrics['f1_score']:.4f} "
        f"[TN={t_cm['tn']}, FP={t_cm['fp']}; FN={t_cm['fn']}, TP={t_cm['tp']}]"
    )


if __name__ == "__main__":
    main()
