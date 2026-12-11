"""Clean, validate, deduplicate, and combine raw URL feeds into data/processed/urls.csv.

Output schema:
- url: validated HTTP/HTTPS URL string
- label: 0 = Benign, 1 = Phishing
- source: attribution string (e.g., 'openphish', 'phishtank', 'tranco', 'wikipedia_extlinks_b1', ...)
"""

from __future__ import annotations

import csv
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pandas as pd

# Allow importing app.features when executed as `python scripts/prepare_dataset.py`
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.features import validate_and_normalize_url  # noqa: E402

RAW_DATA_DIR = PROJECT_ROOT / "data" / "raw"
PROCESSED_DATA_DIR = PROJECT_ROOT / "data" / "processed"

OPENPHISH_PATH = RAW_DATA_DIR / "openphish_feed.txt"
OPENPHISH_DAY2_PATH = RAW_DATA_DIR / "openphish_feed_day2.txt"
PHISHTANK_PATH = RAW_DATA_DIR / "phishtank_online_valid.csv"
TRANCO_PATH = RAW_DATA_DIR / "tranco_top1m.csv"
BENIGN_DEEP_LINKS_PATH = RAW_DATA_DIR / "benign_deep_links.csv"
BENIGN_SUBDOMAINS_PATH = RAW_DATA_DIR / "benign_subdomains_and_saas.csv"
COLLECTION_META_PATH = RAW_DATA_DIR / "collection_metadata.json"

OUTPUT_CSV_PATH = PROCESSED_DATA_DIR / "urls.csv"
DATASET_META_PATH = PROCESSED_DATA_DIR / "dataset_metadata.json"

RANDOM_STATE = 42
TRANCO_TOP_POOL_SIZE = 100000
MAX_PHISHING_SAMPLES = 7000
MAX_URLS_PER_HOSTNAME = 6
MAX_DEEP_LINK_BENIGN = 4500


def _extract_hostname(url: str) -> str:
    return (urlsplit(url).hostname or "").lower().rstrip(".")


def _cap_per_hostname(df: pd.DataFrame, max_per_host: int, random_state: int) -> pd.DataFrame:
    """Deterministically shuffle and cap rows per hostname to prevent group dominance."""
    if df.empty:
        return df
    work = df.copy()
    work["_hostname"] = work["url"].map(_extract_hostname)
    work = work.sample(frac=1.0, random_state=random_state).reset_index(drop=True)
    work = work.groupby("_hostname", sort=False).head(max_per_host).drop(columns=["_hostname"])
    return work.reset_index(drop=True)


def load_openphish_urls(path: Path) -> tuple[list[dict[str, Any]], int]:
    """Load and validate OpenPhish URLs from a plain text feed."""
    if not path.exists():
        return [], 0

    records: list[dict[str, Any]] = []
    invalid_count = 0
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        candidate = line.strip()
        if not candidate:
            continue
        try:
            normalized = validate_and_normalize_url(candidate)
            records.append({"url": normalized, "label": 1, "source": "openphish"})
        except ValueError:
            invalid_count += 1
    return records, invalid_count


def load_phishtank_urls(path: Path) -> tuple[list[dict[str, Any]], int]:
    """Load and validate PhishTank URLs if the CSV feed was downloaded."""
    if not path.exists():
        return [], 0

    records: list[dict[str, Any]] = []
    invalid_count = 0
    with path.open("r", encoding="utf-8", errors="replace", newline="") as handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames and "url" in reader.fieldnames:
            for row in reader:
                candidate = (row.get("url") or "").strip()
                if not candidate:
                    continue
                try:
                    normalized = validate_and_normalize_url(candidate)
                    records.append({"url": normalized, "label": 1, "source": "phishtank"})
                except ValueError:
                    invalid_count += 1
    return records, invalid_count


def load_benign_deep_links(path: Path) -> tuple[list[dict[str, Any]], int]:
    """Load genuine benign deep-link & query-param URLs with source provenance."""
    if not path.exists():
        return [], 0

    records: list[dict[str, Any]] = []
    invalid_count = 0
    with path.open("r", encoding="utf-8", errors="replace", newline="") as handle:
        reader = csv.DictReader(handle)
        for row in reader:
            candidate = (row.get("url") or "").strip()
            source = (row.get("source") or "benign_deep_link").strip()
            if not candidate:
                continue
            try:
                normalized = validate_and_normalize_url(candidate)
                records.append({"url": normalized, "label": 0, "source": source})
            except ValueError:
                invalid_count += 1
    return records, invalid_count


def load_tranco_urls(
    path: Path,
    max_samples: int,
    exclude_hostnames: set[str],
    pool_size: int = TRANCO_TOP_POOL_SIZE,
    random_state: int = RANDOM_STATE,
) -> tuple[list[dict[str, Any]], int]:
    """Load benign homepage URLs from the Tranco top-sites CSV."""
    if not path.exists() or max_samples <= 0:
        return [], 0

    candidates: list[str] = []
    invalid_count = 0

    with path.open("r", encoding="utf-8", errors="replace", newline="") as handle:
        reader = csv.reader(handle)
        for idx, row in enumerate(reader):
            if idx >= pool_size:
                break
            if len(row) < 2:
                continue
            domain = row[1].strip().lower()
            if not domain or domain in exclude_hostnames:
                continue
            candidate_url = f"https://{domain}/"
            try:
                normalized = validate_and_normalize_url(candidate_url)
                if _extract_hostname(normalized) in exclude_hostnames:
                    continue
                candidates.append(normalized)
            except ValueError:
                invalid_count += 1

    unique_candidates = list(dict.fromkeys(candidates))
    series = pd.Series(unique_candidates)
    if len(series) > max_samples:
        sampled = series.sample(n=max_samples, random_state=random_state).tolist()
    else:
        sampled = series.tolist()

    records = [{"url": url, "label": 0, "source": "tranco"} for url in sampled]
    return records, invalid_count


def main() -> None:
    """Build the cleaned, deduplicated, and hostname-diverse dataset in data/processed/urls.csv."""
    PROCESSED_DATA_DIR.mkdir(parents=True, exist_ok=True)

    openphish_day1, openphish_d1_invalid = load_openphish_urls(OPENPHISH_PATH)
    openphish_day2, openphish_d2_invalid = load_openphish_urls(OPENPHISH_DAY2_PATH)
    phishtank_records, phishtank_invalid = load_phishtank_urls(PHISHTANK_PATH)

    openphish_df = pd.DataFrame(openphish_day1 + openphish_day2).drop_duplicates(
        subset=["url"], keep="first"
    )
    phishtank_df = pd.DataFrame(phishtank_records).drop_duplicates(subset=["url"], keep="first")

    if openphish_df.empty and phishtank_df.empty:
        raise RuntimeError(
            "No phishing URLs were loaded. Run scripts/collect_data.py first and verify feeds."
        )

    openphish_df = _cap_per_hostname(openphish_df, MAX_URLS_PER_HOSTNAME, RANDOM_STATE)
    if not phishtank_df.empty:
        if not openphish_df.empty:
            phishtank_df = phishtank_df[~phishtank_df["url"].isin(set(openphish_df["url"]))]
        phishtank_df = _cap_per_hostname(phishtank_df, MAX_URLS_PER_HOSTNAME, RANDOM_STATE)
        remaining_phish_budget = max(MAX_PHISHING_SAMPLES - len(openphish_df), 0)
        if len(phishtank_df) > remaining_phish_budget:
            phishtank_df = phishtank_df.sample(n=remaining_phish_budget, random_state=RANDOM_STATE)
        phishing_df = pd.concat([openphish_df, phishtank_df], ignore_index=True)
    else:
        phishing_df = openphish_df

    phishing_df = _cap_per_hostname(
        phishing_df.drop_duplicates(subset=["url"], keep="first"),
        MAX_URLS_PER_HOSTNAME,
        RANDOM_STATE,
    )

    # Benign URLs: combine diverse deep links, vetted subdomain roots, and Tranco hosts
    deep_link_records, deep_link_invalid = load_benign_deep_links(BENIGN_DEEP_LINKS_PATH)
    subdomain_records, subdomain_invalid = load_benign_deep_links(BENIGN_SUBDOMAINS_PATH)
    combined_deep_records = deep_link_records + subdomain_records
    deep_links_df = (
        pd.DataFrame(combined_deep_records).drop_duplicates(subset=["url"], keep="first")
        if combined_deep_records
        else pd.DataFrame(columns=["url", "label", "source"])
    )
    deep_links_df = _cap_per_hostname(deep_links_df, MAX_URLS_PER_HOSTNAME, RANDOM_STATE)

    # Balance benign deep/subdomain sample: preserve vetted subdomain homepages + diverse deep/UUID links
    if len(deep_links_df) > MAX_DEEP_LINK_BENIGN:
        is_sub_root = deep_links_df["source"].str.contains("subdomain_roots|apache_projects|wikimedia_sitematrix", na=False)
        sub_roots_df = deep_links_df[is_sub_root]
        other_deep_df = deep_links_df[~is_sub_root]
        sub_quota = min(len(sub_roots_df), 1800)
        other_quota = MAX_DEEP_LINK_BENIGN - sub_quota
        sampled_sub = sub_roots_df.sample(n=sub_quota, random_state=RANDOM_STATE) if len(sub_roots_df) > sub_quota else sub_roots_df
        sampled_other = other_deep_df.sample(n=other_quota, random_state=RANDOM_STATE) if len(other_deep_df) > other_quota else other_deep_df
        deep_links_df = pd.concat([sampled_sub, sampled_other], ignore_index=True).reset_index(drop=True)

    used_hostnames = set(deep_links_df["url"].map(_extract_hostname)) | set(
        phishing_df["url"].map(_extract_hostname)
    )

    target_benign_total = len(phishing_df)
    tranco_budget = max(target_benign_total - len(deep_links_df), 500)
    tranco_records, tranco_invalid = load_tranco_urls(
        TRANCO_PATH,
        max_samples=tranco_budget,
        exclude_hostnames=used_hostnames,
    )

    if not tranco_records and deep_links_df.empty:
        raise RuntimeError(
            "No benign URLs were loaded from Tranco or benign deep-link sources."
        )

    tranco_df = pd.DataFrame(tranco_records).drop_duplicates(subset=["url"], keep="first")
    benign_df = pd.concat([deep_links_df, tranco_df], ignore_index=True).drop_duplicates(
        subset=["url"], keep="first"
    )

    # Combine phishing first so any cross-source URL overlap retains label=1
    combined_df = pd.concat([phishing_df, benign_df], ignore_index=True)
    before_dedup = len(combined_df)
    combined_df = combined_df.drop_duplicates(subset=["url"], keep="first").reset_index(drop=True)
    cross_source_dups_removed = before_dedup - len(combined_df)

    # Remove any hostname that somehow appears with conflicting labels across benign/phishing
    host_series = combined_df["url"].map(_extract_hostname)
    phish_hosts = set(host_series[combined_df["label"] == 1])
    benign_hosts = set(host_series[combined_df["label"] == 0])
    conflicting_hosts = phish_hosts & benign_hosts
    if conflicting_hosts:
        # Keep phishing records for conflicting hosts and drop benign duplicates on those hosts
        keep_mask = ~((combined_df["label"] == 0) & host_series.isin(conflicting_hosts))
        combined_df = combined_df[keep_mask].reset_index(drop=True)

    # Shuffle deterministically with fixed random_state
    combined_df = combined_df.sample(frac=1.0, random_state=RANDOM_STATE).reset_index(drop=True)
    combined_df = combined_df[["url", "label", "source"]]
    combined_df.to_csv(OUTPUT_CSV_PATH, index=False, encoding="utf-8")

    collection_date = None
    if COLLECTION_META_PATH.exists():
        collection_meta = json.loads(COLLECTION_META_PATH.read_text(encoding="utf-8"))
        collection_date = collection_meta.get("collection_date_utc")

    source_counts = combined_df["source"].value_counts().to_dict()
    label_counts = {
        "benign_0": int((combined_df["label"] == 0).sum()),
        "phishing_1": int((combined_df["label"] == 1).sum()),
    }
    unique_hostnames = int(combined_df["url"].map(_extract_hostname).nunique())

    dataset_metadata = {
        "collection_date_utc": collection_date,
        "prepared_at_utc": datetime.now(timezone.utc).isoformat(),
        "total_urls": int(len(combined_df)),
        "unique_hostnames": unique_hostnames,
        "label_counts": label_counts,
        "source_counts": {str(k): int(v) for k, v in source_counts.items()},
        "invalid_urls_skipped": {
            "openphish_day1": openphish_d1_invalid,
            "openphish_day2": openphish_d2_invalid,
            "phishtank": phishtank_invalid,
            "benign_deep_links": deep_link_invalid,
            "benign_subdomains_and_saas": subdomain_invalid,
            "tranco": tranco_invalid,
        },
        "cross_source_duplicates_removed": int(cross_source_dups_removed),
        "conflicting_label_hostnames_resolved": int(len(conflicting_hosts)),
        "sampling_config": {
            "max_phishing_samples": MAX_PHISHING_SAMPLES,
            "max_deep_link_benign": MAX_DEEP_LINK_BENIGN,
            "max_urls_per_hostname": MAX_URLS_PER_HOSTNAME,
            "tranco_top_pool_size": TRANCO_TOP_POOL_SIZE,
            "random_state": RANDOM_STATE,
        },
        "limitations": [
            "Source-label correlation: benign URLs come from Tranco, Wikipedia/Wikimedia external links, StackExchange, GitHub, HuggingFace, MDN, official YouTube RSS, and Common Crawl top domains, whereas phishing URLs come exclusively from OpenPhish and PhishTank.",
            "Commercial SaaS, banking, and authenticated e-commerce portal URLs remain under-represented among benign samples.",
            "URL-only lexical datasets cannot detect compromised legitimate domains hosting phishing pages without inspecting page content or domain reputation.",
        ],
    }

    DATASET_META_PATH.write_text(json.dumps(dataset_metadata, indent=2), encoding="utf-8")
    print(f"Saved cleaned dataset ({len(combined_df)} URLs, {unique_hostnames} hostnames) to {OUTPUT_CSV_PATH}")
    print(f"Label counts: {label_counts}")
    print(f"Unique top-10 sources: {dict(list(source_counts.items())[:10])}")
    print(f"Dataset metadata saved to {DATASET_META_PATH}")


if __name__ == "__main__":
    main()
