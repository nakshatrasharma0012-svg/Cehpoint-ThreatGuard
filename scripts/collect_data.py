"""Download public phishing and benign URL feeds into data/raw/.

Safety rules:
- Never visit, open, or send requests to any phishing URL listed in the feeds.
- Only download feed lists, CDX indexes, sitemaps, and public API metadata as text/CSV/JSON/XML.
- Gracefully handle unavailable feeds without failing the entire collection step.
- Preserve existing Day 1/Day 2 raw files while collecting diverse benign deep-link & query URLs.
"""

from __future__ import annotations

import csv
import gzip
import io
import json
import re
import xml.etree.ElementTree as ET
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlsplit

import requests

# Project paths resolved relative to the repository root
PROJECT_ROOT = Path(__file__).resolve().parent.parent
RAW_DATA_DIR = PROJECT_ROOT / "data" / "raw"
METADATA_PATH = RAW_DATA_DIR / "collection_metadata.json"

# Public threat feeds (feed lists only — never individual target URLs)
OPENPHISH_FEED_URL = "https://openphish.com/feed.txt"
PHISHTANK_FEED_URL = "https://data.phishtank.com/data/online-valid.csv"
TRANCO_TOP1M_ZIP_URL = "https://tranco-list.eu/top-1m.csv.zip"

# Reputable public APIs/sitemaps for genuine benign deep-link URLs
WIKIPEDIA_RANDOM_API_URL = (
    "https://en.wikipedia.org/w/api.php"
    "?action=query&generator=random&grnnamespace=0&grnlimit=100"
    "&prop=info&inprop=url&format=json"
)
WIKIPEDIA_EXTLINKS_API_URL = (
    "https://en.wikipedia.org/w/api.php"
    "?action=query&generator=random&grnnamespace=0&grnlimit=50"
    "&prop=extlinks&ellimit=500&format=json"
)
STACKEXCHANGE_SITES: tuple[str, ...] = (
    "stackoverflow",
    "superuser",
    "serverfault",
    "askubuntu",
    "security",
)
GITHUB_SEARCH_API_URL = (
    "https://api.github.com/search/repositories"
    "?q=stars:>10000&sort=stars&per_page=100"
)
HUGGINGFACE_MODELS_API_URL = "https://huggingface.co/api/models?limit=100"
MDN_SITEMAP_GZ_URL = "https://developer.mozilla.org/sitemaps/en-us/sitemap.xml.gz"

# Official developer/educational YouTube RSS feeds (provide genuine ?v= query-string URLs)
YOUTUBE_OFFICIAL_CHANNELS: tuple[tuple[str, str], ...] = (
    ("google_developers", "UC_x5XG1OV2P6uZZ5FSM9Ttw"),
    ("mit_ocw", "UCEBb1b_L6zDS3xTUrIALZOw"),
    ("python_psf", "UC_c2m6V9sR4vH2dM5u7S5gQ"),
)

# Diverse top Tranco/gov/edu domains queried via Common Crawl CDX Index (never directly visited)
COMMON_CRAWL_INDEX_API = "https://index.commoncrawl.org/CC-MAIN-2026-47-index"
COMMON_CRAWL_TARGET_DOMAINS: tuple[str, ...] = (
    "mit.edu",
    "nasa.gov",
    "python.org",
    "apache.org",
    "bbc.com",
    "debian.org",
    "mozilla.org",
    "archive.org",
)

# Subdomain & diverse path Common Crawl targets (never directly visited; queried via CDX index only)
COMMON_CRAWL_SUBDOMAIN_TARGETS: tuple[str, ...] = (
    "apache.org",
    "python.org",
    "mozilla.org",
    "mit.edu",
    "stanford.edu",
    "nasa.gov",
    "nih.gov",
    "debian.org",
    "gnu.org",
    "wikipedia.org",
    "github.com",
    "microsoft.com",
    "whatsapp.com",
    "chatgpt.com",
    "openai.com",
    "cloudflare.com",
    "oracle.com",
    "ibm.com",
    "europa.eu",
    "gov.uk",
)

APACHE_PROJECTS_JSON_URL = "https://projects.apache.org/json/foundation/projects.json"
WIKIMEDIA_SITEMATRIX_URL = "https://meta.wikimedia.org/w/api.php?action=sitematrix&format=json"
HUGGINGFACE_DATASETS_API_URL = "https://huggingface.co/api/datasets?limit=100"
PYPI_TOP_PACKAGES_URL = "https://hugovk.github.io/top-pypi-packages/top-pypi-packages-30-days.min.json"
REQUEST_TIMEOUT_SECONDS = 12
USER_AGENT = "Cehpoint-Phishing-Checker/2.1 (Educational AI Engineering Project)"


def download_text_feed(
    url: str,
    output_path: Path,
    source_name: str,
) -> dict[str, Any]:
    """Download a text or CSV feed safely and save it to output_path."""
    headers = {"User-Agent": USER_AGENT}
    result: dict[str, Any] = {
        "source": source_name,
        "feed_url": url,
        "output_file": str(output_path.relative_to(PROJECT_ROOT)),
        "status": "unknown",
        "http_status": None,
        "raw_lines": 0,
        "error": None,
    }

    try:
        print(f"[{source_name}] Downloading feed from {url} ...")
        response = requests.get(url, headers=headers, timeout=REQUEST_TIMEOUT_SECONDS)
        result["http_status"] = response.status_code
        response.raise_for_status()

        content = response.text
        if not content.strip():
            raise ValueError("Downloaded feed is empty.")

        output_path.write_text(content, encoding="utf-8")
        line_count = sum(1 for line in content.splitlines() if line.strip())
        result["status"] = "success"
        result["raw_lines"] = line_count
        print(f"[{source_name}] Saved {line_count} non-empty lines to {output_path}")
    except (requests.RequestException, ValueError) as exc:
        result["status"] = "unavailable"
        result["error"] = str(exc)
        print(f"[{source_name}] WARNING: Feed unavailable ({exc}). Continuing safely.")

    return result


def download_tranco_zip_feed(
    url: str,
    zip_output_path: Path,
    csv_output_path: Path,
) -> dict[str, Any]:
    """Download the Tranco top-1M zipped CSV list and extract the CSV file."""
    headers = {"User-Agent": USER_AGENT}
    result: dict[str, Any] = {
        "source": "tranco",
        "feed_url": url,
        "output_file": str(csv_output_path.relative_to(PROJECT_ROOT)),
        "status": "unknown",
        "http_status": None,
        "raw_lines": 0,
        "error": None,
    }

    try:
        print(f"[tranco] Downloading zipped top-sites CSV from {url} ...")
        response = requests.get(url, headers=headers, timeout=60)
        result["http_status"] = response.status_code
        response.raise_for_status()

        zip_output_path.write_bytes(response.content)

        with zipfile.ZipFile(io.BytesIO(response.content)) as zf:
            csv_members = [name for name in zf.namelist() if name.lower().endswith(".csv")]
            if not csv_members:
                raise ValueError("No CSV file found inside Tranco archive.")
            first_csv = csv_members[0]
            csv_bytes = zf.read(first_csv)

        csv_output_path.write_bytes(csv_bytes)
        line_count = sum(
            1 for line in csv_bytes.decode("utf-8", errors="replace").splitlines() if line.strip()
        )
        result["status"] = "success"
        result["raw_lines"] = line_count
        print(f"[tranco] Extracted {line_count} lines to {csv_output_path}")
    except (requests.RequestException, zipfile.BadZipFile, ValueError) as exc:
        result["status"] = "unavailable"
        result["error"] = str(exc)
        print(f"[tranco] WARNING: Feed unavailable ({exc}). Continuing safely.")

    return result


def _load_tranco_trusted_domains(tranco_csv: Path, max_rank: int = 100000) -> set[str]:
    """Load top Tranco domains to vet external links from Wikipedia."""
    trusted: set[str] = set()
    if not tranco_csv.exists():
        return trusted
    with tranco_csv.open("r", encoding="utf-8", errors="replace", newline="") as handle:
        reader = csv.reader(handle)
        for idx, row in enumerate(reader):
            if idx >= max_rank:
                break
            if len(row) >= 2:
                trusted.add(row[1].strip().lower())
    return trusted


def _is_vetted_benign_domain(hostname: str, trusted_domains: set[str]) -> bool:
    """Return True if hostname belongs to Tranco top-100k or a .gov/.edu TLD."""
    host = hostname.lower().rstrip(".")
    if not host:
        return False
    if host.endswith((".gov", ".edu", ".ac.uk", ".gov.uk")):
        return True
    parts = host.split(".")
    for i in range(len(parts) - 1):
        candidate = ".".join(parts[i:])
        if candidate in trusted_domains:
            return True
    return False


def collect_benign_deep_links(output_path: Path, tranco_csv: Path) -> list[dict[str, Any]]:
    """Collect genuine benign deep-link & query-param URLs across diverse domains."""
    headers = {"User-Agent": USER_AGENT}
    collected_rows: list[tuple[str, str]] = []
    source_summaries: list[dict[str, Any]] = []
    trusted_domains = _load_tranco_trusted_domains(tranco_csv, max_rank=100000)

    def _fetch(source_name: str, url: str, extractor) -> None:
        summary: dict[str, Any] = {
            "source": source_name,
            "feed_url": url,
            "output_file": str(output_path.relative_to(PROJECT_ROOT)),
            "status": "unknown",
            "http_status": None,
            "raw_lines": 0,
            "error": None,
        }
        try:
            resp = requests.get(url, headers=headers, timeout=REQUEST_TIMEOUT_SECONDS)
            summary["http_status"] = resp.status_code
            resp.raise_for_status()
            urls = extractor(resp)
            for item in urls:
                collected_rows.append((item, source_name))
            summary["status"] = "success"
            summary["raw_lines"] = len(urls)
            print(f"[{source_name}] Collected {len(urls)} URLs.")
        except (requests.RequestException, ValueError, KeyError, ET.ParseError, OSError) as exc:
            summary["status"] = "unavailable"
            summary["error"] = str(exc)
            print(f"[{source_name}] WARNING: Source unavailable ({exc}). Continuing safely.")
        source_summaries.append(summary)

    # 1. Existing developer/reference APIs (capped per source)
    _fetch(
        "wikipedia_api",
        WIKIPEDIA_RANDOM_API_URL,
        lambda r: [
            page["fullurl"]
            for page in r.json().get("query", {}).get("pages", {}).values()
            if isinstance(page, dict) and page.get("fullurl")
        ],
    )

    for site in STACKEXCHANGE_SITES:
        _fetch(
            f"stackexchange_{site}",
            f"https://api.stackexchange.com/2.3/questions?order=desc&sort=votes&site={site}&pagesize=40",
            lambda r: [
                item["link"]
                for item in r.json().get("items", [])
                if isinstance(item, dict) and item.get("link")
            ],
        )

    _fetch(
        "github_api",
        GITHUB_SEARCH_API_URL,
        lambda r: [
            item["html_url"]
            for item in r.json().get("items", [])
            if isinstance(item, dict) and item.get("html_url")
        ],
    )
    _fetch(
        "huggingface_api",
        HUGGINGFACE_MODELS_API_URL,
        lambda r: [
            f"https://huggingface.co/{item['id']}"
            for item in r.json()
            if isinstance(item, dict) and item.get("id")
        ],
    )

    def _extract_mdn_sitemap(resp: requests.Response) -> list[str]:
        raw = resp.content
        xml_bytes = gzip.decompress(raw) if raw[:2] == b"\x1f\x8b" else raw
        root = ET.fromstring(xml_bytes)
        ns = {"sm": "http://www.sitemaps.org/schemas/sitemap/0.9"}
        return [elem.text.strip() for elem in root.findall(".//sm:loc", ns) if elem.text][:100]

    _fetch("mdn_sitemap", MDN_SITEMAP_GZ_URL, _extract_mdn_sitemap)

    # 2. Wikipedia external links vetted against Tranco top-100K / .gov / .edu (diverse domains + query strings!)
    def _extract_vetted_extlinks(resp: requests.Response) -> list[str]:
        pages = resp.json().get("query", {}).get("pages", {}).values()
        out: list[str] = []
        for page in pages:
            for el in page.get("extlinks", []):
                candidate = el.get("*", "").strip()
                if not candidate.startswith(("http://", "https://")):
                    continue
                host = (urlsplit(candidate).hostname or "").lower()
                if _is_vetted_benign_domain(host, trusted_domains):
                    out.append(candidate)
        return out

    for batch in range(1, 13):
        _fetch(
            f"wikipedia_extlinks_b{batch}",
            WIKIPEDIA_EXTLINKS_API_URL,
            _extract_vetted_extlinks,
        )

    # 3. Official YouTube RSS feeds (genuine ?v= query-string URLs)
    def _extract_yt_rss(resp: requests.Response) -> list[str]:
        root = ET.fromstring(resp.content)
        ns = {"atom": "http://www.w3.org/2005/Atom"}
        links: list[str] = []
        for link in root.findall(".//atom:entry/atom:link[@rel='alternate']", ns):
            href = link.attrib.get("href", "").strip()
            if href.startswith("https://www.youtube.com/watch?v="):
                links.append(href)
        return links

    for label, channel_id in YOUTUBE_OFFICIAL_CHANNELS:
        _fetch(
            f"youtube_rss_{label}",
            f"https://www.youtube.com/feeds/videos.xml?channel_id={channel_id}",
            _extract_yt_rss,
        )

    # 4. Common Crawl CDX Index across diverse top Tranco/gov/edu domains (real crawled paths & queries)
    def _extract_cc_urls(resp: requests.Response) -> list[str]:
        urls: list[str] = []
        for line in resp.text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
                u = record.get("url", "").strip()
                if u.startswith(("http://", "https://")):
                    urls.append(u)
            except json.JSONDecodeError:
                continue
        return urls

    cc_consecutive_failures = 0
    for domain in COMMON_CRAWL_TARGET_DOMAINS:
        if cc_consecutive_failures >= 2:
            print("[common_crawl] Skipping remaining Common Crawl lookups due to consecutive timeouts/errors.")
            break
        prev_len = len(source_summaries)
        _fetch(
            f"common_crawl_{domain}",
            f"{COMMON_CRAWL_INDEX_API}?url={domain}/*&output=json&limit=25&filter=status:200",
            _extract_cc_urls,
        )
        if len(source_summaries) > prev_len and source_summaries[-1]["status"] == "unavailable":
            cc_consecutive_failures += 1
        else:
            cc_consecutive_failures = 0

    with output_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(["url", "source"])
        for link, src in collected_rows:
            writer.writerow([link, src])

    print(f"[benign_deep_links] Saved {len(collected_rows)} URLs to {output_path}")
    return source_summaries


def collect_benign_subdomains_and_diverse_paths(
    output_path: Path,
    tranco_csv: Path | None = None,
) -> list[dict[str, Any]]:
    """Collect genuine benign subdomain URLs & diverse path/UUID/hash URLs from reputable public APIs.

    Safety rule: Queries only public JSON APIs and curated directories; never crawls or visits
    arbitrary websites directly. Caps per parent domain so no single organization dominates.
    """
    headers = {"User-Agent": USER_AGENT}
    collected_rows: list[tuple[str, str]] = []
    source_summaries: list[dict[str, Any]] = []
    trusted_domains = (
        _load_tranco_trusted_domains(tranco_csv, max_rank=150000)
        if tranco_csv and tranco_csv.exists()
        else set()
    )
    free_hosting = (
        "blogspot.com",
        "wordpress.com",
        "weebly.com",
        "wixsite.com",
        "github.io",
        "gitlab.io",
        "pages.dev",
        "web.app",
        "firebaseapp.com",
        "webwave.dev",
        "000webhostapp.com",
        "netlify.app",
        "vercel.app",
        "herokuapp.com",
        "workers.dev",
        "r2.dev",
        "trycloudflare.com",
        "ngrok.io",
        "duckdns.org",
    )

    def _is_clean_sub_host(host: str) -> bool:
        return bool(host) and not any(host == suf or host.endswith("." + suf) for suf in free_hosting)

    def _add(url_str: str, source_name: str) -> None:
        cleaned = (url_str or "").strip()
        if cleaned.startswith(("http://", "https://")):
            collected_rows.append((cleaned, source_name))

    # 1. Diverse Wikipedia external links vetted against Tranco top-150k / .gov / .edu
    # Captures real multi-domain deep links AND unique non-free-hosting subdomain homepages.
    ext_subdomain_roots: set[str] = set()
    for batch in range(1, 21):
        try:
            resp = requests.get(WIKIPEDIA_EXTLINKS_API_URL, headers=headers, timeout=REQUEST_TIMEOUT_SECONDS)
            resp.raise_for_status()
            pages = resp.json().get("query", {}).get("pages", {}).values()
            added = 0
            for page in pages:
                for el in page.get("extlinks", []):
                    candidate = el.get("*", "").strip()
                    if not candidate.startswith(("http://", "https://")):
                        continue
                    parsed_c = urlsplit(candidate)
                    host = (parsed_c.hostname or "").lower().rstrip(".")
                    if not _is_clean_sub_host(host):
                        continue
                    if _is_vetted_benign_domain(host, trusted_domains):
                        _add(candidate, "wikipedia_vetted_extlinks_d3")
                        added += 1
                        if host.count(".") >= 2 and host not in ext_subdomain_roots:
                            ext_subdomain_roots.add(host)
                            _add(f"{parsed_c.scheme.lower()}://{host}/", "wikipedia_vetted_subdomain_roots")
            print(f"[wikipedia_vetted_b{batch}] Collected {added} vetted URLs (total sub roots={len(ext_subdomain_roots)}).")
        except (requests.RequestException, ValueError, OSError) as exc:
            print(f"[wikipedia_vetted_b{batch}] WARNING: {exc}")

    # 2. Official Apache Software Foundation projects index (capped at 60 subdomain homepages)
    try:
        ap_resp = requests.get(APACHE_PROJECTS_JSON_URL, headers=headers, timeout=15)
        ap_resp.raise_for_status()
        ap_data = ap_resp.json()
        ap_count = 0
        if isinstance(ap_data, dict):
            for proj in ap_data.values():
                if ap_count >= 60:
                    break
                homepage = (proj.get("homepage") or "").strip() if isinstance(proj, dict) else ""
                if homepage.startswith(("http://", "https://")):
                    _add(homepage, "apache_projects_directory")
                    ap_count += 1
        print(f"[apache_projects] Collected {ap_count} official project homepages.")
        source_summaries.append({"source": "apache_projects_directory", "status": "success", "raw_lines": ap_count})
    except (requests.RequestException, ValueError) as exc:
        print(f"[apache_projects] WARNING: {exc}")

    # 3. Wikimedia SiteMatrix (capped at 60 diverse language/wiki subdomains)
    try:
        wm_resp = requests.get(WIKIMEDIA_SITEMATRIX_URL, headers=headers, timeout=15)
        wm_resp.raise_for_status()
        sm = wm_resp.json().get("sitematrix", {})
        wm_count = 0
        for key, val in sm.items():
            if wm_count >= 60:
                break
            if key in {"count", "specials"} or not isinstance(val, dict):
                continue
            for site in val.get("site", []):
                if wm_count >= 60:
                    break
                u = (site.get("url") or "").strip()
                if u.startswith(("http://", "https://")) and not site.get("closed"):
                    _add(u.rstrip("/") + "/", "wikimedia_sitematrix")
                    wm_count += 1
        print(f"[wikimedia_sitematrix] Collected {wm_count} wiki subdomain roots.")
        source_summaries.append({"source": "wikimedia_sitematrix", "status": "success", "raw_lines": wm_count})
    except (requests.RequestException, ValueError) as exc:
        print(f"[wikimedia_sitematrix] WARNING: {exc}")

    # 4. High-digit / commit-hash / package deep links (GitHub commits, HuggingFace datasets, Top PyPI)
    try:
        gh_resp = requests.get(
            "https://api.github.com/events?per_page=100",
            headers=headers,
            timeout=REQUEST_TIMEOUT_SECONDS,
        )
        gh_resp.raise_for_status()
        gh_count = 0
        for ev in gh_resp.json():
            if not isinstance(ev, dict):
                continue
            repo_name = (ev.get("repo") or {}).get("name")
            if repo_name:
                _add(f"https://github.com/{repo_name}", "github_events")
                gh_count += 1
            payload = ev.get("payload") or {}
            head = payload.get("head")
            if repo_name and isinstance(head, str) and len(head) >= 12:
                _add(f"https://github.com/{repo_name}/commit/{head}", "github_commits")
                gh_count += 1
        print(f"[github_events] Collected {gh_count} public repo/commit URLs.")
    except (requests.RequestException, ValueError) as exc:
        print(f"[github_events] WARNING: {exc}")

    try:
        hf_resp = requests.get(HUGGINGFACE_DATASETS_API_URL, headers=headers, timeout=REQUEST_TIMEOUT_SECONDS)
        hf_resp.raise_for_status()
        hf_count = 0
        for item in hf_resp.json():
            if isinstance(item, dict) and item.get("id"):
                _add(f"https://huggingface.co/datasets/{item['id']}", "huggingface_datasets")
                hf_count += 1
        print(f"[huggingface_datasets] Collected {hf_count} dataset URLs.")
    except (requests.RequestException, ValueError) as exc:
        print(f"[huggingface_datasets] WARNING: {exc}")

    try:
        pypi_resp = requests.get(PYPI_TOP_PACKAGES_URL, headers=headers, timeout=15)
        pypi_resp.raise_for_status()
        rows = pypi_resp.json().get("rows", [])[:150]
        for row in rows:
            pkg = (row.get("project") or "").strip()
            if pkg:
                _add(f"https://pypi.org/project/{pkg}/", "pypi_top_packages")
        print(f"[pypi_top_packages] Collected {len(rows)} PyPI package URLs.")
    except (requests.RequestException, ValueError) as exc:
        print(f"[pypi_top_packages] WARNING: {exc}")

    # 5. Scholarly API IDs, archive identifiers, and concise developer documentation paths
    try:
        oa_resp = requests.get(
            "https://api.openalex.org/works?per-page=150&select=id,doi",
            headers=headers,
            timeout=REQUEST_TIMEOUT_SECONDS,
        )
        oa_resp.raise_for_status()
        oa_count = 0
        for work in oa_resp.json().get("results", []):
            for u, src in ((work.get("id"), "openalex_works"), (work.get("doi"), "openalex_doi")):
                if isinstance(u, str) and u.startswith(("http://", "https://")):
                    _add(u, src)
                    oa_count += 1
        print(f"[openalex] Collected {oa_count} scholarly ID/DOI URLs.")
    except (requests.RequestException, ValueError) as exc:
        print(f"[openalex] WARNING: {exc}")

    try:
        ar_resp = requests.get(
            "https://archive.org/advancedsearch.php?q=mediatype:texts&fl[]=identifier&rows=150&output=json",
            headers=headers,
            timeout=REQUEST_TIMEOUT_SECONDS,
        )
        ar_resp.raise_for_status()
        docs = ar_resp.json().get("response", {}).get("docs", [])
        for doc in docs:
            ident = doc.get("identifier") if isinstance(doc, dict) else None
            if ident:
                _add(f"https://archive.org/details/{ident}", "archive_org_items")
        print(f"[archive_org] Collected {len(docs)} item URLs.")
    except (requests.RequestException, ValueError) as exc:
        print(f"[archive_org] WARNING: {exc}")

    try:
        py_resp = requests.get("https://docs.python.org/3/", headers=headers, timeout=REQUEST_TIMEOUT_SECONDS)
        py_resp.raise_for_status()
        py_links = re.findall(r'href="([a-zA-Z0-9_./-]+)"', py_resp.text)[:120]
        for href in py_links:
            resolved = urljoin("https://docs.python.org/3/", href)
            if resolved.startswith("https://docs.python.org/"):
                _add(resolved, "python_docs_nav")
        print(f"[python_docs] Collected {len(py_links)} short doc links.")
    except (requests.RequestException, ValueError) as exc:
        print(f"[python_docs] WARNING: {exc}")

    # Deduplicate cleanly preserving insertion order
    seen_urls: set[str] = set()
    unique_rows: list[tuple[str, str]] = []
    for u, src in collected_rows:
        if u not in seen_urls:
            seen_urls.add(u)
            unique_rows.append((u, src))

    with output_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(["url", "source"])
        for u, src in unique_rows:
            writer.writerow([u, src])

    print(f"[benign_subdomains_and_saas] Saved {len(unique_rows)} unique URLs to {output_path}")
    return source_summaries


def main() -> None:
    """Run data collection while preserving existing raw datasets."""
    RAW_DATA_DIR.mkdir(parents=True, exist_ok=True)
    collected_at = datetime.now(timezone.utc).isoformat()
    sources_summary: list[dict[str, Any]] = []

    day1_openphish = RAW_DATA_DIR / "openphish_feed.txt"
    if not day1_openphish.exists():
        sources_summary.append(
            download_text_feed(
                url=OPENPHISH_FEED_URL,
                output_path=day1_openphish,
                source_name="openphish",
            )
        )
    else:
        print(f"[openphish] Preserving existing {day1_openphish}")

    day2_openphish = RAW_DATA_DIR / "openphish_feed_day2.txt"
    if not day2_openphish.exists():
        sources_summary.append(
            download_text_feed(
                url=OPENPHISH_FEED_URL,
                output_path=day2_openphish,
                source_name="openphish_day2",
            )
        )
    else:
        print(f"[openphish_day2] Preserving existing {day2_openphish}")

    phishtank_csv = RAW_DATA_DIR / "phishtank_online_valid.csv"
    if not phishtank_csv.exists():
        sources_summary.append(
            download_text_feed(
                url=PHISHTANK_FEED_URL,
                output_path=phishtank_csv,
                source_name="phishtank",
            )
        )
    else:
        print(f"[phishtank] Preserving existing {phishtank_csv}")

    tranco_csv = RAW_DATA_DIR / "tranco_top1m.csv"
    if not tranco_csv.exists():
        sources_summary.append(
            download_tranco_zip_feed(
                url=TRANCO_TOP1M_ZIP_URL,
                zip_output_path=RAW_DATA_DIR / "tranco_top1m.csv.zip",
                csv_output_path=tranco_csv,
            )
        )
    else:
        print(f"[tranco] Preserving existing {tranco_csv}")

    sources_summary.extend(
        collect_benign_deep_links(RAW_DATA_DIR / "benign_deep_links.csv", tranco_csv)
    )
    sources_summary.extend(
        collect_benign_subdomains_and_diverse_paths(
            RAW_DATA_DIR / "benign_subdomains_and_saas.csv",
            tranco_csv,
        )
    )

    metadata = {
        "collection_date_utc": collected_at,
        "sources": sources_summary,
    }
    METADATA_PATH.write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    print(f"\nCollection metadata saved to {METADATA_PATH}")


if __name__ == "__main__":
    main()
