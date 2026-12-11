"""Day 5 tests verifying release packaging, exclusions, docs, and active workspace integrity."""

from __future__ import annotations

import zipfile
from pathlib import Path

from scripts.package_release import (
    ARCHIVE_ROOT_PREFIX,
    DEFAULT_OUTPUT_ZIP,
    RELEASE_VERSION,
    build_release_zip,
    should_exclude_relative_path,
    verify_release_archive,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def test_exclusion_rules_cover_sensitive_and_runtime_artifacts():
    assert should_exclude_relative_path(".env") is True
    assert should_exclude_relative_path(".env.production") is True
    assert should_exclude_relative_path(".env.example") is False
    assert should_exclude_relative_path(".venv/Scripts/python.exe") is True
    assert should_exclude_relative_path("app/__pycache__/main.cpython-312.pyc") is True
    assert should_exclude_relative_path("data/phishing_checker.db") is True
    assert should_exclude_relative_path("data/runtime/custom.db-wal") is True
    assert should_exclude_relative_path("models/phishing_gb_model.joblib") is True
    assert should_exclude_relative_path("models/candidates/v_cand/phishing_model.joblib") is True
    assert should_exclude_relative_path("models/backups/prev/phishing_model.joblib") is True
    assert should_exclude_relative_path("dist/Cehpoint-ThreatGuard-v1.4.0.zip") is True
    assert should_exclude_relative_path("models/phishing_model.joblib") is False
    assert should_exclude_relative_path("data/processed/urls.csv") is False
    assert should_exclude_relative_path("browser-extension/manifest.json") is False


def test_release_zip_build_and_strict_verification(tmp_path):
    test_zip = tmp_path / f"Cehpoint-ThreatGuard-v{RELEASE_VERSION}.zip"
    summary = build_release_zip(project_root=PROJECT_ROOT, output_zip=test_zip, version=RELEASE_VERSION)
    assert summary["size_bytes"] > 0
    assert summary["file_count"] > 40

    with zipfile.ZipFile(test_zip, "r") as zf:
        names = set(zf.namelist())
        prefix = f"{ARCHIVE_ROOT_PREFIX}/"
        assert f"{prefix}.env" not in names
        assert f"{prefix}.env.example" in names
        assert f"{prefix}models/phishing_gb_model.joblib" not in names
        assert f"{prefix}models/phishing_model.joblib" in names
        assert f"{prefix}data/phishing_checker.db" not in names
        assert f"{prefix}CHANGELOG.md" in names
        assert f"{prefix}MODEL_CARD.md" in names
        assert not any(".venv/" in name or "__pycache__/" in name or name.endswith(".pyc") for name in names)
        assert not any(name.endswith(".db") or name.endswith(".zip") for name in names)


def test_default_release_archive_and_docs_present():
    assert (PROJECT_ROOT / "CHANGELOG.md").is_file()
    assert (PROJECT_ROOT / "MODEL_CARD.md").is_file()
    assert (PROJECT_ROOT / "README.md").is_file()
    if DEFAULT_OUTPUT_ZIP.is_file():
        verified = verify_release_archive(DEFAULT_OUTPUT_ZIP)
        assert verified["size_bytes"] > 0
