"""Build and verify a clean versioned release ZIP for Cehpoint ThreatGuard."""

from __future__ import annotations

import argparse
import os
import re
import zipfile
from pathlib import Path

RELEASE_VERSION = "1.4.0"
PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_ARCHIVE_NAME = f"Cehpoint-ThreatGuard-v{RELEASE_VERSION}.zip"
DEFAULT_OUTPUT_ZIP = PROJECT_ROOT / "dist" / DEFAULT_ARCHIVE_NAME
ARCHIVE_ROOT_PREFIX = f"Cehpoint-ThreatGuard-v{RELEASE_VERSION}"

EXCLUDED_DIR_NAMES: frozenset[str] = frozenset(
    {
        ".venv",
        "venv",
        "env",
        "ENV",
        "__pycache__",
        ".pytest_cache",
        ".git",
        ".vscode",
        ".idea",
        "htmlcov",
        "dist",
    }
)

EXCLUDED_RELATIVE_PREFIXES: tuple[str, ...] = (
    "models/candidates",
    "models/backups",
)

EXCLUDED_RELATIVE_PATHS: frozenset[str] = frozenset(
    {
        "models/phishing_gb_model.joblib",
        "data/phishing_checker.db",
    }
)

EXCLUDED_FILE_NAMES: frozenset[str] = frozenset(
    {
        ".env",
        ".coverage",
        ".DS_Store",
        "Thumbs.db",
    }
)

EXCLUDED_SUFFIXES: tuple[str, ...] = (
    ".pyc",
    ".pyo",
    ".db",
    ".db-journal",
    ".db-wal",
    ".db-shm",
    ".sqlite",
    ".sqlite3",
    ".log",
    ".tmp",
    ".bak",
    ".zip",
)


def should_exclude_relative_path(rel_posix: str) -> bool:
    """Return True if a workspace-relative POSIX path must be excluded from the release ZIP."""
    normalized = rel_posix.strip("/")
    if not normalized:
        return False

    parts = normalized.split("/")
    filename = parts[-1]

    if any(part in EXCLUDED_DIR_NAMES for part in parts[:-1]):
        return True

    for prefix in EXCLUDED_RELATIVE_PREFIXES:
        if normalized == prefix or normalized.startswith(f"{prefix}/"):
            return True

    if normalized in EXCLUDED_RELATIVE_PATHS:
        return True

    if filename in EXCLUDED_FILE_NAMES:
        return True

    if filename.startswith(".env.") and filename != ".env.example":
        return True

    lowered_name = filename.lower()
    if any(lowered_name.endswith(suffix) for suffix in EXCLUDED_SUFFIXES):
        return True

    return False


def collect_release_files(project_root: Path = PROJECT_ROOT) -> list[tuple[Path, str]]:
    """Collect (source_path, workspace_relative_posix) pairs eligible for release packaging."""
    collected: list[tuple[Path, str]] = []
    for root, dirs, files in os.walk(project_root):
        rel_dir = Path(root).relative_to(project_root)
        rel_dir_posix = "" if str(rel_dir) == "." else rel_dir.as_posix()

        # Prune excluded directories in-place before descending (keeps .venv walk fast)
        kept_dirs: list[str] = []
        for dirname in sorted(dirs):
            candidate_rel = f"{rel_dir_posix}/{dirname}" if rel_dir_posix else dirname
            if dirname in EXCLUDED_DIR_NAMES or candidate_rel in EXCLUDED_RELATIVE_PREFIXES:
                continue
            kept_dirs.append(dirname)
        dirs[:] = kept_dirs

        for fname in sorted(files):
            rel_file = f"{rel_dir_posix}/{fname}" if rel_dir_posix else fname
            if should_exclude_relative_path(rel_file):
                continue
            collected.append((Path(root) / fname, rel_file))

    return collected


def verify_release_archive(
    archive_path: Path,
    root_prefix: str = ARCHIVE_ROOT_PREFIX,
) -> dict[str, object]:
    """Verify CRC integrity, required release files, and strict exclusion of sensitive/stale items."""
    required_rel_files = {
        "README.md",
        "CHANGELOG.md",
        "MODEL_CARD.md",
        ".env.example",
        "requirements.txt",
        "app/main.py",
        "models/phishing_model.joblib",
        "models/model_metadata.json",
        "models/metrics.json",
        "browser-extension/manifest.json",
        "scripts/package_release.py",
    }

    with zipfile.ZipFile(archive_path, "r") as zf:
        bad_entry = zf.testzip()
        if bad_entry is not None:
            raise RuntimeError(f"ZIP integrity failure on entry: {bad_entry}")

        entries = zf.namelist()
        rel_entries: set[str] = set()
        for entry in entries:
            prefix = f"{root_prefix}/"
            if not entry.startswith(prefix):
                raise RuntimeError(f"Unexpected archive entry outside root folder '{root_prefix}': {entry}")
            rel_path = entry[len(prefix) :]
            if should_exclude_relative_path(rel_path):
                raise RuntimeError(f"Forbidden file leaked into archive: {rel_path}")
            rel_entries.add(rel_path)

        missing = sorted(required_rel_files - rel_entries)
        if missing:
            raise RuntimeError(f"Release archive missing required files: {missing}")

        # Verify no accidental hardcoded non-example PHISHING_ADMIN_KEY values
        env_key_assignment = re.compile(r"PHISHING_ADMIN_KEY\s*=\s*([^\r\n#]+)")
        allowed_example_values = {"replace-with-a-strong-random-admin-secret", ""}
        for entry in entries:
            rel_path = entry[len(root_prefix) + 1 :]
            if rel_path.endswith((".py", ".js", ".html", ".css", ".yml", ".yaml", ".example", ".bat")):
                text = zf.read(entry).decode("utf-8", errors="ignore")
                for line in text.splitlines():
                    stripped = line.strip()
                    if stripped.lower().startswith("set /p "):
                        continue
                    for match in env_key_assignment.finditer(line):
                        val = match.group(1).strip().strip('"').strip("'")
                        if val and not val.startswith(("$", "%", "<")) and val not in allowed_example_values:
                            if not rel_path.startswith("tests/"):
                                raise RuntimeError(
                                    f"Potential hardcoded PHISHING_ADMIN_KEY secret detected in {rel_path}"
                                )

    return {
        "archive_path": str(archive_path),
        "size_bytes": archive_path.stat().st_size,
        "file_count": len(entries),
        "root_prefix": root_prefix,
    }


def build_release_zip(
    project_root: Path = PROJECT_ROOT,
    output_zip: Path = DEFAULT_OUTPUT_ZIP,
    version: str = RELEASE_VERSION,
) -> dict[str, object]:
    """Package the project into a clean, versioned release ZIP and verify all exclusions."""
    root_prefix = f"Cehpoint-ThreatGuard-v{version}"
    files = collect_release_files(project_root=project_root)
    output_zip.parent.mkdir(parents=True, exist_ok=True)

    with zipfile.ZipFile(output_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for src_path, rel_posix in files:
            arcname = f"{root_prefix}/{rel_posix}"
            zf.write(src_path, arcname=arcname)

    return verify_release_archive(output_zip, root_prefix=root_prefix)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Build Cehpoint ThreatGuard versioned release ZIP.")
    parser.add_argument("--version", default=RELEASE_VERSION, help="Semantic release version (default: 1.4.0).")
    parser.add_argument(
        "--output",
        default=None,
        help="Optional output ZIP path (defaults to dist/Cehpoint-ThreatGuard-v<version>.zip).",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    out_path = Path(args.output) if args.output else PROJECT_ROOT / "dist" / f"Cehpoint-ThreatGuard-v{args.version}.zip"
    summary = build_release_zip(project_root=PROJECT_ROOT, output_zip=out_path, version=args.version)
    print(f"Created release archive: {summary['archive_path']}")
    print(f"Size: {summary['size_bytes']:,} bytes ({summary['size_bytes'] / (1024 * 1024):.2f} MB)")
    print(f"Files packaged: {summary['file_count']}")


if __name__ == "__main__":
    main()
