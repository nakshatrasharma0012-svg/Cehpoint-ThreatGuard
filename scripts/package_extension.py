"""Package and verify the Chromium Manifest V3 extension into dist/Cehpoint-ThreatGuard-Extension.zip."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
EXTENSION_DIR = PROJECT_ROOT / "browser-extension"
OUTPUT_ZIP = PROJECT_ROOT / "dist" / "Cehpoint-ThreatGuard-Extension.zip"

FORBIDDEN_SUBSTRINGS = ("PHISHING_ADMIN_KEY", "X-Admin-Key")


def validate_extension_directory(ext_dir: Path = EXTENSION_DIR) -> list[Path]:
    """Verify manifest integrity, referenced assets, and absence of secrets."""
    manifest_path = ext_dir / "manifest.json"
    if not manifest_path.exists():
        raise FileNotFoundError(f"Missing manifest.json in {ext_dir}")

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("manifest_version") != 3:
        raise ValueError("Extension manifest_version must be 3.")

    required_refs: list[str] = []
    bg = manifest.get("background", {})
    if bg.get("service_worker"):
        required_refs.append(bg["service_worker"])

    action = manifest.get("action", {})
    if action.get("default_popup"):
        required_refs.append(action["default_popup"])
    for icon_path in (action.get("default_icon") or {}).values():
        required_refs.append(icon_path)
    for icon_path in (manifest.get("icons") or {}).values():
        required_refs.append(icon_path)

    for rel_ref in required_refs:
        target = ext_dir / rel_ref
        if not target.is_file():
            raise FileNotFoundError(f"Manifest reference missing: {rel_ref}")

    files = sorted(p for p in ext_dir.rglob("*") if p.is_file())
    for fpath in files:
        if fpath.name == ".env" or fpath.name.startswith(".env.") or fpath.suffix == ".pyc":
            raise ValueError(f"Forbidden file inside extension directory: {fpath.name}")
        if fpath.suffix.lower() in {".js", ".html", ".css", ".json"}:
            text = fpath.read_text(encoding="utf-8", errors="ignore")
            for forbidden in FORBIDDEN_SUBSTRINGS:
                if forbidden in text:
                    raise ValueError(f"Forbidden secret reference '{forbidden}' found in {fpath.name}")

    return files


def build_extension_zip(
    ext_dir: Path = EXTENSION_DIR,
    output_zip: Path = OUTPUT_ZIP,
) -> Path:
    """Create a clean Load-unpacked-ready ZIP archive of the extension files."""
    files = validate_extension_directory(ext_dir)
    output_zip.parent.mkdir(parents=True, exist_ok=True)

    with zipfile.ZipFile(output_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for file_path in files:
            arcname = file_path.relative_to(ext_dir).as_posix()
            zf.write(file_path, arcname=arcname)

    with zipfile.ZipFile(output_zip, "r") as zf:
        bad = zf.testzip()
        if bad is not None:
            raise RuntimeError(f"CRC failure in extension archive on entry: {bad}")
        names = set(zf.namelist())
        if "manifest.json" not in names:
            raise RuntimeError("Archive root is missing manifest.json")

    return output_zip


def main() -> None:
    archive = build_extension_zip()
    with zipfile.ZipFile(archive, "r") as zf:
        entries = zf.namelist()
    print(f"Created extension release archive: {archive}")
    print(f"Size: {archive.stat().st_size:,} bytes ({len(entries)} files)")
    for name in entries:
        print(f"  - {name}")


if __name__ == "__main__":
    main()
