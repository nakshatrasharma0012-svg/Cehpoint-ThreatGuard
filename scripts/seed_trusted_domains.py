"""Idempotently seed audited, explicitly verified trusted hostnames into SQLite lists.

Note:
- Kept separate from unit-test ephemeral databases so policy CRUD tests start cleanly.
- Run against the live SQLite database (`data/phishing_checker.db`) to store verified
  allowlist entries using the existing database policy table with audit attribution.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.database import add_list_entry, get_connection, init_db  # noqa: E402
from app.policy import normalize_policy_pattern  # noqa: E402

VERIFIED_TRUSTED_HOSTS: tuple[tuple[str, str], ...] = (
    (
        "web.whatsapp.com",
        "Audited verified official WhatsApp Web domain (boundary-safe exact/subdomain match only).",
    ),
    (
        "chatgpt.com",
        "Audited verified official OpenAI ChatGPT domain (protects UUID session paths like /c/<uuid>).",
    ),
    (
        "ant.apache.org",
        "Audited verified official Apache Ant project domain (Apache Software Foundation).",
    ),
)


def seed_verified_allowlist(conn) -> list[dict[str, Any]]:
    """Insert or update audited ALLOWLIST entries into the given SQLite connection."""
    seeded: list[dict[str, Any]] = []
    for raw_pattern, reason in VERIFIED_TRUSTED_HOSTS:
        pattern = normalize_policy_pattern(raw_pattern)
        entry = add_list_entry(
            conn=conn,
            pattern=pattern,
            list_type="ALLOWLIST",
            reason=reason,
            added_by="verified-allowlist-audit",
        )
        seeded.append(entry)
    return seeded


def main() -> None:
    db_path = init_db()
    with get_connection(db_path) as conn:
        entries = seed_verified_allowlist(conn)
        conn.commit()
    print(f"Seeded {len(entries)} audited ALLOWLIST entries in {db_path}:")
    for e in entries:
        print(f"  - id={e['id']} pattern={e['pattern']} added_by={e['added_by']}")


if __name__ == "__main__":
    main()
