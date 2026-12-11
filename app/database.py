"""SQLite database schema, safe migrations, initialization, and persistence helpers.

Tables:
- model_versions: Tracks trained ML model artifacts and evaluation metrics.
- urls: Stores unique normalized URLs and hostnames seen by the service.
- verdicts: Stores prediction history linked to urls and model_versions.
- lists: Stores ALLOWLIST / BLOCKLIST entries for URL or domain policies.
- reports: Stores staff/user-submitted phishing or false-positive reports and admin review notes.
"""

from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DB_PATH = PROJECT_ROOT / "data" / "phishing_checker.db"

SCHEMA_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS model_versions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        version_name TEXT NOT NULL UNIQUE,
        algorithm TEXT NOT NULL,
        artifact_path TEXT NOT NULL,
        accuracy REAL,
        precision_score REAL,
        recall_score REAL,
        f1_score REAL,
        is_active INTEGER NOT NULL DEFAULT 0 CHECK (is_active IN (0, 1)),
        created_at TEXT NOT NULL DEFAULT (CURRENT_TIMESTAMP)
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS urls (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        url TEXT NOT NULL UNIQUE,
        hostname TEXT NOT NULL,
        source TEXT NOT NULL DEFAULT 'api',
        created_at TEXT NOT NULL DEFAULT (CURRENT_TIMESTAMP),
        updated_at TEXT NOT NULL DEFAULT (CURRENT_TIMESTAMP)
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS verdicts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        url_id INTEGER NOT NULL,
        model_version_id INTEGER,
        verdict TEXT NOT NULL CHECK (verdict IN ('SAFE', 'PHISHING')),
        confidence REAL NOT NULL CHECK (confidence >= 0.0 AND confidence <= 1.0),
        phishing_probability REAL,
        verdict_source TEXT NOT NULL DEFAULT 'ML_MODEL',
        features_json TEXT,
        reasons_json TEXT,
        checked_at TEXT NOT NULL DEFAULT (CURRENT_TIMESTAMP),
        FOREIGN KEY (url_id) REFERENCES urls (id) ON DELETE CASCADE,
        FOREIGN KEY (model_version_id) REFERENCES model_versions (id) ON DELETE SET NULL
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS lists (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        url_id INTEGER,
        pattern TEXT NOT NULL,
        list_type TEXT NOT NULL CHECK (list_type IN ('ALLOWLIST', 'BLOCKLIST')),
        reason TEXT,
        added_by TEXT NOT NULL DEFAULT 'system',
        created_at TEXT NOT NULL DEFAULT (CURRENT_TIMESTAMP),
        UNIQUE (pattern, list_type),
        FOREIGN KEY (url_id) REFERENCES urls (id) ON DELETE SET NULL
    );
    """,
    """
    CREATE TABLE IF NOT EXISTS reports (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        url_id INTEGER NOT NULL,
        reported_label TEXT NOT NULL CHECK (reported_label IN ('SAFE', 'PHISHING')),
        reporter_note TEXT,
        reporter_name TEXT,
        status TEXT NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'REVIEWED', 'RESOLVED', 'REJECTED', 'DISMISSED')),
        admin_notes TEXT,
        reviewed_at TEXT,
        created_at TEXT NOT NULL DEFAULT (CURRENT_TIMESTAMP),
        FOREIGN KEY (url_id) REFERENCES urls (id) ON DELETE CASCADE
    );
    """,
    "CREATE INDEX IF NOT EXISTS idx_urls_hostname ON urls (hostname);",
    "CREATE INDEX IF NOT EXISTS idx_verdicts_url_id_checked_at ON verdicts (url_id, checked_at);",
    "CREATE INDEX IF NOT EXISTS idx_verdicts_model_version_id ON verdicts (model_version_id);",
    "CREATE INDEX IF NOT EXISTS idx_lists_type_pattern ON lists (list_type, pattern);",
    "CREATE INDEX IF NOT EXISTS idx_reports_url_id_status ON reports (url_id, status);",
    "CREATE INDEX IF NOT EXISTS idx_model_versions_is_active ON model_versions (is_active);",
)


def _table_columns(conn: sqlite3.Connection, table_name: str) -> set[str]:
    rows = conn.execute(f"PRAGMA table_info({table_name});").fetchall()
    return {str(row["name"]) for row in rows}


def _migrate_schema(conn: sqlite3.Connection) -> None:
    """Apply safe, non-destructive Day 3 schema migrations to existing databases."""
    verdict_cols = _table_columns(conn, "verdicts")
    if "phishing_probability" not in verdict_cols:
        conn.execute("ALTER TABLE verdicts ADD COLUMN phishing_probability REAL;")
    if "verdict_source" not in verdict_cols:
        conn.execute(
            "ALTER TABLE verdicts ADD COLUMN verdict_source TEXT NOT NULL DEFAULT 'ML_MODEL';"
        )
    if "reasons_json" not in verdict_cols:
        conn.execute("ALTER TABLE verdicts ADD COLUMN reasons_json TEXT;")
    if "ml_verdict" not in verdict_cols:
        conn.execute("ALTER TABLE verdicts ADD COLUMN ml_verdict TEXT;")
    if "ml_probability" not in verdict_cols:
        conn.execute("ALTER TABLE verdicts ADD COLUMN ml_probability REAL;")
    if "policy_rule" not in verdict_cols:
        conn.execute("ALTER TABLE verdicts ADD COLUMN policy_rule TEXT;")
    if "classification" not in verdict_cols:
        conn.execute("ALTER TABLE verdicts ADD COLUMN classification TEXT;")

    reports_meta = conn.execute(
        "SELECT sql FROM sqlite_master WHERE type='table' AND name='reports';"
    ).fetchone()
    if reports_meta and reports_meta["sql"] and "'RESOLVED'" not in reports_meta["sql"]:
        # Rebuild reports safely to expand CHECK constraint without losing existing rows
        existing_cols = _table_columns(conn, "reports")
        reporter_name_expr = "reporter_name" if "reporter_name" in existing_cols else "NULL"
        admin_notes_expr = "admin_notes" if "admin_notes" in existing_cols else "NULL"
        reviewed_at_expr = "reviewed_at" if "reviewed_at" in existing_cols else "NULL"

        conn.execute("PRAGMA foreign_keys = OFF;")
        conn.execute(
            """
            CREATE TABLE reports_migrated (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url_id INTEGER NOT NULL,
                reported_label TEXT NOT NULL CHECK (reported_label IN ('SAFE', 'PHISHING')),
                reporter_note TEXT,
                reporter_name TEXT,
                status TEXT NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'REVIEWED', 'RESOLVED', 'REJECTED', 'DISMISSED')),
                admin_notes TEXT,
                reviewed_at TEXT,
                created_at TEXT NOT NULL DEFAULT (CURRENT_TIMESTAMP),
                FOREIGN KEY (url_id) REFERENCES urls (id) ON DELETE CASCADE
            );
            """
        )
        conn.execute(
            f"""
            INSERT INTO reports_migrated (
                id, url_id, reported_label, reporter_note, reporter_name,
                status, admin_notes, reviewed_at, created_at
            )
            SELECT
                id, url_id, reported_label, reporter_note, {reporter_name_expr},
                status, {admin_notes_expr}, {reviewed_at_expr}, created_at
            FROM reports;
            """
        )
        conn.execute("DROP TABLE reports;")
        conn.execute("ALTER TABLE reports_migrated RENAME TO reports;")
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_reports_url_id_status ON reports (url_id, status);"
        )
        conn.execute("PRAGMA foreign_keys = ON;")
    else:
        report_cols = _table_columns(conn, "reports")
        if "reporter_name" not in report_cols:
            conn.execute("ALTER TABLE reports ADD COLUMN reporter_name TEXT;")
        if "admin_notes" not in report_cols:
            conn.execute("ALTER TABLE reports ADD COLUMN admin_notes TEXT;")
        if "reviewed_at" not in report_cols:
            conn.execute("ALTER TABLE reports ADD COLUMN reviewed_at TEXT;")


def resolve_db_path(db_path: Path | str | None = None) -> Path:
    """Resolve the SQLite database path from argument, env var, or default."""
    if db_path is not None:
        return Path(db_path)
    env_path = os.getenv("PHISHING_DB_PATH")
    if env_path:
        return Path(env_path)
    return DEFAULT_DB_PATH


def get_connection(db_path: Path | str | None = None) -> sqlite3.Connection:
    """Open a SQLite connection with foreign-key enforcement enabled."""
    target = resolve_db_path(db_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(target))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_db(db_path: Path | str | None = None) -> Path:
    """Initialize the SQLite database and apply safe schema migrations."""
    target = resolve_db_path(db_path)
    with get_connection(target) as conn:
        for statement in SCHEMA_STATEMENTS:
            conn.execute(statement)
        _migrate_schema(conn)
        conn.commit()
    return target


def upsert_url(conn: sqlite3.Connection, url: str, hostname: str, source: str = "api") -> int:
    """Insert a URL if new or update its timestamp, returning its primary key ID."""
    conn.execute(
        """
        INSERT INTO urls (url, hostname, source)
        VALUES (?, ?, ?)
        ON CONFLICT(url) DO UPDATE SET updated_at = CURRENT_TIMESTAMP;
        """,
        (url, hostname, source),
    )
    row = conn.execute("SELECT id FROM urls WHERE url = ?;", (url,)).fetchone()
    return int(row["id"])


def upsert_model_version(
    conn: sqlite3.Connection,
    version_name: str,
    algorithm: str,
    artifact_path: str,
    metrics: dict[str, Any] | None = None,
    is_active: bool = True,
) -> int:
    """Register or update a trained model version record and return its ID."""
    metrics = metrics or {}
    if is_active:
        conn.execute("UPDATE model_versions SET is_active = 0;")

    conn.execute(
        """
        INSERT INTO model_versions (
            version_name, algorithm, artifact_path,
            accuracy, precision_score, recall_score, f1_score, is_active
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(version_name) DO UPDATE SET
            algorithm = excluded.algorithm,
            artifact_path = excluded.artifact_path,
            accuracy = excluded.accuracy,
            precision_score = excluded.precision_score,
            recall_score = excluded.recall_score,
            f1_score = excluded.f1_score,
            is_active = excluded.is_active;
        """,
        (
            version_name,
            algorithm,
            artifact_path,
            metrics.get("accuracy"),
            metrics.get("precision"),
            metrics.get("recall"),
            metrics.get("f1_score"),
            1 if is_active else 0,
        ),
    )
    row = conn.execute(
        "SELECT id FROM model_versions WHERE version_name = ?;",
        (version_name,),
    ).fetchone()
    return int(row["id"])


def list_model_versions(conn: sqlite3.Connection) -> list[dict[str, Any]]:
    """Return all registered model versions ordered from newest to oldest."""
    rows = conn.execute(
        """
        SELECT id, version_name, algorithm, artifact_path,
               accuracy, precision_score, recall_score, f1_score,
               is_active, created_at
        FROM model_versions
        ORDER BY id DESC;
        """
    ).fetchall()
    return [dict(row) for row in rows]


def get_active_model_version(conn: sqlite3.Connection) -> dict[str, Any] | None:
    """Return the active model_versions row if registered."""
    row = conn.execute(
        """
        SELECT id, version_name, algorithm, artifact_path,
               accuracy, precision_score, recall_score, f1_score,
               is_active, created_at
        FROM model_versions
        WHERE is_active = 1
        ORDER BY id DESC
        LIMIT 1;
        """
    ).fetchone()
    return dict(row) if row else None


def record_verdict(
    conn: sqlite3.Connection,
    url_id: int,
    verdict: str,
    confidence: float,
    features: dict[str, Any] | None = None,
    model_version_id: int | None = None,
    reasons: list[str] | None = None,
    verdict_source: str = "ML_MODEL",
    phishing_probability: float | None = None,
    ml_verdict: str | None = None,
    ml_probability: float | None = None,
    policy_rule: str | None = None,
    classification: str | None = None,
) -> int:
    """Insert a URL prediction verdict and return its primary key ID."""
    cursor = conn.execute(
        """
        INSERT INTO verdicts (
            url_id, model_version_id, verdict, confidence,
            phishing_probability, verdict_source, features_json, reasons_json,
            ml_verdict, ml_probability, policy_rule, classification
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
        """,
        (
            url_id,
            model_version_id,
            verdict,
            float(confidence),
            float(phishing_probability) if phishing_probability is not None else None,
            verdict_source,
            json.dumps(features) if features is not None else None,
            json.dumps(reasons) if reasons is not None else None,
            ml_verdict,
            float(ml_probability) if ml_probability is not None else None,
            policy_rule,
            classification or verdict,
        ),
    )
    return int(cursor.lastrowid)


def add_list_entry(
    conn: sqlite3.Connection,
    pattern: str,
    list_type: str,
    reason: str | None = None,
    added_by: str = "admin",
    url_id: int | None = None,
) -> dict[str, Any]:
    """Insert or update an ALLOWLIST or BLOCKLIST entry and return the stored record."""
    conn.execute(
        """
        INSERT INTO lists (url_id, pattern, list_type, reason, added_by)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(pattern, list_type) DO UPDATE SET
            reason = excluded.reason,
            added_by = excluded.added_by,
            url_id = COALESCE(excluded.url_id, lists.url_id);
        """,
        (url_id, pattern, list_type, reason, added_by),
    )
    row = conn.execute(
        """
        SELECT id, url_id, pattern, list_type, reason, added_by, created_at
        FROM lists
        WHERE pattern = ? AND list_type = ?;
        """,
        (pattern, list_type),
    ).fetchone()
    return dict(row)


def get_list_entries(
    conn: sqlite3.Connection,
    list_type: str | None = None,
) -> list[dict[str, Any]]:
    """Return all allowlist/blocklist entries, optionally filtered by list_type."""
    if list_type is not None:
        rows = conn.execute(
            """
            SELECT id, url_id, pattern, list_type, reason, added_by, created_at
            FROM lists
            WHERE list_type = ?
            ORDER BY id ASC;
            """,
            (list_type,),
        ).fetchall()
    else:
        rows = conn.execute(
            """
            SELECT id, url_id, pattern, list_type, reason, added_by, created_at
            FROM lists
            ORDER BY id ASC;
            """
        ).fetchall()
    return [dict(row) for row in rows]


def delete_list_entry(conn: sqlite3.Connection, entry_id: int) -> bool:
    """Delete a list entry by ID. Returns True if a row was removed."""
    cursor = conn.execute("DELETE FROM lists WHERE id = ?;", (entry_id,))
    return cursor.rowcount > 0


def _decode_verdict_row(row: sqlite3.Row) -> dict[str, Any]:
    reasons: list[str] = []
    if row["reasons_json"]:
        try:
            parsed = json.loads(row["reasons_json"])
            if isinstance(parsed, list):
                reasons = [str(x) for x in parsed]
        except json.JSONDecodeError:
            reasons = []

    prob = row["phishing_probability"]
    keys = set(row.keys())
    stored_class = row["classification"] if "classification" in keys and row["classification"] else row["verdict"]
    is_suspicious = (
        stored_class == "SUSPICIOUS"
        or (prob is not None and 0.40 <= float(prob) <= 0.65 and row["verdict_source"] == "ML_MODEL")
    )
    ml_prob = row["ml_probability"] if "ml_probability" in keys else None
    ml_verdict = row["ml_verdict"] if "ml_verdict" in keys else None
    policy_rule = row["policy_rule"] if "policy_rule" in keys else None

    return {
        "id": int(row["id"]),
        "url": row["url"],
        "domain": row["hostname"],
        "verdict": row["verdict"],
        "classification": stored_class,
        "confidence": float(row["confidence"]),
        "phishing_probability": float(prob) if prob is not None else None,
        "ml_verdict": ml_verdict or (row["verdict"] if row["verdict_source"] == "ML_MODEL" else None),
        "ml_probability": (
            float(ml_prob)
            if ml_prob is not None
            else (float(prob) if prob is not None and row["verdict_source"] == "ML_MODEL" else None)
        ),
        "policy_rule": policy_rule,
        "verdict_source": row["verdict_source"] or "ML_MODEL",
        "is_suspicious": bool(is_suspicious),
        "reasons": reasons,
        "checked_at": row["checked_at"],
    }


def query_history(
    conn: sqlite3.Connection,
    search: str | None = None,
    verdict_filter: str | None = None,
    page: int = 1,
    page_size: int = 20,
) -> dict[str, Any]:
    """Query paginated URL checking history with search and verdict filtering."""
    clauses: list[str] = []
    params: list[Any] = []

    if search and search.strip():
        escaped = search.strip().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        like_term = f"%{escaped}%"
        clauses.append("(u.url LIKE ? ESCAPE '\\' OR u.hostname LIKE ? ESCAPE '\\')")
        params.extend([like_term, like_term])

    if verdict_filter:
        upper = verdict_filter.upper()
        if upper in {"SAFE", "PHISHING"}:
            clauses.append("v.verdict = ?")
            params.append(upper)
        elif upper == "SUSPICIOUS":
            clauses.append(
                "(v.classification = 'SUSPICIOUS' OR "
                "(v.verdict_source = 'ML_MODEL' AND v.phishing_probability IS NOT NULL "
                "AND v.phishing_probability >= 0.40 AND v.phishing_probability <= 0.65))"
            )

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    total = int(
        conn.execute(
            f"""
            SELECT COUNT(*)
            FROM verdicts v
            JOIN urls u ON u.id = v.url_id
            {where_sql};
            """,
            params,
        ).fetchone()[0]
    )

    offset = (page - 1) * page_size
    rows = conn.execute(
        f"""
        SELECT v.id, u.url, u.hostname, v.verdict, v.confidence,
               v.phishing_probability, v.verdict_source, v.reasons_json, v.checked_at,
               v.ml_verdict, v.ml_probability, v.policy_rule, v.classification
        FROM verdicts v
        JOIN urls u ON u.id = v.url_id
        {where_sql}
        ORDER BY v.id DESC
        LIMIT ? OFFSET ?;
        """,
        [*params, page_size, offset],
    ).fetchall()

    return {
        "items": [_decode_verdict_row(row) for row in rows],
        "total": total,
        "page": page,
        "page_size": page_size,
    }


def create_report(
    conn: sqlite3.Connection,
    url: str,
    reported_label: str,
    reporter_note: str | None = None,
    reporter_name: str | None = None,
    source: str = "report",
) -> dict[str, Any]:
    """Store a staff or extension URL report linked to urls."""
    hostname = (urlsplit(url).hostname or "").lower()
    url_id = upsert_url(conn, url=url, hostname=hostname, source=source)
    cursor = conn.execute(
        """
        INSERT INTO reports (url_id, reported_label, reporter_note, reporter_name, status)
        VALUES (?, ?, ?, ?, 'PENDING');
        """,
        (url_id, reported_label, reporter_note, reporter_name),
    )
    report_id = int(cursor.lastrowid)
    return get_report_by_id(conn, report_id)


def get_report_by_id(conn: sqlite3.Connection, report_id: int) -> dict[str, Any] | None:
    """Fetch a single report joined with its URL and domain."""
    row = conn.execute(
        """
        SELECT r.id, r.url_id, u.url, u.hostname AS domain,
               r.reported_label, r.reporter_note, r.reporter_name,
               r.status, r.admin_notes, r.reviewed_at, r.created_at
        FROM reports r
        JOIN urls u ON u.id = r.url_id
        WHERE r.id = ?;
        """,
        (report_id,),
    ).fetchone()
    return dict(row) if row else None


def query_reports(
    conn: sqlite3.Connection,
    search: str | None = None,
    status_filter: str | None = None,
    page: int = 1,
    page_size: int = 20,
) -> dict[str, Any]:
    """Query paginated staff/user reports with search and status filtering."""
    clauses: list[str] = []
    params: list[Any] = []

    if search and search.strip():
        escaped = search.strip().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        like_term = f"%{escaped}%"
        clauses.append(
            "(u.url LIKE ? ESCAPE '\\' OR u.hostname LIKE ? ESCAPE '\\' "
            "OR COALESCE(r.reporter_note, '') LIKE ? ESCAPE '\\' "
            "OR COALESCE(r.reporter_name, '') LIKE ? ESCAPE '\\')"
        )
        params.extend([like_term, like_term, like_term, like_term])

    if status_filter:
        clauses.append("r.status = ?")
        params.append(status_filter.upper())

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    total = int(
        conn.execute(
            f"""
            SELECT COUNT(*)
            FROM reports r
            JOIN urls u ON u.id = r.url_id
            {where_sql};
            """,
            params,
        ).fetchone()[0]
    )

    offset = (page - 1) * page_size
    rows = conn.execute(
        f"""
        SELECT r.id, r.url_id, u.url, u.hostname AS domain,
               r.reported_label, r.reporter_note, r.reporter_name,
               r.status, r.admin_notes, r.reviewed_at, r.created_at
        FROM reports r
        JOIN urls u ON u.id = r.url_id
        {where_sql}
        ORDER BY r.id DESC
        LIMIT ? OFFSET ?;
        """,
        [*params, page_size, offset],
    ).fetchall()

    return {
        "items": [dict(row) for row in rows],
        "total": total,
        "page": page,
        "page_size": page_size,
    }


def update_report_review(
    conn: sqlite3.Connection,
    report_id: int,
    status: str,
    admin_notes: str | None = None,
) -> dict[str, Any] | None:
    """Update report status and admin review notes."""
    cursor = conn.execute(
        """
        UPDATE reports
        SET status = ?,
            admin_notes = ?,
            reviewed_at = CURRENT_TIMESTAMP
        WHERE id = ?;
        """,
        (status, admin_notes, report_id),
    )
    if cursor.rowcount == 0:
        return None
    return get_report_by_id(conn, report_id)


def get_dashboard_stats(conn: sqlite3.Connection) -> dict[str, Any]:
    """Aggregate real dashboard counts and recent checks/reports from SQLite."""
    total_checks = int(conn.execute("SELECT COUNT(*) FROM verdicts;").fetchone()[0])
    unique_urls = int(conn.execute("SELECT COUNT(*) FROM urls;").fetchone()[0])
    total_phishing = int(
        conn.execute("SELECT COUNT(*) FROM verdicts WHERE verdict = 'PHISHING';").fetchone()[0]
    )
    total_safe = int(
        conn.execute("SELECT COUNT(*) FROM verdicts WHERE verdict = 'SAFE';").fetchone()[0]
    )
    total_suspicious = int(
        conn.execute(
            """
            SELECT COUNT(*)
            FROM verdicts
            WHERE classification = 'SUSPICIOUS'
               OR (verdict_source = 'ML_MODEL'
                   AND phishing_probability IS NOT NULL
                   AND phishing_probability >= 0.40
                   AND phishing_probability <= 0.65);
            """
        ).fetchone()[0]
    )
    total_reports = int(conn.execute("SELECT COUNT(*) FROM reports;").fetchone()[0])
    pending_reports = int(
        conn.execute("SELECT COUNT(*) FROM reports WHERE status = 'PENDING';").fetchone()[0]
    )
    active_model = get_active_model_version(conn)

    recent_checks = query_history(conn, page=1, page_size=8)["items"]
    recent_reports = query_reports(conn, page=1, page_size=8)["items"]

    return {
        "total_urls_checked": total_checks,
        "unique_urls_checked": unique_urls,
        "total_phishing": total_phishing,
        "total_safe": total_safe,
        "total_suspicious": total_suspicious,
        "total_reports": total_reports,
        "pending_reports": pending_reports,
        "active_model_version": active_model["version_name"] if active_model else None,
        "recent_checks": recent_checks,
        "recent_reports": recent_reports,
    }
