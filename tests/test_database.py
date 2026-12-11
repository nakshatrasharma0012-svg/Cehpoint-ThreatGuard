"""Tests for SQLite database schema initialization and foreign-key integrity."""

import sqlite3

import pytest

from app.database import (
    get_connection,
    init_db,
    record_verdict,
    upsert_model_version,
    upsert_url,
)


def test_init_db_creates_required_tables_and_indexes(tmp_path):
    db_file = tmp_path / "test_phishing.db"
    created_path = init_db(db_file)
    assert created_path == db_file
    assert db_file.exists()

    with get_connection(db_file) as conn:
        tables = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%';"
            ).fetchall()
        }
        assert tables == {"urls", "verdicts", "lists", "reports", "model_versions"}

        indexes = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='index' AND name NOT LIKE 'sqlite_%';"
            ).fetchall()
        }
        assert "idx_urls_hostname" in indexes
        assert "idx_verdicts_url_id_checked_at" in indexes
        assert "idx_lists_type_pattern" in indexes
        assert "idx_reports_url_id_status" in indexes
        assert "idx_model_versions_is_active" in indexes


def test_foreign_key_constraints_and_persistence(tmp_path):
    db_file = tmp_path / "fk_test.db"
    init_db(db_file)

    with get_connection(db_file) as conn:
        # Attempting to insert a verdict for a non-existent url_id must fail
        with pytest.raises(sqlite3.IntegrityError):
            record_verdict(
                conn=conn,
                url_id=9999,
                verdict="SAFE",
                confidence=0.95,
            )

        model_id = upsert_model_version(
            conn=conn,
            version_name="test_v1",
            algorithm="GradientBoostingClassifier",
            artifact_path="models/phishing_gb_model.joblib",
            metrics={"accuracy": 0.95, "precision": 0.94, "recall": 0.92, "f1_score": 0.93},
            is_active=True,
        )
        url_id = upsert_url(conn, url="https://example.com/", hostname="example.com", source="test")
        verdict_id = record_verdict(
            conn=conn,
            url_id=url_id,
            verdict="SAFE",
            confidence=0.98,
            features={"url_length": 20},
            model_version_id=model_id,
        )
        conn.commit()

        row = conn.execute("SELECT * FROM verdicts WHERE id = ?;", (verdict_id,)).fetchone()
        assert row is not None
        assert row["url_id"] == url_id
        assert row["model_version_id"] == model_id
        assert row["verdict"] == "SAFE"

