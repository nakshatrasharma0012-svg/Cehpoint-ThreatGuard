"""Tests for bounded TTL prediction caching and policy-change consistency."""

from fastapi.testclient import TestClient

from app.cache import PredictionCache
from app.database import get_connection
from app.main import app


def test_cache_hit_expiration_and_lru_eviction():
    now = [100.0]
    cache = PredictionCache(max_size=2, ttl_seconds=10.0, clock=lambda: now[0])

    cache.set("https://a.com/", {"verdict": "SAFE"})
    cache.set("https://b.com/", {"verdict": "SAFE"})

    # Accessing a.com refreshes its recency; b.com becomes LRU
    assert cache.get("https://a.com/") == {"verdict": "SAFE"}

    # Adding c.com must evict b.com (bounded max_size=2)
    cache.set("https://c.com/", {"verdict": "PHISHING"})
    assert cache.get("https://b.com/") is None
    assert cache.get("https://a.com/") == {"verdict": "SAFE"}
    assert cache.get("https://c.com/") == {"verdict": "PHISHING"}

    # Advance past TTL -> entries expire
    now[0] += 11.0
    assert cache.get("https://a.com/") is None
    assert cache.get("https://c.com/") is None

    stats = cache.stats()
    assert stats["evictions"] == 1
    assert stats["hits"] == 3
    assert stats["misses"] == 3


def test_api_cache_hits_logging_clear_and_policy_precedence(tmp_path, monkeypatch):
    test_db = tmp_path / "cache_api.db"
    monkeypatch.setenv("PHISHING_DB_PATH", str(test_db))
    monkeypatch.setenv("PHISHING_ADMIN_KEY", "cache-admin-secret")
    headers = {"X-Admin-Key": "cache-admin-secret"}

    with TestClient(app) as client:
        # 1. First request misses cache, runs ML model
        r1 = client.post("/predict", json={"url": "https://google.com/"})
        assert r1.status_code == 200
        assert r1.json()["verdict"] == "SAFE"
        assert r1.json()["cached"] is False

        # 2. Second request hits cache
        r2 = client.post("/predict", json={"url": "https://google.com/"})
        assert r2.status_code == 200
        assert r2.json()["verdict"] == "SAFE"
        assert r2.json()["cached"] is True

        stats = client.get("/cache/stats").json()
        assert stats["size"] == 1
        assert stats["hits"] == 1
        assert stats["misses"] == 1

        # Both requests (including cache hit) must be logged in SQLite verdicts
        with get_connection(test_db) as conn:
            verdict_count = conn.execute("SELECT COUNT(*) FROM verdicts;").fetchone()[0]
        assert verdict_count == 2

        # 3. Adding google.com to BLOCKLIST must immediately override cached SAFE result
        block_resp = client.post(
            "/lists/blocklist",
            headers=headers,
            json={"pattern": "google.com", "reason": "Temporary policy test"},
        )
        assert block_resp.status_code == 201
        entry_id = block_resp.json()["id"]

        r3 = client.post("/predict", json={"url": "https://google.com/"})
        assert r3.status_code == 200
        assert r3.json()["verdict"] == "PHISHING"
        assert r3.json()["verdict_source"] == "BLOCKLIST"
        assert r3.json()["cached"] is False

        # 4. Removing blocklist entry restores cached ML prediction
        client.delete(f"/lists/{entry_id}", headers=headers)
        r4 = client.post("/predict", json={"url": "https://google.com/"})
        assert r4.status_code == 200
        assert r4.json()["verdict"] == "SAFE"
        assert r4.json()["verdict_source"] == "ML_MODEL"
        assert r4.json()["cached"] is True

        # 5. Clearing cache removes entries and next request recomputes
        clear_resp = client.delete("/cache", headers=headers)
        assert clear_resp.status_code == 200
        assert clear_resp.json()["cleared_entries"] == 1

        r5 = client.post("/predict", json={"url": "https://google.com/"})
        assert r5.status_code == 200
        assert r5.json()["cached"] is False
