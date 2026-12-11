"""Bounded, thread-safe in-memory TTL cache for ML predictions and explanations."""

from __future__ import annotations

import copy
import os
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any, Callable


@dataclass
class _CacheEntry:
    value: dict[str, Any]
    expires_at: float


class PredictionCache:
    """Bounded LRU + TTL cache keyed by normalized URL.

    Notes:
    - Caches ML model predictions and explanations only.
    - Callers MUST evaluate allowlist/blocklist policies before consulting this cache
      so policy updates take immediate effect.
    """

    def __init__(
        self,
        max_size: int | None = None,
        ttl_seconds: float | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        resolved_max = (
            max_size if max_size is not None else int(os.getenv("PHISHING_CACHE_MAX_SIZE", "1000"))
        )
        resolved_ttl = (
            ttl_seconds
            if ttl_seconds is not None
            else float(os.getenv("PHISHING_CACHE_TTL_SECONDS", "300"))
        )
        if resolved_max < 1:
            raise ValueError("max_size must be at least 1.")
        if resolved_ttl <= 0:
            raise ValueError("ttl_seconds must be positive.")

        self.max_size = resolved_max
        self.ttl_seconds = resolved_ttl
        self._clock = clock or time.monotonic
        self._entries: OrderedDict[str, _CacheEntry] = OrderedDict()
        self._lock = threading.RLock()
        self._hits = 0
        self._misses = 0
        self._evictions = 0

    def _purge_expired_locked(self, now: float) -> None:
        expired_keys = [k for k, entry in self._entries.items() if now >= entry.expires_at]
        for key in expired_keys:
            del self._entries[key]

    def get(self, normalized_url: str) -> dict[str, Any] | None:
        """Retrieve a cached prediction if present and unexpired, else None."""
        with self._lock:
            now = self._clock()
            entry = self._entries.get(normalized_url)
            if entry is None:
                self._misses += 1
                return None

            if now >= entry.expires_at:
                del self._entries[normalized_url]
                self._misses += 1
                return None

            self._entries.move_to_end(normalized_url)
            self._hits += 1
            return copy.deepcopy(entry.value)

    def set(self, normalized_url: str, value: dict[str, Any]) -> None:
        """Store a prediction payload under normalized_url, evicting LRU if bounded."""
        with self._lock:
            now = self._clock()
            self._purge_expired_locked(now)

            if normalized_url in self._entries:
                self._entries.move_to_end(normalized_url)
            elif len(self._entries) >= self.max_size:
                self._entries.popitem(last=False)
                self._evictions += 1

            self._entries[normalized_url] = _CacheEntry(
                value=copy.deepcopy(value),
                expires_at=now + self.ttl_seconds,
            )

    def delete(self, normalized_url: str) -> bool:
        """Remove a single URL entry if cached."""
        with self._lock:
            return self._entries.pop(normalized_url, None) is not None

    def clear(self) -> int:
        """Clear all entries from the cache and return how many were removed."""
        with self._lock:
            removed = len(self._entries)
            self._entries.clear()
            return removed

    def stats(self) -> dict[str, Any]:
        """Return live cache metrics after purging expired entries."""
        with self._lock:
            self._purge_expired_locked(self._clock())
            return {
                "size": len(self._entries),
                "max_size": self.max_size,
                "ttl_seconds": self.ttl_seconds,
                "hits": self._hits,
                "misses": self._misses,
                "evictions": self._evictions,
            }
