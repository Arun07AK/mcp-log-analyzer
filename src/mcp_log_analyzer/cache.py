"""LRU cache for parsed log results.

Caches parsed entries keyed by (file_path, mtime, size, max_lines)
so repeated queries on the same unchanged file skip re-parsing.
"""

from __future__ import annotations

import threading
from collections import OrderedDict
from pathlib import Path
from typing import Optional

from .models import LogEntry
from .parsers.base import BaseParser

CacheKey = tuple[str, float, int, int]  # (path, mtime, size, max_lines)
CacheValue = tuple[BaseParser, list[LogEntry]]  # (parser, entries)


class ParseCache:
    """Thread-safe LRU cache for parsed log file results."""

    def __init__(self, max_entries: int = 32, max_lines: int = 200_000):
        """Limit the cache to max_entries files and max_lines lines in total.

        A line takes about 2 KB, so the default is about 400 MB.
        """
        self._max = max_entries
        self._max_lines = max_lines
        self._cache: OrderedDict[CacheKey, CacheValue] = OrderedDict()
        self._lock = threading.Lock()

    def make_key(self, file_path: str, max_lines: int) -> Optional[CacheKey]:
        """Build a cache key from file metadata. Returns None if file doesn't exist."""
        try:
            p = Path(file_path).expanduser().resolve()
            stat = p.stat()
            return (str(p), stat.st_mtime, stat.st_size, max_lines)
        except (OSError, ValueError):
            return None

    def get(self, file_path: str, max_lines: int) -> Optional[CacheValue]:
        """Look up cached parse results. Returns None on miss."""
        key = self.make_key(file_path, max_lines)
        if key is None:
            return None

        with self._lock:
            if key in self._cache:
                self._cache.move_to_end(key)
                return self._cache[key]
        return None

    def put(
        self,
        file_path: str,
        max_lines: int,
        parser: BaseParser,
        entries: list[LogEntry],
        key: Optional[CacheKey] = None,
    ) -> None:
        """Store parsed results in cache.

        Pass the key made before reading if the file may have changed since.
        """
        key = key or self.make_key(file_path, max_lines)
        if key is None:
            return

        with self._lock:
            # A changed file never matches its old key again, so drop those entries
            for old in [k for k in self._cache if k[0] == key[0] and k[1:3] != key[1:3]]:
                del self._cache[old]
            self._cache[key] = (parser, entries)
            self._cache.move_to_end(key)

            # The newest entry stays even if it is over the limit by itself
            lines = sum(len(cached) for _, cached in self._cache.values())
            while len(self._cache) > 1 and (len(self._cache) > self._max or lines > self._max_lines):
                _, (_, dropped) = self._cache.popitem(last=False)
                lines -= len(dropped)

    def invalidate(self, file_path: str) -> None:
        """Remove all cached entries for a given file path."""
        try:
            resolved = str(Path(file_path).expanduser().resolve())
        except (OSError, ValueError):
            return

        with self._lock:
            keys_to_remove = [k for k in self._cache if k[0] == resolved]
            for k in keys_to_remove:
                del self._cache[k]

    def clear(self) -> None:
        """Clear all cached entries."""
        with self._lock:
            self._cache.clear()

    @property
    def size(self) -> int:
        """Number of entries currently in cache."""
        with self._lock:
            return len(self._cache)


# Module-level singleton
_cache = ParseCache()


def get_cache() -> ParseCache:
    """Return the module-level cache instance."""
    return _cache
