"""Bounded store for assembled result lists.

The store is keyed by an opaque condition key.  It never grows past
``capacity`` residents: when a new key arrives and the quota is full the
oldest resident (insertion order) is evicted.  ``capacity=0`` disables
retention entirely, so every lookup misses and answers are recomputed.

The cache is a pure performance layer: eviction order and quota never change
the answers, because :mod:`wafpipe.query` only ever stores canonical, fully
filtered and ordered result lists and hands callers fresh copies.
"""

from __future__ import annotations


class Cache:
    """A small key/value store with a strict bounded resident count."""

    def __init__(self, capacity=8):
        self.capacity = int(capacity)
        self._data = {}
        self.hits = 0
        self.misses = 0

    def get(self, key):
        if key in self._data:
            self.hits += 1
            return self._data[key]
        self.misses += 1
        return None

    def put(self, key, value):
        if self.capacity <= 0:
            return
        if key in self._data:
            self._data[key] = value
            return
        while len(self._data) >= self.capacity:
            oldest = next(iter(self._data))
            del self._data[oldest]
        self._data[key] = value

    def stats(self):
        return {
            "hits": self.hits,
            "misses": self.misses,
            "size": len(self._data),
        }

    def keys(self):
        return sorted(self._data, key=repr)
