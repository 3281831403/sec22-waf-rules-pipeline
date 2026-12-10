"""Bounded store for assembled result lists.

The store is keyed by an opaque string the caller builds.  When the store is
full the least recently used resident is dropped, and a repeated read refreshes
that resident's position, so a warm pass over the same conditions keeps its
entries and a burst of distinct conditions cannot grow the store without bound.

Values are handed back exactly as they were stored.
"""

from __future__ import annotations


class Cache:
    """A small least-recently-used key/value store with bounded resident count."""

    __slots__ = ("capacity", "_data", "hits", "misses")

    def __init__(self, capacity=8):
        self.capacity = max(0, int(capacity))
        self._data = {}
        self.hits = 0
        self.misses = 0

    def get(self, key):
        try:
            value = self._data.pop(key)
        except KeyError:
            self.misses += 1
            return None
        self._data[key] = value  # refresh: most recently used goes last
        self.hits += 1
        return value

    def put(self, key, value):
        if self.capacity <= 0:
            return  # zero residents: every answer is assembled and dropped
        if key in self._data:
            self._data.pop(key)
        elif len(self._data) >= self.capacity:
            # oldest resident is the first key.
            del self._data[next(iter(self._data))]
        self._data[key] = value

    def stats(self):
        return {"hits": self.hits, "misses": self.misses, "size": len(self._data)}

    def keys(self):
        return sorted(self._data, key=repr)
