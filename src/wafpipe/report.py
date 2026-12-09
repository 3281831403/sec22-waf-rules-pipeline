"""Run summary.

The summary is the only thing most operators look at, so it stays small and
flat: the exact eleven columns of the public contract.  It is fully
deterministic -- no clock, no randomness -- so rebuilding the same batch
produces byte-identical text.  ``top_paths`` lists at most the three busiest
accepted paths, most frequent first with first-appearance order breaking
ties.
"""

from __future__ import annotations

import json
from collections import Counter

from . import __version__


def _top_paths(records, limit=3):
    counts = Counter()
    first_seen = {}
    for position, record in enumerate(records):
        path = record.get("path")
        if path not in counts:
            first_seen[path] = position
        counts[path] += 1
    ranked = sorted(counts, key=lambda path: (-counts[path], first_seen[path]))
    return ranked[:limit]


def build(state):
    """Collect the counters for a run (exactly the eleven contract columns)."""
    stats = state["stats"]
    cache = state.get("cache")
    cache_stats = cache.stats() if cache is not None else {"hits": 0, "misses": 0}
    index_obj = state.get("index") or {}

    return {
        "accepted": int(stats.get("accepted", 0)),
        "rejected": int(stats.get("rejected", 0)),
        "reject_reasons": dict(stats.get("reject_reasons", {})),
        "records": int(stats.get("accepted", 0)),
        "rules": len(index_obj.get("vocab", ())),
        "requests": int(stats.get("requests", 0)),
        "hits": int(stats.get("hits", 0)),
        "cache_hits": int(cache_stats.get("hits", 0)),
        "cache_misses": int(cache_stats.get("misses", 0)),
        "top_paths": _top_paths(state.get("records", [])),
        "version": __version__,
    }


def render(report):
    """Render a summary as deterministic JSON text."""
    return json.dumps(report, indent=1)
