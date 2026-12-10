"""Run summary.

The summary is the only thing most operators look at, so it stays small and
flat: counters, the store readings and the busiest 路径.  It is rendered with a
readable layout because it is pasted into incident tickets.  Nothing in it
depends on the wall clock or on object identity, so building the same batch
twice renders the same text.
"""

from __future__ import annotations

import json


def _top_paths(records):
    counts = {}
    for record in records:
        counts[record["path"]] = counts.get(record["path"], 0) + 1
    ordered = sorted(counts, key=lambda path: (-counts[path], path))
    return ordered[:3]


def build(state):
    """Collect the counters for a run."""
    stats = state["stats"]
    cache = state.get("cache")
    cache_stats = cache.stats() if cache is not None else {"hits": 0, "misses": 0}
    return {
        "accepted": int(stats.get("accepted", 0)),
        "rejected": int(stats.get("rejected", 0)),
        "reject_reasons": dict(stats.get("reject_reasons", {})),
        "records": int(stats.get("accepted", 0)),
        "rules": len(state.get("index", {}).get("vocab", ())),
        "requests": int(stats.get("requests", 0)),
        "hits": int(stats.get("hits", 0)),
        "cache_hits": int(cache_stats.get("hits", 0)),
        "cache_misses": int(cache_stats.get("misses", 0)),
        "top_paths": _top_paths(state.get("records", ())),
        "version": "1",
    }


def render(report):
    """Render a summary as text."""
    return json.dumps(report, indent=1, sort_keys=True)
