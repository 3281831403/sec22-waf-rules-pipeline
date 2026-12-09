"""Condition validation and hit assembly.

A condition is exactly ``{"rule": str, "min_severity": str, "limit": int}``.
Validation is strict: the key set must match the contract, the rule must use
the collector rule grammar, the severity must be one of the four canonical
names and ``limit`` a plain int in ``[1, LIMIT_MAX]`` (booleans are not ints
here).  Invalid conditions are rejected by the caller before any state
changes.

For a valid condition the index answers from per-rule severity buckets: only
ranks at or above the floor are visited, candidates are ordered newest first
with acceptance id as the tie breaker, and the limit is applied AFTER the
floor -- matching the independent reference reader.  The assembled answer is
cached as a canonical list; every call returns fresh list and dict objects so
a caller mutating the returned value cannot influence later answers.
"""

from __future__ import annotations

import re

from . import Meter
from .ingest import _KEY

LEVELS = ("notice", "warn", "block", "deny")
RANK = {name: position for position, name in enumerate(LEVELS)}
LIMIT_MAX = 50

_SPEC_KEYS = frozenset(("rule", "min_severity", "limit"))


def validate(spec):
    """Return ``(ok, reason)`` for a condition."""
    if not isinstance(spec, dict):
        return False, "bad_spec"
    if frozenset(spec.keys()) != _SPEC_KEYS:
        return False, "bad_spec"
    key = spec.get("rule")
    if not isinstance(key, str) or not _KEY.match(key):
        return False, "bad_rule"
    severity = spec.get("min_severity")
    if not isinstance(severity, str) or severity not in RANK:
        return False, "bad_severity"
    limit = spec.get("limit")
    if isinstance(limit, bool) or not isinstance(limit, int):
        return False, "bad_limit"
    if limit < 1 or limit > LIMIT_MAX:
        return False, "bad_limit"
    return True, ""


def _make_hit(index, pid, rule):
    return {
        "id": pid,
        "ts": index["ts"][pid],
        "rule": rule,
        "severity": LEVELS[index["sev"][pid]],
        "method": index["methods"][index["mcodes"][pid]],
    }


def run(index, cache, spec, meter=None):
    """Assemble the hits for an already validated condition.

    Returns a freshly built list of fresh hit dicts.  Meter units are charged
    only for the cold traversal: one per candidate record examined and one per
    emitted hit assembled.  Cache hits copy the canonical answer without
    additional traversal charges.
    """
    meter = meter if meter is not None else Meter()
    rule = spec["rule"]
    floor = RANK[spec["min_severity"]]
    limit = spec["limit"]

    cache_key = (rule, spec["min_severity"], limit)
    cached = cache.get(cache_key)
    if cached is not None:
        return [dict(hit) for hit in cached]

    candidates = []
    rule_buckets = index["buckets"].get(rule)
    if rule_buckets is not None:
        for rank in range(floor, len(LEVELS)):
            for pid in rule_buckets[rank]:
                meter.charge(1)
                candidates.append((index["ts"][pid], pid))

    candidates.sort(key=lambda item: (-item[0], item[1]))

    hits = []
    for _ts, pid in candidates[:limit]:
        meter.charge(1)
        hits.append(_make_hit(index, pid, rule))

    cache.put(cache_key, hits)
    return [dict(hit) for hit in hits]
