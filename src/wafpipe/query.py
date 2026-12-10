"""Condition validation and hit assembly.

A condition is ``{"rule", "min_severity", "limit"}`` and nothing else.  It is
validated strictly before any state is touched, so a malformed condition costs
a rejection and leaves requests, hits and the store untouched.

Assembly reads the pre-ordered hit ids the index keeps per rule and severity
floor and materialises only the entries it returns.  The store keeps the id
lists, never the returned payload, and every call hands back a fresh list of
fresh hit dicts, so a caller mutating its answer cannot change the next answer.
"""

from __future__ import annotations

import re

from . import LEVELS, Meter

LIMIT_MAX = 50

_RULE = re.compile(r"[a-z]{2,8}-[0-9]{3,5}\Z")
_SPEC_KEYS = frozenset(("rule", "min_severity", "limit"))


def validate(spec):
    """Return ``(ok, reason)`` for a condition."""
    if not isinstance(spec, dict):
        return False, "bad_spec"
    if set(spec) != _SPEC_KEYS:
        return False, "bad_spec"
    key = spec.get("rule")
    if not isinstance(key, str) or not _RULE.match(key):
        return False, "bad_rule"
    severity = spec.get("min_severity")
    if not isinstance(severity, str) or severity not in LEVELS:
        return False, "bad_severity"
    limit = spec.get("limit")
    if isinstance(limit, bool) or not isinstance(limit, int):
        return False, "bad_limit"
    if limit < 1 or limit > LIMIT_MAX:
        return False, "bad_limit"
    return True, ""


def _hit(record):
    return {
        "id": record["id"],
        "ts": record["ts"],
        "rule": record["rule"],
        "severity": record["severity"],
        "method": record["method"],
    }


def run(index, cache, spec, meter=None):
    """Assemble the hits for an already validated condition."""
    meter = meter if meter is not None else Meter()
    key = spec["rule"]
    limit = spec["limit"]
    floor = LEVELS.index(spec["min_severity"])
    cache_key = (key, floor, limit)
    ids = cache.get(cache_key)
    if ids is None:
        floors = index["hits"].get(key)
        if floors is None:
            ids = ()
        else:
            ids = tuple(floors[floor][:limit])
        meter.charge(1 + len(ids))
        cache.put(cache_key, ids)
    else:
        meter.charge(0)
    records = index["records"]
    return [_hit(records[record_id]) for record_id in ids]
