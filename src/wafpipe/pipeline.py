"""End to end wiring.

``build`` turns a batch of raw lines into the state every later call works
against; ``search`` answers one condition (invalid conditions are rejected
with ``ok=False`` and leave every counter, cache, meter and artifact
untouched); ``summarize`` and ``text`` expose the run summary.

The intake consumes the line iterable once, so a very large batch never has
to be materialised twice by the pipeline itself.
"""

from __future__ import annotations

from . import Meter
from . import cache as cache_mod
from . import index as index_mod
from . import ingest as ingest_mod
from . import query as query_mod
from . import report as report_mod

DEFAULT_CAPACITY = 8


def build(lines, capacity=DEFAULT_CAPACITY, meter=None):
    """Build the state for a batch of raw lines."""
    meter = meter if meter is not None else Meter()

    records, reasons = ingest_mod.parse_lines(lines, meter=meter)
    for position, record in enumerate(records):
        record["id"] = position

    index_obj = index_mod.build(records, meter=meter)
    rejected = sum(reasons.values())

    return {
        "capacity": capacity,
        "records": records,
        "index": index_obj,
        "cache": cache_mod.Cache(capacity),
        # Query accounting uses a meter owned by the state; the optional
        # build meter only covers intake + index construction.
        "meter": Meter(),
        "stats": {
            "accepted": len(records),
            "rejected": rejected,
            "reject_reasons": reasons,
            "requests": 0,
            "hits": 0,
        },
    }


def search(state, spec):
    """Answer one condition.

    Returns ``{"ok": True, "hits": [...]}`` for a valid condition or
    ``{"ok": False, "reason": "..."}`` for a non-compliant condition.  A
    rejected condition performs no work and mutates no state.
    """
    ok, reason = query_mod.validate(spec)
    if not ok:
        return {"ok": False, "reason": reason}

    hits = query_mod.run(
        state["index"],
        state["cache"],
        spec,
        meter=state["meter"],
    )
    stats = state["stats"]
    stats["requests"] += 1
    stats["hits"] += len(hits)
    return {"ok": True, "hits": hits}


def summarize(state):
    """Return the run summary for a state."""
    return report_mod.build(state)


def text(state):
    """Return the rendered run summary for a state."""
    return report_mod.render(report_mod.build(state))
