"""Key index over accepted records.

The index keeps the record payloads next to the key postings and, per rule and
severity floor, the hit ids already ordered newest first.  A lookup therefore
only materialises the records it is about to return: no candidate scan and no
second ordering pass per condition.

Serialisation writes the structure as a compact, deterministic payload: small
integer columns, string tables and zlib.  Deserialising it and serialising it
again reproduces the original bytes exactly.
"""

from __future__ import annotations

import json
import zlib

from . import RANK, Meter

LEVELS = ("notice", "warn", "block", "deny")

_RANK = RANK

_MAGIC = "WA21"
_FLOORS = len(LEVELS)


def severity_rank(severity):
    """Numeric rank for a severity name; unknown names sort with the lowest."""
    return _RANK.get(severity, 0)


def _structure(records, postings):
    records = list(records)
    ranks = [severity_rank(record["severity"]) for record in records]
    by_sev = {rank: [] for rank in range(_FLOORS)}
    for record, rank in zip(records, ranks):
        by_sev[rank].append(record["id"])

    # Per rule and per floor, ids ordered newest first.  ``postings`` gives the
    # rule membership; the record payload supplies the timestamp.
    by_id = {record["id"]: record for record in records}

    hits = {}
    for rule, ids in postings.items():
        ordered = sorted(
            ((by_id[record_id]["ts"], record_id) for record_id in ids),
            key=lambda pair: (-pair[0], pair[1]),
        )
        floors = [[] for _ in range(_FLOORS)]
        for _ts, record_id in ordered:
            rank = severity_rank(by_id[record_id]["severity"])
            # The id is eligible for every floor at or below its own rank.
            for floor in range(rank + 1):
                floors[floor].append(record_id)
        hits[rule] = floors

    return {
        "records": records,
        "ranks": ranks,
        "by_sev": by_sev,
        "postings": postings,
        "vocab": sorted(postings),
        "hits": hits,
    }


def build(records, meter=None):
    """Build the index.

    Filing the postings is the build work; ``ingest`` already charged for
    reading each record, so the index does not charge a second pass and the
    accounting stays a per-line charge plus a per-accepted-record charge.
    """
    meter = meter if meter is not None else Meter()
    postings = {}
    for record in records:
        postings.setdefault(record["rule"], []).append(record["id"])
    return _structure(records, postings)


def _columns(index):
    """Deterministic column tables for :func:`serialize`."""
    records = index["records"]
    rules = sorted(index["postings"])
    severities = sorted({record["severity"] for record in records})
    methods = sorted({record["method"] for record in records})
    paths = sorted({record["path"] for record in records})
    notes = sorted({record["note"] for record in records})
    rule_at = {name: position for position, name in enumerate(rules)}
    severity_at = {name: position for position, name in enumerate(severities)}
    method_at = {name: position for position, name in enumerate(methods)}
    path_at = {name: position for position, name in enumerate(paths)}
    note_at = {name: position for position, name in enumerate(notes)}

    ids = [record["id"] for record in records]
    implicit = ids == list(range(len(records)))
    stamps = []
    previous = 0
    for record in records:
        stamps.append(record["ts"] - previous)
        previous = record["ts"]
    return {
        "i": None if implicit else ids,
        "t": stamps,
        "k": [rule_at[record["rule"]] for record in records],
        "s": [severity_at[record["severity"]] for record in records],
        "e": [method_at[record["method"]] for record in records],
        "p": [path_at[record["path"]] for record in records],
        "n": [note_at[record["note"]] for record in records],
        "a": rules,
        "b": severities,
        "c": methods,
        "d": paths,
        "f": notes,
    }


def serialize(index):
    """Write the index out as compressed, deterministic bytes."""
    payload = _columns(index)
    payload["m"] = _MAGIC
    text = json.dumps(payload, separators=(",", ":"), sort_keys=True)
    return zlib.compress(text.encode("utf-8"), 9)


def deserialize(data):
    """Rebuild an index from :func:`serialize` output."""
    payload = json.loads(zlib.decompress(data).decode("utf-8"))
    if payload.get("m") != _MAGIC:
        raise ValueError("unknown index payload")
    rules = payload["a"]
    severities = payload["b"]
    methods = payload["c"]
    paths = payload["d"]
    notes = payload["f"]
    stamps = payload["t"]
    ids = payload["i"]
    records = []
    previous = 0
    for position, (rule_index, severity_index, method_index, path_index, note_index) in enumerate(
        zip(payload["k"], payload["s"], payload["e"], payload["p"], payload["n"])
    ):
        previous += stamps[position]
        records.append(
            {
                "id": position if ids is None else ids[position],
                "ts": previous,
                "rule": rules[rule_index],
                "severity": severities[severity_index],
                "method": methods[method_index],
                "path": paths[path_index],
                "note": notes[note_index],
            }
        )
    postings = {}
    for record in records:
        postings.setdefault(record["rule"], []).append(record["id"])
    return _structure(records, postings)
