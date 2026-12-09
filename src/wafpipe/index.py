"""Key index over accepted records.

The index keeps compact columns next to the rule postings so a lookup never
walks the whole payload list:

* ``postings[rule]`` holds the accepted ids of that rule in arrival order;
* ``buckets[rule][rank]`` splits those ids by severity rank, so a severity
  floor only visits the ranks at or above the floor;
* ``ts`` / ``sev`` / ``mcodes`` are per-id columns; ``vocab`` and ``methods``
  are the canonical string tables used to decode them.

Persistence uses a small deterministic length-prefixed binary container
(LEB128 varints, delta timestamps, packed severity/method byte).  It is a
pure function of the index content: serialising a restored index yields the
exact original bytes, and two independently built indexes for the same lines
serialize identically.  No clock or randomness participates.
"""

from __future__ import annotations

from . import Meter

LEVELS = ("notice", "warn", "block", "deny")

_RANK = {name: position for position, name in enumerate(LEVELS)}

_MAGIC = b"WAF1"
_VERSION = 1


def severity_rank(severity):
    """Numeric rank for a severity name; unknown names sort with the lowest."""
    return _RANK.get(severity, 0)


def build(records, meter=None):
    """Build the columnar index; one unit is charged per record filed."""
    meter = meter if meter is not None else Meter()

    vocab = sorted({record["rule"] for record in records})
    rule_code = {name: index for index, name in enumerate(vocab)}
    methods = sorted({record["method"] for record in records})
    method_code = {name: index for index, name in enumerate(methods)}

    ts_column = []
    sev_column = []
    method_column = []
    rule_column = []
    postings = {name: [] for name in vocab}
    buckets = {name: [[] for _ in LEVELS] for name in vocab}

    for record in records:
        meter.charge(1)
        pid = int(record["id"])
        rank = severity_rank(record["severity"])
        ts_column.append(int(record["ts"]))
        sev_column.append(rank)
        method_column.append(method_code[record["method"]])
        rule_column.append(rule_code[record["rule"]])
        postings[record["rule"]].append(pid)
        buckets[record["rule"]][rank].append(pid)

    return {
        "version": _VERSION,
        "n": len(records),
        "vocab": vocab,
        "methods": methods,
        "ts": ts_column,
        "sev": sev_column,
        "mcodes": method_column,
        "rcodes": rule_column,
        "postings": postings,
        "buckets": buckets,
    }


# ---------------------------------------------------------------------------
# Compact binary codec
# ---------------------------------------------------------------------------

def _encode_varint(value):
    if value < 0:
        raise ValueError("varint cannot encode negative values")
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _decode_varint(data, offset):
    result = 0
    shift = 0
    while True:
        if offset >= len(data):
            raise ValueError("truncated varint")
        byte = data[offset]
        offset += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result, offset
        shift += 7
        if shift > 63:
            raise ValueError("varint too large")


def _write_string(buf, text):
    raw = text.encode("utf-8")
    buf += _encode_varint(len(raw))
    buf += raw


def _read_string(data, offset):
    length, offset = _decode_varint(data, offset)
    end = offset + length
    if end > len(data):
        raise ValueError("truncated string")
    return data[offset:end].decode("utf-8"), end


def serialize(index):
    """Write the index out as deterministic bytes."""
    vocab = list(index["vocab"])
    methods = list(index["methods"])
    ts_column = index["ts"]
    sev_column = index["sev"]
    method_column = index["mcodes"]
    postings = index["postings"]
    count = int(index.get("n", len(ts_column)))

    buf = bytearray(_MAGIC)
    buf.append(_VERSION)
    buf += _encode_varint(count)

    buf += _encode_varint(len(vocab))
    for name in vocab:
        _write_string(buf, name)

    buf += _encode_varint(len(methods))
    for name in methods:
        _write_string(buf, name)

    base = min(ts_column) if ts_column else 0
    buf += _encode_varint(base)

    for name in vocab:
        ids = postings.get(name, [])
        buf += _encode_varint(len(ids))
        for pid in ids:
            buf += _encode_varint(int(pid))

    for pid in range(count):
        delta = int(ts_column[pid]) - base
        buf += _encode_varint(delta)
        # Severity rank is a tiny fixed enum; the method code is varint so a
        # batch with many distinct method strings cannot overflow a bitfield.
        buf.append(int(sev_column[pid]) & 0xFF)
        buf += _encode_varint(int(method_column[pid]))

    return bytes(buf)


def deserialize(data):
    """Rebuild an index from :func:`serialize` output."""
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError("index payload must be bytes")
    data = bytes(data)
    if len(data) < len(_MAGIC) or data[: len(_MAGIC)] != _MAGIC:
        raise ValueError("unknown index payload")
    offset = len(_MAGIC)
    version = data[offset]
    offset += 1
    if version != _VERSION:
        raise ValueError("unsupported index version")

    count, offset = _decode_varint(data, offset)

    rule_count, offset = _decode_varint(data, offset)
    vocab = []
    for _ in range(rule_count):
        name, offset = _read_string(data, offset)
        vocab.append(name)

    method_count, offset = _decode_varint(data, offset)
    methods = []
    for _ in range(method_count):
        name, offset = _read_string(data, offset)
        methods.append(name)

    base, offset = _decode_varint(data, offset)

    postings = {name: [] for name in vocab}
    rule_column = [-1] * count
    for rule_code, name in enumerate(vocab):
        id_count, offset = _decode_varint(data, offset)
        ids = []
        for _ in range(id_count):
            pid, offset = _decode_varint(data, offset)
            if pid < 0 or pid >= count:
                raise ValueError("posting id out of range")
            ids.append(pid)
            rule_column[pid] = rule_code
        postings[name] = ids

    ts_column = []
    sev_column = []
    method_column = []
    for _ in range(count):
        delta, offset = _decode_varint(data, offset)
        if offset >= len(data):
            raise ValueError("truncated record column")
        rank = data[offset]
        offset += 1
        method_code, offset = _decode_varint(data, offset)
        if rank >= len(LEVELS) or method_code >= len(methods):
            raise ValueError("decoded severity/method code out of range")
        ts_column.append(base + delta)
        sev_column.append(rank)
        method_column.append(method_code)

    if offset != len(data):
        raise ValueError("trailing bytes in index payload")

    buckets = {name: [[] for _ in LEVELS] for name in vocab}
    for name in vocab:
        for pid in postings[name]:
            buckets[name][sev_column[pid]].append(pid)

    return {
        "version": _VERSION,
        "n": count,
        "vocab": vocab,
        "methods": methods,
        "ts": ts_column,
        "sev": sev_column,
        "mcodes": method_column,
        "rcodes": rule_column,
        "postings": postings,
        "buckets": buckets,
    }
