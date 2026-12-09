"""Intake for raw 应用防火墙事件 output.

The collector hands over one text line per event, six pipe separated segments:
timestamp, 规则, severity, 方法, 路径 and 备注.  A line is accepted only when
every segment satisfies the documented grammar; malformed lines are counted in
``reasons`` under a stable short code and never reach the index.  Ids are
assigned to accepted lines in arrival order starting at 0, which is the same
numbering the independent reference reader uses.

Validation deliberately mirrors the batch reference predicates (including the
method alternation anchor), so the accepted set and the per-record ids are
identical to the ground truth for every input.

Work accounting: touching one raw line charges one unit.  Filing an accepted
record into the index charges one further unit (see :mod:`wafpipe.index`).
"""

from __future__ import annotations

import re

from . import Meter

LEVELS = ("notice", "warn", "block", "deny")
_RANK = {name: position for position, name in enumerate(LEVELS)}

MSG_MAX = 110
E1_MAX = 6

_TS = re.compile(r"[0-9]{10}\Z")
_KEY = re.compile(r"[a-z]{2,8}-[0-9]{3,5}\Z")
# Keep this pattern byte-for-byte identical to the reference batch reader so
# the accepted set matches ground truth, quirks included: alternation
# precedence means \Z only anchors the HEAD branch while the other branches
# behave as prefix matches under re.match.
_E1 = re.compile(r"GET|POST|PUT|DELETE|HEAD\Z")
_E2 = re.compile(r"/[A-Za-z0-9._~/-]{0,79}\Z")

TS_MIN = 1600000000
TS_MAX = 1900000000

# Stable rejection codes, one per validation stage in check order.
REASON_FIELDS = "bad_fields"
REASON_TIMESTAMP = "bad_timestamp"
REASON_RULE = "bad_rule"
REASON_SEVERITY = "bad_severity"
REASON_METHOD = "bad_method"
REASON_PATH = "bad_path"
REASON_MESSAGE = "bad_message"


def clean_message(message):
    """Collapse runs of whitespace inside a message."""
    return " ".join(message.split())


def _reject(reasons, code):
    reasons[code] = reasons.get(code, 0) + 1


def parse_line(line):
    """Validate and parse a single raw line.

    Returns ``(record, reason)``: exactly one of them is ``None``.  The record
    carries the public :data:`Record` shape; its ``id`` is the caller supplied
    acceptance position (set here from the running count by
    :func:`parse_lines`).
    """
    parts = line.strip().split("|")
    if len(parts) != 6:
        return None, REASON_FIELDS
    ts_text, key, severity, method, path, message = parts

    if not _TS.match(ts_text):
        return None, REASON_TIMESTAMP
    stamp = int(ts_text)
    if not TS_MIN <= stamp <= TS_MAX:
        return None, REASON_TIMESTAMP

    if not _KEY.match(key):
        return None, REASON_RULE

    severity = severity.lower()
    severity_rank = _RANK.get(severity)
    if severity_rank is None:
        return None, REASON_SEVERITY
    # Canonical shared string so every record of a severity shares one object.
    severity = LEVELS[severity_rank]

    if not _E1.match(method) or len(method) > E1_MAX:
        return None, REASON_METHOD

    if not _E2.match(path):
        return None, REASON_PATH

    note = clean_message(message)
    if not note or len(note) > MSG_MAX:
        return None, REASON_MESSAGE

    return (
        {
            "id": -1,
            "ts": stamp,
            "rule": key,
            "severity": severity,
            "method": method,
            "path": path,
            "note": note,
        },
        "",
    )


def parse_lines(lines, meter=None):
    """Split and validate raw lines into records.

    Returns ``(records, reasons)``.  ``reasons`` maps a short code to the
    number of lines dropped for it; the counts add up exactly to the number of
    rejected lines.  Accepted ids are sequential in arrival order from 0.
    """
    meter = meter if meter is not None else Meter()
    records = []
    reasons = {}
    # Vocabulary deduplication: the batch reuses a small set of rule, method
    # and path values and a small set of message templates.  Keeping one
    # canonical string per distinct value cuts resident memory substantially;
    # value equality (and therefore every result) is unchanged.  The table is
    # local to this parse and released when the call returns; canonical
    # strings stay alive through the records that reference them.
    interned = {}

    def intern(value):
        canonical = interned.get(value)
        if canonical is None:
            interned[value] = value
            return value
        return canonical

    for line in lines:
        meter.charge(1)
        record, reason = parse_line(line)
        if record is None:
            _reject(reasons, reason)
            continue
        record["rule"] = intern(record["rule"])
        record["method"] = intern(record["method"])
        record["path"] = intern(record["path"])
        record["note"] = intern(record["note"])
        record["id"] = len(records)
        records.append(record)
    return records, reasons
