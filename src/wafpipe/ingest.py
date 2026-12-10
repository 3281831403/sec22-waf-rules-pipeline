"""Intake for raw 应用防火墙事件 output.

The collector hands over one text line per event, six pipe separated segments:
timestamp, 规则, severity, 方法, 路径 and 备注.  Intake validates the
documented shape strictly: a line must carry exactly six segments, a ten digit
timestamp inside the supported window, a lower case 规则 code, a severity name,
a known upper case 方法 and a path with no spaces.  Anything else is dropped
with a reason code and never becomes a record, so a malformed segment cannot
reach a payload list or a summary.

A line is charged one unit for the split; an accepted line is charged one more
unit for assembling its record.  A row that fails validation therefore costs a
single unit and a normal row costs two.
"""

from __future__ import annotations

import re

from . import LEVELS, RANK, Meter

MSG_MAX = 110
E1_MAX = 6
TS_MIN = 1600000000
TS_MAX = 1900000000

_TS = re.compile(r"[0-9]{10}\Z")
_KEY = re.compile(r"[a-z]{2,8}-[0-9]{3,5}\Z")
_E1 = re.compile(r"GET|POST|PUT|DELETE|HEAD\Z")
_E2 = re.compile(r"/[A-Za-z0-9._~/-]{0,79}\Z")


def clean_message(message):
    """Collapse runs of whitespace inside a message."""
    return " ".join(message.split())


def _drop(reasons, code):
    reasons[code] = reasons.get(code, 0) + 1


def _share(pool, text):
    """Return the pooled instance of ``text`` so equal fields share storage."""
    same = pool.get(text)
    if same is None:
        pool[text] = text
        return text
    return same


def parse_lines(lines, meter=None):
    """Split raw lines into records.

    Returns ``(records, reasons)``.  ``reasons`` maps a short code to the number
    of lines dropped for it; ids are assigned in acceptance order starting at 0.
    """
    meter = meter if meter is not None else Meter()
    records = []
    reasons = {}
    pool = {}
    for line in lines:
        meter.charge(1)
        parts = line.strip().split("|")
        if len(parts) != 6:
            _drop(reasons, "bad_fields")
            continue
        ts_text, key, severity, method, path, message = parts
        if not _TS.match(ts_text):
            _drop(reasons, "bad_timestamp")
            continue
        stamp = int(ts_text)
        if not TS_MIN <= stamp <= TS_MAX:
            _drop(reasons, "bad_timestamp")
            continue
        if not _KEY.match(key):
            _drop(reasons, "bad_rule")
            continue
        severity = severity.lower()
        if severity not in RANK:
            _drop(reasons, "bad_severity")
            continue
        if not _E1.match(method) or len(method) > E1_MAX:
            _drop(reasons, "bad_method")
            continue
        if not _E2.match(path):
            _drop(reasons, "bad_path")
            continue
        message = clean_message(message)
        if not message or len(message) > MSG_MAX:
            _drop(reasons, "bad_note")
            continue
        records.append(
            {
                "id": len(records),
                "ts": stamp,
                "rule": _share(pool, key),
                "severity": _share(pool, severity),
                "method": _share(pool, method),
                "path": _share(pool, path),
                "note": _share(pool, message),
            }
        )
        meter.charge(1)  # assembling the accepted record
    return records, reasons
