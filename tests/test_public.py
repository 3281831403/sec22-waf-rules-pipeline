"""Public checks for the 应用防火墙事件 pipeline.

The batch below is generated deterministically so a failure is reproducible.
Nothing here measures a budget; it pins the contract that the counted targets
are built on: what a batch reports about itself, what a hit looks like, how the
severity floor narrows a result, and that a malformed segment never reaches the
payload list.
"""

from __future__ import annotations

import json
import random
import re

from wafpipe import pipeline

LEVELS = ("notice", "warn", "block", "deny")
KEYS = (('sqli-1001', 'xss-1002', 'lfi-1003', 'rce-1004', 'ssrf-1005', 'xxe-1006', 'csrf-1007', 'open-1008', 'traverse-1009', 'shell-1010', 'proto-1011', 'botnet-1012'))
E1S = (('GET', 'POST', 'PUT', 'DELETE', 'HEAD', 'GET', 'POST', 'DELETE'))
E2S = (('/index.html', '/api/v1/login', '/api/v1/order', '/admin/panel', '/static/app.js', '/search', '/upload', '/checkout/pay'))
MSGS = (('拦截', '放行', '挑战', '观察', '限速', '重写', '记录', '隔离'))
WEIGHTS = (0.35, 0.35, 0.2, 0.1)
RANK = {name: position for position, name in enumerate(LEVELS)}

MSG_MAX = 110
E1_MAX = 6
E2_OK = "/index.html"
BAD_KEYS = (('badrule', 'X-1', ''))
BAD_E1 = (('PATCH', 'get', ''))
BAD_E2 = (('index.html', '/bad path', ''))
KEY = "rule"
E1 = "method"
E2 = "path"
MSG = "note"

_TS = re.compile(r"[0-9]{10}\Z")
_KEY = re.compile(r"[a-z]{2,8}-[0-9]{3,5}\Z")
_E1 = re.compile(r"GET|POST|PUT|DELETE|HEAD\Z")
_E2 = re.compile(r"/[A-Za-z0-9._~/-]{0,79}\Z")


def row(ts, key, level, e1, e2, msg):
    return "%s|%s|%s|%s|%s|%s" % (ts, key, level, e1, e2, msg)


def make_lines(seed, n):
    """Deterministic batch of well formed segments."""
    rng = random.Random(seed)
    stamp = 1700000000
    lines = []
    for _ in range(n):
        stamp += rng.randint(17, 57)
        level = rng.choices(LEVELS, weights=WEIGHTS)[0]
        if rng.random() < 0.15:
            level = level.upper()
        key = rng.choice(KEYS)
        if False and rng.random() < 0.15:
            key = key.upper()
        e1 = rng.choice(E1S)
        e2 = rng.choice(E2S)
        msg = "%s %s" % (rng.choice(MSGS), rng.choice(MSGS))
        lines.append(row(stamp, key, level, e1, e2, msg))
    return lines


def bad_lines():
    """Ten malformed segments covering the rejection reasons."""
    good = row(1700000000, KEYS[0], LEVELS[0], E1S[0], E2_OK, "clean text")
    return [
        "not-a-log-line",
        good.rsplit("|", 1)[0],
        good + "|extra",
        row(170000000, KEYS[0], LEVELS[0], E1S[0], E2_OK, "clean text"),
        row(1500000000, KEYS[0], LEVELS[0], E1S[0], E2_OK, "clean text"),
        row(1700000000, KEYS[0], "fatal", E1S[0], E2_OK, "clean text"),
        row(1700000000, BAD_KEYS[0], LEVELS[0], E1S[0], E2_OK, "clean text"),
        row(1700000000, KEYS[0], LEVELS[0], BAD_E1[0], E2_OK, "clean text"),
        row(1700000000, KEYS[0], LEVELS[0], E1S[0], E2_OK, ""),
        row(1700000000, KEYS[0], LEVELS[0], E1S[0], E2_OK, "x" * (MSG_MAX + 1)),
    ]


def parse_reference(lines):
    """Independent reading of the batch, used as ground truth."""
    records = []
    for line in lines:
        parts = line.strip().split("|")
        if len(parts) != 6:
            continue
        ts_text, key, level, e1, e2, msg = parts
        if not _TS.match(ts_text):
            continue
        if not 1600000000 <= int(ts_text) <= 1900000000:
            continue

        if not _KEY.match(key):
            continue
        level = level.lower()
        if level not in RANK:
            continue
        if not _E1.match(e1) or len(e1) > E1_MAX:
            continue
        if not _E2.match(e2):
            continue
        e2_value = e2
        msg = " ".join(msg.split())
        if not msg or len(msg) > MSG_MAX:
            continue
        records.append(
            {
                "id": len(records),
                "ts": int(ts_text),
                KEY: key,
                "severity": level,
                E1: e1,
                E2: e2_value,
                MSG: msg,
            }
        )
    return records


def reference_hits(lines, spec):
    records = parse_reference(lines)
    floor = RANK[spec["min_severity"]]
    hits = [
        {"id": r["id"], "ts": r["ts"], KEY: r[KEY], "severity": r["severity"], E1: r[E1]}
        for r in records
        if r[KEY] == spec[KEY] and RANK[r["severity"]] >= floor
    ]
    hits.sort(key=lambda item: (-item["ts"], item["id"]))
    return hits[: spec["limit"]]


def busiest_key(lines):
    counts = {}
    for record in parse_reference(lines):
        counts[record[KEY]] = counts.get(record[KEY], 0) + 1
    return max(sorted(counts), key=lambda name: counts[name])


def test_batch_counts_clean_and_malformed():
    lines = make_lines(11, 46) + bad_lines()
    state = pipeline.build(lines)
    report = pipeline.summarize(state)
    assert report["accepted"] == 46
    assert report["rejected"] == 10
    assert report["records"] == 46
    assert sum(report["reject_reasons"].values()) == 10


def test_hit_shape_and_order():
    lines = make_lines(12, 120)
    state = pipeline.build(lines)
    spec = {KEY: busiest_key(lines), "min_severity": LEVELS[0], "limit": 5}
    answer = pipeline.search(state, spec)
    assert answer["ok"] is True
    hits = answer["hits"]
    assert isinstance(hits, list)
    assert len(hits) == 5
    for hit in hits:
        assert set(hit) == {"id", "ts", KEY, "severity", E1}
        assert isinstance(hit["id"], int) and not isinstance(hit["id"], bool)
        assert hit["severity"] in RANK
    order = [(-hit["ts"], hit["id"]) for hit in hits]
    assert order == sorted(order)


def test_severity_floor_narrows_result():
    lines = make_lines(13, 140)
    state = pipeline.build(lines)
    spec = {KEY: busiest_key(lines), "min_severity": LEVELS[2], "limit": 10}
    got = [hit["id"] for hit in pipeline.search(state, spec)["hits"]]
    want = [hit["id"] for hit in reference_hits(lines, spec)]
    assert got == want
    assert all(
        RANK[hit["severity"]] >= RANK[LEVELS[2]]
        for hit in pipeline.search(state, spec)["hits"]
    )


def test_malformed_segments_do_not_reach_payload():
    good = make_lines(14, 24)
    lines = good[:12] + bad_lines() + good[12:]
    state = pipeline.build(lines)
    report = pipeline.summarize(state)
    assert report["accepted"] == 24
    assert report["rejected"] == 10
    assert report["records"] == 24


def test_summary_schema_complete():
    lines = make_lines(15, 40)
    state = pipeline.build(lines)
    report = pipeline.summarize(state)
    expected = {
        "accepted",
        "rejected",
        "reject_reasons",
        "records",
        "rules",
        "requests",
        "hits",
        "cache_hits",
        "cache_misses",
        "top_paths",
        "version",
    }
    assert set(report) == expected
    assert report["version"] == "1"
    assert report["accepted"] == 40
    assert isinstance(report["top_paths"], list)
    assert len(report["top_paths"]) <= 3
    rendered = pipeline.text(state)
    assert json.loads(rendered)["accepted"] == 40
