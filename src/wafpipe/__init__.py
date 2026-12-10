"""应用防火墙事件 pipeline.

Stages talk to each other through plain dicts.  The shapes below are part of
the public contract and must stay stable:

    Record = {"id": int, "ts": int, "rule": str, "severity": str,
              "method": str, "path": str, "note": str}
    Hit    = {"id": int, "ts": int, "rule": str, "severity": str, "method": str}
    Spec   = {"rule": str, "min_severity": str, "limit": int}
    State  = see :mod:`wafpipe.pipeline`

Severity names are notice, warn, block and deny in increasing order.

Work is accounted in abstract units.  Every stage charges a unit for each item
it touches (a line, a field, a candidate, an emitted hit).  When a caller
supplies a meter the stage charges that one, otherwise it charges a throw-away
meter; that keeps the accounting free of module level state and reproducible
from run to run.
"""

__all__ = ["Meter", "__version__"]

__version__ = "1"

#: Increasing order of severity names.
LEVELS = ("notice", "warn", "block", "deny")

#: Numeric rank for a severity name; unknown names rank below notice.
RANK = {"notice": 0, "warn": 1, "block": 2, "deny": 3}


class Meter:
    """Accumulates abstract work units.

    ``ops`` is a plain int so callers can read, snapshot or diff it directly,
    and a meter costs one slot-no more than the scalar it counts.
    """

    __slots__ = ("ops",)

    def __init__(self):
        self.ops = 0

    def charge(self, units=1):
        units = int(units)
        if units > 0:
            self.ops += units

    def reset(self):
        self.ops = 0

    def __repr__(self):  # pragma: no cover - debugging aid
        return "Meter(ops=%d)" % self.ops
