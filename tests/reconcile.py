"""Host-only matched-layer byte audit. Run without arguments for the vectors.

JSON input has reference and parts (lists of before/after windows), each
with direction, attempt, epoch, layer, start_ms, end_ms, before, after,
final, local and owner. Partitions use independently attested disjoint
ownership (disjoint=true). Incomplete or retired windows have no verdict.
"""
import json
import sys
import unittest
from pathlib import Path

MAX = (1 << 64) - 1
KEY = ("direction", "attempt", "epoch", "layer", "start_ms", "end_ms")


def delta(row):
    a, b = row["before"], row["after"]
    if not (type(a) is int and type(b) is int and 0 <= a <= b <= MAX):
        raise ValueError("reset, rollover or counter out of range")
    if row["final"] is not True or row["local"] is not False or any(
            row.get(k, False) is not False for k in ("reset", "rollover", "late", "overlap", "retired")):
        raise ValueError("unmatched traffic or outstanding writeback")
    return b - a


def reconcile(reference, parts):
    try:
        key = tuple(reference[k] for k in KEY)
        direction, attempt, epoch, layer, start, end = key
        if (direction not in ("up", "down") or not isinstance(attempt, str) or not attempt
                or not isinstance(layer, str) or not layer or type(epoch) is not int or epoch < 0
                or type(start) is not int or type(end) is not int or not 0 <= start < end):
            raise ValueError("invalid measurement scope")
        owners = sorted(p["owner"] for p in parts)
        if owners != ["inclusive"] and (owners != ["cpu", "hw", "sw"]
                                        or any(p.get("disjoint") is not True for p in parts)):
            raise ValueError("unknown ownership or overlapping sources")
        if any(tuple(p[k] for k in KEY) != key or any(type(p[k]) is not type(reference[k]) for k in KEY)
               for p in parts):
            raise ValueError("direction, attempt, epoch, layer or interval mismatch")
        ref = delta(reference)
        total = sum(delta(p) for p in parts)
        if total > MAX:
            raise ValueError("counter sum overflow")
        residual = total - ref
        # Python integers retain the full precision of the scaled numerator.
        bp = (10000 * abs(residual) + ref - 1) // ref if ref else None
        return {"known": True, "reference": ref, "total": total, "residual": residual, "basis_points": bp}
    except (KeyError, ValueError, TypeError, AttributeError) as error:
        return {"known": False, "reason": str(error), "basis_points": None}


class Audit(unittest.TestCase):
    def setUp(self):
        self.ref = {"direction": "up", "attempt": "a", "epoch": 5, "layer": "tc", "start_ms": 1,
                    "end_ms": 1001, "before": 0, "after": 1000, "final": True, "local": False}
        self.parts = [dict(self.ref, owner=k, after=v, disjoint=True)
                      for k, v in zip(("cpu", "sw", "hw"), (100, 300, 600))]

    def test_residual(self):
        self.assertEqual(reconcile(self.ref, self.parts)["basis_points"], 0)
        self.parts[1]["after"] += 300
        result = reconcile(self.ref, self.parts)
        self.assertEqual((result["residual"], result["basis_points"]), (300, 3000))
        self.assertIsNone(reconcile(dict(self.ref, after=0), self.parts)["basis_points"])
        row = dict(self.ref, owner="inclusive", after=1000)
        self.assertEqual(reconcile(dict(self.ref, after=1001), [row])["basis_points"], 10)
        self.assertFalse(reconcile(self.ref, [*self.parts, row])["known"])

    def test_invalid(self):
        for change in [{"before": 301}, {"after": MAX}, {"epoch": 4}, {"layer": "l2"},
                       {"rollover": True}, {"local": True}, {"attempt": "b"}, {"start_ms": 2},
                       {"overlap": True}, {"disjoint": False}, {"retired": True},
                       {"direction": "down"}, {"late": True}, {"final": False}]:
            rows = self.parts.copy()
            rows[1] = dict(rows[1], **change)
            self.assertFalse(reconcile(self.ref, rows)["known"], change)
        self.assertFalse(reconcile(self.ref, self.parts + self.parts[1:2])["known"])
        self.assertFalse(reconcile(self.ref, self.parts[1:])["known"])


if __name__ == "__main__":
    if len(sys.argv) > 1:
        print(json.dumps(reconcile(**json.loads(Path(sys.argv[1]).read_text()))))
    else:
        unittest.main()
