import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from forgepcb import placement
from forgepcb.__main__ import main


HEADER = "Designator\tMid X\tMid Y\tLayer\tRotation\n"


class PlacementTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.path = self.root / "坐标.tsv"

    def poses(self, body, encoding="utf-8", nets=None):
        self.path.write_text(HEADER + body, encoding=encoding)
        return placement.read(self.path, nets)

    def test_units_rotation_and_order(self):
        before = self.poses("D1\t-10mil\t0mm\tT\t-90\nR2\t1mil\t-.2mm\tB\t138.574", "utf-16")
        after = self.poses("R2\t25.4um\t-200um\tB\t138.574\nD1\t-0.254mm\t0nm\tT\t270", "utf-8-sig")
        self.assertEqual(placement.compare(before, after)["count"], 0)
        self.assertEqual(after["R2"].rotation_mdeg, 138574)

    def test_frame_is_reversible(self):
        frame = placement.BoardFrame(-250, 300, 600)
        self.assertEqual(frame.view(-230, -10), (20, 310))
        self.assertEqual(frame.view(-230, -10, bottom=True), (580, 310))
        for side in (True, False):
            xy = frame.view(-230, -10, bottom=side)
            self.assertEqual(frame.native(*xy, bottom=side), (-230, -10))

    def test_stable_key_survives_renumbering(self):
        path = self.root / "nets.json"

        def fixture(ref):
            item = {"props": {"Unique ID": "fixed", "Designator": ref},
                    "pinInfoMap": {"A": {"net": "P", "number": "A"}}}
            doc = {"projectId": "id", "version": "2.0.0", "components": {"part": item}}
            path.write_text(json.dumps({"ok": True, "value": {"sch": doc, "pcb": doc}}),
                            encoding="utf-8")
            return self.poses(f"{ref}\t0mm\t0mm\tT\t0", nets=path)

        diff = placement.compare(fixture("U1"), fixture("U2"), by_uid=True)
        self.assertEqual(diff["changes"][0]["fields"], ["ref"])
        with self.assertRaises(ValueError):
            self.poses("U1\t0mm\t0mm\tT\t0", nets=path)

    def test_invalid_tables(self):
        row = "U1\t1mm\t0mm\tB\t0\n"
        for data in ["", row * 2, row.replace("1mm", "1"), row.replace("B", "Z"),
                     row.replace("1mm", "0.01nm"), row[:-3], row.replace("1mm", "NaNmm")]:
            with self.subTest(data=data), self.assertRaises(ValueError):
                self.poses(data)

    def test_pagination_and_independent_measurement(self):
        self.poses("J1\t1mm\t1mm\tB\t0\nR2\t1mm\t2mm\tT\t0")
        after = self.root / "after.tsv"
        after.write_text(HEADER + "J1\t1mm\t1mm\tB\t45\nC1\t1mm\t2mm\tT\t90", encoding="utf-8")
        args = ["forgepcb", "positions", str(self.path), str(after), "--measure",
                "--limit", "1", "--offset", "1"]
        out, metrics = io.StringIO(), io.StringIO()
        with patch("sys.argv", args), patch("sys.stdout", out), patch("sys.stderr", metrics):
            self.assertEqual(main(), 0)
        report = json.loads(out.getvalue())
        self.assertEqual(report["count"], 3)
        self.assertEqual(report["changes"][0]["fields"], ["rotation_mdeg"])
        self.assertEqual(json.loads(metrics.getvalue())["json_utf8_bytes"],
                         len(out.getvalue().strip().encode()))
