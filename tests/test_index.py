import json
from pathlib import Path
import tempfile
import unittest

from forgepcb import index, nets, project


class IndexTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.cache = Path(tmp.name) / "板卡.forgeidx"
        self.root = Path(tmp.name) / "source"
        self.root.mkdir()
        self.pcb = self.root / "test.epcb2"
        self.pcb.write_bytes(b"before")
        self.fingerprint = project.digest(project.snapshot(self.root))
        side = {"projectId": "example", "version": "2.0.0", "components": {
            "r": {"props": {"Designator": "R1", "Unique ID": "r"},
                  "pinInfoMap": {n: {"number": n, "net": "GND"} for n in ("H1", "H11")}}}}
        raw = {"ok": True, "value": {"sch": side, "pcb": side}}
        self.legacy = json.dumps(raw).encode()
        raw["forgepcb"] = nets.seal(raw, self.fingerprint, "test")
        self.data = json.dumps(raw).encode()

    def test_pages_match_with_or_without_index(self):
        results = []
        for cache in (None, self.cache, self.cache):
            data = index.inspect(self.data, "GND", 1, 1, self.root, cache)
            results.append((data.pop("index"), data))
        self.assertEqual([x for x, _ in results], ["OFF", "BUILT", "HIT"])
        self.assertEqual(results[0][1], results[1][1])
        self.assertEqual(results[0][1], results[2][1])
        self.assertEqual(results[2][1]["endpoints"], [("R1", "H11")])
        self.assertEqual(results[2][1]["binding"], "CURRENT")

    def test_index_hit_still_checks_project(self):
        index.inspect(self.data, "GND", 0, 1, self.root, self.cache)
        self.pcb.write_bytes(b"after")
        for cache in (None, self.cache):
            report = index.inspect(self.data, "GND", 0, 1, self.root, cache)
            self.assertEqual(report["status"], "STALE")
            self.assertNotIn("endpoints", report)

    def test_invalid_payload_and_replaced_file(self):
        with self.assertRaisesRegex(ValueError, "摘要"):
            index.inspect(self.data.replace(b"GND", b"VCC"), "VCC", 0, 2, cache=self.cache)
        self.assertFalse(self.cache.exists())
        index.inspect(self.data, "GND", 0, 1, cache=self.cache)
        with self.assertRaisesRegex(ValueError, "索引与当前网表不符"):
            index.inspect(self.legacy, "GND", 0, 1, cache=self.cache)

    def test_offline_is_not_a_live_check(self):
        self.assertEqual(index.inspect(self.legacy, "GND", 0, 1)["binding"], "UNBOUND")
        self.assertEqual(index.inspect(self.data, "GND", 0, 1)["binding"], "OFFLINE")
        with self.assertRaisesRegex(ValueError, "不含输入指纹"):
            index.inspect(self.legacy, "GND", 0, 1, self.root)

    def test_index_never_overwrites_another_file(self):
        self.cache.write_bytes(b"existing file")
        import sqlite3
        with self.assertRaises(sqlite3.DatabaseError):
            index.inspect(self.data, "GND", 0, 1, cache=self.cache)
        self.assertEqual(self.cache.read_bytes(), b"existing file")
