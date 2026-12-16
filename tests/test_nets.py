import json
from pathlib import Path
import tempfile
import unittest

from forgepcb import nets
from forgepcb.__main__ import snapshot


def item(uid, ref, pins):
    return {"props": {"Designator": ref, "Unique ID": uid, "Name": "显示文字"},
            "pinInfoMap": {k: {"number": k, "net": v} for k, v in pins.items()}}


def fixture():
    return {"version": "2.0.0", "projectId": "test", "components": {
        "id1": item("A", "U1", {"1R6": "$1", "H11": "GND", "D1": ""}),
        "id2": item("B", "R1", {"1": "$1", "2": "GND"}),
        "id3": item("C", "MH1", {}),
    }}


class NetTests(unittest.TestCase):
    def setUp(self):
        self.src = fixture()
        self.parts = self.src["components"]
        self.old = nets.parse(self.src)

    def test_reorder_and_display_text(self):
        self.parts["id1"]["props"]["Name"] = "新名称"
        self.src["components"] = dict(reversed(self.parts.items()))
        other = nets.parse(self.src)
        self.assertEqual(nets.stats(other), {"parts": 3, "pins": 5, "nets": 2, "unnamed": 1})
        self.assertEqual(nets.check(self.old, other)["counts"], {})

    def test_same_counts_swapped_pins(self):
        self.parts["id2"] = item("B", "R1", {"1": "GND", "2": "$1"})
        result = nets.check(self.old, nets.parse(self.src), 1)
        self.assertEqual(result["connectivity"], "FAIL")
        self.assertEqual(result["counts"], {"pin": 2})
        self.assertEqual(result["omitted"], 1)

    def test_renumber_and_rename(self):
        self.parts["id2"]["props"]["Designator"] = "R30"
        for ref, pin in [("id1", "1R6"), ("id2", "1")]:
            self.parts[ref]["pinInfoMap"][pin]["net"] = "$22"
        result = nets.compare(self.old, nets.parse(self.src))
        self.assertEqual(result["counts"], {"ref_rename": 1, "net_rename": 1})

    def test_missing_is_not_unconnected(self):
        del self.parts["id1"]["pinInfoMap"]["D1"]
        self.assertEqual(nets.compare(self.old, nets.parse(self.src))["counts"], {"pin": 1})

    def test_property_does_not_hide_connectivity(self):
        self.parts["id2"]["props"]["Value"] = "2k"
        report = nets.check(self.old, nets.parse(self.src))
        self.assertEqual(report["properties"], "REVIEW")
        self.assertEqual(report["connectivity"], "PASS")

    def test_duplicate_identity(self):
        for uid, ref in [("A", "R2"), ("D", "U1")]:
            self.parts["id4"] = item(uid, ref, {})
            with self.assertRaises(ValueError):
                nets.parse(self.src)

    def test_mixed_and_duplicate_keys(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "nets.json"
            bad = {"ok": True, "value": {"sch": fixture(), "pcb": dict(fixture(), projectId="other")}}
            for text in [json.dumps(bad), '{"ok":true,"ok":true}']:
                p.write_text(text, encoding="utf-8")
                with self.assertRaises(ValueError):
                    nets.load(p)

    def test_external_change(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "板卡"
            root.mkdir()
            (root / "project.eprj3").write_bytes(b"original")
            copy = Path(tmp) / "copy"
            before = snapshot(root, copy)
            (root / "project.eprj3").write_bytes(b"changed")
            self.assertNotEqual(snapshot(root), before)
            self.assertEqual(snapshot(copy), before)
