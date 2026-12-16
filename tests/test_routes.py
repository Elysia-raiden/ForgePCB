import json
from pathlib import Path
import tempfile
import unittest

from forgepcb import board, routing


def row(key, kind, body, ticket=1):
    head = {"type": kind, "ticket": ticket}
    if key:
        head["id"] = key
    payload = "" if body is None else json.dumps(body)
    return json.dumps(head) + "||" + payload + "|\n"


def document(client):
    return row(None, "DOCHEAD", {"client": client, "uuid": "abc", "docType": "PCB"})


def track(net, width=10, layer=1):
    return {"layerId": layer, "netName": net, "width": width,
            "startX": 0, "startY": 0, "endX": 10, "endY": 0}


def rule(key="all", nets="*", **kwargs):
    return {"id": key, "source": "测试", "nets": nets, **kwargs}


class Routes(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "board.epcb2"
        self.stack = document("a")
        for i, (layer, role) in enumerate([(1, "TOP"), (16, "SIGNAL"), (15, "SIGNAL"), (2, "BOTTOM")]):
            self.stack += row(json.dumps(["LAYER", layer]), "LAYER", {"layerType": role, "use": True})
            self.stack += row(json.dumps(["LAYER_PHYS", layer]), "LAYER_PHYS", {"zIndex": i})
        self.lines = row("a", "LINE", track("A")) + row("b", "LINE", track("B", layer=16))

    def read(self, text):
        self.path.write_text(text, encoding="utf-8")
        return board.load(self.path)

    def audit(self, *rules, extra=""):
        return routing.audit(self.read(self.stack + self.lines + extra),
                             {"version": 1, "layers": 4, "rules": list(rules)})

    def test_physical_order_and_mixed_units(self):
        result = self.audit(rule(min="0.254mm", max="10mil"), rule("b", ["B"], allow=[2]))
        self.assertEqual(result["copper_ids"], [1, 16, 15, 2])
        self.assertEqual(result["status"], "PASS")
        fail = self.audit(rule(allow=[1, 3, 4]))
        self.assertEqual(fail["violations"], {"layer": 1})
        self.assertEqual(fail["sample"]["layer"][0]["physical_layer"], 2)

    def test_empty_intersection(self):
        a = rule(min="9mil", allow=[1, 2])
        for b in (rule("b", ["B"], max="8mil"), rule("b", ["B"], allow=[4])):
            report = self.audit(a, b)
            self.assertEqual(report["violations"], {"conflict": 1})
            self.assertEqual(report["checked_lines"], 1)
            self.assertEqual(report["sample"]["conflict"][0]["constraint"]["rules"], ["all", "b"])

    def test_partial_coverage(self):
        self.assertEqual(self.audit(rule(nets=["B"], min="5mil"))["status"], "UNKNOWN")
        extra = row("arc", "ARC", track("A"))
        self.assertEqual(self.audit(rule(max="10mil"), extra=extra)["status"], "UNKNOWN")

    def test_invalid_rule(self):
        for item in [rule(nets=["NONE"], min="1mm"), rule(allow=[5]),
                     rule(min="10"), rule(min="0mm"), rule(min="2mil", typo="bad")]:
            with self.subTest(item=item), self.assertRaises(ValueError):
                self.audit(item)

    def test_revision_and_tombstone(self):
        newer = document("b") + row("a", "LINE", track("A", width=8))
        old = document("a") + row("a", "LINE", track("A", width=5))
        gone = row("b", "LINE", None, ticket=2)
        result = self.audit(rule(min="7mil"), extra=newer + gone)
        self.assertEqual(result["checked_lines"], 1)
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(self.read(self.stack + newer + old).traces[0].width_nm, 203200)
        self.assertEqual(self.read(self.stack + self.lines + row("a", "ATTR", {}, 2)).traces[0].key, "b")

    def test_end_of_file_and_precision(self):
        text = self.stack + row("end", "LINE", track("A", width=3.55748))
        pcb = self.read(text[:-2])
        res = routing.audit(pcb, dict(version=1, layers=4, rules=[rule(min="90360nm")]))
        self.assertEqual(res["violations"], {"too_narrow": 1})
        with self.assertRaises(ValueError):
            self.read(text[:-3])

    def test_missing_stack_and_conflicting_ticket(self):
        with self.assertRaises(ValueError):
            self.read(document("a") + self.lines)
        with self.assertRaises(ValueError):
            self.read(self.stack + self.lines + row("a", "LINE", track("X")))
