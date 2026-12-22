"""Frozen literal counterexamples for static same-version record conflicts."""
import itertools
import json
import tempfile
import unittest
from pathlib import Path

from forgepcb import board, routing
from test_routes import row, document, track, rule


class RecordConflicts(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "board.epcb2"
        self.stack = document("a")
        for i, (layer, role) in enumerate([(1, "TOP"), (16, "SIGNAL"), (15, "SIGNAL"), (2, "BOTTOM")]):
            self.stack += row(json.dumps(["LAYER", layer]), "LAYER", {"layerType": role, "use": True})
            self.stack += row(json.dumps(["LAYER_PHYS", layer]), "LAYER_PHYS", {"zIndex": i})
        self.xyz = {"X": row("a", "LINE", track("A", 8)),
                    "Y": row("a", "LINE", track("A", 11)),
                    "Z": row("a", "LINE", track("A", 10), 2)}

    def read(self, text):
        self.path.write_text(text, encoding="utf-8")
        return board.load(self.path)

    def audit(self, text):
        return routing.audit(self.read(text), {"version": 1, "layers": 4,
                             "rules": [rule(min="10mil", max="10mil")]})

    def test_six_orders_reject_actual_second_conflicting_line(self):
        expected = {"XYZ": 11, "YXZ": 11, "XZY": 12,
                    "YZX": 12, "ZXY": 12, "ZYX": 12}
        for order, line in expected.items():
            with self.subTest(order=order):
                text = self.stack + "".join(self.xyz[c] for c in order)
                with self.assertRaisesRegex(ValueError, f"^第 {line} 行相同版本内容冲突$"):
                    self.audit(text)

    def test_removal_and_exact_copy_restore_original_winner(self):
        for lower in ("X", "Y"):
            for order in itertools.permutations((lower, "Z")):
                with self.subTest(order=order):
                    text = self.stack + "".join(self.xyz[c] for c in order)
                    trace = self.read(text).traces[0]
                    self.assertEqual((trace.key, trace.line, trace.width_nm), ("a", 10 + order.index("Z"), 254000))
                    self.assertEqual(self.audit(text)["status"], "PASS")
        for order in itertools.permutations("XYZ"):
            text = self.stack + "".join(self.xyz["X" if c == "Y" else c] for c in order)
            self.assertEqual(self.read(text).traces[0].line, 10 + order.index("Z"))
            self.assertEqual(self.audit(text)["status"], "PASS")

    def test_newer_illegal_width_is_not_hidden(self):
        for order in itertools.permutations((self.xyz["X"], row("a", "LINE", track("A", 11), 2))):
            result = self.audit(self.stack + "".join(order))
            self.assertEqual(result["status"], "FAIL")
            self.assertEqual(result["violations"], {"too_wide": 1})

    def test_client_tiebreak_and_internal_conflict(self):
        a = document("a") + self.xyz["X"]
        b = document("b") + row("a", "LINE", track("A"))
        for fragments in ((a, b), (b, a)):
            text = self.stack + "".join(fragments)
            self.assertEqual(self.audit(text)["status"], "PASS")
        text = self.stack + b + a + self.xyz["Y"]
        with self.assertRaisesRegex(ValueError, "^第 14 行相同版本内容冲突$"):
            self.read(text)

    def test_exact_raw_body_and_kind_not_semantic_equivalence(self):
        x = self.xyz["X"]
        variants = (x.replace('"LINE"', '"ATTR"'), x.replace('"width": 8', '"width":8'))
        for alternate in variants:
            with self.subTest(alternate=alternate):
                with self.assertRaisesRegex(ValueError, "^第 12 行相同版本内容冲突$"):
                    self.read(self.stack + x + self.xyz["Z"] + alternate)

    def test_normalized_identity_conflict_after_newer(self):
        x = row('["trace", 1]', "LINE", track("A", 8))
        newer = row('["trace",1]', "LINE", track("A"), 2)
        y = row('[ "trace",1 ]', "LINE", track("A", 11))
        with self.assertRaisesRegex(ValueError, "^第 12 行相同版本内容冲突$"):
            self.read(self.stack + x + newer + y)

    def test_tombstone_type_change_and_output_order(self):
        for replacement in (row("a", "LINE", None, 2), row("a", "ATTR", {}, 2)):
            for chunks in ((self.xyz["X"], replacement), (replacement, self.xyz["X"])):
                self.assertEqual(self.read(self.stack + "".join(chunks)).traces, [])
        text = self.stack + self.xyz["X"] + row("b", "LINE", track("B")) + self.xyz["Z"]
        self.assertEqual([(t.key, t.line) for t in self.read(text).traces], [("a", 12), ("b", 11)])

    def test_document_scope_and_unsupported_collaboration(self):
        foreign = row(None, "DOCHEAD", {"client": "a", "uuid": "other", "docType": "SCH"})
        self.assertEqual(self.audit(self.stack + self.xyz["Z"] + foreign + self.xyz["X"] + self.xyz["Y"])["status"], "PASS")
        with self.assertRaisesRegex(ValueError, "^第 13 行相同版本内容冲突$"):
            self.read(self.stack + self.xyz["X"] + document("a") + self.xyz["Z"] + self.xyz["Y"])
        with self.assertRaisesRegex(ValueError, "协同"):
            self.read(self.stack + self.xyz["Z"].replace('"ticket": 2', '"ticket": 2, "pend": true'))
