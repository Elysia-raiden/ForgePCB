"""Explicit JSON booleans cannot stand in for integer layer identities."""
from decimal import Decimal, localcontext
import json
from pathlib import Path
import tempfile
import unittest
from forgepcb import board, routing
from test_routes import row, document, track, rule

MISSING = object()


class LayerIdentity(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "board.epcb2"

    def text(self, kind, value=MISSING, top=1):
        text = document("a")
        for i, (layer, role) in enumerate([(top,"TOP"),(16,"SIGNAL"),(15,"SIGNAL"),(2,"BOTTOM")]):
            text += row(json.dumps(["LAYER",layer]), "LAYER", {"layerType":role,"use":True})
            text += row(json.dumps(["LAYER_PHYS",layer]), "LAYER_PHYS", {"zIndex":i})
        data = {"layerType":"TOP","use":True} if kind == "LAYER" else {"zIndex":0}
        if value is not MISSING:
            data["layerId"] = value
        return text + row(json.dumps([kind,top]),kind,data,2) + row("a","LINE",track("A",layer=top)) + row("b","LINE",track("B",layer=16))

    def read(self, text):
        self.path.write_text(text,encoding="utf-8")
        return board.load(self.path)

    def audit(self,text):
        return routing.audit(self.read(text),{"version":1,"layers":4,"rules":[rule(min="10mil",max="10mil")]})

    def test_explicit_true_rejected_for_both_kinds(self):
        for kind in ("LAYER","LAYER_PHYS"):
            with self.subTest(kind=kind), self.assertRaisesRegex(ValueError,"^第 10 行层标识不一致$"):
                self.audit(self.text(kind,True))

    def test_missing_integer_and_equal_float_keep_original_pass(self):
        for kind in ("LAYER","LAYER_PHYS"):
            for value in (MISSING,1,1.0):
                with self.subTest(kind=kind,value=value):
                    text=self.text(kind,value)
                    winner=[r for r in board.records(self._write(text)) if r[0]==kind and json.loads(r[1])==[kind,1]][0]
                    self.assertEqual(winner[3],10)
                    self.assertEqual(self.audit(text)["status"],"PASS")

    def _write(self,text):
        self.path.write_text(text,encoding="utf-8")
        return self.path

    def test_original_value_errors_are_unchanged(self):
        for kind in ("LAYER","LAYER_PHYS"):
            for value in (False,2,None,"1"):
                with self.subTest(kind=kind,value=value), self.assertRaisesRegex(ValueError,"^第 10 行层标识不一致$"):
                    self.audit(self.text(kind,value))

    def test_zero_key_missing_and_equal_numbers_are_originally_legal(self):
        for kind in ("LAYER","LAYER_PHYS"):
            for value in (MISSING,0,0.0):
                with self.subTest(kind=kind,value=value):
                    text=self.text(kind,value,top=0)
                    self.assertEqual(self.read(text).copper,[0,16,15,2])
                    self.assertEqual(self.audit(text)["status"],"PASS")

    def test_false_cannot_impersonate_legal_zero_key(self):
        for kind in ("LAYER","LAYER_PHYS"):
            with self.subTest(kind=kind), self.assertRaisesRegex(ValueError,"^第 10 行层标识不一致$"):
                self.audit(self.text(kind,False,top=0))

    def test_existing_geometry_layer_type_rejections_stay(self):
        stack=self.text("LAYER").splitlines(keepends=True)[:9]
        for value in (True,False,1.0,None):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError,"^第 10 行图元层未知$"):
                self.read("".join(stack)+row("a","LINE",track("A",layer=value)))
        self.assertEqual(self.audit("".join(stack)+row("a","LINE",track("A",layer=1)))["status"],"PASS")

    def test_already_shipped_exact_width_is_unchanged(self):
        width=Decimal("9.99999999999999999999999999999999999999")
        expected=Decimal("253999.999999999999999999999999999999999746")
        with localcontext() as ctx:
            ctx.prec=6
            self.assertEqual(board._trace_width_nm(width),expected)
