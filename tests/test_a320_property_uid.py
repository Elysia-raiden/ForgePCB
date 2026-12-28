"""Visible A320 property rows retain their literal source UID and no hidden shell."""
from copy import deepcopy
import json
from types import GeneratorType
from unittest import TestCase
from forgepcb import nets


class A320PropertyUIDTests(TestCase):
    @staticmethod
    def part(uid, ref="R1", pins=None, attrs=None):
        return {"props": {"Unique ID": uid, "Designator": ref, **(attrs or {})},
                "pinInfoMap": {k: {"number": k, "net": v}
                               for k, v in (pins or {"01": "VIN"}).items()}}

    @classmethod
    def pair(cls, left, right):
        def tab(rows, side):
            return {"version": "2.0.0", "projectId": "A320-independent",
                    "components": {side+str(i): row for i, row in enumerate(rows)}}
        raw = json.dumps({"ok": True, "value": {"sch": tab(left, "s"), "pcb": tab(right, "p")}})
        a,b,e = nets.decode(raw)
        if e is not None:
            raise AssertionError("unexpected seal")
        return a,b

    def assert_property(self, a, b, limit, want):
        for reader in (nets.compare, nets.check):
            rep = reader(a,b,limit)
            self.assertEqual(rep.get("sample_object_ids", {}).get("property"), want)
            self.assertEqual(len(rep["sample"]["property"]), len(want))

    def test_same_ref_different_uid(self):
        for uid in ("left", "right"):
            a,b = self.pair([self.part(uid, attrs={"Value": "1k"})],
                            [self.part(uid, attrs={"Value": "2k"})])
            for direction,x,y in (("forward",a,b),("reverse",b,a)):
                for limit in (1,5):
                    with self.subTest(uid=uid,direction=direction,limit=limit):
                        self.assert_property(x,y,limit,[uid])
            self.assertNotIn("sample_object_ids", nets.compare(a,b,0))
            self.assertNotIn("sample_object_ids", nets.check(a,b,0))

    def test_same_uid_many_rows_limit(self):
        keys = ("Device","Footprint","Manufacturer Part","Value","Add into BOM","Channel ID")
        uid = "same/α"
        a,b = self.pair([self.part(uid,attrs=dict(zip(keys,["x0","x1","x2","x3",True,"x5"])))],
                        [self.part(uid,attrs=dict(zip(keys,["y0","y1","y2","y3",1,"y5"])))])
        for direction,x,y in (("forward",a,b),("reverse",b,a)):
            for limit in (1,5):
                with self.subTest(direction=direction,limit=limit):
                    rep=nets.compare(x,y,limit)
                    self.assertEqual(rep["counts"],{"property":6})
                    self.assertEqual(rep["omitted"],6-limit)
                    self.assert_property(x,y,limit,[uid]*limit)

    def test_literal_uid_swap_order(self):
        a,b=self.pair([self.part("01","R1",{"01":"VIN"},{"Value":"1k"}),
                       self.part("1","R2",{"01":"GND"},{"Value":"2k"})],
                      [self.part("1","R1",{"01":"GND"},{"Value":"3k"}),
                       self.part("01","R2",{"01":"VIN"},{"Value":"4k"})])
        for direction,x,y,uids in (("forward",a,b,["1","01"]),("reverse",b,a,["01","1"])):
            for limit in (1,5):
                with self.subTest(direction=direction,limit=limit):
                    rep=nets.compare(x,y,limit)
                    self.assertEqual(rep["sample_object_ids"]["ref_rename"],uids[:limit])
                    self.assert_property(x,y,limit,uids[:limit])

    def test_mixed_categories_reused_ref(self):
        anchor=self.part("anchor","R9",{"01":"VIN","1":"GND"})
        a,b=self.pair([self.part("gone","R0",{"01":"GND"}),
                       self.part("stable","R2",{"01":"VIN","1":"GND"},{"Value":"1k","Add into BOM":True}),
                       anchor],
                      [anchor,self.part("stable","R2",{"01":"GND","1":"GND"},{"Value":"2k","Add into BOM":1.0}),
                       self.part("new","R0",{"01":"VIN"})])
        for direction,x,y,removed,added in (("forward",a,b,"gone","new"),("reverse",b,a,"new","gone")):
            for limit in (1,5):
                with self.subTest(direction=direction,limit=limit):
                    rep=nets.check(x,y,limit)
                    self.assertEqual(rep["counts"],{"removed":1,"added":1,"property":2,"pin":1})
                    self.assertEqual(rep["connectivity"],"FAIL")
                    self.assertEqual(rep["sample_object_ids"]["removed"],[removed])
                    self.assertEqual(rep["sample_object_ids"]["added"],[added])
                    self.assertEqual(rep["sample_object_ids"]["pin"],["stable"])
                    self.assert_property(x,y,limit,["stable"]*min(2,limit))

    def test_typed_boolean_and_equal_numeric(self):
        a,b=self.pair([self.part("True",attrs={"Value":True,"Add into BOM":False})],
                      [self.part("True",attrs={"Value":1.0,"Add into BOM":0})])
        for direction,x,y in (("forward",a,b),("reverse",b,a)):
            for limit in (1,5):
                with self.subTest(direction=direction,limit=limit):
                    self.assertEqual(nets.compare(x,y,limit)["counts"],{"property":2})
                    self.assert_property(x,y,limit,["True"]*min(2,limit))
        a,b=self.pair([self.part("true",attrs={"Value":1,"Add into BOM":0})],
                      [self.part("true",attrs={"Value":1.0,"Add into BOM":0.0})])
        for reader in (nets.compare,nets.check):
            self.assertEqual(reader(a,b)["counts"],{})
            self.assertNotIn("sample_object_ids",reader(a,b))

    def test_nonproperty_and_binary_public_changes(self):
        a,b=self.pair([self.part("id",attrs={"Value":"A"})],
                      [self.part("id",attrs={"Value":"B"})])
        gen=nets.changes(a,b)
        self.assertIs(type(gen),GeneratorType)
        self.assertEqual(list(gen),[("property",["R1","Value","A","B"])])
        self.assertEqual(nets.compare(a,b,0),{"before":{"parts":1,"pins":1,"unnamed":0,"nets":1},
                                             "after":{"parts":1,"pins":1,"unnamed":0,"nets":1},
                                             "counts":{"property":1},"sample":{"property":[]},"omitted":1})
        a,b=self.pair([self.part("uid-a")],[self.part("uid-b")])
        for limit in (1,5):
            rep=nets.compare(a,b,limit)
            self.assertEqual(rep["sample_object_ids"],{"removed":["uid-a"],"added":["uid-b"]})
        a,b=self.pair([self.part("uid-a",pins={"01":"VIN"})],
                      [self.part("uid-a",pins={"01":"VCC"})])
        rep=nets.compare(a,b,5)
        self.assertEqual(rep["sample"],{"net_rename":[["VIN","VCC"]]})
        self.assertNotIn("sample_object_ids",rep)
