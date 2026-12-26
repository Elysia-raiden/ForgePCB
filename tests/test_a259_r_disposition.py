"""Saved comparison must not certify competing same-part disposition declarations."""
from dataclasses import replace
from hashlib import sha256
import json
from unittest import TestCase
import tempfile
from pathlib import Path

from forgepcb.native_file_endpoints import inspect
from test_a22_native_file_endpoints import NativeFileEndpointsTests as _A22


class DispositionTests(TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        fixture = _A22()
        fixture.root = Path(temp.name)
        self.snapshot, self.fp = fixture.capture()
        self.inv = fixture.inventory()
        self.net = fixture.netlists(self.fp)
        self.supplied = fixture.assembly_intent(self.fp)

    def declared(self):
        d = json.loads(self.supplied.data)
        d["parts"][0]["pins"] = {"01": {}, "1": {}}
        return d

    def run_one(self, d):
        raw = json.dumps(d, ensure_ascii=False).encode()
        result = inspect(self.snapshot, pin_inventory=self.inv, netlists=self.net,
                         assembly_intent=replace(self.supplied, data=raw, expected_sha256=sha256(raw).hexdigest()))
        self.assertEqual(result["assembly"]["state"], "UNVERIFIED")
        self.assertEqual(result["native_endpoints"]["state"], "READ")
        self.assertEqual(result["dual_netlist"]["state"], "MATCH")
        return result["assembly"]

    def assert_conflict(self, assembly, state="UNVERIFIED", part=0, item=0):
        c = assembly["saved_comparison"]
        row = next(o for o in c["objects"] if o["uid"] == "gge-稳定-3")
        loc = self.supplied.location
        self.assertEqual(assembly["intent"]["state"], "UNVERIFIED")
        self.assertEqual(c["state"], state)
        self.assertEqual(row["declared_disposition"],
                         {"state": "UNVERIFIED", "locator": f"{loc}#/assembly/items/{item}"})
        self.assertEqual([i for i in c["issues"] if i["uid"] == row["uid"]
                          and i["reason"] == "assembly_disposition_unverified"],
                         [{"state": "UNVERIFIED", "reason": "assembly_disposition_unverified",
                           "field": "disposition", "uid": row["uid"],
                           "locator": f"{loc}#/parts/{part}",
                           "related_locator": f"{loc}#/assembly/items/{item}",
                           "next_action": "verify_one_explicit_disposition_per_declared_uid"}])
        self.assertEqual(row["position_state"], "UNVERIFIED")
        self.assertEqual(row["fields"]["pins"]["saved"], ("01", "1"))
        return row

    def test_exact_keys_presence(self):
        for patch in ({"state": "DNP"}, {"assembly": {}}, {"dnp": False},
                      {"installation": None}, {"state": None, "assembly": [], "dnp": 0,
                                               "installation": ""}):
            with self.subTest(patch=patch):
                d = self.declared()
                d["parts"][0].update(patch)
                row = self.assert_conflict(self.run_one(d))
                self.assertEqual(row["state"], "UNVERIFIED")
                self.assertEqual([row["fields"][k]["state"] for k in ("uid", "pins", "footprint", "face")],
                                 ["MATCH"] * 4)

    def test_other_explicit_dispositions(self):
        for state, install in (("FIT", "hand"), ("FIT", "machine"), ("PAD", None)):
            with self.subTest(state=state, install=install):
                d = self.declared()
                d["assembly"]["items"][0].update(state=state, installation=install)
                d["parts"][0]["dnp"] = False
                self.assert_conflict(self.run_one(d))

    def test_hard_errors_preserved(self):
        d = self.declared()
        d["parts"][0]["state"] = "FIT"
        d["parts"][0]["pins"] = {"1": {}, "a/~": {}}
        d["parts"][0]["footprint"]["name"] = "OTHER"
        d["assembly"]["items"][0]["layer"] = "T"
        a = self.run_one(d)
        row = self.assert_conflict(a, "MISMATCH")
        self.assertEqual(row["state"], "MISMATCH")
        c = a["saved_comparison"]
        self.assertEqual({i["reason"] for i in c["issues"]},
                         {"missing_saved_pin", "unexpected_saved_pin", "saved_footprint_name_mismatch",
                          "saved_mount_face_mismatch", "assembly_disposition_unverified"})
        pin_issue = next(i for i in c["issues"] if i["reason"] == "missing_saved_pin")
        self.assertEqual(pin_issue["locator"], self.supplied.location + "#/parts/0/pins/a~1~0")

    def test_clean_and_wrong_level(self):
        for patch in ({}, {"DNP": False}, {"state_note": "FIT"},
                      {"comment": {"state": "DNP", "assembly": {}}}):
            with self.subTest(patch=patch):
                d = self.declared()
                d["parts"][0].update(patch)
                a = self.run_one(d)
                self.assertEqual(a["intent"]["state"], "READ")
                c = a["saved_comparison"]
                self.assertEqual(c["state"], "MATCH")
                self.assertEqual(c["issues"], ())
                row, = c["objects"]
                self.assertEqual(row["declared_disposition"]["state"], "DECLARED_ONLY")
                self.assertEqual(row["declared_disposition"]["value"], "DNP")

    def test_invalid_duplicate_missing_and_unadmitted_no_new_issue(self):
        for kind in ("invalid", "duplicate", "missing", "wrong_ref", "wrong_uid", "duplicate_part"):
            with self.subTest(kind=kind):
                d = self.declared()
                part = d["parts"][0]
                part["dnp"] = False
                items = d["assembly"]["items"]
                if kind == "invalid":
                    items[0]["installation"] = "hand"
                if kind == "duplicate":
                    items.append(dict(items[0]))
                if kind == "missing":
                    items.clear()
                if kind == "wrong_ref":
                    part["id"] = "OTHER"
                if kind == "wrong_uid":
                    part["object_id"] = items[0]["object_id"] = "different-uid"
                if kind == "duplicate_part":
                    d["parts"].append(dict(part))
                a = self.run_one(d)
                self.assertEqual(a["intent"]["state"], "UNVERIFIED")
                c = a["saved_comparison"]
                self.assertIn(c["state"], ("UNVERIFIED", "MISMATCH"))
                self.assertEqual([i for i in c["issues"] if i["reason"] == "assembly_disposition_unverified"
                                  and "#/parts/" in i["locator"]], [])

    def test_offset_item_and_other_part(self):
        d = self.declared()
        d["parts"].insert(0, {"id": "Other", "object_id": "other",
                             "footprint": {"name": "OTHER"}, "pins": {"1": {}}, "dnp": False})
        d["assembly"]["items"].insert(0, {"object_id": "other", "state": "PAD",
                                         "installation": None, "layer": "B"})
        before = self.run_one(d)
        c = before["saved_comparison"]
        self.assertEqual([i for i in c["issues"] if i["reason"] == "assembly_disposition_unverified"], [])
        d["parts"][1]["assembly"] = None
        self.assert_conflict(self.run_one(d), "MISMATCH", 1, 1)
