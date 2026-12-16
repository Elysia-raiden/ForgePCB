from dataclasses import replace
import json
import unittest

from forgepcb.boundary import Boundary, Fact
from forgepcb.identity import Component, Pin, Snapshot
from forgepcb.interface_locks import (Copper, Device, Edit, Intent, Net, PinLock, Pose,
                                     Signal, View, check)


KEY = (("module",), "port")
A = (*KEY, "01")
B = (*KEY, "1")


class InterfaceLocksTests(unittest.TestCase):
    def setUp(self):
        self.port = Component(*KEY, "sheet", "J7", "pair", {"01": Pin("a"), "1": Pin("b")})
        logical = Snapshot("project", {"sheet": "图"}, {"a": "IO", "b": "IO"}, (self.port,))
        self.a = Signal("请求", "in", 3300, "high_z", "domain", "v1")
        self.b = Signal("应答", "out", 3300, "low", "domain", "v1")
        self.pose = Pose(100, 200, 90000, "front")
        self.device = Device("model-x", "pair", "map-1", "fit")
        self.track = Copper("a", "window", "top", "line-v1", "none", "connection-1")
        self.old = View(logical, "r1", "boot", "read:1", {KEY: self.pose}, {KEY: self.device},
                        {"a": self.a, "b": self.b}, {"t": self.track})
        self.new = replace(self.old, revision="r2", source="proposal:2")
        self.intent = Intent("project", "r1", "boot", "design:1", "external:1",
                             {A: PinLock("a", self.a), B: PinLock("b", self.b)}, ("power_ok",))
        self.fact = Fact("permissions", "write", "allowed", "confirmed", "permit:1",
                         "owner", ("boot",), "change", "before_write")
        self.boundary = Boundary("project", "r1", (self.fact,))

    def proposal(self, *parts):
        return replace(self.new, logical=replace(self.new.logical, components=parts))

    def run_check(self, candidate, *edits):
        return check(self.old, candidate, replace(self.intent, allowed=edits), self.boundary)

    def test_stationary_pin_swap_even_with_both_net_edits_approved(self):
        swapped = self.proposal(replace(self.port, pins={"01": Pin("b"), "1": Pin("a")}))
        result = self.run_check(swapped,
                                Edit("net", "a", Net(self.a, (A,)), Net(self.a, (B,))),
                                Edit("net", "b", Net(self.b, (B,)), Net(self.b, (A,))))
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual([e["kind"] for e in result["changes"]], ["net", "net"])
        self.assertTrue(all(e["whitelisted"] for e in result["changes"]))
        self.assertEqual([(p["pin"], p["expected"]["signal"]["role"],
                           p["after"]["signal"]["role"], p["status"]) for p in result["pins"]],
                         [("01", "请求", "应答", "FAIL"), ("1", "应答", "请求", "FAIL")])
        self.assertEqual(result["physical_verification"], "UNKNOWN")
        json.dumps(result, allow_nan=False)

    def test_renumbering_is_display_only_not_a_free_write(self):
        candidate = self.proposal(replace(self.port, ref="J42"))
        self.assertEqual(self.run_check(candidate)["status"], "FAIL")
        result = self.run_check(candidate, Edit("ref", KEY[1], "J7", "J42", KEY[0]))
        self.assertEqual(result["status"], "PASS")
        self.assertFalse(result["electrical_change"])
        self.assertEqual(result["identity"]["endpoint_changes"], [])

    def test_five_locks_are_independent_and_exact(self):
        moved = replace(self.pose, face="back")
        substitute = replace(self.device, pin_map="map-2")
        new_track = replace(self.track, geometry="line-v2")
        proposal = replace(self.new, poses={KEY: moved}, devices={KEY: substitute},
                           copper={"t": new_track})
        edits = (Edit("pose", "port", self.pose, moved, KEY[0]),
                 Edit("device", "port", self.device, substitute, KEY[0]),
                 Edit("copper", "t", self.track, new_track))
        self.assertEqual(self.run_check(proposal, *edits)["status"], "PASS")
        for i, edit in enumerate(edits):
            result = self.run_check(proposal, *edits[:i], *edits[i+1:])
            self.assertEqual(result["status"], "FAIL")
            self.assertEqual([c["kind"] for c in result["changes"] if not c["whitelisted"]], [edit.kind])
        for field in ("layer", "region", "net_id", "hole", "connectivity"):
            other = replace(new_track, **{field: "b"})
            result = self.run_check(replace(proposal, copper={"t": other}), *edits)
            self.assertEqual(result["status"], "FAIL")

    def test_signal_change_without_endpoint_change(self):
        for field, value in (("role", "旁路"), ("direction", "out"), ("voltage_mv", 1800),
                             ("reset", "low"), ("power_domain", "other"), ("compatibility", "v2")):
            signal = replace(self.a, **{field: value})
            candidate = replace(self.new, signals={"a": signal, "b": self.b})
            result = self.run_check(candidate, Edit("net", "a", Net(self.a, (A,)), Net(signal, (A,))))
            self.assertEqual(result["blockers"], ["pinout"])
            self.assertEqual(result["identity"]["endpoint_changes"], [])
            self.assertTrue(result["electrical_change"])

    def test_existing_violation_is_not_authority(self):
        # 父版和提案吻合，但均与外部定义相反。
        intent = replace(self.intent, pinout={A: PinLock("b", self.b), B: PinLock("a", self.a)})
        report = check(self.old, self.new, intent, self.boundary)
        self.assertEqual(report["status"], "FAIL")
        self.assertEqual([p["status"] for p in report["pins"]], ["FAIL", "FAIL"])
        self.assertEqual(report["changes"], [])

    def test_write_requires_confirmation_and_matching_mode(self):
        proposed = replace(self.new, logical=replace(self.new.logical, nets={"a": "new", "b": "IO"}))
        intent = replace(self.intent, allowed=(Edit("net_name", "a", "IO", "new"),))
        for facts, status in (((replace(self.fact, state="proposed"),), "UNKNOWN"),
                              ((replace(self.fact, modes=("run",)),), "UNKNOWN"),
                              ((), "UNKNOWN"), ((replace(self.fact, value="forbidden"),), "FAIL"),
                              ((self.fact,), "PASS")):
            gate = replace(self.boundary, facts=facts)
            result = check(self.old, proposed, intent, gate)
            self.assertEqual(result["status"], status)
            self.assertFalse(result["electrical_change"])
        stale = replace(self.boundary, revision="other")
        self.assertEqual(check(self.old, proposed, intent, stale)["status"], "STALE")
        self.assertEqual(self.run_check(replace(self.new, mode="run"))["status"], "UNKNOWN")

    def test_ambiguous_incomplete_or_unknown_is_not_a_pass(self):
        ambiguous = self.proposal(self.port, self.port)
        unknown = self.proposal(replace(self.port, pins={"01": Pin(None, "unresolved"), "1": Pin("b")}))
        for candidate in (ambiguous, unknown, self.proposal(replace(self.port, native_id="replacement")),
                          replace(self.new, copper={}), replace(self.new, signals={}),
                          replace(self.new, poses={}), replace(self.new, devices={})):
            self.assertEqual(self.run_check(candidate)["status"], "UNKNOWN")
        for pinout in ({}, {A: PinLock("a", self.a)}):
            result = check(self.old, self.new, replace(self.intent, pinout=pinout), self.boundary)
            self.assertEqual(result["blockers"], ["pinout_coverage"])
        edit = Edit("ref", "port", "J7", "J42", KEY[0])
        for edits in ((edit, edit), (replace(edit, instance=()),), (replace(edit, before="J3"),)):
            self.assertEqual(self.run_check(self.new, *edits)["status"], "UNKNOWN")

    def test_types_do_not_permit_boolean_or_implicit_units(self):
        for pose in (replace(self.pose, x_nm=True), replace(self.pose, angle_mdeg=90.0),
                     replace(self.pose, face="unknown")):
            with self.assertRaises(ValueError):
                self.run_check(replace(self.new, poses={KEY: pose}))
        with self.assertRaises(ValueError):
            self.run_check(self.new, Edit("pose", "port", self.pose, replace(self.pose, y_nm=True), KEY[0]))
        with self.assertRaises(ValueError):
            self.run_check(self.new, Edit("all", "port", "J7", "J42", KEY[0]))

    def test_order_and_evidence_boundaries(self):
        candidate = self.proposal(replace(self.port, pins=dict(reversed(self.port.pins.items()))))
        intent = replace(self.intent, pinout=dict(reversed(self.intent.pinout.items())))
        result = check(self.old, candidate, intent, self.boundary)
        self.assertEqual(result, self.run_check(self.new))
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["conditions"], ["power_ok"])
        self.assertEqual(result["observations"], {"before": "read:1", "candidate": "proposal:2"})
        self.assertEqual(result["physical_verification"], "UNKNOWN")
        self.assertEqual(result["changes"], [])

    def test_known_disconnect_has_exact_pin_evidence(self):
        missing = self.proposal(replace(self.port, pins={"01": Pin(None, "unconnected"), "1": Pin("b")}))
        result = self.run_check(missing)
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["pins"][0]["after"]["state"], "unconnected")
        self.assertEqual(result["pins"][1]["status"], "PASS")

    def test_permissions_do_not_follow_the_same_local_id_to_another_instance(self):
        twin = replace(self.port, instance=("other",))
        twin_key = twin.instance, twin.native_id
        before = replace(self.old, logical=replace(self.old.logical, components=(self.port, twin)),
                         poses={KEY: self.pose, twin_key: self.pose},
                         devices={KEY: self.device, twin_key: self.device})
        moved = replace(self.pose, x_nm=400)
        after = replace(before, revision="r2", poses={KEY: self.pose, twin_key: moved})
        intent = replace(self.intent, allowed=(Edit("pose", "port", self.pose, moved, KEY[0]),))
        report = check(before, after, intent, self.boundary)
        self.assertEqual(report["blockers"], ["outside_whitelist"])
        self.assertEqual(report["changes"][0]["instance"], ("other",))
