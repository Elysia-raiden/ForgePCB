"""Read-only synthetic conditional-channel comparison regressions."""
import unittest
from dataclasses import replace

from forgepcb.copper_paths import Assembly, Contact, CopperModel, Node, Reference
from forgepcb.route_review import (Channel, Edit, Guard, Measurement, Native, Policy,
                                  Proposal, Readback, Rect, Shape, Trial, compare)


P = Shape("p", "sig-p", "trace", ("L1",), Rect(2, 2, 5, 5), "dir:p.old")
N = Shape("n", "sig-n", "trace", ("L1",), Rect(2, 3, 5, 6), "dir:n.old")
LOCK = Shape("J", "locked", "protected", ("L1",), Rect(8, 8, 9, 9), "pinout:keep")
BASE = Native("synthetic", "R1", "normalized-nm", "stack:1", (P, N, LOCK), True)
CHANS = (Channel("pair.p", "on", "p0", "p1"), Channel("pair.n", "on", "n0", "n1"))
GUARDS = (Guard("neighbor_capacity", "bus:next", "on", 1),
          Guard("return_continuity", "return:reference", "on", 1),
          Guard("power_margin_uv", "load:near", "on", 0),
          Guard("power_margin_uv", "load:far", "on", 0),
          Guard("geometry_rules", "window", "on", 1))
POLICY = Policy(BASE.fingerprint, "cohort:pair-and-neighbors", Rect(0, 0, 10, 10),
                ("p", "n", "v"), ("J",), ("sig-n", "sig-p"), ("L1", "L2", "L3"),
                ("blind",), CHANS, GUARDS, True)


def book(native, ps=False, ns=False, option=""):
    fill = "filled:" + native.revision
    nodes = tuple(Node(i, "L2" if i in ("R", "Q") else "L1",
                       "plane" if i in ("R", "Q") else "trace" if i in ("S", "T") else "pad",
                       True, "point:" + i)
                  for i in ("p0", "p1", "n0", "n1", "R", "Q", "S", "T")
                  if not (option == "lost-p1" and i == "p1"))
    contacts = tuple(Contact(k, a, b, t, "native:" + k)
                     for k, a, b, t in (("p-edge", "p0", "p1", True),
                                        ("n-edge", "n0", "n1", True),
                                        ("plane-edge", "R", "Q", True),
                                        ("side", "p0", "S", ps),
                                        ("side-n", "n0", "T", ns))
                     if not (option in ("lost-p1", "cut-p") and k == "p-edge"))
    copper = CopperModel(("L1", "L2", "L3"), nodes, contacts, (), True, fill)
    refs = tuple(Reference(("contact", k + "-edge"), "R", "Q", True,
                           "reference:" + k, fill) for k in ("p", "n"))
    measurements = tuple(Measurement(g.key, native.fingerprint, fill, v, "evidence:" + g.subject)
                         for g, v in zip(GUARDS, (2, 1, 100, 40, 1)))
    return Readback(native.fingerprint, "checker:" + native.revision, fill,
                    option != "unfilled", copper, Assembly("fit", (), True, "CPL:one"),
                    refs, measurements)


def compare_case(before, after, status="READ_BACK", defect=""):
    p = replace(P, geometry_ref="dir:changed")
    native = replace(BASE, revision="changed", shapes=(p, N, LOCK))
    plan = Proposal("changed", BASE.fingerprint, "model:changed", "use chosen passage",
                    "recheck reference and next net", (Edit("p", P, p),), 50, 0)
    rb = book(native, *after)
    if defect == "stale":
        rb = replace(rb, native_hash=BASE.fingerprint)
    if defect == "self":
        rb = replace(rb, source_ref=plan.planner_ref)
    if defect == "stack":
        native = replace(native, stackup_ref="stack:other")
    trial = Trial(plan, status, "trial:changed", native, rb) if status == "READ_BACK" else Trial(
        plan, status, "trial:changed")
    result = compare(POLICY, BASE, book(BASE, *before), (trial,))
    return result


class ChannelBranchTests(unittest.TestCase):

    def assert_projection(self, before, after, sides, state):
        report = compare_case(before, after)
        row, = report["trials"]
        self.assertEqual(row["state"], state)
        self.assertIsNone(report["selected"])
        self.assertIs(report["write_authorized"], False)
        self.assertIs(report["release_authorized"], False)
        self.assertEqual([r["channel"] for r in row["channels"]], [("pair.n", "on"), ("pair.p", "on")])
        for z in row["channels"]:
            i = 0 if z["channel"][0] == "pair.p" else 1
            for side, spec in zip(("before", "after"), sides):
                sym = spec[i]
                expected = (("contact", "side" if i == 0 else "side-n"),) if sym == "b" else ()
                v = z[side]
                self.assertIn("paths_complete", v)
                self.assertIn("outside_channel_edges", v)
                self.assertIs(v["paths_complete"], sym not in "um")
                self.assertIs(type(v["outside_channel_edges"]), tuple)
                self.assertEqual(v["outside_channel_edges"], expected)
                self.assertEqual(v["topology"], {"m":"UNKNOWN", "d":"DISCONNECTED"}.get(sym,"CONNECTED"))
                self.assertEqual(v["reference"], "UNKNOWN" if sym in "mud" else "COVERED")

    def test_branch_appears_and_disappears(self):
        for before, after, sides in (((False,False,""),(True,False,""),("00","b0")),
                                     ((True,False,""),(False,False,""),("b0","00"))):
            with self.subTest(sides=sides):
                self.assert_projection(before, after, sides, "READY_FOR_REVIEW")

    def test_channels_are_independent(self):
        self.assert_projection((True,False,""), (False,True,""), ("b0","0b"), "READY_FOR_REVIEW")
        self.assert_projection((True,True,""), (False,False,""), ("bb","00"), "READY_FOR_REVIEW")

    def test_uncertain_contact_is_not_a_proven_absence(self):
        self.assert_projection((True,False,""), (None,False,""), ("b0","u0"), "UNKNOWN")
        self.assert_projection((None,False,""), (True,False,""), ("u0","b0"), "UNKNOWN")

    def test_unmapped_endpoint(self):
        self.assert_projection((True,False,""), (True,False,"lost-p1"), ("b0","m0"), "UNKNOWN")
        self.assert_projection((True,False,"lost-p1"), (False,False,""), ("m0","00"), "UNKNOWN")

    def test_disconnected_is_not_unknown_mapping(self):
        self.assert_projection((False,False,""), (True,False,"cut-p"), ("00","d0"), "REJECTED")

    def test_non_read_back_and_rejected_readback_add_no_rows(self):
        cases = (("BUDGET_EXHAUSTED", "", "", "UNKNOWN"),
                 ("NO_PATH_IN_WINDOW", "", "", "UNKNOWN"),
                 ("UNKNOWN", "", "", "UNKNOWN"),
                 ("READ_BACK", "unfilled", "", "UNKNOWN"),
                 ("READ_BACK", "", "stale", "UNKNOWN"),
                 ("READ_BACK", "", "self", "UNKNOWN"),
                 ("READ_BACK", "", "stack", "REJECTED"))
        for status, option, defect, state in cases:
            with self.subTest(status=status, option=option, defect=defect):
                r = compare_case((False,False,""), (True,False,option), status, defect)
                self.assertEqual(r["trials"][0]["state"], state)
                self.assertEqual(r["trials"][0]["channels"], ())
                self.assertIsNone(r["selected"])
                self.assertFalse(r["write_authorized"])
                self.assertFalse(r["release_authorized"])
