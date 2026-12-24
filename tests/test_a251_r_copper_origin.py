"""Independent readback origin on consumed contact and barrel keys only."""
from dataclasses import replace
import unittest

from forgepcb.copper_paths import (Assembly, Contact, CopperModel, DeviceLink, Node,
                                   Reference, Via, ViaContact)
from forgepcb.route_review import (Channel, Edit, Guard, Measurement, Native,
                                  Policy, Proposal, Readback, Rect, Shape, Trial, compare)


PLANNER = "model:铜/01"
CONTACT = ("contact", "01")
ENDS = (("barrel", "01", "p0"), ("barrel", "01", "p1"))


def fixture(kind, before_mask="", after_mask="", *, duplicate=False, reverse=False):
    old = Shape("s", "sig", "trace", ("L1",), Rect(2, 2, 4, 4), "old")
    new = replace(old, geometry_ref="new")
    parent = Native("synthetic", "old", "nm", "stack", (old,), True)
    after = replace(parent, revision="new", shapes=(new,))
    guards = (Guard("neighbor_capacity", "adj", "on", 1),
              Guard("return_continuity", "ref", "on", 1),
              Guard("power_margin_uv", "load", "on", 0),
              Guard("geometry_rules", "window", "on", 1))
    channels = (Channel("通道/01", "on", "p0", "p1"),)
    if duplicate:
        channels += (Channel("A", "on", "p0", "p1"),)
    policy = Policy(parent.fingerprint, "cohort", Rect(0, 0, 10, 10), ("s",), (),
                    ("sig",), ("L1", "L2", "L3"), (), channels, guards, True)
    proposal = Proposal("change", parent.fingerprint, PLANNER, "reason", "check",
                        (Edit("s", old, new),), 25, 0)

    def book(native, mask):
        fill = "fill:" + native.revision
        nodes = tuple(Node(n, "L2" if n in ("R", "Q") else
                           "L3" if n == "p1" and kind == "via" else "L1",
                           "plane" if n in ("R", "Q") else "pad", True, "point:"+n)
                      for n in ("p0", "p1", "mid", "branch", "R", "Q"))
        contacts = (Contact("return", "R", "Q", True,
                            PLANNER if "r" in mask else "raw:return"),
                    Contact("01" if kind == "via" else "branch", "p0", "branch", True,
                            PLANNER if "s" in mask else "raw:branch"))
        vias = ()
        links = ()
        if kind == "via":
            vc = (ViaContact("p0", True, PLANNER if "u" in mask else "upper"),
                  ViaContact("p1", True, PLANNER if "l" in mask else "lower"))
            vias = (Via("01", "L1", "L3", None if "?" in mask else
                        False if "!" in mask else True, vc[::-1] if reverse else vc,
                        PLANNER if "v" in mask else "body"),)
            keys = ENDS
        else:
            contacts += (Contact("01", "p0", "mid" if kind == "device" else "p1",
                                 True, PLANNER if "c" in mask else
                                 PLANNER+"0" if "k" in mask else "raw:signal"),)
            if kind == "device":
                links = (DeviceLink("01", "mid", "p1", "jumper", True, True, (),
                                    PLANNER if "d" in mask else "fitted"),)
            keys = (CONTACT,)
        refs = tuple(Reference(key, "R", "Q", True,
                               PLANNER if "f" in mask else "ref:" + "/".join(key), fill)
                     for key in keys)
        if reverse:
            nodes, contacts, refs = nodes[::-1], contacts[::-1], refs[::-1]
        copper = CopperModel(("L1", "L2", "L3"), nodes, contacts, vias, True, fill)
        measurements = tuple(Measurement(g.key, native.fingerprint, fill,
                                         0 if "g" in mask and g.kind == "return_continuity"
                                         else val, "measure:" + g.subject)
                             for g, val in zip(guards, (3, 1, 11, 1)))
        return Readback(native.fingerprint, "book:"+native.revision, fill, True, copper,
                        Assembly("fit", links, True, "assembly"), refs, measurements)

    return compare(policy, parent, book(parent, before_mask),
                   (Trial(proposal, "READ_BACK", "trial", after, book(after, after_mask)),))


class CopperOriginTests(unittest.TestCase):
    def assert_origin(self, report, baseline, hits):
        self.assertIsNone(report["selected"])
        self.assertIs(report["write_authorized"], False)
        self.assertIs(report["release_authorized"], False)
        row, = report["trials"]
        self.assertEqual(row["state"], "UNKNOWN" if hits else "READY_FOR_REVIEW")
        self.assertEqual(row["issues"], tuple(
            dict(reason="independent_copper_evidence_missing", subject=h, state="UNKNOWN")
            for h in hits))
        self.assertEqual(dict(report, trials=(dict(row, state="READY_FOR_REVIEW", issues=()),)),
                         baseline)

    def test_direct_and_sides(self):
        ch = ("通道/01", "on")
        baseline = fixture("direct")
        for a, b in (("c", ""), ("", "c"), ("c", "c"), ("k", "k"),
                     ("s", "s"), ("r", "r"), ("", "")):
            with self.subTest(before=a, after=b):
                hits = tuple((ch, side, CONTACT) for side, mask in
                             (("before", a), ("after", b)) if mask == "c")
                self.assert_origin(fixture("direct", a, b), baseline, hits)

    def test_barrels_and_complete_keys(self):
        ch = ("通道/01", "on")
        baseline = fixture("via")
        for before, after, expected_a, expected_b in (
                ("", "u", (), ENDS[:1]), ("", "l", (), ENDS[1:]),
                ("", "v", (), ENDS), ("", "vu", (), ENDS),
                ("l", "u", ENDS[1:], ENDS[:1]), ("s", "s", (), ()),
                ("", "", (), ())):
            with self.subTest(before=before, after=after):
                hits = tuple((ch, side, key) for side, keys in
                             (("before", expected_a), ("after", expected_b)) for key in keys)
                self.assert_origin(fixture("via", before, after), baseline, hits)

    def test_order_dedup_and_shared_channel(self):
        baseline = fixture("via", duplicate=True)
        hits = tuple(((c, "on"), s, key) for c in ("A", "通道/01")
                     for s in ("before", "after") for key in ENDS)
        for reverse in (False, True):
            self.assert_origin(fixture("via", "vu", "vl", duplicate=True, reverse=reverse),
                               baseline, hits)

    def test_device_same_local_id_and_existing_priority(self):
        ch = ("通道/01", "on")
        self.assert_origin(fixture("device", "", "c"), fixture("device"),
                           ((ch, "after", CONTACT),))
        for kind, pre, post, baseline_pre, baseline_post, reason in (
                ("direct", "", "cg", "", "g", "guard_violation_or_regression"),
                ("direct", "", "cf", "", "f", "independent_reference_missing"),
                ("device", "cd", "cd", "d", "d", "independent_device_evidence_missing"),
                ("via", "", "vu?", "", "?", "topology_not_preserved"),
                ("via", "", "vu!", "", "!", "topology_not_preserved")):
            with self.subTest(reason=reason):
                report = fixture(kind, pre, post)
                self.assertEqual(report, fixture(kind, baseline_pre, baseline_post))
                row, = report["trials"]
                self.assertNotEqual(row["state"], "READY_FOR_REVIEW")
                self.assertEqual(row["issues"][0]["reason"], reason)


if __name__ == "__main__":
    unittest.main()
