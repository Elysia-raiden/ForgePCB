"""Device-origin independence on actually consumed paths only."""
from dataclasses import replace
import unittest

from forgepcb.copper_paths import Assembly, Contact, CopperModel, DeviceLink, ModeLink, Node, Reference
from forgepcb.route_review import (Channel, Edit, Guard, Measurement, Native, Policy,
                                  Proposal, Readback, Rect, Shape, Trial, compare)


def fixture(link_source="fit:SW", active_source="mode:on", off_source="mode:off",
            *, before_device=True, after_device=True, duplicate_channel=False,
            reference_source="ref:p", bad_guard=False, budget=False):
    change = Shape("p", "sig", "trace", ("L1",), Rect(2, 2, 5, 5), "old")
    changed = replace(change, geometry_ref="new")
    parent = Native("synthetic", "old", "nm", "stack", (change,), True)
    after = replace(parent, revision="new", shapes=(changed,))
    proposal = Proposal("change", parent.fingerprint, "model:changed", "reason",
                        "check", (Edit("p", change, changed),), 50, 0)
    channels = (Channel("main", "on", "p0", "p1"),)
    if duplicate_channel:
        channels += (Channel("copy", "on", "p0", "p1"),)
    guards = (Guard("neighbor_capacity", "adjacent", "on", 1),
              Guard("return_continuity", "ref", "on", 1),
              Guard("power_margin_uv", "load", "on", 0),
              Guard("geometry_rules", "window", "on", 1))
    policy = Policy(parent.fingerprint, "cohort", Rect(0, 0, 10, 10), ("p",), (),
                    ("sig",), ("L1", "L2"), (), channels, guards, True)
    assembly = Assembly("fit", (DeviceLink("SW", "mid", "p1", "switch", True, True,
        (ModeLink("on", True, active_source), ModeLink("off", False, off_source)),
        link_source),), True, "assembly")
    def book(native, use_device, bad=False):
        fill = "fill:"+native.revision
        nodes = tuple(Node(k, "L2" if k in ("R", "Q") else "L1",
                           "plane" if k in ("R", "Q") else "pad", True, "point:"+k)
                      for k in ("p0", "p1", "mid", "R", "Q"))
        copper = CopperModel(("L1", "L2"), nodes,
                            (Contact("p-edge", "p0", "mid" if use_device else "p1", True, "raw:p"),
                             Contact("plane", "R", "Q", True, "raw:plane")), (), True, fill)
        refs = (Reference(("contact", "p-edge"), "R", "Q", True, reference_source, fill),)
        measurements = tuple(Measurement(g.key, native.fingerprint, fill, v, "measure:"+g.subject)
                             for g,v in zip(guards, (2, 0 if bad else 1, 30, 1)))
        return Readback(native.fingerprint, "book:"+native.revision, fill, True, copper,
                        assembly, refs, measurements)
    before = book(parent, before_device)
    trial = Trial(proposal, "BUDGET_EXHAUSTED", "limit") if budget else Trial(
        proposal, "READ_BACK", "trial", after, book(after, after_device, bad_guard))
    return compare(policy, parent, before, (trial,))


class DeviceOriginTests(unittest.TestCase):
    def check(self, report, state, issues):
        self.assertIs(report["selected"], None)
        self.assertIs(report["write_authorized"], False)
        self.assertIs(report["release_authorized"], False)
        row, = report["trials"]
        self.assertEqual(row["state"], state)
        self.assertEqual(row["issues"], issues)
        return row

    def test_exact_sources_and_inactive_or_literal_nearby(self):
        exact="model:changed"
        issues=tuple(dict(reason="independent_device_evidence_missing",
                          subject=(("main","on"), side, ("device","SW")), state="UNKNOWN")
                     for side in ("before","after"))
        baseline=self.check(fixture(), "READY_FOR_REVIEW", ())
        for sources in ((exact,"independent","off"), ("fit",exact,"off"),
                        (exact,exact,"off")):
            with self.subTest(sources=sources):
                row=self.check(fixture(*sources), "UNKNOWN", issues)
                normalized=dict(row,state=baseline["state"],issues=baseline["issues"])
                self.assertEqual(normalized, baseline)
                for channel in row["channels"]:
                    for side in ("before","after"):
                        self.assertTrue(any(("device","SW") in edges
                                            for _,edges in channel[side]["paths"]))
        for sources in (("fit","on",exact),(exact+"0","on","off"),
                        ("fit",exact+"中文","off"),("fit","on","off")):
            self.check(fixture(*sources), "READY_FOR_REVIEW", ())

    def test_side_and_channel_identity(self):
        exact="model:changed"
        for before,after in ((True,False),(False,True),(False,False),(True,True)):
            with self.subTest(before=before,after=after):
                issues=tuple(dict(reason="independent_device_evidence_missing",
                                  subject=((channel,"on"),side,("device","SW")),state="UNKNOWN")
                             for channel in ("copy","main")
                             for side,use in (("before",before),("after",after)) if use)
                row=self.check(fixture(exact,exact,before_device=before,after_device=after,
                                       duplicate_channel=True), "UNKNOWN" if issues else "READY_FOR_REVIEW", issues)
                self.assertEqual(row["limiting_power"]["before"]["margin_uv"],30)
                self.assertEqual(row["limiting_power"]["after"]["margin_uv"],30)

    def test_original_reference_and_guard_and_budget_keep_priority(self):
        exact="model:changed"
        self.check(fixture(exact,exact,reference_source=exact),"UNKNOWN",tuple(
            dict(reason="independent_reference_missing",subject=(("main","on"),side,("contact","p-edge")),
                 state="UNKNOWN") for side in ("before","after")))
        self.check(fixture(exact,exact,bad_guard=True),"REJECTED",(
            dict(reason="guard_violation_or_regression",subject=("return_continuity","ref","on"),state="FAIL"),))
        row=self.check(fixture(exact,exact,budget=True),"UNKNOWN",(
            dict(reason="budget_exhausted",subject="limit",state="UNKNOWN"),))
        self.assertEqual(row["channels"],())
        self.assertEqual(row["guards"],())
        self.assertEqual(row["limiting_power"],{"before":None,"after":None})


if __name__ == "__main__":
    unittest.main()
