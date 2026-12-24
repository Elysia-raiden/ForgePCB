"""Return-break locators are only the two fragments already named by consumed evidence."""
from dataclasses import replace
import unittest

from forgepcb.copper_paths import Assembly, Contact, CopperModel, Node, Reference, analyze
from forgepcb.route_review import (Channel, Edit, Guard, Measurement, Native, Policy,
                                  Proposal, Readback, Rect, Shape, Trial, compare)


def fixture():
    shape = Shape("line", "sig", "trace", ("top",), Rect(2, 2, 5, 5), "geom:old")
    parent = Native("reference-planes", "old", "norm-nm", "stack", (shape,), True)
    edited = replace(shape, geometry_ref="geom:new")
    after = replace(parent, revision="new", shapes=(edited,))
    plan = Proposal("trial", parent.fingerprint, "planner:exact", "path", "check",
                    (Edit("line", shape, edited),), 20, 0)
    guards = (Guard("neighbor_capacity", "adjacent", "on", 1),
              Guard("return_continuity", "ret", "on", 1),
              Guard("power_margin_uv", "supply", "on", 0),
              Guard("geometry_rules", "window", "on", 1))
    policy = Policy(parent.fingerprint, "fixed", Rect(0, 0, 10, 10),
                    ("line",), (), ("sig",), ("top", "ref"), (),
                    (Channel("signal", "on", "a", "b"),), guards, True)

    def book(native, plane_start="Z/01", plane_end="Q", touch=True, mode="normal"):
        fill = "fill:" + native.revision
        copper = CopperModel(("top", "ref"), (
            Node("a", "top", "pad", True, "native:a"),
            Node("b", "top", "pad", True, "native:b"),
            Node("Z/01", "ref", "plane", True, "native:z"),
            Node("Q", "ref", "plane", mode != "fill", "native:q"),
            Node("面/02", "ref", "plane", True, "native:third")), (
            Contact("ab", "a", "b", True, "native:ab"),
            Contact("zq", "Z/01", "Q", touch, "native:zq"),
            Contact("zs", "Z/01", "面/02", touch, "native:zs")), (), True, fill)
        refs = () if mode == "missing" else (
            Reference(("contact", "ab"), plane_start, plane_end,
                      False if mode == "uncovered" else None if mode == "unknown" else True,
                      fill if mode == "self" else "independent:ab",
                      "old-fill" if mode == "stale" else fill),)
        measurements = tuple(Measurement(g.key, native.fingerprint, fill, n, "guard:" + g.subject)
                             for g, n in zip(guards, (2, 1, 30, 1)))
        return Readback(native.fingerprint, "book:" + native.revision, fill, True, copper,
                        Assembly("fit", (), True, "assembly"), refs, measurements)
    return policy, parent, after, plan, book


def observe(policy, parent, before, after, plan, post):
    analysis = analyze(post.copper, "a", "b", mode="on",
                       assembly=post.assembly, references=post.references)
    report = compare(policy, parent, before,
                     (Trial(plan, "READ_BACK", "read", after, post),))
    return analysis, report


class ReferencePlaneTests(unittest.TestCase):
    def test_real_return_break_shows_literal_fragment_pair(self):
        policy, parent, after, plan, book = fixture()
        for touch, reason, status, trial_state in (
            (False, "reference_plane_disconnected", "GAP", "REJECTED"),
            (None, "plane_path_unknown", "UNKNOWN", "UNKNOWN"),
        ):
            for start, end in (("Z/01", "Q"), ("Z/01", "面/02"), ("面/02", "Z/01")):
                with self.subTest(touch=touch, start=start, end=end):
                    analysis, report = observe(policy, parent, book(parent), after, plan,
                                               book(after, start, end, touch))
                    expected = dict(edge=("contact", "ab"), reason=reason, status=status,
                                    source_ref="independent:ab", plane_start=start, plane_end=end)
                    self.assertEqual(analysis["reference"], dict(status=status, edges=(expected,)))
                    row, = report["trials"]
                    channel, = row["channels"]
                    self.assertEqual(channel["after"]["gaps"], (expected,))
                    self.assertEqual(channel["before"]["gaps"], ())
                    self.assertEqual(row["state"], trial_state)
                    self.assertEqual(channel["after"]["topology"], "CONNECTED")
                    self.assertIsNone(report["selected"])
                    self.assertFalse(report["write_authorized"])
                    self.assertFalse(report["release_authorized"])

    def test_parent_only_break_keeps_own_pair(self):
        policy, parent, after, plan, book = fixture()
        _, report = observe(policy, parent, book(parent, "面/02", "Z/01", False),
                            after, plan, book(after, "Z/01", "Q", True))
        row, = report["trials"]
        channel, = row["channels"]
        self.assertEqual(channel["before"]["gaps"], (
            dict(edge=("contact", "ab"), status="GAP", reason="reference_plane_disconnected",
                 source_ref="independent:ab", plane_start="面/02", plane_end="Z/01"),))
        self.assertEqual(channel["after"]["gaps"], ())
        self.assertEqual(row["state"], "READY_FOR_REVIEW")

    def test_no_locator_for_other_reasons_or_restored_path(self):
        policy, parent, after, plan, book = fixture()
        for mode, reason, status in (("missing", "missing_reference_evidence", "UNKNOWN"),
                                     ("stale", "stale_reference_evidence", "UNKNOWN"),
                                     ("self", "independent_reference_missing", "UNKNOWN"),
                                     ("uncovered", "observed_coverage_gap", "GAP"),
                                     ("fill", "plane_fill_unverified", "UNKNOWN"),
                                     ("unknown", "coverage_unknown", "UNKNOWN"),
                                     ("normal", "verified_coverage_and_plane_path", "COVERED")):
            with self.subTest(mode=mode):
                post = book(after, mode=mode)
                a, report = observe(policy, parent, book(parent), after, plan, post)
                expected = dict(edge=("contact", "ab"), status=status, reason=reason)
                if mode != "missing":
                    expected["source_ref"] = post.fill_ref if mode == "self" else "independent:ab"
                self.assertEqual(a["reference"]["edges"], (expected,))
                row, = report["trials"]
                if mode == "fill":
                    self.assertEqual(row["channels"], ())
                else:
                    channel, = row["channels"]
                    self.assertEqual(channel["after"]["gaps"], () if status == "COVERED" else (expected,))
                self.assertFalse(report["write_authorized"])
                self.assertFalse(report["release_authorized"])
