"""Candidate-provided reference evidence is not independent route evidence."""
import unittest
from dataclasses import replace
from unittest.mock import patch

from forgepcb.copper_paths import Assembly, Contact, CopperModel, Node, Reference
from forgepcb.route_review import (Channel, Edit, Guard, Measurement, Native, Policy, Proposal,
                                  Readback, Rect, Shape, Trial, compare)
from forgepcb import route_review


def fixture():
    shape = Shape("line", "sig", "trace", ("top",), Rect(2, 2, 5, 5), "geom:old")
    parent = Native("reference-test", "old", "norm-nm", "stack",
                    (shape,), True)
    edited = replace(shape, geometry_ref="geom:new")
    after = replace(parent, revision="new", shapes=(edited,))
    plan = Proposal("trial", parent.fingerprint, "planner:exact", "path", "check",
                    (Edit("line", shape, edited),), 20, 0)
    guards = (Guard("neighbor_capacity", "adjacent", "on", 1),
              Guard("return_continuity", "ret", "on", 1),
              Guard("power_margin_uv", "supply", "on", 0),
              Guard("geometry_rules", "window", "on", 1))
    channels = (Channel("z", "on", "a", "b"), Channel("a", "on", "a", "b"))
    policy = Policy(parent.fingerprint, "fixed", Rect(0, 0, 10, 10),
                    ("line",), (), ("sig",), ("top", "ref"), (), channels, guards, True)

    def book(native):
        fill = "fill:" + native.revision
        copper = CopperModel(("top", "ref"), (
            Node("a", "top", "pad", True, "native:a"),
            Node("b", "top", "pad", True, "native:b"),
            Node("c", "top", "pad", True, "native:c"),
            Node("q", "ref", "plane", True, "native:q"),
            Node("r", "ref", "plane", True, "native:r")), (
            Contact("ab", "a", "b", True, "native:ab"),
            Contact("tail", "b", "c", True, "native:tail"),
            Contact("plane", "q", "r", True, "native:plane")), (), True, fill)
        refs = (Reference(("contact", "ab"), "q", "r", True, "independent:ab", fill),
                Reference(("contact", "tail"), "q", "r", True, "planner:exact", fill))
        measurements = tuple(Measurement(g.key, native.fingerprint, fill, n, "guard:" + g.subject)
                             for g, n in zip(guards, (2, 1, 30, 1)))
        return Readback(native.fingerprint, "book:" + native.revision, fill, True, copper,
                        Assembly("fit", (), True, "assembly"), refs, measurements)

    return policy, parent, book(parent), Trial(plan, "READ_BACK", "read", after, book(after))


def with_ref(book, source):
    return replace(book, references=(replace(book.references[0], source_ref=source), book.references[1]))


class IndependentReferenceTests(unittest.TestCase):
    def test_consumed_exact_sources_are_reported_per_channel_and_side(self):
        policy, parent, before, trial = fixture()
        clean = compare(policy, parent, before, (trial,))
        self.assertEqual(clean["trials"][0]["state"], "READY_FOR_REVIEW")
        # A self-sourced tail is already present; it is outside each completed path.
        self.assertEqual(clean["trials"][0]["channels"][0]["before"]["outside_channel_edges"],
                         (("contact", "tail"),))
        for sides in (("before",), ("after",), ("before", "after")):
            b = with_ref(before, trial.proposal.planner_ref) if "before" in sides else before
            t = replace(trial, readback=with_ref(trial.readback, trial.proposal.planner_ref)) if "after" in sides else trial
            with self.subTest(sides=sides):
                with patch.object(route_review, "analyze", wraps=route_review.analyze) as real:
                    result = compare(policy, parent, b, (t,))
                    self.assertEqual(real.call_count, 4)
                row = dict(clean["trials"][0], state="UNKNOWN",
                           issues=tuple(dict(reason="independent_reference_missing",
                                             subject=((ch, "on"), side, ("contact", "ab")),
                                             state="UNKNOWN")
                                        for ch in ("a", "z") for side in sides))
                self.assertEqual(result, dict(clean, trials=(row,)))
        # A near-but-not-equal source remains independent and restoring exact independent source
        # does not change the underlying physical report.
        self.assertEqual(compare(policy, parent, with_ref(before, "planner:exact:other"), (trial,)), clean)
        self.assertEqual(compare(policy, parent, before, (trial,)), clean)

    def test_old_guard_defect_preserves_entire_report_and_missing_evidence(self):
        policy, parent, before, trial = fixture()
        for value in (1, None):
            readback = replace(trial.readback, measurements=(
                replace(trial.readback.measurements[0], value=value), *trial.readback.measurements[1:]))
            t = replace(trial, readback=readback)
            prior = compare(policy, parent, before, (t,))
            self.assertEqual(prior["trials"][0]["state"], "REJECTED" if value == 1 else "UNKNOWN")
            self.assertEqual(compare(policy, parent, with_ref(before, trial.proposal.planner_ref),
                                     (replace(t, readback=with_ref(readback, trial.proposal.planner_ref)),)), prior)

    def test_non_readback_preserves_entire_report(self):
        policy, parent, before, trial = fixture()
        t = Trial(trial.proposal, "BUDGET_EXHAUSTED", "limit")
        self.assertEqual(compare(policy, parent, with_ref(before, trial.proposal.planner_ref), (t,)),
                         compare(policy, parent, before, (t,)))


if __name__ == "__main__":
    unittest.main()
