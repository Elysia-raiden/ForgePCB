"""Synthetic route/pour layer evidence; no field operations."""
from dataclasses import replace
import unittest

from forgepcb.copper_paths import Assembly, Contact, CopperModel, Node, Reference
from forgepcb.route_review import (Channel, Edit, Guard, Measurement, Native, Policy,
                                  Proposal, Readback, Rect, Shape, Trial, compare)


LAYERS = ("L1", "L2", "L3")


def obj(uid, kind, layer, ref="first"):
    return Shape(uid, "sig", kind, layer if isinstance(layer, tuple) else (layer,),
                 Rect(3, 3, 7, 7), "geometry:" + ref, "blind" if kind == "via" else "")


def report(edits, *, old_layers=LAYERS, new_layers=LAYERS, stable=(), bad_guard=False,
           trial_status="READ_BACK", allowed=(*LAYERS, "L9", "L09", "l9")):
    retain = Shape("locked", "keep", "protected", ("L1",), Rect(8, 8, 9, 9), "locked")
    a = Native("synthetic", "parent", "nm", "stack",
               (retain, *stable, *(e.before for e in edits if e.before is not None)), True)
    b = replace(a, revision="candidate",
                shapes=(retain, *stable, *(e.after for e in edits if e.after is not None)))
    channels = (Channel("signal", "on", "a", "b"),)
    guards = (Guard("neighbor_capacity", "next", "on", 1),
              Guard("return_continuity", "plane", "on", 1),
              Guard("power_margin_uv", "far", "on", 0),
              Guard("geometry_rules", "window", "on", 1))
    policy = Policy(a.fingerprint, "cohort", Rect(0, 0, 10, 10),
                    ("v", "z", "a"), ("locked",), ("sig",), allowed,
                    ("blind",), channels, guards, True)

    def book(n, layers, low=False):
        fill = "fill:" + n.revision
        nodes = tuple(Node(k, layer, kind, True, "node:" + k)
                      for k, layer, kind in (("a", "L1", "pad"), ("b", "L1", "pad"),
                                              ("R", "L2", "plane"), ("Q", "L2", "plane")))
        copper = CopperModel(layers, nodes, (Contact("s", "a", "b", True, "saved:s"),
                                             Contact("r", "R", "Q", True, "saved:r")), (), True, fill)
        return Readback(n.fingerprint, "saved:" + n.revision, fill, True, copper,
                        Assembly("fit", (), True, "BOM"),
                        (Reference(("contact", "s"), "R", "Q", True, "ref:s", fill),),
                        tuple(Measurement(g.key, n.fingerprint, fill, value, "measure:" + g.subject)
                              for g, value in zip(guards, (2, 1, 30 if low else 40, 1))))
    proposal = Proposal("candidate", a.fingerprint, "planner", "review only",
                        "check preserved signal", edits, 1, 0)
    trial = (Trial(proposal, trial_status, "trial", b, book(b, new_layers, bad_guard))
             if trial_status == "READ_BACK" else Trial(proposal, trial_status, "trial"))
    full = compare(policy, a, book(a, old_layers), (trial,))
    assert full["selected"] is None and not full["write_authorized"] and not full["release_authorized"]
    return full["trials"][0]


class ReadbackLayersTests(unittest.TestCase):
    def missing(self, row, *uids):
        self.assertEqual(row["state"], "UNKNOWN")
        self.assertEqual(row["issues"], tuple(dict(reason="edited_layer_unverified",
                                                   subject=uid, state="UNKNOWN") for uid in uids))

    def test_trace_and_pour_additions_require_actual_layers(self):
        for kind in ("trace", "pour"):
            with self.subTest(kind=kind):
                self.missing(report((Edit("v", None, obj("v", kind, "L9")),)), "v")
                self.assertEqual(report((Edit("v", None, obj("v", kind, "L2")),))["state"],
                                 "READY_FOR_REVIEW")

    def test_deletion_and_both_directions_of_migration(self):
        old = obj("v", "trace", "L9")
        new = obj("v", "trace", "L2", "new")
        for edits in ((Edit("v", old, None),), (Edit("v", old, new),), (Edit("v", new, old),)):
            with self.subTest(edits=edits):
                self.missing(report(edits), "v")

    def test_retype_and_multiple_ids_deduplicate_and_sort(self):
        self.missing(report((Edit("v", obj("v", "trace", "L9"),
                                 obj("v", "pour", "L9", "new")),)), "v")
        edits = (Edit("z", None, obj("z", "trace", "L9")),
                 Edit("a", None, obj("a", "pour", "L9")))
        self.missing(report(edits), "a", "z")
        self.assertEqual(report(edits), report(tuple(reversed(edits))))

    def test_physical_layer_evidence_and_literal_identity(self):
        layers = (*LAYERS, "L9")
        self.assertEqual(report((Edit("v", None, obj("v", "pour", "L9")),),
                                old_layers=layers, new_layers=layers)["state"], "READY_FOR_REVIEW")
        for layer in ("L09", "l9"):
            with self.subTest(layer=layer):
                self.missing(report((Edit("v", None, obj("v", "trace", layer)),),
                                    old_layers=layers, new_layers=layers), "v")

    def test_unchanged_objects_and_via_rules(self):
        self.assertEqual(report((Edit("v", None, obj("v", "trace", "L2")),),
                                stable=(obj("unchanged", "pour", "L9"),))["state"], "READY_FOR_REVIEW")
        row = report((Edit("v", None, obj("v", "via", ("L1", "L9"))),))
        self.assertEqual(row["state"], "UNKNOWN")
        self.assertEqual(row["issues"], (dict(reason="via_span_unverified", subject="v", state="UNKNOWN"),))
        self.assertEqual(report((Edit("v", None, obj("v", "via", ("L1", "L2"))),))["state"],
                         "READY_FOR_REVIEW")

    def test_originally_blocked_reports_keep_original_issues(self):
        e = (Edit("v", None, obj("v", "pour", "L9")),)
        for kw, reason, state in (
            (dict(bad_guard=True), "guard_violation_or_regression", "REJECTED"),
            (dict(new_layers=(*LAYERS, "L9")), "actual_layer_order_drift", "REJECTED"),
            (dict(allowed=LAYERS), "net_or_layer_not_allowed", "REJECTED"),
            (dict(trial_status="BUDGET_EXHAUSTED"), "budget_exhausted", "UNKNOWN"),
        ):
            with self.subTest(kw=kw):
                row = report(e, **kw)
                self.assertEqual(row["state"], state)
                self.assertEqual(tuple(i["reason"] for i in row["issues"]), (reason,))
