"""合成规范事实、模型候选和独立读回；不接 EDA。"""
from dataclasses import replace
import json
import unittest

from forgepcb.copper_paths import Assembly, Contact, CopperModel, Node, Reference
from forgepcb.route_review import (Channel, Edit, Guard, Measurement, Native, Policy, Proposal,
                                  Readback, Rect, Shape, Trial, compare)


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
POLICY = Policy(BASE.fingerprint, "cohort:pair-and-neighbors", Rect(0, 0, 10, 10), ("p", "n", "v"),
                ("J",), ("sig-n", "sig-p"), ("L1", "L2", "L3"), ("blind",), CHANS, GUARDS, True)


def readback(native, *, cut_n=False, plane_split=False, outline=False, missing=(), values=None):
    fill_ref = "filled:" + native.revision
    nodes = tuple(Node(n, "L1" if n.startswith(("p", "n")) else "L2",
                       "pad" if n.startswith(("p", "n")) else "plane",
                       not (outline and n == "Q"), "point:" + n)
                  for n in ("p0", "p1", "n0", "n1", "R", "Q"))
    edges = (Contact("p-edge", "p0", "p1", True, "native:p"),)
    if not cut_n:
        edges += (Contact("n-edge", "n0", "n1", True, "native:n"),)
    if not plane_split:
        edges += (Contact("plane-edge", "R", "Q", True, "native:plane"),)
    copper = CopperModel(("L1", "L2", "L3"), nodes, edges, (), True, fill_ref)
    refs = tuple(Reference(("contact", k + "-edge"), "R", "Q", True, "reference:" + k, fill_ref)
                 for k in ("p", "n"))
    defaults = (2, 1, 100, 40, 1)
    m = tuple(Measurement(g.key, native.fingerprint, fill_ref, (values or {}).get(g.subject, v),
                          "evidence:" + g.subject) for g, v in zip(GUARDS, defaults) if g.subject not in missing)
    return Readback(native.fingerprint, "checker:" + native.revision, fill_ref, not outline, copper,
                    Assembly("fit", (), True, "CPL:one"), refs, m)


def candidate(name, *, length=50, via_count=0, edits=None, extra_shapes=None, **options):
    change = replace(P, geometry_ref="dir:" + name)
    edits = (Edit("p", P, change),) if edits is None else edits
    shapes = {s.object_id: s for s in BASE.shapes}
    for e in edits:
        if e.after is None:
            del shapes[e.object_id]
        else:
            shapes[e.object_id] = e.after
    if extra_shapes:
        shapes.update(extra_shapes)
    after = replace(BASE, revision=name, shapes=tuple(shapes.values()))
    draft = Proposal(name, BASE.fingerprint, "model:" + name, "use chosen passage",
                     "recheck reference and next net", edits, length, via_count)
    return Trial(draft, "READ_BACK", "trial:" + name, after, readback(after, **options))


class ReviewTests(unittest.TestCase):
    def compare(self, *trials, policy=POLICY):
        return compare(policy, BASE, readback(BASE), trials)

    def test_known_protected_copper_must_survive_actual_readback(self):
        guard = Shape("neigh", "unselected", "trace", ("L1",), Rect(6, 6, 7, 7), "native:neigh")
        old = replace(BASE, shapes=(*BASE.shapes, guard))
        trial = candidate("new", extra_shapes={guard.object_id: guard})
        draft = replace(trial.proposal, parent_hash=old.fingerprint)
        trial = replace(trial, proposal=draft)
        policy = replace(POLICY, parent_hash=old.fingerprint, protected_ids=(*POLICY.protected_ids, guard.object_id))

        def add(book, item):
            return replace(book, copper=replace(book.copper, nodes=(*book.copper.nodes, item)))

        prior = add(readback(old), Node(guard.object_id, "L1", "trace", True, "parent:protected-copper"))
        restored = add(trial.readback, Node(guard.object_id, "L1", "trace", True, "candidate:protected-copper"))
        wrong = add(trial.readback, Node(guard.object_id, "L2", "trace", True, "candidate:wrong-layer"))
        for read, expected in ((restored, "READY_FOR_REVIEW"), (trial.readback, "UNKNOWN"),
                               (wrong, "UNKNOWN"), (restored, "READY_FOR_REVIEW")):
            row, = compare(policy, old, prior, (replace(trial, readback=read),))["trials"]
            self.assertEqual(row["state"], expected)
            if expected == "UNKNOWN":
                self.assertIn(dict(reason="protected_copper_identity_unverified", subject=guard.object_id,
                                   state="UNKNOWN"), row["issues"])
                self.assertTrue(row["channels"])  # independent monitored paths stay visible.

    def test_shorter_route_with_reference_gap_never_beats_verified_trial(self):
        short = candidate("short", length=40, plane_split=True)
        longer = candidate("other", length=55, via_count=1)
        report = self.compare(short, longer)
        by_id = {r["candidate_id"]: r for r in report["trials"]}
        self.assertEqual(by_id["short"]["state"], "REJECTED")
        self.assertTrue(all(r["after"]["reference"] == "GAP" for r in by_id["short"]["channels"]))
        self.assertEqual(by_id["other"]["state"], "READY_FOR_REVIEW")
        self.assertEqual(report, self.compare(longer, short))
        self.assertIsNone(report["selected"])
        self.assertFalse(report["write_authorized"])
        self.assertFalse(report["release_authorized"])
        json.dumps(report, allow_nan=False)

    def test_whole_group_missing_partner_is_not_replaced_by_shorter_first_member(self):
        row, = self.compare(candidate("one-member", cut_n=True))["trials"]
        self.assertEqual(row["state"], "REJECTED")
        self.assertEqual([c["after"]["topology"] for c in row["channels"]], ["DISCONNECTED", "CONNECTED"])
        self.assertIn(("pair.n", "on"), [i["subject"] for i in row["issues"]])

    def test_neighbor_and_worst_load_regression_survive_positive_drc(self):
        row, = self.compare(candidate("short", values={"bus:next": 1, "load:far": 30}))["trials"]
        self.assertEqual(row["state"], "REJECTED")
        self.assertEqual({i["subject"][1] for i in row["issues"]}, {"bus:next", "load:far"})
        self.assertEqual(row["limiting_power"]["after"], dict(subject="load:far", mode="on", margin_uv=30))
        self.assertEqual(next(r for r in row["guards"] if r["key"][0] == "geometry_rules")["after"], 1)

    def test_actual_pour_and_missing_return_evidence_are_required(self):
        row, = self.compare(candidate("outline", outline=True))["trials"]
        self.assertEqual(row["state"], "UNKNOWN")
        self.assertIn("actual_fill_or_coverage_missing", [i["reason"] for i in row["issues"]])
        missing, = self.compare(candidate("gap", missing=("return:reference",)))["trials"]
        self.assertEqual(missing["state"], "UNKNOWN")
        self.assertIn("guard_evidence_missing", [i["reason"] for i in missing["issues"]])
        bad_return, = self.compare(candidate("blocked", values={"return:reference": 0}))["trials"]
        self.assertEqual(bad_return["state"], "REJECTED")

    def test_local_budget_and_window_stop_are_distinct_from_unroutable(self):
        trial = candidate("short")
        first = Trial(trial.proposal, "BUDGET_EXHAUSTED", "limit:10")
        second = Trial(replace(trial.proposal, candidate_id="other"), "NO_PATH_IN_WINDOW", "search:small")
        rows = self.compare(first, second)["trials"]
        self.assertEqual({r["state"] for r in rows}, {"UNKNOWN"})
        self.assertEqual({i["reason"] for r in rows for i in r["issues"]},
                         {"budget_exhausted", "no_path_in_window"})

    def test_unapproved_native_changes_including_same_window_are_rejected(self):
        unapproved = replace(N, geometry_ref="model:neighbor-change")
        row, = self.compare(candidate("bad", extra_shapes={"n": unapproved}))["trials"]
        self.assertEqual(row["state"], "REJECTED")
        self.assertIn(dict(reason="unexpected_native_delta", subject="n", state="FAIL"), row["issues"])
        locked = replace(LOCK, geometry_ref="model:pin-change")
        forbidden = Edit("J", LOCK, locked)
        row, = self.compare(candidate("protected", edits=(forbidden,)))["trials"]
        self.assertIn("locked_object", [i["reason"] for i in row["issues"]])

    def test_authorized_ids_do_not_expand_window_layers_or_via_types(self):
        v = Shape("v", "sig-p", "via", ("L1", "L3"), Rect(9, 9, 11, 11), "via:guess", "through")
        narrow = replace(POLICY, layers=("L1", "L2"))
        row, = self.compare(candidate("bad-via", edits=(Edit("v", None, v),)), policy=narrow)["trials"]
        self.assertEqual(row["state"], "REJECTED")
        self.assertEqual({i["reason"] for i in row["issues"]},
                         {"net_or_layer_not_allowed", "outside_window", "via_type_not_allowed", "via_span_skips_layer"})

    def test_changed_pour_parameters_and_actual_reference_evidence_kept_separate(self):
        coords = Rect(3, 3, 8, 8)
        pour = Shape("v", "sig-p", "pour", ("L2",), coords, "outline:revised")
        draft = candidate("pour", edits=(Edit("v", None, pour),), plane_split=True)
        row, = self.compare(draft)["trials"]
        self.assertEqual(row["state"], "REJECTED")
        good, = self.compare(replace(draft, readback=readback(draft.native)))["trials"]
        self.assertEqual(good["state"], "READY_FOR_REVIEW")

    def test_incomplete_manifest_stale_metrics_and_mixed_revision_stay_blocked(self):
        trial = candidate("same")
        incomplete, = self.compare(trial, policy=replace(POLICY, coverage_complete=False))["trials"]
        self.assertEqual(incomplete["state"], "UNKNOWN")
        stale = replace(trial.readback.measurements[-1], fill_ref="old-pour")
        revised = replace(trial.readback, measurements=(*trial.readback.measurements[:-1], stale))
        row, = self.compare(replace(trial, readback=revised))["trials"]
        self.assertEqual(row["state"], "UNKNOWN")
        changed = replace(trial.native, stackup_ref="stack:changed")
        row, = self.compare(replace(trial, native=changed))["trials"]
        self.assertEqual(row["state"], "REJECTED")

    def test_planner_cannot_supply_its_own_readback_or_approve_new_scope(self):
        trial = candidate("self")
        row, = self.compare(replace(trial, readback=replace(trial.readback, source_ref=trial.proposal.planner_ref)))["trials"]
        self.assertEqual(row["state"], "UNKNOWN")
        self.assertIn("independent_readback_missing", [i["reason"] for i in row["issues"]])
        with self.assertRaises(ValueError):
            self.compare(trial, policy=replace(POLICY, parent_hash="other"))


if __name__ == "__main__":
    unittest.main()
