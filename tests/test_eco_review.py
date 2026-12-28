"""只演练合成尾段变更；不触及 EDA 或工程文件。"""
from dataclasses import asdict, replace
from unittest import TestCase
import json

from forgepcb import eco_review as eco
from forgepcb import residual_review as res
from forgepcb import route_review as route
from forgepcb.copper_paths import Assembly, Contact, CopperModel, Node, Reference
from forgepcb.placement_review import Rect
from forgepcb.project import digest


def junction(k):
    return res.Junction(k, "L1", "synthetic-contact:" + k)


def piece(key, obj, a, b, start, end):
    return res.Piece(key, obj, "signal", "trace", a, b, True, "slice:" + key, (start, end))


A = res.Terminal("J.1", "A", True, "external", "pin:A")
B = res.Terminal("J.2", "B", True, "external", "pin:B")
C = res.Terminal("U.7", "C", True, "functional", "pin:C")
AB = piece("AB", "T", "A", "B", 0, 20)
BC = piece("BC", "T", "B", "C", 20, 40)
LOCK = route.Shape("J", "signal", "protected", ("L1",), Rect(0, 0, 2, 2), "fixed:pad")
WHOLE = route.Shape("T", "signal", "trace", ("L1",), Rect(0, 0, 10, 40), "native:whole")
SHORT = replace(WHOLE, envelope=Rect(0, 0, 10, 20), geometry_ref="native:keptAB")
INTENT = res.Intent("T", False, "trace", "intent:T")
OLD = res.Readback("demo", "R1", "boot", "fit", "residual:R1",
                   (junction("A"), junction("B"), junction("C")), (AB, BC), (A, B, C), (INTENT,), True, True)
BASE_NATIVE = route.Native("demo", "R2", "nm", "stack", (WHOLE, LOCK), True)
BASE_RES = replace(OLD, revision="R2", source_ref="residual:R2", terminals=(A, B))
GEOMETRY = (("AB", "segment:AB"), ("BC", "segment:BC"))
PINS = (("J.1", "index-1:signal:in"), ("J.2", "index-2:signal:out"))
BASE = eco.Frame(BASE_NATIVE, BASE_RES, GEOMETRY, PINS)
AFTER_NATIVE = replace(BASE_NATIVE, revision="R3", shapes=(SHORT, LOCK))
AFTER_RES = replace(BASE_RES, revision="R3", source_ref="residual:R3", pieces=(AB,),
                    junctions=BASE_RES.junctions[:2])
AFTER = eco.Frame(AFTER_NATIVE, AFTER_RES, (GEOMETRY[0],), PINS)
GUARDS = (route.Guard("neighbor_capacity", "next", "boot", 1),
          route.Guard("return_continuity", "ref", "boot", 1),
          route.Guard("power_margin_uv", "load", "boot", 0),
          route.Guard("geometry_rules", "window", "boot", 1))
POLICY = route.Policy(BASE.native.fingerprint, "cohort:full", Rect(0, 0, 20, 50), ("T",), ("J",),
                      ("signal",), ("L1",), (), (route.Channel("A-B", "boot", "A", "B"),), GUARDS, True)
LIVE = eco.Live(BASE.fingerprint, "isolated-parent:scene", 1)


def route_proof(frame, *, broken=False, adequate=True):
    native = frame.native
    fill = "fill:" + native.revision
    graph = CopperModel(("L1", "L2"),
                        (Node("A", "L1", "pad", True, "A"), Node("B", "L1", "pad", True, "B"),
                         Node("P", "L2", "plane", True, "P"), Node("Q", "L2", "plane", True, "Q")),
                        (Contact("AB", "A", "B", not broken, "line"), Contact("PQ", "P", "Q", True, "plane")),
                        (), True, fill)
    obs = tuple(route.Measurement(g.key, native.fingerprint, fill, v, "assertion:" + g.subject)
                for g, v in zip(GUARDS, (2, 1, 35, 1)))
    return route.Readback(native.fingerprint, "independent:" + native.revision, fill, adequate, graph,
                          Assembly("fit", (), True, "CPL:1"),
                          (Reference(("contact", "AB"), "P", "Q", True, "coverage:" + native.revision, fill),), obs)


def runner(*, before=BASE, older=OLD, policy=POLICY, live=LIVE):
    return eco.DryRun(older, before, policy, route_proof(before), live)


def plan(flow, *, edits=(route.Edit("T", WHOLE, SHORT),), slices=(eco.Slice("T", "BC", (20, 40)),),
         base=BASE, policy=POLICY):
    proposal = route.Proposal("trim-tail", base.native.fingerprint, "planner:isolated", "trim to junction B",
                              "observe return path and next channel", edits, 20, 0)
    return eco.Plan("operation:trial", "R3", flow.diagnosis_hash, digest(asdict(policy)), slices, proposal)


def approval(candidate, live=LIVE):
    return eco.Approval(candidate.fingerprint, live, "approval:exact-tail")


class EcoTests(TestCase):
    def test_exact_authorized_tail_and_independent_route_reverification(self):
        trial = runner()
        candidate = plan(trial)
        stage = trial.stage(candidate, approval(candidate), LIVE)
        self.assertEqual(stage["state"], "AWAITING_READBACK")
        self.assertEqual(stage["scoped_observations"][0]["piece_id"], "BC")
        self.assertEqual(trial.active_native, BASE_NATIVE)
        done = trial.settle(LIVE, AFTER, route_proof(AFTER))
        self.assertEqual(done["state"], "VERIFIED_DRY_RUN")
        self.assertEqual(done["route_report"]["trials"][0]["channels"][0]["after"]["topology"], "CONNECTED")
        self.assertEqual(done["candidate_hash"], AFTER_NATIVE.fingerprint)
        self.assertEqual(done["active_hash"], BASE_NATIVE.fingerprint)
        self.assertFalse(done["write_authorized"])
        self.assertFalse(done["release_authorized"])
        json.dumps(done, allow_nan=False)

    def test_changed_slice_or_plan_after_approval_refused(self):
        trial = runner()
        original = plan(trial)
        wider = replace(original, slices=(eco.Slice("T", "BC", (0, 40)),))
        self.assertEqual(trial.stage(wider, approval(original), LIVE)["state"], "REJECTED")
        with self.assertRaises(ValueError):
            trial.stage(original, approval(original), LIVE)
        fresh = runner()
        self.assertEqual(fresh.stage(wider, approval(wider), LIVE)["state"], "REJECTED")

    def test_cannot_retire_whole_tapped_trace_or_active_native_slice(self):
        trial = runner()
        all_slices = (eco.Slice("T", "AB", (0, 20)), eco.Slice("T", "BC", (20, 40)))
        entire = plan(trial, slices=all_slices, edits=(route.Edit("T", WHOLE, None),))
        self.assertEqual(trial.stage(entire, approval(entire), LIVE)["state"], "REJECTED")
        only_tail = runner()
        wrong = plan(only_tail, edits=(route.Edit("T", WHOLE, None),))
        self.assertEqual(only_tail.stage(wrong, approval(wrong), LIVE)["state"], "REJECTED")

    def test_ambiguous_or_protected_geometry_is_refused_even_if_approved(self):
        for intention in (replace(INTENT, retain=None), replace(INTENT, locks=("pin:J",)),
                          replace(INTENT, return_scope=("ground-guard",))):
            base = replace(BASE, residual=replace(BASE_RES, intents=(intention,)))
            live = replace(LIVE, frame_hash=base.fingerprint)
            trial = runner(before=base, live=live)
            candidate = plan(trial, base=base)
            self.assertEqual(trial.stage(candidate, approval(candidate, live), live)["state"], "REJECTED")

    def test_bad_post_readback_rolls_back_and_late_pass_cannot_reopen(self):
        trial = runner()
        requested = plan(trial)
        trial.stage(requested, approval(requested), LIVE)
        result = trial.settle(LIVE, AFTER, route_proof(AFTER, broken=True))
        self.assertEqual(result["state"], "ROLLED_BACK")
        self.assertIn("route_reverification_not_ready", result["reasons"])
        self.assertEqual(trial.active_native, BASE_NATIVE)
        self.assertEqual(trial.settle(LIVE, AFTER, route_proof(AFTER))["state"], "LATE_ARCHIVED")
        self.assertEqual(len(trial.late_receipts), 1)

    def test_protected_copper_hole_rolls_back_until_new_valid_trial(self):
        neighbor = route.Shape("KEEP", "neighbor", "trace", ("L1",), Rect(11, 4, 12, 8), "native:neighbor")
        base = replace(BASE, native=replace(BASE.native, shapes=(*BASE.native.shapes, neighbor)))
        after = replace(AFTER, native=replace(AFTER.native, shapes=(*AFTER.native.shapes, neighbor)))
        policy = replace(POLICY, parent_hash=base.native.fingerprint, protected_ids=(*POLICY.protected_ids, "KEEP"))
        live = replace(LIVE, frame_hash=base.fingerprint)

        def witnessed(frame):
            proof = route_proof(frame)
            node = Node("KEEP", "L1", "trace", True, "protected-actual:" + frame.native.revision)
            return replace(proof, copper=replace(proof.copper, nodes=(*proof.copper.nodes, node)))

        def begin():
            trial = eco.DryRun(OLD, base, policy, witnessed(base), live)
            requested = plan(trial, base=base, policy=policy)
            self.assertEqual(trial.stage(requested, approval(requested, live), live)["state"], "AWAITING_READBACK")
            return trial

        trial = begin()
        rejected = trial.settle(live, after, route_proof(after))
        self.assertEqual(rejected["state"], "ROLLED_BACK")
        self.assertIn("route_reverification_not_ready", rejected["reasons"])
        self.assertEqual(trial.active_native, base.native)
        self.assertEqual(trial.settle(live, after, witnessed(after))["state"], "LATE_ARCHIVED")
        restored = begin().settle(live, after, witnessed(after))
        self.assertEqual(restored["state"], "VERIFIED_DRY_RUN")
        self.assertFalse(restored["write_authorized"])
        self.assertFalse(restored["release_authorized"])

    def test_whitelisted_route_still_cannot_change_kept_slice_or_pins(self):
        for observed, reason in (
                (replace(AFTER, piece_geometry=(("AB", "changed-arc:same-length"),)), "kept_geometry_changed"),
                (replace(AFTER, pin_contracts=(("J.1", PINS[1][1]), ("J.2", PINS[0][1]))),
                 "terminal_or_pin_contract_changed"),
                (replace(AFTER, native=replace(AFTER_NATIVE, shapes=(SHORT, replace(LOCK, geometry_ref="moved")))),
                 "unexpected_native_delta")):
            trial = runner()
            requested = plan(trial)
            trial.stage(requested, approval(requested), LIVE)
            decision = trial.settle(LIVE, observed, route_proof(observed))
            self.assertEqual(decision["state"], "ROLLED_BACK")
            self.assertIn(reason, decision["reasons"])

    def test_no_retry_after_missing_readback_or_generation_drift(self):
        for live, observed, proof in ((replace(LIVE, generation=2), AFTER, route_proof(AFTER)),
                                      (replace(LIVE, scene_ref="scene:moved"), AFTER, route_proof(AFTER)),
                                      (LIVE, None, None)):
            trial = runner()
            requested = plan(trial)
            trial.stage(requested, approval(requested), LIVE)
            decision = trial.settle(live, observed, proof)
            self.assertEqual(decision["state"], "ROLLED_BACK")
            self.assertEqual(trial.active_native, BASE_NATIVE)
            with self.assertRaises(ValueError):
                trial.stage(requested, approval(requested), LIVE)

    def test_requires_fresh_separate_native_pour_not_self_certification(self):
        for proof, reason in (
                (replace(route_proof(AFTER), source_ref=AFTER.residual.source_ref), "routing_check_not_separate"),
                (route_proof(AFTER, adequate=False), "route_reverification_not_ready"),
                (route_proof(BASE), "routing_check_not_fresh")):
            run = runner()
            requested = plan(run)
            run.stage(requested, approval(requested), LIVE)
            rolled = run.settle(LIVE, AFTER, proof)
            self.assertEqual(rolled["state"], "ROLLED_BACK")
            self.assertIn(reason, rolled["reasons"])

    def test_approval_cannot_expand_board_window_or_replace_locked_object(self):
        moved = route.Edit("J", LOCK, replace(LOCK, geometry_ref="moved:LOCK"))
        replaced = route.Edit("T", WHOLE, replace(SHORT, envelope=Rect(0, 0, 11, 45)))
        for edits in ((route.Edit("T", WHOLE, SHORT), moved), (replaced,)):
            run = runner()
            requested = plan(run, edits=edits)
            self.assertEqual(run.stage(requested, approval(requested), LIVE)["state"], "REJECTED")

    def test_independent_dead_wire_whole_slice_may_be_compared_without_touching_core(self):
        dead, main = replace(WHOLE, object_id="D", geometry_ref="dead"), replace(SHORT, geometry_ref="main")
        baseline = replace(BASE_NATIVE, shapes=(main, dead, LOCK))
        tail = replace(BC, object_id="D", span_nm=(0, 20))
        intents = (INTENT, replace(INTENT, object_id="D"))
        older = replace(OLD, pieces=(AB, tail), intents=intents)
        current = replace(BASE_RES, pieces=(AB, tail), intents=intents)
        before = eco.Frame(baseline, current, GEOMETRY, PINS)
        policy = replace(POLICY, parent_hash=baseline.fingerprint, editable_ids=("D",))
        live = replace(LIVE, frame_hash=before.fingerprint)
        run = runner(before=before, older=older, policy=policy, live=live)
        requested = plan(run, base=before, policy=policy,
                         edits=(route.Edit("D", dead, None),), slices=(eco.Slice("D", "BC", (0, 20)),))
        self.assertEqual(run.stage(requested, approval(requested, live), live)["state"], "AWAITING_READBACK")
        after = replace(AFTER, native=replace(AFTER_NATIVE, shapes=(main, LOCK)))
        self.assertEqual(run.settle(live, after, route_proof(after))["state"], "VERIFIED_DRY_RUN")
