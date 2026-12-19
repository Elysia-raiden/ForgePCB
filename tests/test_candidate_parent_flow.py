"""Z13: read-only alternatives, exact adoption, and branch-confined receipt basis."""

from dataclasses import asdict, replace
from hashlib import sha256
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from forgepcb import boundary, events, interface_locks, receipt_reuse_path, rule_inputs, rules
from forgepcb.identity_history import Revision
from forgepcb.project import canonical, digest
from forgepcb.receipts import CheckResult
from forgepcb.source_checks import Source
from forgepcb.transaction_inputs import Approval, TaskPackage, encode, input_digest, review_text
from forgepcb.transaction_replay import image
from forgepcb.transactions import Workspace
from forgepcb.verification_queue import VerificationQueue, from_activation

from test_event_inputs import native_child, native_root, source


MODE = "run"
SCENE = "two-side public candidate fixture"
OWNER = "synthetic evidence keeper"
PROJECT = "demo"
LEFT, RIGHT = "left-axis", "right-axis"
RUN = "select-B"
RATIONALE = "synthetic independent orientation decision"
POLICY = tuple(rules.Rule(
    rule, "1", "synthetic:" + rule, rules.Selector(objects=(key,)), (MODE,), "native", "width",
    "nm", rules.Interval(2, 8), "explicit-axis", "1",
) for rule, key in ((LEFT, "copper/route-a"), (RIGHT, "copper/route-b")))


class Alternatives:
    def __init__(self):
        self.logical, self.base, ids = native_root()
        self.ids = ids
        self.left, self.right = ids["orig"], ids["fixed"]
        self.left_key, self.right_key = "placement/" + self.left, "placement/" + self.right
        self.a = native_child(self.base, self.logical)
        actual = self.base.physical.placements
        self.b = native_child(self.base, self.logical, placements=tuple(
            replace(row, pose=replace(row.pose, angle_mdeg=90_000)) if row.component_id == self.left else row
            for row in actual))
        self.parent_view = self.view(self.base)
        self.a_view, self.b_view = self.view(self.a), self.view(self.b)
        self.limits = boundary.Boundary(PROJECT, self.base.expected.version, (
            boundary.Fact("permissions", "write", "allowed", "confirmed", "fixture:candidate selection",
                          "fixture owner", (MODE,), "selected alternative", "before-write"),
        ))

    def view(self, raw):
        # The test joins complete normalized observations via real ledger UIDs.
        # Topology is explicitly fixed for both proposals. This is not a
        # native format parser, a physical continuity claim, or preflight output.
        declared = asdict(replace(self.logical, components=tuple(sorted(
            self.logical.components, key=lambda c: (c.instance, c.native_id)))))
        if canonical(raw.observation()["snapshot"]) != canonical(declared):
            raise AssertionError("the fixed independent circuit must match the bound identity capture")
        live = {r.component_id: r.pose for r in raw.physical.placements}
        stable = {(tuple(r["instance"]), r["native_id"]): r["persistent_id"]
                  for r in raw.history.bindings(raw.expected)}
        devices = {(c.instance, c.native_id): interface_locks.Device("fixture-part", c.package, "literal-pin-map", "fit")
                   for c in self.logical.components}
        signal = {
            "n": interface_locks.Signal("left-sense", "in", 3300, "high_z", "L", "fixture"),
            "m": interface_locks.Signal("right-sense", "in", 3300, "high_z", "R", "fixture"),
        }
        pins = {(c.instance, c.native_id, k): signal[p.net_id]
                for c in self.logical.components for k, p in c.pins.items()}
        copper = {t.copper_id: interface_locks.Copper(t.net_id, "local", t.layer_id, digest(asdict(t)),
                                                     "no-drill-in-trace", "normalized-terminal-record")
                  for t in raw.physical.traces}
        return interface_locks.InterfaceView(
            self.logical, raw.expected.version, MODE, raw.physical.source.reference,
            {key: live[uid] for key, uid in stable.items()}, devices, signal, copper, pins,
        )

    def plan(self, *, allow_left):
        known_left = interface_locks.Pose(0, 0, 0, "front")
        turn_left = interface_locks.Pose(0, 0, 90_000, "front")
        edits = (interface_locks.Edit("pose", self.left, known_left, turn_left, ("i",)),) if allow_left else ()
        pins = {(c.instance, self.ids[c.native_id], number): interface_locks.PinLock(
                    pin.net_id, self.parent_view.signals[pin.net_id])
                for c in self.logical.components
                for number, pin in c.pins.items()}
        intent = interface_locks.Intent(PROJECT, self.base.expected.version, MODE,
                                        "fixed design intent", "independent side contract", pins,
                                        ("two separately observed axes",), edits)
        return interface_locks.LockSet(self.base.expected, self.parent_view.fingerprint(), intent)

    def permit(self, plan, observed, *, revoked=False):
        return interface_locks.WritePermit(
            self.base.expected, MODE, boundary.Operation.WRITE, plan.scope_hash(observed),
            "fixture:candidate selection", "fixture owner", 10, 20, revoked)

    def preflight(self, observed, plan, permit=None):
        return interface_locks.preflight(
            self.parent_view, observed, plan, self.limits, history=self.base.history,
            candidate=Revision(observed.revision, 2, self.base.expected, observed.logical), now=12, permit=permit,
        )

    def task(self, locked, *, generation=1):
        physical_inputs = tuple((source(key), key) for key in ("capture-1", "copper", "core", "mask"))
        inputs = physical_inputs + ((self.b.physical.source, "2"),)
        task = TaskPackage(PROJECT, generation, (("C11", "evaluate one side without moving its peer"),),
                           (("native", locked, "fixed side in this synthetic task"),), inputs,
                           "fixture tool", MODE, (("native", self.left_key),))
        original = review_text(task, self.base, self.b, operation_id=RUN, requirement_id="C11",
                               rationale=RATIONALE, whitelist=(self.left_key,))
        proof = Source("fixture:chosen B " + str(generation), str(generation), sha256(original.encode()).hexdigest())
        return replace(task, sources=inputs + ((proof, original),)), proof

    def approval(self, stored, proof):
        return Approval(stored["pin"], input_digest(self.b), RUN, "C11", RATIONALE, proof, (self.left_key,))

    def unchanged_candidates(self):
        return (self.base.history.dumps(), canonical(encode(self.a)), canonical(encode(self.b)),
                self.base.snapshot().fingerprint)


def activation(value, side):
    plan = rule_inputs.precheck(value, POLICY, mode=MODE)
    row, = (r for r in plan["activations"] if r["rule_id"] == side)
    return plan, row


def frame(value, worker, n):
    plan = rule_inputs.precheck(value, POLICY, mode=MODE)
    return receipt_reuse_path.Frame(n, value, POLICY, plan["catalog_hash"], worker.generation, SCENE, MODE)


def accepted(value, worker, side):
    plan, row = activation(value, side)
    req = from_activation(worker.snapshot, worker.generation, plan, row, owner=OWNER,
                          priority=1, budget_micros=1, estimate_micros=0)
    offered = worker.request(req)
    current = worker.claim()
    if current is None or current.job_id != offered.job_id:
        raise AssertionError("fixture must run the actual explicitly requested scoped check")
    result = CheckResult(value.expected.version, *req.key, "COMPLETED", "PASS",
                         ("independently observed synthetic scope",), input_hash=req.input_hash)
    if worker.finish(current.job_id, result) != "ACCEPTED":
        raise AssertionError("fixture must actually sign the receipt")
    return current, result


def authority(log, work, sources, side, *jobs):
    _, row = activation(sources[0].data, side)
    scope = receipt_reuse_path.Scope(side, row["scope"], row["object_id"], row["fragment_id"])
    return receipt_reuse_path.Authority(PROJECT, "native", MODE, scope, OWNER, work, log.checkpoint,
                                       tuple((p.sequence, p.fingerprint) for p in sources),
                                       tuple(job.job_id for job in jobs))


class CandidateParentFlowTests(unittest.TestCase):
    def setUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.path = Path(scratch.name) / "fixture.sqlite"
        self.world = Alternatives()
        task, self.evidence = self.world.task(self.world.right_key)
        self.hot = Workspace.create(self.connect(), task, native=self.world.base)
        self.base = self.hot.copy_path("base")
        self.original = self.base.read_bytes()
        self.candidates = self.world.unchanged_candidates()

    def connect(self):
        conn = sqlite3.connect(self.path)
        self.addCleanup(conn.close)
        return conn

    def assert_preserved(self):
        self.assertEqual(self.base.read_bytes(), self.original)
        self.assertEqual(self.world.unchanged_candidates(), self.candidates)

    def test_same_header_and_parent_do_not_make_two_proposals_the_same_candidate(self):
        w = self.world
        self.assertEqual(w.a.expected, w.b.expected)
        self.assertEqual(w.a.physical.parent_sha256, w.b.physical.parent_sha256)
        self.assertEqual(w.b.physical.parent_sha256, w.base.expected_physical_sha256)
        self.assertNotEqual(input_digest(w.a), input_digest(w.b))
        self.assertEqual(w.a_view.poses, w.parent_view.poses)
        self.assertEqual(w.b_view.poses, w.parent_view.poses | {
            (("i",), "orig"): interface_locks.Pose(0, 0, 90_000, "front")})
        frozen = self.hot.recover()
        with patch.object(self.hot, "_publish", side_effect=AssertionError("preview must not publish")):
            keep = w.preflight(w.a_view, w.plan(allow_left=False))
            movable = w.plan(allow_left=True)
            turn = w.preflight(w.b_view, movable, w.permit(movable, w.b_view))
            wrong = w.preflight(w.b_view, movable, w.permit(movable, w.a_view))
            self.assertEqual((keep["status"], keep["changes"]), ("PASS", []))
            self.assertEqual((turn["status"], [(c["object_id"], c["kind"], c["whitelisted"]) for c in turn["changes"]]),
                             ("PASS", [(w.left, "pose", True)]))
            self.assertEqual((wrong["status"], wrong["blockers"]), ("FAIL", ["permit_scope"]))
            for report in (keep, turn, wrong):
                self.assertFalse(report["write_authorized"])
                self.assertFalse(report["authorizes_execution"])
            with self.assertRaisesRegex(ValueError, "改版与批准内容不一致"):
                self.hot.write_native(w.a, w.approval(frozen, self.evidence))
        recovered = self.hot.recover()
        self.assertEqual((recovered["pin"], recovered["events"]), (frozen["pin"], ()))
        self.assertEqual(recovered["inputs"]["native"].snapshot(), w.base.snapshot())
        self.assert_preserved()

    def test_selected_b_limits_reuse_to_the_unaffected_actual_dependency(self):
        w = self.world
        work = VerificationQueue(w.base.snapshot(), SCENE)
        prior = frame(w.base, work, 0)
        left_job, _ = accepted(w.base, work, LEFT)
        right_job, _ = accepted(w.base, work, RIGHT)
        recorded = self.hot.recover()
        selected = self.hot.write_native(w.b, w.approval(recorded, self.evidence))
        self.assertEqual(selected["state"], "READBACK_REQUIRED")
        self.assertEqual(self.hot.recover()["checkpoint"], recorded["checkpoint"])
        self.assertEqual(work.snapshot, w.base.snapshot())
        self.assertEqual(self.hot.reconcile(RUN)["state"], "COMMITTED")
        cold = Workspace(self.connect(), self.hot.origin)
        current = cold.recover()
        log = events.EventLog.loads(current["event_log"], expected=current["checkpoint"])
        event, = log.events
        self.assertEqual((event.before, event.after), (w.base.snapshot(), w.b.snapshot()))
        self.assertNotEqual(event.after, w.a.snapshot())
        actual = work.committed(event)
        self.assertIn(w.left_key, actual.changed_ids)
        self.assertIn("copper/route-a", actual.observe_ids)
        self.assertTrue({w.right_key, "copper/route-b"}.isdisjoint(actual.observe_ids))

        frames = (prior, frame(current["inputs"]["native"], work, 1))
        right = authority(log, work, frames, RIGHT, right_job)
        left = authority(log, work, frames, LEFT, left_job)
        frozen = (work.notifications, work.archive, log.dumps(), self.base.read_bytes())
        with patch.object(VerificationQueue, "reference", side_effect=AssertionError("must not issue a replay receipt")):
            still = receipt_reuse_path.explain(log, frames, authority=right, source_job=right_job.job_id)
            changed = receipt_reuse_path.explain(log, frames, authority=left, source_job=left_job.job_id)
        self.assertEqual((still["status"], still["current"], still["authorizes_action"]),
                         ("REUSABLE_BASIS", None, False))
        self.assertEqual((changed["status"], changed["current"], changed["authorizes_action"]),
                         ("RECHECK", None, False))
        self.assertEqual((work.notifications, work.archive, log.dumps(), self.base.read_bytes()), frozen)

        # A true separately prepared frame can still be the unselected
        # alternative. Equal right inputs or matching version headers do not
        # make it the actually selected/current branch of this EventLog.
        excluded = (prior, frame(w.a, work, 1))
        self.assertEqual(activation(w.a, RIGHT)[1]["input_hash"], activation(w.b, RIGHT)[1]["input_hash"])
        rival = authority(log, work, excluded, RIGHT, right_job)
        other = receipt_reuse_path.explain(log, excluded, authority=rival, source_job=right_job.job_id)
        self.assertEqual((other["status"], other["reason"], other["current"]),
                         ("UNKNOWN", "frame_unverified", None))
        with patch.object(work, "get", side_effect=AssertionError("do not read a withdrawn receipt")):
            denied = receipt_reuse_path.explain(log, frames, authority=replace(right, visible_jobs=()),
                                               source_job=right_job.job_id)
        self.assertEqual((denied["status"], denied["original"], denied["current"], denied["steps"]),
                         ("UNKNOWN", None, None, ()))

        new_job, new_result = accepted(current["inputs"]["native"], work, LEFT)
        verified = receipt_reuse_path.explain(log, frames, authority=replace(left, visible_jobs=(
            left_job.job_id, new_job.job_id)), source_job=left_job.job_id, current_job=new_job.job_id)
        self.assertEqual((verified["status"], verified["current"]),
                         ("RECHECK", dict(verdict="PASS", coverage="COMPLETE")))
        full = rule_inputs.stage_full(current["inputs"]["native"], POLICY, mode=MODE, receipts=(new_result,))
        self.assertEqual(full["gate"], "BLOCKED")  # the right old basis is not this revision's receipt
        self.assertEqual([(g["rule_id"], g["reason"]) for g in full["gaps"]], [(RIGHT, "missing_receipt")])
        self.assert_preserved()

    def test_switching_to_a_left_lock_blocks_the_exact_same_b_and_revocation_does_not_reopen_it(self):
        w = self.world
        left_move = w.plan(allow_left=True)
        device_review = w.preflight(w.b_view, left_move, w.permit(left_move, w.b_view))
        self.assertEqual(device_review["status"], "PASS")
        revoked = w.preflight(w.b_view, left_move, w.permit(left_move, w.b_view, revoked=True))
        self.assertEqual((revoked["status"], revoked["blockers"]), ("FAIL", ["revoked_permit"]))
        left_locked = w.plan(allow_left=False)
        # Scope reconsideration, not geometric or netlist edits.
        locked = w.preflight(w.b_view, left_locked, w.permit(left_locked, w.b_view))
        self.assertEqual((locked["status"], locked["blockers"]), ("FAIL", ["outside_whitelist"]))

        base = self.hot.recover()
        retasked, proof = w.task(w.left_key, generation=2)
        self.assertEqual(self.hot.replace_task(retasked, expected=base["pin"])["state"], "REBOUND")
        after = self.hot.recover()
        self.assertEqual(after["checkpoint"], base["checkpoint"])
        self.assertEqual(after["task"].locks, (("native", w.left_key, "fixed side in this synthetic task"),))
        with patch.object(self.hot, "_publish", side_effect=AssertionError("a lock must stop before writing a copy")):
            # This is an exact separately recorded synthetic decision in the
            # new task, so failure here is the actual lock, not a stale stamp.
            with self.assertRaisesRegex(ValueError, "超白名单或涉及锁定对象"):
                self.hot.write_native(w.b, w.approval(after, proof))
        self.assertEqual((self.hot.recover()["pin"], self.hot.recover()["events"]), (after["pin"], ()))
        self.assert_preserved()

    def test_wrong_orientation_in_the_isolated_readback_does_not_change_the_parent(self):
        w = self.world
        recorded = self.hot.recover()
        selected = self.hot.write_native(w.b, w.approval(recorded, self.evidence))
        copy = self.hot.copy_path(selected["copy_id"])
        self.assertEqual(copy.read_text(encoding="utf-8"), image(self.hot.origin, selected["copy_id"], w.b))
        # Ordinary synthetic readback fault: the exporter returns the
        # unselected pose from the same revision. Only the isolated test
        # copy changes; the original parent is never opened for writing.
        copy.write_text(image(self.hot.origin, selected["copy_id"], w.a), encoding="utf-8")
        lost = self.hot.reconcile(RUN)
        self.assertEqual(lost, {"state": "READBACK_REQUIRED"})
        cold = Workspace(self.connect(), self.hot.origin)
        current = cold.recover()
        self.assertEqual(current["checkpoint"], recorded["checkpoint"])
        self.assertEqual(current["events"], ())
        self.assertEqual(current["inputs"]["native"].snapshot(), w.base.snapshot())
        self.assertEqual(current["active_operation"], RUN)
        self.assertEqual(copy.read_text(encoding="utf-8"), image(self.hot.origin, selected["copy_id"], w.a))
        self.assert_preserved()
