"""Z10–Z13：合成局部包络、R04b 的真实事件/任务和独立本地候选。"""
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from forgepcb import design_review as review, design_review_triggers as trigger
from forgepcb import placement_review as geo
from forgepcb.event_inputs import NativeReadback
from forgepcb.event_native import PadEnd, PhysicalReadback, Placed, Trace
from forgepcb.events import EventLog
from forgepcb.identity import Component, Pin, Snapshot
from forgepcb.identity_history import History, Revision
from forgepcb.interface_locks import Pose
from forgepcb.project import canonical
from forgepcb.receipts import CheckResult, Finding
from forgepcb.source_checks import Source
from forgepcb.transaction_inputs import Approval, decode, encode, input_digest, review_text, TaskPackage
from forgepcb.transactions import Readback, Workspace
from forgepcb.workflow_journal import Observation
from test_event_inputs import design


def src(text, rev="1", reference=None):
    return Source(reference or text, rev, sha256(text.encode()).hexdigest())


class ReviewTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        db = self.db = sqlite3.connect(self.root / "r04b.sqlite")
        self.addCleanup(db.close)
        comp = Component(("i",), "controller", "page", "U7", "small", {"01": Pin("n")})
        self.raw = Snapshot("demo", {"page": "local"}, {"n": "test"}, (comp,))
        history = History.bootstrap(Revision("first", 1, None, self.raw))
        self.uid = history.bindings(history.head)[0]["persistent_id"]
        self.key = "placement/" + self.uid
        self.old_pose = Pose(0, 0, 0, "front")
        self.logic = design()
        self.newlogic = design("2", title="after")
        self.parent = self.capture(history, self.old_pose, None, "first")
        self.task = TaskPackage("demo", 1, (("G", "clear the only remaining corridor"),
                                          ("H", "explain stage")),
                                (("native", "net/n", "protect the external network"),),
                                tuple((src(name), name) for name in (
                                    "logic", "v", "r", "lib", "expect", "stack", "core", "copper", "mask",
                                    "initial")) + ((self.parent.physical.source, "capture-first"),), "tool/v1", "run",
                                (("logical", "title"), ("native", self.key)))
        self.change_text = review_text(self.task, self.logic, self.newlogic, operation_id="next",
                                       requirement_id="H", rationale="change title", whitelist=("title",))
        self.proof = src(self.change_text, reference="approved:title")
        self.task = replace(self.task, sources=self.task.sources + ((self.proof, self.change_text),))
        self.ws = Workspace.create(db, self.task, native=self.parent, logical=self.logic)
        self.observed = self.current()
        geometry = src("measured geometry", "first")
        body = geo.FaceShape("front", geometry, geo.Box(geo.Rect(-4, -1, 4, 1), (0, 1)))
        part = geo.Part(self.uid, geometry, ("front",), (0, 90000), (body,))
        board = geo.Board(geometry, geo.Rect(-25, -25, 25, 25), 3, (-10, 10), 2, 2)
        corridor = geo.Obstacle("exit", "channel", geometry, geo.Box(geo.Rect(3, -1, 12, 1), None),
                                ("front",), 1, True, False)
        scene = geo.Scene("demo", "first", "run", geometry, board, (part,), (corridor,), (), (), True)
        self.policy = review.Policy(self.obs_args["workspace_pin"], "G", scene, "native:top:nm", "exit",
                                    ((self.uid, "small"),), (self.uid,), 20,
                                    ("route-clearance", "footprint-and-pins", "independent-readback"))
        self.a = self.branch("A", 0)
        self.b = self.branch("B", 90000)

    def capture(self, history, pose, parent, branch):
        # A real R04a capture for each serialized local test copy (no EDA).
        from test_event_inputs import native_root
        _, template, _ = native_root()
        physical = PhysicalReadback(history.head, src("capture-" + branch, history.head.version),
                                    parent, template.physical.stack, (Placed(self.uid, pose),), ())
        return NativeReadback(history, history.head, physical, physical.fingerprint())

    def branch(self, label, angle):
        h, record = self.parent.history.advance(Revision(label, 2, self.parent.expected, self.raw))
        self.assertTrue(record["recorded"], record)
        capture = self.capture(h, replace(self.old_pose, angle_mdeg=angle),
                               self.parent.expected_physical_sha256, label)
        path = self.root / (label + ".json")
        path.write_text(canonical(encode(capture)), encoding="utf8")
        reopened = decode(NativeReadback, json.loads(path.read_text(encoding="utf8")))
        audit = Readback("op:" + label, "demo", "isolated:" + label, reopened.snapshot(),
                         "raw:" + label, "independent:" + label, "PASS", True)
        return review.Branch(label, reopened, audit, 5, src("cost-" + label, label))

    def current(self):
        recovery = self.ws.recover()
        event_log = EventLog.loads(recovery["event_log"], expected=recovery["checkpoint"])
        obs = Observation.from_events(event_log, expected=recovery["checkpoint"], primary="native",
                                      roots=("native/" + self.key, "logical/title"))
        self.obs_args = dict(workspace=self.ws, workspace_pin=recovery["pin"], observation=obs,
                             observation_pin=obs.checkpoint)
        return trigger.current(**self.obs_args)

    def args(self, *, policy=None, a=None, b=None):
        a, b, policy = a or self.a, b or self.b, policy or self.policy
        return dict(policy=policy, policy_pin=policy.checkpoint, baseline=a, baseline_pin=a.checkpoint,
                    candidate=b, candidate_pin=b.checkpoint)

    def compare(self, **params):
        return review.compare(**self.obs_args, **self.args(**params))

    def test_z10_four_triggers_merge_dedupe_and_count_real_events(self):
        journal = trigger.Journal()
        milestone = trigger.Milestone("initial placement", "stage:v1")
        anomaly = trigger.Anomaly("exit", "reroutes", ("trial:2", "trial:1"), "history")
        periodic = trigger.Periodic(0, 1, "policy/event-count")
        proactive = trigger.Proactive((self.uid,), "Is U7 orientation necessary?", "owner")
        key = journal.register(self.observed, "G", milestone)
        self.assertIsNone(journal.register(self.observed, "G", periodic))
        for item in (anomaly, proactive):
            self.assertEqual(journal.register(self.observed, "G", item), key)
        row, = journal.rounds(self.observed)
        self.assertEqual((row.state, len(row.reasons)), ("UNREAD", 3))
        checkpoint = journal.checkpoint
        self.assertEqual(journal.register(self.observed, "G", milestone), key)
        self.assertEqual(journal.checkpoint, checkpoint)
        journal.mark(self.observed, key, "SEEN")
        journal.mark(self.observed, key, "HANDLED", result=self.compare().checkpoint)
        accepted = Approval(self.obs_args["workspace_pin"], input_digest(self.newlogic), "next",
                            "H", "change title", self.proof, ("title",))
        self.ws.commit_logical(self.newlogic, accepted)
        now = self.current()
        self.assertEqual(now.version.sequence, 1)
        next_key = journal.register(now, "G", periodic)
        self.assertNotEqual(key, next_key)
        for item in (milestone, anomaly, proactive, periodic):
            self.assertEqual(journal.register(now, "G", item), next_key)
        row, = journal.rounds(now)
        self.assertEqual(len(row.reasons), 4)
        with self.assertRaises(ValueError):
            journal.register(self.observed, "G", proactive)
        self.assertEqual(next(row.state for row in journal.history if row.key == key), "HANDLED")

    def test_z10_unread_seen_handled_deferred_across_process(self):
        journal = trigger.Journal()
        key = journal.register(self.observed, "G", trigger.Milestone("layout", "stage"))
        other = journal.register(self.observed, "H", trigger.Proactive((self.uid,), "Check?", "user"))
        journal.mark(self.observed, other, "SEEN")
        journal.mark(self.observed, other, "DEFERRED", result="missing-footprint", next_when="new package proof")
        code = """import sys
from forgepcb.design_review_triggers import Journal
j=Journal.loads(sys.stdin.read(), expected=sys.argv[1]); print(j.dumps(), end='')
"""
        child = subprocess.run([sys.executable, "-B", "-c", code, journal.checkpoint], input=journal.dumps(),
                               text=True, capture_output=True, timeout=10, check=True)
        restored = trigger.Journal.loads(child.stdout, expected=journal.checkpoint)
        states = {row.key: row.state for row in restored.rounds(self.observed)}
        self.assertEqual(states, {key: "UNREAD", other: "DEFERRED"})
        self.assertEqual(journal.dumps(), restored.dumps())
        restored.mark(self.observed, key, "SEEN")
        self.assertEqual({row.key: row.state for row in restored.rounds(self.observed)}[key], "SEEN")
        with self.assertRaises(ValueError):
            trigger.Journal.loads(restored.dumps(), expected=journal.checkpoint)

    def test_z11_legal_rotation_opens_corridor_without_closing_parent_failure(self):
        outcome = self.compare()
        self.assertEqual(outcome.action, "UPSTREAM_CANDIDATE")
        self.assertEqual(outcome.reason, "rotation_opens_corridor")
        self.assertEqual((outcome.baseline.engineering, outcome.candidate.engineering), ("FAIL", "PASS"))
        self.assertEqual(outcome.candidate.changed, (self.key,))
        self.assertEqual(outcome.protection, ("net/n",))
        self.assertTrue(outcome.retained)
        self.assertEqual(outcome.writes, 0)
        self.assertEqual(outcome.continuation, "DENIED")
        self.assertIn("independent-readback", outcome.recheck)
        for report, state in ((outcome.baseline, "FAIL"), (outcome.candidate, "PASS")):
            rows = [json.loads(x) for x in report.measurements]
            only = next(row for row in rows if row["code"] == "channel")
            self.assertEqual(only["status"], state)
            self.assertIs(type(only["measured_nm"]), int)
            self.assertEqual(only["source"]["revision"], "first")

    def test_z11_lock_no_improvement_unknown_and_hard_regression(self):
        scene = self.policy.scene
        part, = scene.parts
        locked = replace(scene, parts=(replace(part, locked=self.old_pose),))
        outcome = self.compare(policy=replace(self.policy, scene=locked))
        self.assertEqual(outcome.action, "RETAIN")
        self.assertIn(self.key, outcome.protection)
        self.assertIn("locked_dependency", outcome.candidate.action_blockers)
        self.assertTrue(any(json.loads(x)["code"] == "locked_pose" for x in outcome.candidate.measurements))
        no_benefit = replace(scene.obstacles[0], box=geo.Box(geo.Rect(10, -1, 12, 1), None))
        self.assertEqual(self.compare(policy=replace(self.policy, scene=replace(scene, obstacles=(no_benefit,)))).action,
                         "RETAIN")
        incomplete = replace(scene, inventory_complete=False)
        self.assertEqual(self.compare(policy=replace(self.policy, scene=incomplete)).action, "AWAIT_DECISION")
        self.assertEqual(self.compare(b=replace(self.b, cost_micros=None)).action, "AWAIT_DECISION")
        self.assertEqual(self.compare(b=replace(self.b, cost_micros=21)).action, "RETAIN")
        block = replace(scene.obstacles[0], obstacle_id="mount", purpose="mechanical",
                        box=geo.Box(geo.Rect(-1, 3, 1, 6), None))
        result = self.compare(policy=replace(self.policy, scene=replace(scene, obstacles=(*scene.obstacles, block))))
        self.assertEqual(result.action, "RETAIN")
        self.assertTrue(any(json.loads(x)["code"] == "mechanical" and json.loads(x)["status"] == "FAIL"
                            for x in result.candidate.measurements))

    def test_z12_reopen_only_with_new_valid_authoritative_material(self):
        old = review.Premise("fab", src("forbidden", "1"), "FORBIDDEN")
        for state, content, action in (
                ("ALLOWED", "new-fab-range", "COMPARE_AGAIN"),
                ("ALLOWED", "forbidden", "RETAIN"),
                ("FORBIDDEN", "no-change", "RETAIN"),
                ("WITHDRAWN", "withdrawn", "RETAIN"),
                ("UNKNOWN", "unknown", "RETAIN")):
            history = review.Rejected("B", old, review.Premise("fab", src(content, "2"), state))
            output = self.compare(policy=replace(self.policy, reconsider=(history,)))
            self.assertEqual(output.action, action)
            self.assertEqual(output.history, history)
            self.assertEqual(output.continuation, "DENIED")
            self.assertEqual(output.writes, 0)

    def test_z13_fresh_readback_and_changed_locks_never_touch_parent(self):
        parent_path = self.ws.copy_path("base")
        parent_bytes = parent_path.read_bytes()
        saved = self.ws.recover()
        old = self.compare()
        fresh = review.recheck(old, expected=old.checkpoint, **self.obs_args, **self.args())
        self.assertEqual(fresh.state, "REFER_TO_R08B")
        self.assertFalse(fresh.write_authorized)
        # Rewrap a current-looking observation from an independent failure.
        b = replace(self.b, audit=replace(self.b.audit, independent_verdict="FAIL"))
        blocked = review.recheck(old, expected=old.checkpoint, **self.obs_args, **self.args(b=b))
        self.assertEqual(blocked.state, "DENIED")
        self.assertEqual(self.compare(b=b).candidate.readback_verdict, "FAIL")
        self.assertEqual(self.ws.recover()["pin"], saved["pin"])
        self.assertEqual(parent_path.read_bytes(), parent_bytes)
        # Only the fixture (not P05) issues a real R04b task update. Native project stays unchanged.
        self.ws.replace_task(replace(self.task, generation=2, locks=self.task.locks + (
            ("native", self.key, "new lock from owner"),)), expected=self.obs_args["workspace_pin"])
        old_args = dict(self.obs_args)
        self.observed = self.current()
        for args in (old_args, self.obs_args):
            result = review.recheck(old, expected=old.checkpoint, **args, **self.args())
            self.assertEqual(result.state, "DENIED")
        locked = replace(self.policy, version_pin=self.obs_args["workspace_pin"])
        self.assertIn("locked_dependency", self.compare(policy=locked).candidate.action_blockers)
        self.assertEqual(parent_path.read_bytes(), parent_bytes)
        self.assertEqual(self.ws.recover()["events"], saved["events"])

    def test_z13_receipts_preserve_original_fail_missing_stale_and_pass(self):
        need = review.Need("pins", "u7", "checker1", ("component/" + self.uid,))
        policy = replace(self.policy, needs=(need,))

        def receipt(branch, verdict, *, gap=""):
            snapshot = branch.capture.snapshot()
            finding = Finding("pin", (self.uid,), "run", "observed mismatch", "blocking")
            return CheckResult(snapshot.revision, "pins", "u7", "COMPLETED", verdict, ("raw:pins",),
                               (finding,) if verdict == "FAIL" else (), input_hash=need.digest_for(snapshot), gap=gap)

        a = replace(self.a, receipts=(receipt(self.a, "PASS"),))
        for b_receipts, engineering in (((), "UNKNOWN"), ((receipt(self.a, "PASS"),), "UNKNOWN"),
                                        ((receipt(self.b, "PASS", gap="missing"),), "UNKNOWN"),
                                        ((receipt(self.b, "FAIL"),), "FAIL"),
                                        ((receipt(self.b, "PASS"),), "PASS")):
            output = self.compare(policy=policy, a=a, b=replace(self.b, receipts=b_receipts))
            self.assertEqual(output.candidate.engineering, engineering)
            self.assertEqual(output.action == "UPSTREAM_CANDIDATE", engineering == "PASS")
            if engineering == "FAIL":
                row, = (json.loads(x) for x in output.candidate.checks)
                self.assertEqual(row["evidence"][0]["findings"][0]["cause"], "observed mismatch")

    def test_bad_proofs_modes_forks_and_same_copy(self):
        for field, value in (("workspace_pin", "a" * 64), ("observation_pin", "a" * 64)):
            with self.assertRaises(ValueError):
                trigger.current(**(self.obs_args | {field: value}))
        with self.assertRaises(ValueError):
            review.compare(**self.obs_args, **(self.args() | {"policy_pin": "a" * 64}))
        with self.assertRaises(ValueError):
            self.compare(b=replace(self.b, audit=replace(self.b.audit, copy_id=self.a.audit.copy_id)))
        result = review.compare(**self.obs_args, **(self.args() | {"candidate_pin": "a" * 64}))
        self.assertEqual(result.action, "AWAIT_DECISION")
        self.assertIn("branch_checkpoint", result.candidate.action_blockers)
        cap = self.b.capture
        physical = replace(cap.physical, parent_sha256="a" * 64)
        fork = replace(cap, physical=physical, expected_physical_sha256=physical.fingerprint())
        b = replace(self.b, capture=fork, audit=replace(self.b.audit, snapshot=fork.snapshot()))
        self.assertIn("different_parent", self.compare(b=b).candidate.action_blockers)

    def test_z13_missing_required_closure_never_validates_foreign_same_version_failure(self):
        need = review.Need("clearance", "same-scope", "checker1", ("copper/foreign",))
        pins = review.Need("pins", "same-scope", "checker1", (self.key,))
        cap = self.b.capture
        trace = Trace("foreign", "n", "top", 1, ((0, 0), (2, 0)), (PadEnd(self.uid, "01"),), ("mid",))
        physical = replace(cap.physical, traces=(trace,))
        foreign = replace(cap, physical=physical, expected_physical_sha256=physical.fingerprint()).snapshot()
        current_b = cap.snapshot()
        self.assertEqual(foreign.revision, current_b.revision)
        self.assertIsNotNone(need.digest_for(foreign))
        self.assertIsNone(need.digest_for(current_b))

        def observed(check, snap, verdict, cause):
            finding = Finding(check.check, (self.uid,), "run", cause, "blocking")
            return CheckResult(snap.revision, check.check, check.scope, "COMPLETED", verdict,
                               ("observed:" + cause,), (finding,) if verdict == "FAIL" else (),
                               input_hash=check.digest_for(snap))

        expired_fail = observed(need, foreign, "FAIL", "genuine-failure-in-other-closure")
        verified_pass = observed(pins, current_b, "PASS", "confirmed-pin-proof")
        verified_fail = observed(pins, current_b, "FAIL", "real-current-pin-violation")
        policy = replace(self.policy, needs=(need, pins))
        for controls, state in (((verified_pass,), "UNKNOWN"), ((verified_pass, verified_fail), "FAIL")):
            b = replace(self.b, receipts=(expired_fail, *controls))
            result = self.compare(policy=policy, b=b)
            self.assertNotEqual(result.action, "UPSTREAM_CANDIDATE")
            self.assertEqual(result.candidate.engineering, state)
            rows = {x["check"]: x for x in map(json.loads, result.candidate.checks)}
            affected = rows["clearance"]
            self.assertEqual((affected["status"], affected["reason"]), ("UNKNOWN", "dependency_unproven"))
            self.assertEqual(affected["missing_roots"], ["copper/foreign"])
            self.assertEqual(affected["assessments"][0]["effective_verdict"], "UNKNOWN")
            original = affected["evidence"][0]
            self.assertEqual(original["verdict"], "FAIL")
            self.assertEqual(original["findings"][0]["cause"], "genuine-failure-in-other-closure")
            self.assertEqual(rows["pins"]["status"], "FAIL" if state == "FAIL" else "PASS")

    def test_z10_metadata_only_update_blocks_even_never_registered_prior_pin(self):
        never_registered = self.observed
        new_locks = self.task.locks + (("native", self.key, "new lock"),)
        self.ws.replace_task(replace(self.task, locks=new_locks, generation=2),
                             expected=never_registered.version.workspace)
        latest = self.current()
        self.assertEqual(latest.version.sequence, never_registered.version.sequence)
        self.assertGreater(latest.version.workspace_order, never_registered.version.workspace_order)
        self.assertNotEqual(latest.version.workspace, never_registered.version.workspace)
        reason = trigger.Milestone("layout", "stage")
        journal = trigger.Journal()
        # Even a blank log cannot treat a cached observation as the latest workspace authority.
        with self.assertRaises(ValueError):
            journal.register(never_registered, "G", reason)
        key = journal.register(latest, "G", reason)
        restored = trigger.Journal.loads(journal.dumps(), expected=journal.checkpoint)
        with self.assertRaises(ValueError):
            restored.register(never_registered, "G", trigger.Proactive((self.uid,), "old?", "old source"))
        self.assertEqual(restored.checkpoint, journal.checkpoint)
        self.assertEqual(restored.register(latest, "G", reason), key)
        self.assertEqual(len(restored.rounds(latest)), 1)
        self.assertEqual(restored.rounds(latest)[0].reasons, journal.rounds(latest)[0].reasons)
        self.ws.replace_task(replace(self.task, locks=new_locks, generation=3),
                             expected=latest.version.workspace)
        newer = self.current()
        self.assertEqual(newer.version.sequence, latest.version.sequence)
        next_key = restored.register(newer, "G", reason)
        self.assertNotEqual(key, next_key)
        self.assertEqual(restored.rounds(newer)[0].key, next_key)
        replayed = trigger.Journal.loads(restored.dumps(), expected=restored.checkpoint)
        self.assertEqual(replayed.rounds(newer)[0].state, "UNREAD")
        self.assertEqual(len(replayed.history), 2)

    def test_z10_newer_live_fork_does_not_supersede_registered_authority(self):
        # A genuine independent Workspace of the same origin forks from the old tail.
        original = self.observed
        fork_root = self.root / "fork"
        fork_root.mkdir()
        conn = sqlite3.connect(fork_root / "r04b.sqlite")
        self.addCleanup(conn.close)
        self.db.backup(conn)
        fork = Workspace(conn, self.ws.origin)
        fork.copy_path("base").write_bytes(self.ws.copy_path("base").read_bytes())
        self.ws.replace_task(replace(self.task, generation=2, blockers=("hold-active",)),
                             expected=original.version.workspace)
        latest = self.current()
        fork.replace_task(replace(self.task, generation=2, blockers=("hold-fork",)),
                          expected=original.version.workspace)
        fork.replace_task(replace(self.task, generation=3), expected=fork.recover()["pin"])
        authority = trigger.current(fork, workspace_pin=fork.recover()["pin"],
                                    observation=self.obs_args["observation"],
                                    observation_pin=self.obs_args["observation_pin"])
        self.assertGreater(authority.version.workspace_order, latest.version.workspace_order)
        journal = trigger.Journal()
        reason = trigger.Milestone("layout", "stage")
        journal.register(latest, "G", reason)
        payload = journal.dumps()
        with self.assertRaisesRegex(ValueError, "分叉"):
            journal.register(authority, "G", reason)
        self.assertEqual(journal.dumps(), payload)
