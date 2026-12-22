"""Run native pose claims through the actual workspace, budget and recheck gate."""
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from unittest import TestCase

from forgepcb.context_ledger import Ledger
from forgepcb.project import digest
from forgepcb.receipts import Finding
from forgepcb.rules import Selector
from forgepcb.source_checks import Source
from forgepcb.transaction_inputs import review_text
from forgepcb.transactions import Approval, Workspace, input_digest
from test_event_inputs import native_child, native_root
from test_native_placement_rules import POSE
from test_transaction_workspace import SOURCES, TASK
from test_verification_service import BUDGET, NATIVE, response, start


class NativePlacementServiceTests(TestCase):
    def setUp(self, *, move_x_nm=201):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        db = sqlite3.connect(self.root / "workspace.db")
        self.addCleanup(db.close)
        self.ledger = Ledger.create(self.root / "ledger.db", BUDGET)
        design, first, ids = native_root()
        self.a = "placement/" + ids["orig"]
        self.b = "placement/" + ids["fixed"]
        self.target = native_child(first, design, placements=tuple(
            replace(p, pose=replace(p.pose, x_nm=move_x_nm)) if p.component_id == ids["orig"] else p
            for p in first.physical.placements))
        task = replace(TASK, requirements=(("D1", "Move A only"),),
                       rules=(("native", self.a),), sources=SOURCES)
        text = review_text(task, first, self.target, operation_id="move", requirement_id="D1",
                           rationale="pose change", whitelist=(self.a,))
        proof = Source("review:move", "1", sha256(text.encode()).hexdigest())
        task = replace(task, sources=task.sources + ((proof, text),))
        self.fixed = native_child(self.target, design, placements=first.physical.placements)
        text = review_text(replace(task, generation=2), self.target, self.fixed, operation_id="fix",
                           requirement_id="D1", rationale="restore pose", whitelist=(self.a,))
        self.fix_proof = Source("review:fix", "1", sha256(text.encode()).hexdigest())
        task = replace(task, sources=task.sources + ((self.fixed.physical.source, "3"), (self.fix_proof, text)))
        self.store = Workspace.create(db, task, native=first)
        self.approval = Approval(self.store.recover()["pin"], input_digest(self.target), "move",
                                 "D1", "pose change", proof, (self.a,))

    def wire(self, service):
        job, payload = service.claim()
        raw = json.loads(payload)
        self.assertIn("placement", raw)
        pose = raw["placement"]
        target = pose["object_id"]
        self.assertIn(target, service.get(job).request.binding.roots)
        self.assertEqual(raw["facts"][target][1], digest(pose["pose"]))
        self.assertEqual((pose["metric"], pose["unit"], pose["interval"]),
                         ("x", "nm", {"lower": 0, "upper": 200}))
        record, = [r for r in self.ledger.audit()["rows"] if r["operation"] == digest(job)]
        self.assertEqual((record["wire_bytes"], record["page_hash"]),
                         (len(payload.encode()), digest(payload)))
        return job, payload, pose

    def test_reconciled_move_only_rechecks_changed_pose_and_reports_out_of_bounds(self):
        service = start(self.store, self.ledger, (POSE,))
        for _ in range(2):
            job, payload, value = self.wire(service)
            moving = value["object_id"] == self.a
            self.assertNotIn(self.b if moving else self.a, payload)
            self.assertEqual(value["pose"], dict(x_nm=0, y_nm=0 if moving else 100,
                                                 angle_mdeg=0, face="front" if moving else "back"))
            self.assertEqual(service.finish(job, response(payload)), "ACCEPTED")
        self.assertEqual(service.barrier()["state"], "READY_FOR_REVIEW")
        self.store.write_native(self.target, self.approval)
        self.assertIsNone(service.claim())
        self.store.reconcile("move")
        service.sync()
        self.assertEqual(sorted(j.state for j in service.jobs), ["QUEUED", "REFERENCED"])
        job, payload, value = self.wire(service)
        self.assertEqual((value["object_id"], value["pose"]["x_nm"]), (self.a, 201))
        margin = value["interval"]["upper"] - value["pose"]["x_nm"]
        finding = Finding(POSE.rule_id, (self.a,), "run", "x", "blocking", margin, value["unit"])
        receipt = response(payload, verdict="FAIL", findings=(finding,))
        self.assertEqual(service.finish(job, receipt), "ACCEPTED")
        self.assertEqual(service.barrier()["state"], "BLOCKED")
        self.assertEqual(service.notifications[0]["finding_id"], finding.finding_id)
        self.assertIsNone(service.claim())
        self.assertEqual(self.ledger.audit()["calls"], 3)
        fix = Approval(self.store.recover()["pin"], input_digest(self.fixed), "fix", "D1",
                       "restore pose", self.fix_proof, (self.a,))
        self.store.write_native(self.fixed, fix)
        self.store.reconcile("fix")
        job, payload, value = self.wire(service)
        self.assertEqual((value["object_id"], value["pose"]["x_nm"]), (self.a, 0))
        self.assertEqual(service.finish(job, response(payload)), "ACCEPTED")
        self.assertEqual(service.barrier()["state"], "BLOCKED")
        service.retry(job)
        job, payload, _ = self.wire(service)
        self.assertEqual(service.finish(job, response(payload, rechecked=(finding.finding_id,))), "ACCEPTED")
        self.assertEqual(service.barrier()["state"], "READY_FOR_REVIEW")

    def test_dependencies_do_not_expand_position_disclosure(self):
        trace = replace(NATIVE, required_inputs=(self.b,))
        service = start(self.store, self.ledger, (trace,))
        _, payload = service.claim()
        self.assertIn(self.b, json.loads(payload)["facts"])
        self.assertNotIn("placement", json.loads(payload))
        self.assertNotIn("angle_mdeg", payload)

    def test_only_primary_pose_with_other_required_placement_and_late_return(self):
        rule = replace(POSE, selector=Selector(roles=("placement",), objects=(self.a,)),
                       required_inputs=(self.b,))
        service = start(self.store, self.ledger, (rule,))
        job, payload, value = self.wire(service)
        self.assertIn(self.b, json.loads(payload)["facts"])
        self.assertEqual(value["object_id"], self.a)
        self.assertNotIn('"back"', payload)
        self.store.write_native(self.target, self.approval)
        self.store.reconcile("move")
        self.assertEqual(service.finish(job, response(payload)), "stale_binding")
        self.assertEqual(service.barrier()["state"], "BLOCKED")
        self.assertEqual(self.wire(service)[2]["pose"]["x_nm"], 201)

    def test_budget_includes_dispatched_pose_even_before_reservation(self):
        rule = replace(POSE, selector=Selector(roles=("placement",), objects=(self.a,)))
        service = start(self.store, self.ledger, (rule,))
        job, payload, _ = self.wire(service)
        self.assertEqual(service.finish(job, response(payload)), "ACCEPTED")
        size = len(payload.encode())
        for limit in (size - 1, size):
            with self.subTest(limit=limit):
                budget = replace(BUDGET, pool=f"budget-{limit}", max_bytes=limit)
                ledger = Ledger.create(self.root / f"{limit}.db", budget)
                fresh = start(self.store, ledger, (rule,))
                if limit < size:
                    self.assertEqual(fresh.jobs[0].reason, "budget_reservation_denied")
                    self.assertIsNone(fresh.claim())
                    self.assertEqual(ledger.audit()["calls"], 0)
                else:
                    ticket, body = fresh.claim()
                    self.assertEqual(len(body.encode()), size)
                    self.assertEqual(fresh.finish(ticket, response(body)), "ACCEPTED")
