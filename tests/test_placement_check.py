"""Native axis check: real Workspace and service, controlled synthetic readbacks."""
from dataclasses import replace
import sqlite3
from unittest import TestCase
from unittest.mock import patch

from forgepcb.receipts import Finding
from forgepcb.rules import Interval, Selector
from forgepcb.transactions import Approval, Workspace, input_digest
import test_native_placement_service as fixture
from test_native_placement_rules import POSE
from test_verification_service import NATIVE, start


AXIS = replace(POSE, validator="native.placement.axis")


class AxisChecks(TestCase):
    setUp = fixture.NativePlacementServiceTests.setUp

    def single(self, **updates):
        spec = replace(AXIS, selector=Selector(roles=("placement",), objects=(self.a,)), **updates)
        service = start(self.store, self.ledger, (spec,))
        return service, service.jobs[0].job_id

    def test_axis_move_fix_and_explicit_recheck(self):
        service = start(self.store, self.ledger, (AXIS,))
        for _ in range(2):
            job = next(j for j in sorted(service.jobs, key=lambda j: j.request.key) if j.state == "QUEUED")
            status, receipt = service.run_placement(job.job_id)
            self.assertEqual((status, receipt.verdict), ("ACCEPTED", "PASS"))
            self.assertEqual(receipt.usage.cost_micros, 0)
            self.assertIsNone(service.run_placement(job.job_id))
        self.assertEqual(service.barrier()["state"], "READY_FOR_REVIEW")
        self.store.write_native(self.target, self.approval)
        self.assertEqual(service.sync()["blockers"], ("readback_required",))
        self.store.reconcile("move")
        service.sync()
        current, = [j for j in service.jobs if j.state == "QUEUED"]
        status, fail = service.run_placement(current.job_id)
        self.assertEqual((status, fail.verdict), ("ACCEPTED", "FAIL"))
        finding, = fail.findings
        self.assertEqual((finding.objects, finding.margin, finding.unit, finding.mode, finding.rule),
                         ((self.a,), -1, "nm", "run", AXIS.rule_id))
        self.assertEqual(service.barrier()["state"], "BLOCKED")
        approval = Approval(self.store.recover()["pin"], input_digest(self.fixed), "fix", "D1",
                            "restore pose", self.fix_proof, (self.a,))
        self.store.write_native(self.fixed, approval)
        self.store.reconcile("fix")
        service.sync()
        fixed, = [j for j in service.jobs if j.state == "QUEUED"]
        _, result = service.run_placement(fixed.job_id)
        self.assertEqual((result.verdict, result.rechecked), ("PASS", ()))
        self.assertEqual(service.barrier()["state"], "BLOCKED")
        retry = service.retry(fixed.job_id)
        with self.assertRaises(ValueError):
            service.run_placement(retry.job_id, recheck="unrelated")
        self.assertEqual(self.ledger.audit()["calls"], 4)
        _, result = service.run_placement(retry.job_id, recheck=finding.finding_id)
        self.assertEqual(result.rechecked, (finding.finding_id,))
        self.assertEqual(service.barrier()["state"], "READY_FOR_REVIEW")
        self.assertEqual(self.ledger.audit()["calls"], 5)
        closed = service.retry(retry.job_id)
        with self.assertRaises(ValueError):
            service.run_placement(closed.job_id, recheck=finding.finding_id)
        self.assertEqual(self.ledger.audit()["calls"], 5)

    def test_y_and_one_sided_limits_use_observed_axis_even_for_back_face(self):
        for lower, upper, expected in ((101, None, -1), (None, 98, -2), (100, 100, None)):
            spec = replace(AXIS, metric="y", selector=Selector(roles=("placement",), objects=(self.b,)),
                           interval=Interval(lower, upper))
            service = start(self.store, self.ledger, (spec,))
            status, result = service.run_placement(service.jobs[0].job_id)
            self.assertEqual(status, "ACCEPTED")
            if expected is None:
                self.assertEqual(result.verdict, "PASS")
            else:
                self.assertEqual((result.verdict, result.findings[0].margin), ("FAIL", expected))
                self.assertEqual(result.findings[0].objects, (self.b,))

    def test_unsupported_or_unrelated_work_is_not_reserved(self):
        for change in (dict(unit="mV"), dict(metric="width"), dict(validator_version="2"),
                       dict(validator="other"), dict(hard=False)):
            service, key = self.single(**change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                service.run_placement(key)
            self.assertEqual(service.get(key).state, "QUEUED")
        service = start(self.store, self.ledger, (NATIVE,))
        with self.assertRaises(ValueError):
            service.run_placement(service.jobs[0].job_id)
        self.assertEqual(self.ledger.audit()["calls"], 0)

    def test_exact_job_only_and_no_fallback_after_reconciliation(self):
        service = start(self.store, self.ledger, (AXIS,))
        current, later = sorted(service.jobs, key=lambda j: j.request.key)
        self.assertIsNone(service.run_placement(later.job_id))
        self.store.write_native(self.target, self.approval)
        self.assertIsNone(service.run_placement(current.job_id))
        self.store.reconcile("move")
        self.assertIsNone(service.run_placement(current.job_id))
        self.assertTrue(all(j.state == "QUEUED" for j in service.jobs))
        self.assertEqual(self.ledger.audit()["calls"], 0)

    def test_known_id_must_actually_be_open_in_this_service_and_scope(self):
        service, job = self.single()
        fid = Finding(AXIS.rule_id, (self.a,), "run", "placement_axis:x", "blocking").finding_id
        with self.assertRaises(ValueError):
            service.run_placement(job, recheck=fid)
        self.assertEqual(self.ledger.audit()["calls"], 0)

    def test_failed_recheck_does_not_confirm_resolution(self):
        service, job = self.single(interval=Interval(2, None))
        status, fail = service.run_placement(job)
        self.assertEqual((status, fail.verdict), ("ACCEPTED", "FAIL"))
        fid = fail.findings[0].finding_id
        retry = service.retry(job)
        _, again = service.run_placement(retry.job_id, recheck=fid)
        self.assertEqual((again.verdict, again.rechecked), ("FAIL", ()))
        self.assertEqual(service.barrier()["state"], "BLOCKED")

    def test_retained_rule_window_cannot_replace_the_rebuilt_one(self):
        service, job = self.single()
        row, = service._plans["native"]["activations"]
        row["interval"]["upper"] = -1
        self.assertIsNone(service.run_placement(job))
        self.assertEqual(self.ledger.audit()["calls"], 0)
        self.assertEqual(service.get(job).state, "QUEUED")

    def _advance_while_reading_scene(self, reconcile):
        db = sqlite3.connect(self.root / "workspace.db")
        self.addCleanup(db.close)
        other = Workspace(db, self.store.origin)
        advance = False

        def observe():
            nonlocal advance
            if advance:
                advance = False
                other.write_native(self.target, self.approval)
                if reconcile:
                    other.reconcile("move")
            return "scene:1"

        spec = replace(AXIS, selector=Selector(roles=("placement",), objects=(self.a,)))
        service = start(self.store, self.ledger, (spec,), observe=observe)
        job, = service.jobs
        advance = True
        answer = service.run_placement(job.job_id)
        self.assertFalse(advance)
        self.assertEqual(self.ledger.audit()["calls"], 0)
        self.assertIsNone(answer)
        self.assertFalse(service.archive)
        if not reconcile:
            self.assertIn("readback_required", service.sync()["blockers"])
            other.reconcile("move")
        service.sync()
        replacement, = [j for j in service.jobs if j.state == "QUEUED"]
        self.assertNotEqual(replacement.job_id, job.job_id)
        status, result = service.run_placement(replacement.job_id)
        self.assertEqual((status, result.verdict), ("ACCEPTED", "FAIL"))
        self.assertEqual(self.ledger.audit()["calls"], 1)

    def test_pending_write_between_workspace_read_and_reserve(self):
        self._advance_while_reading_scene(False)

    def test_reconciled_write_between_workspace_read_and_reserve(self):
        self._advance_while_reading_scene(True)

    def test_unclear_placement_reservation_never_runs_or_silently_retries(self):
        service, key = self.single()
        reserve = self.ledger._reserve

        def interrupted(rows):
            reserve(rows)
            raise OSError("reservation reply lost")

        with patch.object(self.ledger, "_reserve", interrupted):
            self.assertIsNone(service.run_placement(key))
        record, = self.ledger.audit()["rows"]
        self.assertEqual(record["state"], "UNCERTAIN")
        self.assertFalse(service.archive)
        self.assertIn("claim_reconciliation_required", service.sync()["blockers"])
        self.assertIn("claim_reconciliation_required", service.barrier()["blockers"])
        self.assertIsNone(service.run_placement(key))
        self.assertEqual(self.ledger.audit()["calls"], 1)
