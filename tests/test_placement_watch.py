"""Local, synthetic files are a separate observation, never a Workspace writer."""
from dataclasses import replace
from unittest import TestCase
from unittest.mock import patch

from forgepcb import placement_check, project_host
from forgepcb.placement_watch import PlacementWatch
from forgepcb.rules import Selector
from forgepcb.transactions import Approval, input_digest
import test_native_placement_service as native
import test_placement_binding as saved
from test_placement_check import AXIS
from test_verification_service import start


class PlacementWatchTests(TestCase):
    def setUp(self):
        native.NativePlacementServiceTests.setUp(self, move_x_nm=254)
        self.board = saved.PlacementBindingTests()
        self.addCleanup(self.board.doCleanups)
        self.board.setUp()
        self.watch = PlacementWatch(self.board.host)
        self.spec = replace(AXIS, selector=Selector(roles=("placement",), objects=(self.a,)))
        self.pin = self.approval.pin
        self.publish()

    def publish(self):
        self.watch.bind(self.store.origin, self.pin, self.board.scope)

    def service(self, spec=None, observe=lambda: "station"):
        return start(self.store, self.ledger, (spec or self.spec,), observe=observe, saved_placement=self.watch)

    def queued(self, service):
        job, = [j for j in service.jobs if j.state == "QUEUED"]
        return job.job_id

    def test_file_and_workspace_can_lead_each_other(self):
        service = self.service()
        _, initial = service.run_placement(self.queued(service))
        self.assertEqual(initial.verdict, "PASS")
        self.assertEqual(service.barrier()["state"], "READY_FOR_REVIEW")
        self.board.load(x=0.01)
        self.publish()
        self.assertEqual(service.barrier()["state"], "BLOCKED")
        self.store.write_native(self.target, self.approval)
        self.assertEqual(service.barrier()["state"], "BLOCKED")
        self.store.reconcile("move")
        self.assertEqual(service.barrier()["state"], "BLOCKED")
        self.pin = self.store.recover()["pin"]
        self.board.data = self.target
        self.board.load(x=0.01)
        self.publish()
        service.sync()
        status, fail = service.run_placement(self.queued(service))
        finding, = fail.findings
        self.assertEqual((status, fail.verdict, finding.margin), ("ACCEPTED", "FAIL", -54))
        approval = Approval(self.pin, input_digest(self.fixed), "fix", "D1",
                            "restore pose", self.fix_proof, (self.a,))
        self.store.write_native(self.fixed, approval)
        self.store.reconcile("fix")
        self.pin = self.store.recover()["pin"]
        self.board.data = self.fixed
        self.board.load(x=0.01)
        self.publish()
        with self.assertRaises(ValueError):
            service.sync()
        self.assertEqual(self.ledger.audit()["calls"], 2)
        self.board.load(x=0)
        self.publish()
        service.sync()
        job = self.queued(service)
        _, result = service.run_placement(job)
        self.assertEqual(result.verdict, "PASS")
        self.assertEqual(service.barrier()["state"], "BLOCKED")
        retry = service.retry(job)
        _, checked = service.run_placement(retry.job_id, recheck=finding.finding_id)
        self.assertEqual(checked.rechecked, (finding.finding_id,))
        self.assertEqual(service.barrier()["state"], "READY_FOR_REVIEW")
        self.assertEqual(self.ledger.audit()["calls"], 4)

    def test_wrong_scope_and_missing_owner_cannot_start(self):
        for selector in (Selector(roles=("placement",)),
                         Selector(roles=("placement",), objects=(self.b,))):
            with self.assertRaises(ValueError):
                self.service(replace(AXIS, selector=selector))
        for origin, pin in (("wrong", self.pin), (self.store.origin, "0" * 64)):
            self.watch.bind(origin, pin, self.board.scope)
            with self.assertRaises(ValueError):
                self.service()
        self.watch.withdraw()
        with self.assertRaises(ValueError):
            self.service()

    def test_no_implicit_claim_or_reuse_after_republication(self):
        service = self.service()
        job = self.queued(service)
        self.assertIsNone(service.claim())
        self.assertIsNone(service.run_one(lambda _: self.fail("not an axis check")))
        self.watch.withdraw()
        self.assertIsNone(service.run_placement(job))
        self.publish()
        self.assertIsNone(service.run_placement(job))
        self.assertEqual(self.ledger.audit()["calls"], 0)
        service.run_placement(self.queued(service))
        self.assertEqual(service.barrier()["state"], "READY_FOR_REVIEW")
        self.board.load()
        self.assertEqual(service.barrier()["state"], "BLOCKED")
        self.publish()
        self.assertEqual(service.barrier()["state"], "BLOCKED")
        service.sync()
        self.assertNotEqual(job, self.queued(service))

    def test_drift_after_sync_before_reserve(self):
        service = self.service()
        job = self.queued(service)
        sync = service.sync

        def change():
            report = sync()
            self.board.board.write_bytes(b"changed")
            return report

        with patch.object(service, "sync", change):
            self.assertIsNone(service.run_placement(job))
        self.assertEqual(self.ledger.audit()["calls"], 0)
        self.assertEqual(service.barrier()["state"], "BLOCKED")

    def test_withdraw_inside_last_file_read_and_restore_without_old_admission(self):
        station = ["external:1"]
        service = self.service(observe=lambda: station[0])
        service.run_placement(self.queued(service))
        self.assertEqual(service.barrier()["state"], "READY_FOR_REVIEW")
        station[0] = "external:2"
        self.assertEqual(service.barrier()["state"], "BLOCKED")
        service.sync()
        service.run_placement(self.queued(service))
        self.assertEqual(service.barrier()["state"], "READY_FOR_REVIEW")
        inventory = project_host._inventory
        seen = []

        def revoke(root):
            if self.store._db.in_transaction and not seen:
                seen.append(True)
                self.watch.withdraw()
            return inventory(root)

        with patch.object(project_host, "_inventory", revoke):
            self.assertEqual(service.barrier()["state"], "BLOCKED")
        self.assertTrue(seen)
        self.publish()
        self.assertEqual(service.barrier()["state"], "BLOCKED")

    def test_late_measurement_never_admitted(self):
        service = self.service()
        measure = placement_check._measure

        def late(*args):
            self.watch.withdraw()
            return measure(*args)

        with patch.object(placement_check, "_measure", late):
            status, receipt = service.run_placement(self.queued(service))
        self.assertEqual(receipt.verdict, "PASS")
        self.assertNotEqual(status, "ACCEPTED")
        self.assertEqual(self.ledger.audit()["calls"], 1)
        self.assertEqual(service.barrier()["state"], "BLOCKED")

    def test_barrier_cannot_rebind_an_inflight_reservation_to_a_new_grant(self):
        service = self.service()
        job = self.queued(service)
        sync = service.sync

        def replace_grant():
            report = sync()
            self.watch.withdraw()
            self.publish()
            self.assertEqual(service.barrier()["state"], "BLOCKED")
            return report

        with patch.object(service, "sync", replace_grant):
            self.assertIsNone(service.run_placement(job))
        self.assertEqual(self.ledger.audit()["calls"], 0)

    def test_a114_board_changes_before_final_workspace_gate(self):
        service = self.service()
        service.run_placement(self.queued(service))
        self.assertEqual(service.barrier()["state"], "READY_FOR_REVIEW")
        guard = self.store._claim_guard
        seen = []

        def mutate(*args, **kwargs):
            seen.append(True)
            if len(seen) == 2:
                self.board.board.write_bytes(b"replacement")
            return guard(*args, **kwargs)

        with patch.object(self.store, "_claim_guard", mutate):
            self.assertEqual(service.barrier()["state"], "BLOCKED")
        self.assertEqual(len(seen), 2)
        self.assertEqual(self.ledger.audit()["calls"], 1)
