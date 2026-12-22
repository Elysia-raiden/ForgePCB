"""The ordinary current queue alone cannot clear a historical issue."""
from unittest import TestCase
from unittest.mock import patch

from forgepcb import placement_check
import test_placement_journal as journal


class PlacementBarrierTests(TestCase):
    def setUp(self):
        self.owner = journal.JournalTests()
        self.addCleanup(self.owner.doCleanups)
        self.owner.setUp()
        self.t = self.owner.t

    def cold_pass(self):
        reopened = self.owner.cold()
        service = reopened._service
        self.assertEqual(reopened.barrier(expected_pin=self.t.pin)["state"], "BLOCKED")
        result = reopened.run_once(operation="new-session", expected_pin=self.t.pin,
                                   job_id=self.t.queued(service))
        self.assertEqual(result["state"], "RECORDED")
        self.assertEqual(service.barrier()["state"], "READY_FOR_REVIEW")
        return reopened

    def repair(self, close=False, late=False):
        self.owner.h.change()
        self.owner.run_axis("moved")
        issue, = self.owner.j.read(expected_pin=self.t.pin)["open_findings"]
        self.owner.h.change(fix=True)
        fixed, _ = self.owner.run_axis("restored")
        if close:
            retry = self.owner.s.retry(fixed["job_id"])
            measure = placement_check._measure

            def deliver(*args):
                result = measure(*args)
                if late:
                    self.t.watch.withdraw()
                return result

            with patch.object(placement_check, "_measure", deliver):
                self.owner.run_axis("recheck", retry.job_id, recheck=issue["finding_id"])

    def test_plain_pass_does_not_drop_historical_blocker(self):
        self.repair()
        cold = self.cold_pass()
        before = self.t.ledger.audit()
        result = cold.barrier(expected_pin=self.t.pin)
        self.assertEqual(result["state"], "BLOCKED")
        self.assertIn("placement_history_open", result["blockers"])
        self.assertEqual(self.t.ledger.audit(), before)

    def test_previously_resolved_still_needs_fresh_evidence(self):
        self.repair(close=True)
        cold = self.cold_pass()
        result = cold.barrier(expected_pin=self.t.pin)
        self.assertEqual(result["state"], "READY_FOR_REVIEW")
        self.assertFalse(result["authorizes_engineering_release"])
        self.assertEqual(cold.barrier(expected_pin=self.t.pin, unresolved=("other",))["state"], "BLOCKED")
        self.assertEqual(cold.barrier(expected_pin=self.t.approval.pin)["state"], "BLOCKED")

    def test_late_recheck_is_not_a_closure(self):
        self.repair(close=True, late=True)
        cold = self.cold_pass()
        self.assertEqual(cold.barrier(expected_pin=self.t.pin)["state"], "BLOCKED")

    def test_out_of_band_hot_pass_cannot_replace_a_missing_original(self):
        self.owner.run_axis("initial")
        cold = self.owner.cold()
        s = cold._service
        s.run_placement(self.t.queued(s))
        self.assertEqual(s.barrier()["state"], "READY_FOR_REVIEW")
        self.assertEqual(cold.barrier(expected_pin=self.t.pin)["state"], "BLOCKED")

    def test_last_file_drift_is_checked_after_hot_review(self):
        self.owner.run_axis("initial")
        current = self.owner.s.barrier

        def drift(**kwargs):
            result = current(**kwargs)
            self.assertEqual(result["state"], "READY_FOR_REVIEW")
            self.t.board.board.write_bytes(b"new file")
            return result

        with patch.object(self.owner.s, "barrier", drift):
            self.assertEqual(self.owner.j.barrier(expected_pin=self.t.pin)["state"], "BLOCKED")

    def test_workspace_changed_after_review(self):
        self.owner.run_axis("initial")
        current = self.owner.s.barrier

        def move(**kwargs):
            result = current(**kwargs)
            self.assertEqual(result["state"], "READY_FOR_REVIEW")
            self.owner.h.cold.write_native(self.t.target, self.t.approval)
            return result

        with patch.object(self.owner.s, "barrier", move):
            self.assertEqual(self.owner.j.barrier(expected_pin=self.t.pin)["state"], "BLOCKED")

    def test_late_publication_and_withdrawal_must_not_deliver_a_ready_gate(self):
        self.owner.run_axis("initial")
        current = self.owner.s.barrier

        def publish(**kwargs):
            result = current(**kwargs)
            self.assertEqual(result["state"], "READY_FOR_REVIEW")
            self.t.publish()
            return result

        with patch.object(self.owner.s, "barrier", publish):
            self.assertEqual(self.owner.j.barrier(expected_pin=self.t.pin)["state"], "BLOCKED")
        self.owner.s.sync()
        self.owner.run_axis("renewed")

        def withdraw(**kwargs):
            result = current(**kwargs)
            self.assertEqual(result["state"], "READY_FOR_REVIEW")
            self.t.watch.withdraw()
            return result

        with patch.object(self.owner.s, "barrier", withdraw):
            self.assertEqual(self.owner.j.barrier(expected_pin=self.t.pin)["state"], "BLOCKED")

    def test_late_budget_row_does_not_belong_to_the_old_cut(self):
        self.owner.run_axis("initial")
        current = self.owner.s.barrier
        second = self.owner.cold()._service

        def other(**kwargs):
            result = current(**kwargs)
            self.assertEqual(result["state"], "READY_FOR_REVIEW")
            second.run_placement(self.t.queued(second))
            return result

        with patch.object(self.owner.s, "barrier", other):
            self.assertEqual(self.owner.j.barrier(expected_pin=self.t.pin)["state"], "BLOCKED")
        self.assertEqual(self.t.ledger.audit()["calls"], 2)

    def test_late_pending_attempt_even_before_budget_reservation(self):
        self.owner.run_axis("initial")
        current = self.owner.s.barrier
        second = self.owner.cold()

        def interrupt(**kwargs):
            result = current(**kwargs)
            self.assertEqual(result["state"], "READY_FOR_REVIEW")
            with patch.object(second._service, "run_placement", side_effect=OSError("interrupted")):
                held = second.run_once(operation="other", expected_pin=self.t.pin,
                                       job_id=self.t.queued(second._service))
                self.assertEqual(held["state"], "HOLD")
            return result

        with patch.object(self.owner.s, "barrier", interrupt):
            self.assertEqual(self.owner.j.barrier(expected_pin=self.t.pin)["state"], "BLOCKED")
        self.assertEqual(self.t.ledger.audit()["calls"], 1)

    def test_scene_changes_after_current_report(self):
        marker = ["station"]
        self.owner.s._observe = lambda: marker[0]
        self.owner.run_axis("initial")
        current = self.owner.s.barrier
        before = self.t.ledger.audit()

        def drift(**kwargs):
            result = current(**kwargs)
            self.assertEqual(result["state"], "READY_FOR_REVIEW")
            marker[0] = "station:2"
            return result

        with patch.object(self.owner.s, "barrier", drift):
            self.assertEqual(self.owner.j.barrier(expected_pin=self.t.pin)["state"], "BLOCKED")
        marker[0] = "station"
        self.assertEqual(current()["state"], "BLOCKED")
        self.assertEqual(before, self.t.ledger.audit())

    def test_scene_changes_during_saved_cut_check(self):
        marker, reviewed = ["station"], []
        self.owner.s._observe = lambda: marker[0]
        self.owner.run_axis("initial")
        current = self.owner.s.barrier
        confirm = self.t.watch.confirm

        def mark(**kwargs):
            result = current(**kwargs)
            self.assertEqual(result["state"], "READY_FOR_REVIEW")
            reviewed.append(True)
            return result

        def move(epoch):
            confirm(epoch)
            if reviewed:
                marker[0] = "station:2"

        with patch.object(self.owner.s, "barrier", mark), patch.object(self.t.watch, "confirm", move):
            self.assertEqual(self.owner.j.barrier(expected_pin=self.t.pin)["state"], "BLOCKED")
        self.assertTrue(reviewed)

    def test_scene_observer_is_unlocked_and_failure_is_closed(self):
        import sqlite3
        from contextlib import closing

        self.owner.run_axis("initial")
        reviewed = []
        current = self.owner.s.barrier

        def observe():
            self.assertFalse(self.t.store._db.in_transaction)
            with closing(sqlite3.connect(self.owner.path, timeout=0)) as db:
                db.execute("BEGIN IMMEDIATE")
                db.rollback()
            if reviewed:
                raise RuntimeError("station unavailable")
            return "station"

        def mark(**kwargs):
            result = current(**kwargs)
            self.assertEqual(result["state"], "READY_FOR_REVIEW")
            reviewed.append(True)
            return result

        self.owner.s._observe = observe
        self.assertEqual(self.owner.j.barrier(expected_pin=self.t.pin)["state"], "READY_FOR_REVIEW")
        with patch.object(self.owner.s, "barrier", mark):
            self.assertEqual(self.owner.j.barrier(expected_pin=self.t.pin)["state"], "BLOCKED")
        self.assertTrue(reviewed)

    def final_scene_interleave(self, change):
        self.owner.run_axis("initial")
        current = self.owner.s.barrier
        observe = self.owner.s._observe
        confirm = self.t.watch.confirm
        reviewed, saved, changed = [], [], []

        def report(**kwargs):
            result = current(**kwargs)
            self.assertEqual(result["state"], "READY_FOR_REVIEW")
            reviewed.append(True)
            return result

        def local(epoch):
            confirm(epoch)
            if reviewed:
                saved.append(True)

        def independent():
            marker = observe()
            if saved and not changed:
                change()
                changed.append(True)
            return marker

        with patch.object(self.owner.s, "barrier", report), patch.object(self.t.watch, "confirm", local), \
                patch.object(self.owner.s, "_observe", independent):
            actual = self.owner.j.barrier(expected_pin=self.t.pin)
        self.assertEqual(changed, [True])
        self.assertEqual(actual["state"], "BLOCKED")

    def test_final_scene_read_overlaps_owner_withdrawal(self):
        self.final_scene_interleave(self.t.watch.withdraw)

    def test_final_scene_read_overlaps_same_bytes_new_grant(self):
        self.final_scene_interleave(self.t.publish)

    def test_final_scene_read_overlaps_next_workspace_version(self):
        self.final_scene_interleave(lambda: self.owner.h.cold.write_native(self.t.target, self.t.approval))
