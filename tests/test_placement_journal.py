"""Actual synthetic Workspace, owner, verification service and independent budget."""
from dataclasses import replace
import sqlite3
from unittest import TestCase
from unittest.mock import patch

from forgepcb import placement_check
from forgepcb.placement_journal import PlacementJournal
from forgepcb.placement_watch import PlacementWatch
from forgepcb.transactions import Workspace
import test_placement_history as history
from test_verification_service import start


class JournalTests(TestCase):
    def setUp(self):
        self.h = history.HistoryTests()
        self.addCleanup(self.h.doCleanups)
        self.h.setUp()
        self.t = self.h.t
        self.s = self.h.service
        self.path = self.t.root / "owner.db"
        self.j = PlacementJournal.create(self.path, self.s)

    def request(self, operation, job=None, **kwargs):
        return dict(operation=operation, expected_pin=self.t.pin,
                    job_id=job or self.t.queued(self.s), **kwargs)

    def run_axis(self, operation, job=None, **kwargs):
        request = self.request(operation, job, **kwargs)
        observed = self.j.run_once(**request)
        self.assertEqual(observed["state"], "RECORDED")
        return request, observed

    def cold(self):
        db = sqlite3.connect(self.t.root / "workspace.db")
        self.addCleanup(db.close)
        store = Workspace(db, self.t.store.origin)
        watch = PlacementWatch(self.t.board.host)
        watch.bind(store.origin, self.t.pin, self.t.board.scope)
        service = start(store, self.h.ledger, self.h.rules, saved_placement=watch)
        return PlacementJournal(self.path, service)

    def test_restart_cannot_replay_or_silently_clear_a_failure(self):
        request, _ = self.run_axis("before")
        self.assertEqual(self.cold().run_once(**request)["state"], "REPLAY")
        self.assertEqual(self.t.ledger.audit()["calls"], 1)
        self.h.change()
        self.run_axis("moved")
        self.h.change(fix=True)
        fixed, _ = self.run_axis("fixed")
        cold = self.cold()
        view = cold.read(expected_pin=self.t.pin)
        self.assertEqual(view["state"], "VERIFIED_HISTORY")
        self.assertFalse(view["authorizes_engineering_release"])
        item, = view["open_findings"]
        self.assertEqual(item["margin"], -54)
        self.assertEqual(cold.run_once(**request)["state"], "REPLAY")
        with self.assertRaises(ValueError):
            cold.run_once(**(fixed | dict(operation="before")))
        retry = self.s.retry(fixed["job_id"])
        self.run_axis("confirm", retry.job_id, recheck=item["finding_id"])
        after = cold.read(expected_pin=self.t.pin)
        self.assertEqual(after["open_findings"], ())
        self.assertEqual(after["closed_findings"][0]["finding_id"], item["finding_id"])
        self.assertEqual(self.t.ledger.audit()["calls"], 4)
        self.assertEqual(self.j.read(expected_pin=request["expected_pin"])["state"], "HOLD")

    def test_archive_uses_the_actual_arrival_not_a_later_recover(self):
        measure, finish = placement_check._measure, self.s.finish
        arrived = []
        other = self.h.cold

        def write(*args):
            raw = measure(*args)
            other.write_native(self.t.target, self.t.approval)
            arrived.append(other.recover()["pin"])
            return raw

        def complete(*args, **kwargs):
            disposition = finish(*args, **kwargs)
            other.reconcile("move")
            return disposition

        with patch.object(placement_check, "_measure", write), patch.object(self.s, "finish", complete):
            request, result = self.run_axis("late")
        self.assertEqual(result["disposition"], "reconciliation_required")
        now = other.recover()["pin"]
        self.assertNotIn(now, (request["expected_pin"], arrived[0]))
        self.assertEqual(self.j.read(expected_pin=now)["archive"][0]["job_id"], request["job_id"])
        with sqlite3.connect(self.path) as db:
            record, = db.execute("SELECT original FROM attempts").fetchone()
        db.close()
        self.assertIn(arrived[0], record)
        self.assertNotIn(now, record)

    def test_interrupted_delivery_remains_pending_on_reopen(self):
        request = self.request("crash")
        run = self.s.run_placement

        def lose(*args, **kwargs):
            self.assertTrue(run(*args, **kwargs))
            raise OSError("lost after settlement")

        with patch.object(self.s, "run_placement", lose):
            self.assertEqual(self.j.run_once(**request)["state"], "HOLD")
        cold = self.cold()
        self.assertEqual(cold.run_once(**request)["state"], "HOLD")
        self.assertEqual(cold.read(expected_pin=self.t.pin)["state"], "HOLD")
        self.assertEqual(self.t.ledger.audit()["calls"], 1)

    def test_second_controller_sees_pending_without_holding_a_lock_during_run(self):
        cold = self.cold()
        measure = placement_check._measure
        observed = []

        def concurrent(*args):
            db = sqlite3.connect(self.path, timeout=0)
            self.addCleanup(db.close)
            db.execute("BEGIN IMMEDIATE")
            db.rollback()
            observed.append(cold.run_once(**self.request("second", first["job_id"]))["state"])
            return measure(*args)

        first = self.request("first")
        with patch.object(placement_check, "_measure", concurrent):
            self.assertEqual(self.j.run_once(**first)["state"], "RECORDED")
        self.assertEqual(observed, ["HOLD"])
        self.assertEqual(self.t.ledger.audit()["calls"], 1)

    def test_changed_rule_and_foreign_budget_rows_cannot_be_adopted(self):
        other = start(self.t.store, self.t.ledger, (replace(self.t.spec, rule_id="other"),),
                      saved_placement=self.t.watch)
        with self.assertRaises(ValueError):
            PlacementJournal(self.path, other)
        self.s.run_placement(self.t.queued(self.s))
        retry = self.s.retry(self.s.jobs[0].job_id)
        self.assertEqual(self.j.run_once(**self.request("out-of-band", retry.job_id))["state"], "HOLD")
        self.assertEqual(self.j.read(expected_pin=self.t.pin)["state"], "HOLD")
        self.assertEqual(self.t.ledger.audit()["calls"], 1)

    def test_refusal_and_uncertain_reservation_are_different(self):
        self.t.watch.withdraw()
        self.assertEqual(self.j.run_once(**self.request("withdrawn"))["state"], "DECLINED")
        self.assertEqual(self.t.ledger.audit()["calls"], 0)
        self.t.publish()
        self.s.sync()
        reserve = self.t.ledger._reserve

        def lose(rows):
            reserve(rows)
            raise OSError("reply unavailable")

        with patch.object(self.t.ledger, "_reserve", lose):
            self.assertEqual(self.j.run_once(**self.request("unclear"))["state"], "HOLD")
        self.assertEqual(self.t.ledger.audit()["rows"][0]["state"], "UNCERTAIN")
        self.assertEqual(self.cold().read(expected_pin=self.t.pin)["state"], "HOLD")

    def test_rejected_recheck_is_not_a_permanent_in_flight_writer(self):
        bad = self.request("not-open", recheck="e" * 64)
        self.assertEqual(self.j.run_once(**bad)["state"], "DECLINED")
        self.assertEqual(self.t.ledger.audit()["calls"], 0)
        self.run_axis("normal", bad["job_id"])
        self.assertEqual(self.j.read(expected_pin=self.t.pin)["state"], "VERIFIED_HISTORY")

    def test_removed_record_never_makes_a_clean_history(self):
        self.h.change()
        self.run_axis("failure")
        self.assertTrue(self.j.read(expected_pin=self.t.pin)["open_findings"])
        with sqlite3.connect(self.path) as db:
            db.execute("DELETE FROM attempts")
        db.close()
        result = self.j.read(expected_pin=self.t.pin)
        self.assertEqual(result["state"], "HOLD")
        self.assertIsNone(result["open_findings"])
        self.assertEqual(self.t.ledger.audit()["calls"], 1)

    def test_late_explicit_pass_does_not_close_the_retained_issue(self):
        self.h.change()
        self.run_axis("fail")
        issue, = self.j.read(expected_pin=self.t.pin)["open_findings"]
        self.h.change(fix=True)
        measure = placement_check._measure

        def revoke(*args):
            raw = measure(*args)
            self.t.watch.withdraw()
            return raw

        with patch.object(placement_check, "_measure", revoke):
            self.run_axis("late", recheck=issue["finding_id"])
        self.t.publish()
        view = self.cold().read(expected_pin=self.t.pin)
        self.assertEqual(view["open_findings"], (issue,))
        self.assertEqual(len(view["archive"]), 1)
        self.assertEqual(view["closed_findings"], ())

    def test_same_operation_cannot_rebind_a_preflight_refusal(self):
        bad = self.request("wrong-pin") | dict(expected_pin="0" * 64)
        self.assertEqual(self.j.run_once(**bad)["state"], "DECLINED")
        with self.assertRaises(ValueError):
            self.j.run_once(**self.request("wrong-pin"))
        self.assertEqual(self.t.ledger.audit()["calls"], 0)

    def test_old_operation_cannot_mask_a_new_unrecorded_settlement(self):
        first, _ = self.run_axis("original")
        retry = self.s.retry(first["job_id"])
        later = self.request("later", retry.job_id)
        run = self.s.run_placement

        def lose(*args, **kwargs):
            self.assertIsNotNone(run(*args, **kwargs))
            raise OSError("missing confirmation")

        with patch.object(self.s, "run_placement", lose):
            self.assertEqual(self.j.run_once(**later)["state"], "HOLD")
        cold = self.cold()
        self.assertEqual(cold.run_once(**first)["state"], "HOLD")
        with self.assertRaises(ValueError):
            cold.run_once(**(later | dict(operation="original")))
        self.assertEqual(self.t.ledger.audit()["calls"], 2)

    def test_old_operation_cannot_mask_an_out_of_band_call(self):
        first, _ = self.run_axis("original")
        cold = self.cold()
        self.assertEqual(cold.run_once(**first)["state"], "REPLAY")
        self.s.run_placement(self.s.retry(first["job_id"]).job_id)
        self.assertEqual(cold.run_once(**first)["state"], "HOLD")
        self.assertEqual(self.t.ledger.audit()["calls"], 2)

    def test_old_operation_cannot_mask_pending_before_budget(self):
        first, _ = self.run_axis("original")
        retry = self.s.retry(first["job_id"])
        with patch.object(self.s, "run_placement", side_effect=OSError("interrupted")):
            self.assertEqual(self.j.run_once(**self.request("pending", retry.job_id))["state"], "HOLD")
        self.assertEqual(self.cold().run_once(**first)["state"], "HOLD")
        self.assertEqual(self.t.ledger.audit()["calls"], 1)
