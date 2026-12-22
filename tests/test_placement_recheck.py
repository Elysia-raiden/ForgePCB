"""Require an exact historical failure and a new, explicitly selected live job."""
import json
from unittest import TestCase
from unittest.mock import patch

from forgepcb import placement_check
import test_placement_barrier as barrier


class PlacementRecheckTests(TestCase):
    def setUp(self):
        self.b = barrier.PlacementBarrierTests()
        self.addCleanup(self.b.doCleanups)
        self.b.setUp()
        self.b.repair()
        self.t = self.b.t
        self.journal = self.b.cold_pass()
        self.s = self.journal._service
        self.old, = self.journal.read(expected_pin=self.t.pin)["open_findings"]
        self.retry = self.s.retry(self.s.jobs[0].job_id)
        self.request = dict(operation="explicit", expected_pin=self.t.pin, job_id=self.retry.job_id,
                            recheck=self.old["finding_id"], historical_job=self.old["job_id"])

    def test_only_fresh_confirmed_recheck_can_close_then_reopen(self):
        calls = self.t.ledger.audit()["calls"]
        with self.assertRaises(ValueError):
            self.s.run_placement(self.retry.job_id, recheck=self.old["finding_id"])
        self.assertEqual(self.t.ledger.audit()["calls"], calls)
        self.assertEqual(self.journal.run_once(**self.request)["state"], "RECORDED")
        self.assertEqual(self.journal.barrier(expected_pin=self.t.pin)["state"], "READY_FOR_REVIEW")
        again = self.b.owner.cold()
        self.assertEqual(again.run_once(**self.request)["state"], "REPLAY")
        self.assertEqual(self.t.ledger.audit()["calls"], calls + 1)
        view = again.read(expected_pin=self.t.pin)
        self.assertEqual(view["open_findings"], ())
        self.assertEqual(view["closed_findings"][0]["job_id"], self.old["job_id"])
        self.assertEqual(view["closed_findings"][0]["recheck_job_id"], self.retry.job_id)
        self.assertEqual(again.barrier(expected_pin=self.t.pin)["state"], "BLOCKED")
        fresh = self.t.queued(again._service)
        replay = self.request | dict(operation="already-closed", job_id=fresh)
        self.assertEqual(again.run_once(**replay)["state"], "DECLINED")
        self.assertEqual(self.t.ledger.audit()["calls"], calls + 1)

    def test_wrong_source_wrong_issue_and_prior_cut_cannot_spend(self):
        calls = self.t.ledger.audit()["calls"]
        for key, value in (("historical_job", self.retry.job_id), ("recheck", "0" * 64),
                           ("expected_pin", self.t.approval.pin)):
            with self.subTest(key=key):
                request = self.request | {key: value, "operation": "wrong-" + key}
                self.assertEqual(self.journal.run_once(**request)["state"], "DECLINED")
        self.assertEqual(self.t.ledger.audit()["calls"], calls)
        self.assertEqual(self.journal.barrier(expected_pin=self.t.pin)["state"], "BLOCKED")

    def test_retired_after_measurement_is_paid_but_not_a_closure(self):
        measure = placement_check._measure
        calls = self.t.ledger.audit()["calls"]

        def late(*args):
            raw = measure(*args)
            # Earlier wires are recomputed as evidence, not run as new work.
            if json.loads(args[0])["job_id"] == self.retry.job_id:
                self.s._placement_watch.withdraw()
            return raw

        with patch.object(placement_check, "_measure", late):
            result = self.journal.run_once(**self.request)
        self.assertEqual(result["state"], "RECORDED")
        self.assertEqual(result["disposition"], "reconciliation_required")
        self.assertEqual(self.t.ledger.audit()["calls"], calls + 1)
        view = self.journal.read(expected_pin=self.t.pin)
        self.assertEqual(view["open_findings"], (self.old,))
        self.assertEqual(view["closed_findings"], ())
        self.assertEqual(view["archive"][-1]["job_id"], self.retry.job_id)

    def test_changing_the_source_of_an_operation_is_not_replay(self):
        self.assertEqual(self.journal.run_once(**self.request)["state"], "RECORDED")
        for value in (None, self.retry.job_id):
            with self.subTest(source=value), self.assertRaises(ValueError):
                self.journal.run_once(**(self.request | dict(historical_job=value)))

    def test_ledger_changes_between_history_check_and_actual_reservation(self):
        ledger = self.s._ledger
        reserve = ledger._reserve
        before = ledger.audit()
        observed = []

        def competing(rows, **kwargs):
            observed.append(True)
            other = dict(rows[0], operation="1" * 64)
            reserve([other])
            return reserve(rows, **kwargs)

        with patch.object(ledger, "_reserve", competing):
            result = self.journal.run_once(**self.request)
        self.assertEqual(observed, [True])
        self.assertEqual(result["state"], "HOLD")
        audit = ledger.audit()
        self.assertEqual(audit["calls"], before["calls"] + 1)
        self.assertEqual(audit["rows"][-1]["operation"], "1" * 64)
        self.assertEqual(audit["rows"][-1]["state"], "RESERVED")
        self.assertEqual(self.journal.barrier(expected_pin=self.t.pin)["state"], "BLOCKED")

    def test_old_grant_republished_during_claim_is_not_a_substitute(self):
        before = self.t.ledger.audit()
        current = self.s.sync

        def publish():
            state = current()
            self.s._placement_watch.bind(self.t.store.origin, self.t.pin, self.t.board.scope)
            return state

        with patch.object(self.s, "sync", publish):
            self.assertEqual(self.journal.run_once(**self.request)["state"], "DECLINED")
        self.assertEqual(self.t.ledger.audit(), before)
        self.assertEqual(self.journal.read(expected_pin=self.t.pin)["open_findings"], (self.old,))

    def test_repeated_failure_supersedes_the_old_source_not_the_finding(self):
        owner = barrier.journal.JournalTests()
        self.addCleanup(owner.doCleanups)
        owner.setUp()
        owner.h.change()
        first, _ = owner.run_axis("moved")
        pin = owner.t.pin
        cold = owner.cold()
        prior, = cold.read(expected_pin=pin)["open_findings"]
        self.assertEqual(prior["job_id"], first["job_id"])
        live = owner.t.queued(cold._service)
        failing = dict(operation="still-moved", expected_pin=pin, job_id=live,
                       recheck=prior["finding_id"], historical_job=prior["job_id"])
        self.assertEqual(cold.run_once(**failing)["state"], "RECORDED")
        view = cold.read(expected_pin=pin)
        self.assertEqual(view["closed_findings"], ())
        latest, = view["open_findings"]
        self.assertEqual(latest["finding_id"], prior["finding_id"])
        self.assertEqual(latest["job_id"], live)
        self.assertNotEqual(live, prior["job_id"])

        owner.h.change(fix=True)
        fixed = owner.cold()
        request = dict(failing, operation="old-source", job_id=owner.t.queued(fixed._service),
                       expected_pin=owner.t.pin)
        before = owner.t.ledger.audit()
        self.assertEqual(fixed.run_once(**request)["state"], "DECLINED")
        self.assertEqual(owner.t.ledger.audit(), before)
        request.update(operation="latest-source", historical_job=live)
        self.assertEqual(fixed.run_once(**request)["state"], "RECORDED")
        result = fixed.read(expected_pin=owner.t.pin)
        self.assertEqual(result["open_findings"], ())
        self.assertEqual(result["closed_findings"][0]["job_id"], live)

    def test_owner_revoked_before_review_read_returns(self):
        before = self.t.ledger.audit()
        check = self.journal._check
        revoked = []

        def inspecting(db):
            cut = check(db)
            if self.s._workspace._db.in_transaction and not revoked:
                self.s._placement_watch.withdraw()
                revoked.append(True)
            return cut

        with patch.object(self.journal, "_check", inspecting):
            outcome = self.journal.run_once(**self.request)
        self.assertEqual(revoked, [True])
        self.assertEqual(self.t.ledger.audit(), before)
        self.assertEqual(outcome["state"], "DECLINED")
        self.assertEqual(self.journal.read(expected_pin=self.t.pin)["open_findings"], (self.old,))

    def test_owner_replaced_while_waiting_for_ledger(self):
        from contextlib import contextmanager

        ledger = self.s._ledger
        before = ledger.audit()
        transaction = ledger._transaction
        changed = []

        @contextmanager
        def acquire(*, write=False):
            with transaction(write=write) as opened:
                if write and not changed:
                    self.s._placement_watch.bind(self.t.store.origin, self.t.pin, self.t.board.scope)
                    changed.append(True)
                yield opened

        with patch.object(ledger, "_transaction", acquire):
            outcome = self.journal.run_once(**self.request)
        self.assertEqual(changed, [True])
        self.assertEqual(ledger.audit(), before)
        self.assertEqual(outcome["state"], "DECLINED")
        self.assertEqual(self.journal.read(expected_pin=self.t.pin)["open_findings"], (self.old,))
