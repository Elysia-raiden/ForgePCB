"""Actual ContinuousVerification, Workspace and sealed Ledger, all publicly synthetic."""
from contextlib import closing
from dataclasses import asdict, replace
import json
from pathlib import Path
from shutil import copyfile
import sqlite3
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from forgepcb import reservation_audit as audit, verification_service
from forgepcb.context_ledger import Ledger
from forgepcb.project import digest
from forgepcb.receipts import CheckResult
from forgepcb.verification_queue import VerificationQueue
from test_event_inputs import design
import test_verification_service as support


class ReservationAuditTests(TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name)
        self.db = self.path / "ws.db"
        self.conn = sqlite3.connect(self.db)
        self.addCleanup(self.conn.close)
        self.ledger = Ledger.create(self.path / "budget.db", support.BUDGET)

    def isolated_fork_service(self):
        root = TemporaryDirectory(dir=self.path)
        self.addCleanup(root.cleanup)
        path = Path(root.name)
        conn = sqlite3.connect(path / "workspace.db")
        self.addCleanup(conn.close)
        with patch.multiple(self, path=path, conn=conn):
            store = support.ServiceTests.workspace(self)
        self.store = store
        pool = path / "budget.db"
        self.ledger = Ledger.create(pool, support.BUDGET)
        return support.start(store, self.ledger, (support.LOGIC,)), pool

    def service(self, *steps, **kwargs):
        self.store = support.ServiceTests.workspace(self, *steps)
        return support.start(self.store, self.ledger, (support.LOGIC,), **kwargs)

    def commit(self, index):
        return support.ServiceTests.commit(self, index)

    def authority(self, *jobs, operations=()):
        return audit.Authority(self.ledger.budget.project, self.ledger.budget.pool,
                               self.ledger.audit()["checkpoint"], jobs, operations)

    def report(self, service, *jobs, operations=()):
        return audit.audit(service, authority=self.authority(*jobs, operations=operations))

    def test_unclaimed_waiting_queued_and_cancelled_before_dispatch_are_zero_not_estimates(self):
        service = self.service()
        job, = service.jobs
        before = self.report(service, job.job_id)
        self.assertEqual([(r["queue_state"], r["estimate_micros"], r["accounting"],
                           r["reserved_upper_micros"], r["settled_micros"]) for r in before["jobs"]],
                         [("QUEUED", 5, "NOT_RESERVED", 0, 0)])
        service.cancel(job.job_id)
        authority = self.authority(job.job_id)
        pin = self.store.recover()["pin"]
        raw = self.ledger.audit()
        with (patch.object(service, "sync", side_effect=AssertionError("read must not sync")),
              patch.object(service, "claim", side_effect=AssertionError("read must not claim")),
              patch.object(service, "cancel", side_effect=AssertionError("read must not cancel")),
              patch.object(service, "finish", side_effect=AssertionError("read must not finish")),
              patch.object(VerificationQueue, "request", side_effect=AssertionError("no scheduling")),
              patch.object(self.ledger, "_reserve", side_effect=AssertionError("no reservation")),
              patch.object(self.ledger, "_finish", side_effect=AssertionError("no settlement")),
              patch.object(self.ledger, "audit", wraps=self.ledger.audit) as read):
            result = audit.audit(service, authority=authority)
        read.assert_called_once_with()
        row, = result["jobs"]
        self.assertEqual((row["queue_state"], row["accounting"], row["settled_micros"]),
                         ("CANCELLED", "NOT_RESERVED", 0))
        self.assertEqual(result["totals"]["unknown_settlement_jobs"], 0)
        self.assertEqual(raw, self.ledger.audit())
        self.assertEqual(self.store.recover()["pin"], pin)

        # A fresh controller with no trustworthy estimate waits and never reserves either.
        waiting = support.start(self.store, self.ledger, (support.LOGIC,),
                                policy=replace(support.POLICY, estimate_micros=None))
        new, = waiting.jobs
        row, = self.report(waiting, new.job_id)["jobs"]
        self.assertEqual((row["queue_state"], row["estimate_micros"], row["settled_micros"]),
                         ("WAITING", None, 0))
        self.assertEqual(self.ledger.audit()["calls"], 0)

    def _independent_booking(self, service, job, *, returned, unsolicited=False):
        req = job.request
        bind = req.binding
        # The projection, complete request and price agree perfectly. The real
        # independent ledger write below still is not a controller dispatch.
        payload = verification_service._payload(job, service._version["inputs"][bind.snapshot.snapshot_kind])
        receipt = support.response(payload, cost=2)
        if unsolicited:
            self.assertEqual(service.finish(job.job_id, receipt), "not_dispatched_or_duplicate")
        operation = digest(job.job_id)
        booked = dict(operation=operation, role="verification",
                      target_hash=digest([req.owner, bind.check_id, bind.checker_version]),
                      input_hash=req.input_hash, policy_hash=digest(asdict(req)),
                      page_hash=digest(payload), wire_bytes=len(payload.encode()),
                      input_tokens=None, upper_bound=5)
        self.ledger._reserve([booked])
        if returned:
            self.ledger._finish(operation, receipt.usage.cost_micros, digest(asdict(receipt)))
        ledger = self.ledger.audit()
        actual, = (entry for entry in ledger["rows"] if entry["operation"] == operation)
        self.assertEqual({key: actual[key] for key in booked}, booked)
        self.assertEqual(actual["state"], "RETURNED" if returned else "RESERVED")
        self.assertEqual(actual["actual"], 2 if returned else None)
        self.assertEqual(actual["response_hash"], digest(asdict(receipt)) if returned else None)
        return operation, ledger

    def test_equal_booking_without_controller_ticket_is_unknown_not_attributed_or_zero(self):
        for pre_cancel in (False, True):
            for returned in (False, True):
                for unsolicited in (False, True):
                    with self.subTest(pre_cancel=pre_cancel, returned=returned, unsolicited=unsolicited):
                        service, pool = self.isolated_fork_service()
                        job, = service.jobs
                        if pre_cancel:
                            service.cancel(job.job_id)
                            job = service.get(job.job_id)
                        self.assertEqual(job.state, "CANCELLED" if pre_cancel else "QUEUED")
                        self.assertEqual(self.report(service, job.job_id)["jobs"][0]["accounting"], "NOT_RESERVED")
                        op, sealed = self._independent_booking(service, job, returned=returned,
                                                               unsolicited=unsolicited)
                        self.assertNotIn(job.job_id, service._running)
                        self.assertNotIn(job.job_id, service._owners[job.job_id]._receipts)
                        self.assertEqual(tuple(why for key, why, _ in service.archive if key == job.job_id),
                                         ("not_dispatched_or_duplicate",) if unsolicited else ())
                        frozen = pool.read_bytes(), service.archive
                        auth = self.authority(job.job_id, operations=(op,))
                        with (patch.object(service, "sync", side_effect=AssertionError("read only")),
                              patch.object(service, "claim", side_effect=AssertionError("read only")),
                              patch.object(service, "finish", side_effect=AssertionError("read only")),
                              patch.object(service, "cancel", side_effect=AssertionError("read only"))):
                            both = audit.audit(service, authority=auth)
                            only_job = audit.audit(service, authority=replace(auth, visible_operations=()))
                            only_op = audit.audit(service, authority=replace(auth, job_ids=()))
                            revoked = audit.audit(service, authority=replace(auth, job_ids=(),
                                                                             visible_operations=()))
                        actual, = both["jobs"]
                        self.assertEqual((actual["queue_state"], actual["accounting"], actual["reason"]),
                                         (job.state, "UNKNOWN", "controller_ticket_origin_unverified"))
                        for name in ("ledger_state", "reserved_upper_micros", "settled_micros",
                                     "open_hold_micros", "budget_occupied_micros", "overrun"):
                            self.assertIsNone(actual[name])
                        sums = both["totals"]
                        self.assertEqual((sums["known_settled_micros"], sums["known_budget_occupied_micros"],
                                          sums["unknown_settlement_jobs"], sums["unknown_booking_jobs"]),
                                         (0, 0, 1, 1))
                        orphan, = both["unassigned"]
                        self.assertEqual((orphan["operation"], orphan["reason"], orphan["accounting"],
                                          orphan["reserved_upper_micros"], orphan["settled_micros"],
                                          orphan["budget_occupied_micros"]),
                                         (op, "no_verified_job_binding", "SETTLED" if returned else "RESERVED",
                                          5, 2 if returned else None, 2 if returned else 5))
                        self.assertEqual((only_job["jobs"], only_job["unassigned"], only_job["totals"]),
                                         (both["jobs"], (), sums))
                        self.assertEqual((only_op["jobs"], only_op["unassigned"]), ((), (orphan,)))
                        self.assertEqual(only_op["totals"]["known_settled_micros"], 0)
                        self.assertEqual((revoked["jobs"], revoked["unassigned"]), ((), ()))
                        self.assertNotIn(job.job_id, json.dumps(only_op))
                        self.assertNotIn("page_hash", json.dumps(both))
                        self.assertEqual((pool.read_bytes(), service.archive), frozen)
                        self.assertEqual(self.ledger.audit(), sealed)

    def test_referenced_receipt_does_not_supply_new_ticket_origin(self):
        service = self.service("new title")
        genuine, payload = service.claim()
        self.assertEqual(service.finish(genuine, support.response(payload, cost=3)), "ACCEPTED")
        self.commit(0)
        service.sync()
        referred, = service.jobs
        self.assertEqual(referred.state, "REFERENCED")
        self.assertIn(referred.job_id, service._owners[referred.job_id]._receipts)
        self.assertEqual(self.report(service, referred.job_id)["jobs"][0]["settled_micros"], 0)
        op, _ = self._independent_booking(service, referred, returned=True)
        result = self.report(service, genuine, referred.job_id, operations=(op,))
        rows = {item["job_id"]: item for item in result["jobs"]}
        self.assertEqual(rows[genuine]["settled_micros"], 3)
        self.assertEqual((rows[referred.job_id]["accounting"], rows[referred.job_id]["settled_micros"]),
                         ("UNKNOWN", None))
        self.assertEqual(result["totals"]["known_settled_micros"], 3)
        self.assertEqual(result["totals"]["unknown_settlement_jobs"], 1)
        unattached, = result["unassigned"]
        self.assertEqual((unattached["operation"], unattached["settled_micros"], unattached["reason"]),
                         (op, 2, "no_verified_job_binding"))

    def test_cancel_after_claim_leaves_hold_and_late_result_settles_once(self):
        service = self.service()
        job, payload = service.claim()
        old_audit = self.ledger.audit()
        reserved, = old_audit["rows"]
        self.assertEqual((reserved["operation"], reserved["page_hash"], reserved["wire_bytes"]),
                         (digest(job), digest(payload), len(payload.encode())))
        claimed, = self.report(service, job)["jobs"]
        self.assertEqual((claimed["queue_state"], claimed["accounting"], claimed["open_hold_micros"],
                          claimed["settled_micros"], claimed["budget_occupied_micros"]),
                         ("RUNNING", "RESERVED", 5, None, 5))
        service.cancel(job)  # caller's timeout/cancellation fence is not repayment
        cancelled = self.report(service, job)
        held, = cancelled["jobs"]
        self.assertEqual((held["queue_state"], held["accounting"], held["reserved_upper_micros"],
                          held["settled_micros"]), ("CANCELLED", "RESERVED", 5, None))
        self.assertEqual(cancelled["totals"]["unknown_settlement_jobs"], 1)
        self.assertEqual(self.ledger.audit(), old_audit)
        self.assertEqual(service.finish(job, support.response(payload, cost=3)), "not_current_running")
        after = self.report(service, job)
        settled, = after["jobs"]
        self.assertEqual((settled["queue_state"], settled["accounting"], settled["reserved_upper_micros"],
                          settled["open_hold_micros"], settled["settled_micros"],
                          settled["budget_occupied_micros"]), ("CANCELLED", "SETTLED", 5, 0, 3, 3))
        checkpoint = self.ledger.audit()["checkpoint"]
        self.assertEqual(service.finish(job, support.response(payload, cost=4)), "not_dispatched_or_duplicate")
        self.assertEqual(self.ledger.audit()["checkpoint"], checkpoint)
        self.assertEqual(self.report(service, job), after)
        self.assertEqual((self.ledger.audit()["calls"], after["totals"]["known_settled_micros"]), (1, 3))

    def test_pinned_empty_pool_distinguishes_exact_claim_from_unclaimed_cancel(self):
        service = self.service()
        pool = self.path / "budget.db"
        prior = self.path / "independently_saved_empty.db"
        empty = self.ledger.audit()["checkpoint"]
        copyfile(pool, prior)

        unclaimed, = service.jobs
        service.cancel(unclaimed.job_id)
        service.retry(unclaimed.job_id)
        claimed, payload = service.claim()
        issued = service.get(claimed)
        self.assertEqual(issued.request, unclaimed.request)
        self.assertNotEqual(claimed, unclaimed.job_id)
        service.cancel(claimed)
        self.assertEqual(service.get(claimed).state, service.get(unclaimed.job_id).state)
        self.assertEqual(self.report(service, claimed)["jobs"][0]["accounting"], "RESERVED")
        # The unclaimed job's caller may send a receipt anyway; a duplicate
        # rejection is not proof that this exact job ever had a ticket.
        self.assertEqual(service.finish(unclaimed.job_id, support.response(payload, cost=3)),
                         "not_dispatched_or_duplicate")
        copyfile(prior, pool)
        authority = replace(self.authority(unclaimed.job_id, claimed), ledger_checkpoint=empty)
        raw, archive = pool.read_bytes(), service.archive
        result = audit.audit(service, authority=authority)
        rows = {r["job_id"]: r for r in result["jobs"]}
        known, missing = rows[unclaimed.job_id], rows[claimed]
        self.assertEqual((known["accounting"], known["settled_micros"]), ("NOT_RESERVED", 0))
        self.assertEqual((missing["accounting"], missing["reason"]),
                         ("UNKNOWN", "expected_booking_missing"))
        for field in ("reserved_upper_micros", "open_hold_micros", "settled_micros",
                      "budget_occupied_micros", "overrun"):
            self.assertIsNone(missing[field])
        self.assertEqual(result["totals"]["unknown_booking_jobs"], 1)
        self.assertEqual(result["totals"]["unknown_settlement_jobs"], 1)
        visible = self.report(service, unclaimed.job_id)
        self.assertNotIn(claimed, json.dumps(visible))
        self.assertEqual(visible["totals"]["unknown_booking_jobs"], 0)
        self.assertEqual((pool.read_bytes(), service.archive), (raw, archive))

        # Failed reconciliation removes the live ticket, but a real attempted
        # finish on that exact ticket preserves dispatch evidence from history.
        self.assertEqual(service.finish(claimed, support.response(payload, cost=3)),
                         "reconciliation_required")
        self.assertNotIn(claimed, service._running)
        self.assertEqual(audit.audit(service, authority=authority), result)

    def test_pinned_reserved_pool_conflicts_with_observed_late_finish(self):
        service = self.service()
        pool = self.path / "budget.db"
        prior = self.path / "before_late_return.db"
        job, payload = service.claim()
        service.cancel(job)
        held = self.authority(job)
        copyfile(pool, prior)
        self.assertEqual(service.finish(job, support.response(payload, cost=2)), "not_current_running")
        row, = self.report(service, job)["jobs"]
        self.assertEqual((row["queue_state"], row["accounting"], row["settled_micros"]),
                         ("CANCELLED", "SETTLED", 2))
        self.assertFalse(service.notifications)
        copyfile(prior, pool)
        self.assertEqual(self.ledger.audit()["checkpoint"], held.ledger_checkpoint)
        row, = audit.audit(service, authority=held)["jobs"]
        self.assertEqual((row["accounting"], row["reason"], row["open_hold_micros"]),
                         ("UNKNOWN", "controller_booking_conflict", None))

    def test_pinned_conflicting_row_cannot_substitute_for_an_outstanding_ticket(self):
        service = self.service()
        pool = self.path / "budget.db"
        prior = self.path / "empty_image.db"
        copyfile(pool, prior)
        job, payload = service.claim()
        service.cancel(job)
        op = digest(job)
        original, = self.ledger.audit()["rows"]
        self.assertEqual(self.report(service, job)["jobs"][0]["accounting"], "RESERVED")

        copyfile(prior, pool)
        self.ledger._reserve([original | {"policy_hash": digest("another binding")}])
        row, = self.report(service, job)["jobs"]
        self.assertEqual((row["accounting"], row["reason"], row["settled_micros"]),
                         ("UNKNOWN", "ledger_binding_mismatch", None))

        copyfile(prior, pool)
        self.ledger._reserve([original])
        receipt = support.response(payload, cost=2)
        self.ledger._finish(op, receipt.usage.cost_micros, digest(asdict(receipt)))
        result = self.report(service, job, operations=(op,))
        row, = result["jobs"]
        unattached, = result["unassigned"]
        self.assertEqual((row["accounting"], row["reason"], row["settled_micros"]),
                         ("UNKNOWN", "controller_booking_conflict", None))
        self.assertEqual((unattached["accounting"], unattached["settled_micros"]),
                         ("UNKNOWN", None))

    def test_valid_ledger_fork_must_match_controller_original_digest_and_cost(self):
        for cancel in (False, True):
            for mismatch, genuine_cost, alternate_cost in (
                    ("whole", 2, 4), ("amount", 2, 4), ("response", 2, 2),
                    ("amount", None, 0), ("amount", 0, None)):
                with self.subTest(cancel=cancel, mismatch=mismatch,
                                  genuine=genuine_cost, alternative=alternate_cost):
                    service, pool = self.isolated_fork_service()
                    prior = pool.with_name("before_original_return.db")
                    job, payload = service.claim()
                    original = support.response(payload, cost=genuine_cost)
                    copyfile(pool, prior)
                    if cancel:
                        service.cancel(job)
                    self.assertEqual(service.finish(job, original),
                                     "not_current_running" if cancel else "ACCEPTED")
                    good = self.report(service, job)["jobs"][0]
                    self.assertEqual((good["accounting"], good["settled_micros"]),
                                     ("UNMETERED" if genuine_cost is None else "SETTLED", genuine_cost))
                    self.assertEqual(service.finish(job, support.response(payload, cost=5)),
                                     "not_dispatched_or_duplicate")
                    self.assertEqual(self.report(service, job)["jobs"][0], good)
                    if cancel:
                        self.assertEqual(service.archive[-2][2], original)
                    else:
                        self.assertEqual(service._owners[job]._receipts[job], original)

                    # Clone the sealed RESERVED checkpoint and let the actual
                    # Ledger construct and seal a second, structurally valid tail.
                    copyfile(prior, pool)
                    alternate = (original if mismatch == "amount" else
                                 support.response(payload, cost=alternate_cost,
                                                  evidence=("untrusted-alternate-receipt",)))
                    operation = digest(job)
                    self.ledger._finish(operation, alternate_cost, digest(asdict(alternate)))
                    pinned = self.ledger.audit()
                    raw, = pinned["rows"]
                    self.assertEqual((raw["actual"], raw["response_hash"]),
                                     (alternate_cost, digest(asdict(alternate))))
                    evidence_before = pool.read_bytes(), service.archive
                    result = self.report(service, job, operations=(operation,))
                    row, = result["jobs"]
                    orphan, = result["unassigned"]
                    for entry in (row, orphan):
                        self.assertEqual((entry["accounting"], entry["reason"], entry["settled_micros"]),
                                         ("UNKNOWN", "controller_booking_conflict", None))
                        self.assertIsNone(entry["budget_occupied_micros"])
                    self.assertEqual(row["queue_state"], good["queue_state"])
                    self.assertEqual(result["totals"]["known_settled_micros"], 0)
                    self.assertEqual(result["totals"]["unknown_settlement_jobs"], 1)
                    self.assertNotIn("untrusted-alternate-receipt", json.dumps(result))
                    self.assertEqual((pool.read_bytes(), service.archive), evidence_before)
                    self.assertEqual(self.ledger.audit()["checkpoint"], pinned["checkpoint"])

    def test_reconciliation_error_does_not_assume_whether_settlement_was_written(self):
        for after_write in (False, True):
            with self.subTest(after_write=after_write):
                service, pool = self.isolated_fork_service()
                prior = pool.with_name("before_reconciliation_return.db")
                job, payload = service.claim()
                original = support.response(payload, cost=2)
                copyfile(pool, prior)
                boundary = (patch.object(service, "sync", side_effect=ValueError("after booking"))
                            if after_write else
                            patch.object(self.ledger, "_finish", side_effect=sqlite3.OperationalError("busy")))
                with boundary:
                    self.assertEqual(service.finish(job, original), "reconciliation_required")
                genuine, = self.report(service, job)["jobs"]
                self.assertEqual((genuine["queue_state"], genuine["accounting"], genuine["settled_micros"]),
                                 ("CANCELLED", "SETTLED", 2) if after_write else
                                 ("CANCELLED", "RESERVED", None))
                copyfile(prior, pool)
                self.ledger._finish(digest(job), 4, digest(asdict(original)))
                conflicted, = self.report(service, job)["jobs"]
                self.assertEqual((conflicted["accounting"], conflicted["reason"]),
                                 ("UNKNOWN", "controller_booking_conflict"))

    def test_discarded_checker_result_still_reconciles_cost_by_consumed_ticket(self):
        service = self.service()
        job, payload = service.claim()
        mismatched = support.response(payload, cost=2, input_hash="not-this-call-input")
        self.assertEqual(service.finish(job, mismatched), "input_mismatch")
        row, = self.report(service, job)["jobs"]
        self.assertEqual((row["queue_state"], row["accounting"], row["settled_micros"]),
                         ("CANCELLED", "SETTLED", 2))
        self.assertEqual(service.archive[-1][2], mismatched)
        self.assertEqual(service.notifications, ())

    def test_time_out_unmetered_error_is_not_free_and_real_zero_settlement_is_distinct(self):
        service = self.service()
        job, payload = service.claim()
        in_flight = service.get(job)
        self.assertEqual(in_flight.state, "RUNNING")
        timeout = CheckResult(in_flight.request.binding.snapshot.revision, *in_flight.request.key,
                              "ERROR", "UNKNOWN", input_hash=in_flight.request.input_hash)
        self.assertEqual(service.finish(job, timeout), "ACCEPTED")
        unknown = self.report(service, job)
        error, = unknown["jobs"]
        self.assertEqual((error["queue_state"], error["ledger_state"], error["accounting"],
                          error["open_hold_micros"], error["settled_micros"]),
                         ("DONE", "RETURNED", "UNMETERED", 5, None))
        self.assertEqual(unknown["totals"]["unknown_settlement_jobs"], 1)
        retried = service.retry(job)
        new, next_payload = service.claim()
        self.assertEqual(retried.job_id, new)
        self.assertEqual(service.finish(new, support.response(next_payload, cost=0)), "ACCEPTED")
        rows = {j["job_id"]: j for j in self.report(service, job, new)["jobs"]}
        self.assertEqual((rows[new]["accounting"], rows[new]["settled_micros"]), ("SETTLED", 0))
        self.assertEqual((rows[job]["accounting"], rows[job]["settled_micros"]), ("UNMETERED", None))
        self.assertEqual((self.ledger.audit()["held_micros"], self.ledger.audit()["calls"]), (5, 2))

    def test_same_request_retry_and_new_generation_never_cross_bookings(self):
        service = self.service(design("2", value=70))
        first, first_text = service.claim()
        service.cancel(first)
        service.retry(first)
        retry, retry_text = service.claim()
        self.assertNotEqual(first, retry)
        self.assertEqual(service.get(first).request, service.get(retry).request)
        by_operation = {r["operation"]: r for r in self.ledger.audit()["rows"]}
        self.assertEqual(by_operation[digest(first)]["policy_hash"], by_operation[digest(retry)]["policy_hash"])
        self.commit(0)
        service.sync()
        next_job, next_text = service.claim()
        self.assertEqual(service.finish(next_job, support.response(next_text, cost=4)), "ACCEPTED")
        self.assertEqual(service.finish(retry, support.response(retry_text, cost=1)), "stale_binding")
        self.assertEqual(service.finish(first, support.response(first_text, cost=2)), "stale_binding")
        result = self.report(service, next_job, retry, first)
        amounts = {r["job_id"]: (r["generation"], r["scope"], r["settled_micros"])
                   for r in result["jobs"]}
        scope = service.get(next_job).request.binding.scope
        self.assertEqual(amounts, {first: (1, scope, 2), retry: (1, scope, 1), next_job: (2, scope, 4)})
        self.assertEqual(result["totals"]["known_settled_micros"], 7)
        self.assertEqual(self.ledger.audit()["calls"], 3)

    def test_runtime_epoch_fences_late_payment_without_changing_request_scope(self):
        serial = [1]

        def read(scope, ids):
            return replace(support.local_inventory(scope, ids), serial=serial[0])

        service = self.service(runtime=read)
        old, old_payload = service.claim()
        serial[0] += 1
        service.sync()
        new, new_payload = service.claim()
        one, two = service.get(old), service.get(new)
        self.assertEqual(one.request.binding, two.request.binding)
        self.assertEqual(one.request.input_hash, two.request.input_hash)
        self.assertNotEqual(one.request.runtime_epoch, two.request.runtime_epoch)
        self.assertEqual(service.finish(old, support.response(old_payload, cost=1)), "runtime_inputs_changed")
        self.assertEqual(service.finish(new, support.response(new_payload, cost=3)), "ACCEPTED")
        rows = {r["job_id"]: r for r in self.report(service, old, new)["jobs"]}
        self.assertEqual((rows[old]["runtime_epoch"], rows[old]["queue_state"], rows[old]["settled_micros"]),
                         (one.request.runtime_epoch, "CANCELLED", 1))
        self.assertEqual((rows[new]["runtime_epoch"], rows[new]["queue_state"], rows[new]["settled_micros"]),
                         (two.request.runtime_epoch, "DONE", 3))

    def test_referenced_job_does_not_rebill_original_and_overrun_is_real_cost(self):
        service = self.service("new title")
        origin, text = service.claim()
        self.assertEqual(service.finish(origin, support.response(text, cost=2)), "ACCEPTED")
        self.commit(0)
        service.sync()
        referenced, = service.jobs
        self.assertEqual(referenced.state, "REFERENCED")
        rows = {r["job_id"]: r for r in self.report(service, origin, referenced.job_id)["jobs"]}
        self.assertEqual((rows[referenced.job_id]["accounting"], rows[referenced.job_id]["settled_micros"]),
                         ("NOT_RESERVED", 0))
        self.assertEqual(rows[origin]["settled_micros"], 2)
        self.assertEqual(self.ledger.audit()["calls"], 1)
        service.retry(referenced.job_id)
        over, text = service.claim()
        self.assertEqual(service.finish(over, support.response(text, cost=7)), "budget_exceeded")
        row, = self.report(service, over)["jobs"]
        self.assertEqual((row["accounting"], row["reserved_upper_micros"], row["settled_micros"],
                          row["budget_occupied_micros"], row["overrun"]), ("SETTLED", 5, 7, 7, True))
        self.assertTrue(self.ledger.audit()["overrun"])

    def test_shared_ledger_equal_scope_and_estimate_do_not_join_other_controller(self):
        service = self.service()
        home, = service.jobs
        foreign = support.start(self.store, self.ledger, (support.LOGIC,))
        other, raw_payload = foreign.claim()
        self.assertNotEqual(home.job_id, other)
        self.assertEqual(home.request, foreign.get(other).request)
        foreign.finish(other, support.response(raw_payload, cost=4))
        hidden = self.report(service, home.job_id)
        row, = hidden["jobs"]
        self.assertEqual((row["accounting"], row["settled_micros"]), ("NOT_RESERVED", 0))
        self.assertEqual(hidden["unassigned"], ())
        public_operation = digest(other)
        seen = self.report(service, home.job_id, other, operations=(public_operation,))
        rows = {r["job_id"]: r for r in seen["jobs"]}
        self.assertEqual(rows[other]["reason"], "job_not_verified")
        orphan, = seen["unassigned"]
        self.assertEqual((orphan["operation"], orphan["reason"], orphan["settled_micros"]),
                         (public_operation, "no_verified_job_binding", 4))
        self.assertEqual(seen["totals"]["known_settled_micros"], 0)
        self.assertNotIn("page_hash", json.dumps(seen))
        self.assertNotIn("input_hash", json.dumps(seen))

    def test_same_operation_but_wrong_request_or_role_is_not_charged_to_job(self):
        service = self.service()
        home, = service.jobs
        foreign = support.start(self.store, self.ledger, (support.LOGIC,))
        other, _ = foreign.claim()
        original, = self.ledger.audit()["rows"]
        for change in ({"policy_hash": digest("other generation")},
                       {"input_hash": digest("different input")},
                       {"target_hash": digest("different checker")},
                       {"role": "model"}):
            with self.subTest(change=change):
                # An actual second Ledger transaction (same role/amount if only
                # the binding differs) under the target op, not a mocked audit.
                folder = TemporaryDirectory()
                try:
                    ledger = Ledger.create(Path(folder.name) / "collision.db", support.BUDGET)
                    colliding = support.start(self.store, ledger, (support.LOGIC,))
                    job, = colliding.jobs
                    op = digest(job.job_id)
                    ledger._reserve([original | dict(operation=op) | change])
                    auth = audit.Authority(ledger.budget.project, ledger.budget.pool,
                                           ledger.audit()["checkpoint"], (job.job_id,), (op,))
                    result = audit.audit(colliding, authority=auth)
                    row, = result["jobs"]
                    self.assertEqual((row["queue_state"], row["accounting"], row["reason"],
                                      row["settled_micros"], row["open_hold_micros"]),
                                     ("QUEUED", "UNKNOWN", "ledger_binding_mismatch", None, None))
                    orphan, = result["unassigned"]
                    self.assertEqual(orphan["reason"], "operation_not_verified" if "role" in change
                                     else "no_verified_job_binding")
                    self.assertEqual(ledger.audit()["calls"], 1)
                finally:
                    folder.cleanup()
        self.assertEqual(self.report(service, home.job_id)["jobs"][0]["settled_micros"], 0)
        self.assertNotEqual(home.job_id, other)

    def test_checkpoint_scope_and_damaged_ledger_fail_without_giving_zero_or_private_data(self):
        service = self.service()
        job, = service.jobs
        stale = self.authority(job.job_id)
        service.claim()
        fresh = self.authority(job.job_id)
        for authority, why in ((stale, "checkpoint_mismatch"),
                               (replace(fresh, project="unrelated"), "ledger_outside_authority"),
                               (replace(fresh, pool="unrelated"), "ledger_outside_authority")):
            with self.subTest(why=why):
                result = audit.audit(service, authority=authority)
                self.assertEqual(result, {"status": "UNKNOWN", "reason": why, "jobs": (),
                                          "unassigned": (), "totals": None})
        with closing(sqlite3.connect(self.path / "budget.db")) as conn, conn:
            conn.execute("UPDATE calls SET target_hash='private tamper string'")
        failed = audit.audit(service, authority=fresh)
        self.assertEqual((failed["status"], failed["reason"], failed["jobs"]),
                         ("UNKNOWN", "ledger_unverified", ()))
        self.assertNotIn("private tamper string", json.dumps(failed))
        self.assertIsNone(failed["totals"])
