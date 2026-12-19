"""SI2b: scheduling through the real Workspace, planner, queue and sealed ledger."""
from contextlib import closing
from dataclasses import replace
import json
from pathlib import Path
import sqlite3
import unittest
from unittest.mock import patch

from forgepcb.circuit_evidence import CHECK_ID
from forgepcb.circuit_runtime import LocalCircuitRuntime, LocalModelArtifact, RuntimeCapability
from forgepcb.configuration_verification import PLAN_REFERENCE, read_plan
from forgepcb.context_ledger import Budget, Ledger
from forgepcb.project import digest
from forgepcb.receipts import CheckResult, Usage
from forgepcb.transaction_inputs import Approval, input_digest, review_text
from forgepcb.transactions import Workspace
from forgepcb.verification_service import ContinuousVerification

import test_configuration_rebinding as fixtures


class ConfigurationSchedulingTests(unittest.TestCase):
    confirm = fixtures.ConfigurationRebindingTests.confirm
    initial_original = fixtures.ConfigurationRebindingTests.initial_original
    planning_original = fixtures.ConfigurationRebindingTests.planning_original
    register = fixtures.ConfigurationRebindingTests.register

    def open_workspace(self, area, task):
        # This fixture also permits an independently approved caption change.
        fixtures.ConfigurationRebindingTests.open_workspace(self, area, replace(task, locks=()))

    def setUp(self):
        fixtures.ConfigurationRebindingTests.setUp(self)
        root = self.db.parent.parent
        self.ledger = Ledger.create(root / "scheduling.sqlite", Budget("demo", "local", 8, 100000, 0, 100))
        self.probes = []
        runtime_dir = root / "runtime"
        runtime_dir.mkdir()
        for name in ("r", "v"):
            (runtime_dir / name).write_bytes(name.encode("ascii"))
        artifacts = tuple(LocalModelArtifact(name, name, "1", Path(name)) for name in ("r", "v"))
        self.resistor = artifacts[0]

        def capability(scope):
            self.probes.append(scope)
            return RuntimeCapability(scope, 1, "available")

        self.runtime = LocalCircuitRuntime("demo", runtime_dir, capability, models=artifacts)

    def bind_plan(self, **overrides):
        source = self.register(self.planning_original(self.ws.recover(), **overrides),
                               modify_sources=lambda rows: (r for r in rows if r[0].reference != PLAN_REFERENCE))
        return source, self.ws.recover()

    def controller(self):
        return ContinuousVerification.from_configuration(self.ws, self.ledger, lambda: "synthetic-scene",
                                                         observe_runtime=self.runtime)

    def commit(self, operation, *, resistance=None, title=None):
        state = self.ws.recover()
        before = state["inputs"]["logical"]
        task = state["task"]
        whitelist = ("title",) if title is not None else self.whitelist
        task = replace(task, generation=task.generation + 1,
                       rules=tuple(sorted(set(task.rules) | {("logical", key) for key in whitelist})))
        circuit, = before.circuits
        if resistance is not None:
            circuit = replace(circuit, parts=tuple(replace(part, value=resistance) if part.id == "load" else part
                                                  for part in circuit.parts))
        target = replace(before, revision=operation, title=before.title if title is None else title,
                         circuits=(circuit,), stackup=replace(
                             before.stackup, scope=replace(before.stackup.scope, revision=operation)))
        rationale = "synthetic independent review"
        original = review_text(task, before, target, operation_id=operation, requirement_id="configuration",
                               rationale=rationale, whitelist=whitelist)
        evidence = fixtures.original("review-" + operation, "1", original)
        self.ws.replace_task(replace(task, sources=task.sources + (evidence,)), expected=state["pin"])
        parent = self.ws.recover()
        self.ws.commit_logical(target, Approval(parent["pin"], input_digest(target), operation, "configuration",
                                               rationale, evidence[0], whitelist))

    @staticmethod
    def response(payload):
        doc = json.loads(payload)
        return CheckResult(doc["revision"], doc["check_id"], doc["scope"], "COMPLETED", "PASS",
                           ("fixture:synthetic-result",), input_hash=doc["input_hash"], usage=Usage(cost_micros=2))

    def test_two_unconsumed_edits_schedule_only_the_latest_actual_input(self):
        self.confirm()
        self.bind_plan()
        service = self.controller()
        first, = service.jobs
        self.assertEqual(first.state, "QUEUED")
        self.commit("resistance-71", resistance=71)
        self.bind_plan()
        self.commit("resistance-91", resistance=91)
        _, current = self.bind_plan()

        self.probes.clear()
        synced = service.sync()
        job, = synced["jobs"]
        self.assertEqual(len(self.probes), 1)  # No old revision triggered the runtime.
        self.assertIn(service.get(first.job_id).state, ("STALE", "CANCELLED"))
        self.assertEqual(job.request.binding.snapshot.revision, "resistance-91")
        planned, = read_plan(current)["auto_candidates"]
        self.assertEqual(job.request.input_hash, planned["input_hash"])
        self.assertEqual(self.ledger.audit()["rows"], [])
        self.probes.clear()
        cold = self.controller()
        self.assertEqual(len(self.probes), 1)
        cold_job, = cold.jobs
        self.assertEqual(cold_job.request.input_hash, job.request.input_hash)

        job_id, payload = service.claim()
        self.assertEqual(job_id, job.job_id)
        self.assertEqual(service.claim_boundary(job_id), (current["pin"], current["task"].generation))
        body = json.loads(payload)
        self.assertEqual((body["workspace_pin"], body["task_generation"]), service.claim_boundary(job_id))
        self.assertEqual(body["parts"]["part/test/load"], {"unit": "ohm", "value": 91})
        self.assertNotIn("title", body["facts"])
        self.assertIsNone(service.claim())
        hold, = self.ledger.audit()["rows"]
        self.assertEqual((hold["page_hash"], hold["state"], hold["wire_bytes"]),
                         (digest(payload), "RESERVED", len(payload.encode("utf-8"))))
        self.assertEqual(service.finish(job_id, self.response(payload)), "ACCEPTED")
        self.assertEqual(self.ledger.audit()["calls"], 1)
        barrier = service.barrier()
        self.assertIn("manual_configuration_checks_pending", barrier["blockers"])
        self.assertIn("timing", {gap["check_id"] for gap in barrier["domains"]["logical"]["gaps"]})

    def test_unverified_rebinding_invalidates_old_claim_but_settles_once(self):
        self.confirm()
        self.bind_plan()
        service = self.controller()
        job_id, payload = service.claim()
        before = self.ws.recover()
        self.ws.replace_task(replace(before["task"], generation=before["task"].generation + 1), expected=before["pin"])
        sync = service.sync()
        self.assertEqual(sync["verification_plan"]["status"], "UNKNOWN")
        self.assertEqual(sync["jobs"], ())
        self.assertEqual(service.get(job_id).state, "CANCELLED")
        self.assertIn("configuration_plan_unavailable", service.barrier()["blockers"])
        self.assertIsNone(service.claim())
        self.assertEqual(service.finish(job_id, self.response(payload)), "stale_binding")
        self.assertEqual(service.finish(job_id, self.response(payload)), "not_dispatched_or_duplicate")
        hold, = self.ledger.audit()["rows"]
        self.assertEqual((hold["state"], hold["actual"]), ("RETURNED", 2))

    def test_disabled_and_manual_simulation_do_not_queue_or_observe_runtime(self):
        service = self.controller()  # Unconfirmed engineering state cannot dispatch.
        for setting in ("DISABLED", "MANUAL"):
            with self.subTest(setting=setting):
                self.confirm(draft=self.draft | {"checks": {CHECK_ID: setting}}, op=setting)
                self.bind_plan()
                sync = service.sync()
                self.assertEqual(sync["verification_plan"]["status"], "PLANNED")
                self.assertEqual(sync["jobs"], ())
                self.assertIsNone(service.claim())
                self.assertEqual(self.probes, [])
                self.assertEqual(self.ledger.audit()["rows"], [])
                self.assertEqual(service.barrier()["state"], "BLOCKED")

    def test_withdrawn_runtime_model_waits_without_a_reservation_and_reinstates(self):
        self.confirm()
        self.bind_plan()
        self.runtime.withdraw("r")
        service = self.controller()
        waiting, = service.jobs
        self.assertEqual((waiting.state, waiting.reason), ("WAITING", "waiting_for_runtime"))
        self.assertEqual(waiting.request.runtime_gaps, (("model/r", "runtime_revoked"),))
        self.assertIsNone(service.claim())
        self.assertEqual(self.ledger.audit()["rows"], [])
        self.runtime.register(self.resistor)
        job_id, payload = service.claim()
        self.assertNotEqual(job_id, waiting.job_id)
        self.runtime.withdraw("r")
        self.assertEqual(service.finish(job_id, self.response(payload)), "runtime_inputs_changed")
        self.assertEqual(self.ledger.audit()["rows"][0]["state"], "RETURNED")

    def test_title_only_new_bound_plan_references_valid_prior_without_new_call(self):
        self.confirm()
        self.bind_plan()
        service = self.controller()
        job_id, payload = service.claim()
        self.assertEqual(service.finish(job_id, self.response(payload)), "ACCEPTED")
        self.commit("title-only", title="Corrected caption")
        self.bind_plan()
        bound, = service.sync()["jobs"]
        self.assertEqual((bound.state, bound.reused_from), ("REFERENCED", job_id))
        self.assertNotEqual(bound.job_id, job_id)
        self.assertEqual(bound.request.binding.snapshot.revision, "title-only")
        self.assertIsNone(service.claim())
        self.assertEqual(self.ledger.audit()["calls"], 1)

    def test_known_tail_change_during_last_runtime_read_does_not_reserve(self):
        self.confirm()
        self.bind_plan()
        reads = []
        change_on_read = None
        competing = sqlite3.connect(self.db, timeout=0.05)
        self.addCleanup(competing.close)
        writer = Workspace(competing, self.ws.origin)

        def moving_runtime(scope, model_ids):
            reads.append(scope)
            observed = self.runtime(scope, model_ids)
            if len(reads) == change_on_read:
                state = writer.recover()
                task = replace(state["task"], generation=state["task"].generation + 1)
                writer.replace_task(task, expected=state["pin"])
            return observed

        service = ContinuousVerification.from_configuration(self.ws, self.ledger, lambda: "synthetic-scene",
                                                             observe_runtime=moving_runtime)
        old, = service.jobs
        change_on_read = len(reads) + 2  # After claim.sync, just before the ledger reservation.
        self.assertIsNone(service.claim())
        self.assertEqual(service.get(old.job_id).state, "CANCELLED")
        self.assertEqual(self.ledger.audit()["rows"], [])
        self.assertEqual(service.sync()["jobs"], ())

    def test_claim_wire_limit_still_applies_to_the_formal_payload(self):
        self.confirm()
        self.bind_plan()
        small = Ledger.create(self.db.with_name("small.sqlite"), Budget("demo", "local-small", 1, 1, 0, 100))
        service = ContinuousVerification.from_configuration(self.ws, small, lambda: "synthetic-scene",
                                                         observe_runtime=self.runtime)
        job, = service.jobs
        self.assertEqual((job.state, job.reason), ("WAITING", "budget_reservation_denied"))
        self.assertIsNone(service.claim())
        self.assertEqual(small.audit()["rows"], [])

    def test_claim_first_excludes_a_second_writer_through_reserve_and_queue_claim(self):
        self.confirm()
        _, original = self.bind_plan()
        service = self.controller()
        task = replace(original["task"], generation=original["task"].generation + 1)
        job, = service.jobs
        queue = service._queues["logical"]
        reserve = self.ledger._reserve
        dequeue = queue.claim
        conflicts = []

        with closing(sqlite3.connect(self.db, timeout=0.05)) as competing:
            writer = Workspace(competing, self.ws.origin)

            def try_write(stage):
                with self.assertRaisesRegex(sqlite3.OperationalError, "locked"):
                    writer.replace_task(task, expected=original["pin"])
                conflicts.append(stage)

            def before_reservation(rows):
                try_write("reserve")
                return reserve(rows)

            def before_dequeue():
                try_write("queue_claim")
                return dequeue()

            with (patch.object(self.ledger, "_reserve", side_effect=before_reservation),
                  patch.object(queue, "claim", side_effect=before_dequeue)):
                job_id, payload = service.claim()
            self.assertEqual(conflicts, ["reserve", "queue_claim"])
            self.assertEqual(job_id, job.job_id)
            self.assertEqual(writer.recover(expected=original["pin"])["pin"], original["pin"])
            self.assertEqual(service.claim_boundary(job_id), (original["pin"], original["task"].generation))
            hold, = self.ledger.audit()["rows"]
            self.assertEqual((hold["state"], hold["page_hash"]), ("RESERVED", digest(payload)))

            writer.replace_task(task, expected=original["pin"])
            self.assertNotEqual(writer.recover()["pin"], original["pin"])

        self.assertEqual(service.finish(job_id, self.response(payload)), "stale_binding")
        self.assertEqual(self.ledger.audit()["rows"][0]["state"], "RETURNED")

    def test_writer_lock_timeout_does_not_hold_budget_or_issue_a_ticket(self):
        self.confirm()
        self.bind_plan()
        self.ws._db.execute("PRAGMA busy_timeout=45")
        with closing(sqlite3.connect(self.db, timeout=0.05)) as competing:
            reads = []
            lock_on_read = None

            def locking_runtime(scope, model_ids):
                observed = self.runtime(scope, model_ids)
                reads.append(scope)
                if len(reads) == lock_on_read:
                    competing.execute("BEGIN IMMEDIATE")
                return observed

            service = ContinuousVerification.from_configuration(self.ws, self.ledger, lambda: "synthetic-scene",
                                                                 observe_runtime=locking_runtime)
            lock_on_read = len(reads) + 2
            self.assertIsNone(service.claim())
            self.assertTrue(competing.in_transaction)
            self.assertEqual(self.ledger.audit()["rows"], [])
            competing.rollback()
        self.assertIsNotNone(service.claim())
        self.assertEqual(self.ledger.audit()["calls"], 1)

    def test_lost_reservation_ack_leaves_uncertain_hold_and_no_cold_resend(self):
        self.confirm()
        self.bind_plan()
        service = self.controller()
        reserve = self.ledger._reserve

        def reserve_then_lose_ack(rows):
            reserve(rows)
            raise sqlite3.OperationalError("synthetic lost reservation acknowledgement")

        with patch.object(self.ledger, "_reserve", side_effect=reserve_then_lose_ack):
            self.assertIsNone(service.claim())
        hold, = self.ledger.audit()["rows"]
        self.assertEqual((hold["state"], hold["actual"]), ("UNCERTAIN", None))
        self.assertIn("claim_reconciliation_required", service.sync()["blockers"])
        self.assertIsNone(service.claim())
        cold = self.controller()
        self.assertIsNone(cold.claim())
        self.assertEqual(self.ledger.audit()["rows"], [hold])

    def test_read_only_sqlite_recovery_cannot_substitute_for_a_real_write_lock(self):
        self.confirm()
        _, current = self.bind_plan()
        with closing(sqlite3.connect(self.db.resolve().as_uri() + "?mode=ro", uri=True)) as database:
            readonly = Workspace(database, self.ws.origin)
            self.assertEqual(readonly.recover(expected=current["pin"])["pin"], current["pin"])
            service = ContinuousVerification.from_configuration(readonly, self.ledger, lambda: "synthetic-scene",
                                                                 observe_runtime=self.runtime)
            self.assertIsNone(service.claim())
            self.assertEqual(self.ledger.audit()["rows"], [])
        self.assertIsNotNone(self.controller().claim())
