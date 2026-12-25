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
from forgepcb.project import canonical, digest
from forgepcb.receipts import CheckResult, Usage
from forgepcb.transaction_inputs import Approval, input_digest, review_text
from forgepcb.transactions import Workspace, WorkspacePinMismatch
from forgepcb.verification_service import ConfiguredClaim, ContinuousVerification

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

    def stage_next_plan(self, *, resistance=None, new_priority=False, wrong_revision=False):
        """Register a next-revision plan and its review, before committing that revision."""
        state = self.ws.recover()
        before = state["inputs"]["logical"]
        source = state["task"]
        revision = "new-revision"
        original = self.planning_original(state, generation=source.generation + 2,
                                          revision="unrelated" if wrong_revision else revision)
        if new_priority:
            original["execution"][CHECK_ID]["priority"] += 1
        plan = fixtures.original(PLAN_REFERENCE, "staged", canonical(original))
        allowed = ("title",) if resistance is None else self.whitelist
        task = replace(source, generation=source.generation + 1,
                       sources=tuple(r for r in source.sources if r[0].reference != PLAN_REFERENCE) + (plan,),
                       rules=tuple(("logical", key) for key in allowed))
        circuit, = before.circuits
        if resistance is not None:
            circuit = replace(circuit, parts=tuple(replace(p, value=resistance) if p.id == "load" else p
                                                   for p in circuit.parts))
        after = replace(before, revision=revision, title="Caption" if resistance is None else before.title,
                        circuits=(circuit,), stackup=replace(
                            before.stackup, scope=replace(before.stackup.scope, revision=revision)))
        text = review_text(task, before, after, operation_id=revision, requirement_id="configuration",
                           rationale="narrow change", whitelist=allowed)
        proof = fixtures.original("review:staged", "1", text)
        self.ws.replace_task(replace(task, sources=task.sources + (proof,)), expected=state["pin"])
        return after, Approval(self.ws.recover()["pin"], input_digest(after), revision,
                               "configuration", "narrow change", proof[0], allowed)

    def observed_transition(self, *, observe_scene=lambda: "synthetic-scene", **changes):
        self.confirm()
        self.bind_plan()
        service = ContinuousVerification.from_configuration(self.ws, self.ledger, observe_scene,
                                                            observe_runtime=self.runtime)
        first, payload = service.claim()
        self.assertEqual(service.finish(first, self.response(payload)), "ACCEPTED")
        after, approval = self.stage_next_plan(**changes)
        audit = self.ledger.audit()
        self.probes.clear()
        for _ in range(2):
            sync = service.sync(expected=approval.pin)
            self.assertEqual(sync["verification_plan"]["reason"], "planning_scope_mismatch")
            self.assertEqual(sync["jobs"], ())
            self.assertIsNone(service.claim())
        self.assertEqual(self.probes, [])
        self.assertEqual(self.ledger.audit(), audit)
        return service, first, after, approval

    def test_sync_between_registration_and_title_commit_keeps_only_reference_basis(self):
        service, first, after, approval = self.observed_transition()
        cold = self.controller()
        self.ws.commit_logical(after, approval)
        current, = service.sync()["jobs"]
        self.assertEqual((current.state, current.reused_from), ("REFERENCED", first))
        self.assertNotEqual(current.job_id, first)
        self.assertEqual(current.request.binding.snapshot.revision, after.revision)
        self.assertIsNone(service.claim())
        self.assertEqual(self.ledger.audit()["calls"], 1)
        fresh, = cold.sync()["jobs"]
        self.assertEqual((fresh.state, fresh.reused_from), ("QUEUED", ""))

    def test_refused_old_claim_does_not_requeue_current_reference(self):
        service, first, after, approval = self.observed_transition()
        self.ws.commit_logical(after, approval)
        current = service.sync()
        job, = current["jobs"]
        self.assertEqual((job.state, job.reused_from), ("REFERENCED", first))
        budget = self.ledger.audit()
        with self.assertRaises(WorkspacePinMismatch):
            service.claim(constraint=ConfiguredClaim(approval.pin, job.request.binding.scope))
        self.assertEqual(service.sync(expected=current["pin"])["jobs"], (job,))
        self.assertIsNone(service.claim())
        self.assertEqual(self.ledger.audit(), budget)

    def test_bad_pin_cannot_reopen_completed_work_or_clear_prior_observation_failure(self):
        self.confirm()
        _, bound = self.bind_plan()
        service = self.controller()
        job_id, payload = service.claim()
        self.assertEqual(service.finish(job_id, self.response(payload)), "ACCEPTED")
        job, = service.jobs
        budget = self.ledger.audit()
        with self.assertRaises(WorkspacePinMismatch):
            service.sync(expected="0" * 64)
        self.assertEqual(service.sync(expected=bound["pin"])["jobs"], (job,))
        with patch.object(service, "_observe", side_effect=WorkspacePinMismatch("observer unavailable")):
            with self.assertRaises(WorkspacePinMismatch):
                service.sync(expected=bound["pin"])
        with self.assertRaises(WorkspacePinMismatch):
            service.sync(expected="0" * 64)
        recheck, = service.sync(expected=bound["pin"])["jobs"]
        self.assertEqual(recheck.state, "QUEUED")
        self.assertNotEqual(recheck.job_id, job_id)
        self.assertEqual(self.ledger.audit(), budget)

    def test_pin_refusal_after_workspace_advanced_still_breaks_staged_reference(self):
        service, _, after, approval = self.observed_transition()
        self.ws.commit_logical(after, approval)
        with self.assertRaises(WorkspacePinMismatch):
            service.sync(expected="0" * 64)
        fresh, = service.sync()["jobs"]
        self.assertEqual((fresh.state, fresh.reused_from), ("QUEUED", ""))
        self.assertEqual(self.ledger.audit()["calls"], 1)

    def test_staged_plan_does_not_cover_changed_resistance(self):
        service, _, after, approval = self.observed_transition(resistance=83)
        self.ws.commit_logical(after, approval)
        job, = service.sync()["jobs"]
        self.assertEqual((job.state, job.reused_from), ("QUEUED", ""))

    def test_staged_plan_does_not_bridge_execution_policy_change(self):
        service, _, after, approval = self.observed_transition(new_priority=True)
        self.ws.commit_logical(after, approval)
        job, = service.sync()["jobs"]
        self.assertEqual((job.state, job.reused_from), ("QUEUED", ""))

    def test_staged_plan_still_requires_runtime(self):
        service, _, after, approval = self.observed_transition()
        self.runtime.withdraw("r")
        self.ws.commit_logical(after, approval)
        job, = service.sync()["jobs"]
        self.assertEqual((job.state, job.reused_from), ("WAITING", ""))
        self.assertIsNone(service.claim())

    def test_staged_plan_cannot_bridge_a_second_registration(self):
        service, _, after, approval = self.observed_transition()
        self.ws.commit_logical(after, approval)
        self.bind_plan()
        job, = service.sync()["jobs"]
        self.assertEqual((job.state, job.reused_from), ("QUEUED", ""))

    def test_staged_plan_wrong_revision_remains_blocked(self):
        service, _, after, approval = self.observed_transition(wrong_revision=True)
        self.ws.commit_logical(after, approval)
        self.assertEqual(service.sync()["jobs"], ())
        self.assertIsNone(service.claim())
        self.assertEqual(self.ledger.audit()["calls"], 1)

    def test_scene_change_invalidates_staged_reference(self):
        scene = "before"
        service, _, after, approval = self.observed_transition(observe_scene=lambda: scene)
        scene = "changed"
        self.assertEqual(service.sync()["jobs"], ())
        scene = "before"
        self.ws.commit_logical(after, approval)
        job, = service.sync()["jobs"]
        self.assertEqual((job.state, job.reused_from), ("QUEUED", ""))

    def test_staged_plan_never_restores_a_running_ticket(self):
        self.confirm()
        self.bind_plan()
        service = self.controller()
        first, payload = service.claim()
        after, approval = self.stage_next_plan()
        self.assertEqual(service.sync()["jobs"], ())
        self.assertEqual(service.get(first).state, "CANCELLED")
        self.ws.commit_logical(after, approval)
        job, = service.sync()["jobs"]
        self.assertEqual((job.state, job.reused_from), ("QUEUED", ""))
        self.assertEqual(service.finish(first, self.response(payload)), "stale_binding")
        self.assertEqual(service.finish(first, self.response(payload)), "not_dispatched_or_duplicate")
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
