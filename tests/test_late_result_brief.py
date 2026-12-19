from dataclasses import asdict, replace
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from forgepcb import late_result_brief as brief, recovery_brief, rule_inputs, rules
from forgepcb.context_ledger import Budget, Ledger
from forgepcb.project import canonical, digest
from forgepcb.receipts import CheckResult, Finding, Usage
from forgepcb.transactions import Workspace
from forgepcb.verification_queue import VerificationQueue, from_activation
from forgepcb.verification_service import ContinuousVerification, Policy
from test_transaction_workspace import FIRST, LOGIC, SECOND, TASK, approve
from test_verification_service import LOGIC as LOGICAL_RULE


TARGET = "copper/route-a"
HIDDEN = "copper/route-b"
RULE = rules.Rule("W", "1", "public-synthetic-rule", rules.Selector(objects=(TARGET,)), ("run",),
                  "native", "width", "nm", rules.Interval(3, 6), "width", "1")
OTHER = replace(RULE, rule_id="other", selector=rules.Selector(objects=(HIDDEN,)))
MODEL = "public-synthetic-current-model:v7"
SCENE = "public-controller-scene"


def result(job, verdict="PASS", *, note="private raw evidence", cost=2, **extra):
    req = job.request
    findings = (Finding("W", (TARGET,), "run", "limit", "blocking"),) if verdict == "FAIL" else ()
    return replace(CheckResult(req.binding.snapshot.revision, *req.key, "COMPLETED", verdict,
                               (note,), findings, input_hash=req.input_hash,
                               usage=Usage(cost_micros=cost)), **extra)


def work(job):
    return brief.WorkKey(*job.request.key, job.request.binding.roots)


def native_queue(data, gen, catalogue=(RULE,), *, origin, scene=SCENE, name="same-queue-title"):
    view = rule_inputs.project(data, mode="run")
    q = VerificationQueue(view.facts, scene, generation=gen, namespace=name)
    plan = rules.precheck(view, catalogue)
    return brief.Run(name, q, origin), view, plan


def schedule(run, view, plan, row=0):
    q = run.source
    return q.request(from_activation(view.facts, q.generation, plan, plan["activations"][row],
                                     owner="local", priority=2, budget_micros=20, estimate_micros=10))


class LateResultBriefTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name)
        self.db = self.home / "workspace.db"
        self.store = Workspace.create(self.connect(), TASK, logical=LOGIC, native=FIRST)
        self.ledger_path = self.home / "audit-pool.db"
        self.ledger = Ledger.create(self.ledger_path, Budget("demo", "synth-pool", 50, 100000, 0, 1000))
        self.a = None

    def connect(self):
        c = sqlite3.connect(self.db)
        self.addCleanup(c.close)
        return c

    def old(self):
        service = ContinuousVerification(self.store, (RULE,), {"width": Policy("local", 2, 20, 10)},
                                         self.ledger, lambda: SCENE)
        claimed, _ = service.claim()
        job = service.get(claimed)
        self.assertEqual(job.state, "RUNNING")
        run = brief.Run("same-display-run", service, self.store.origin)
        return run, job, brief.Ticket.pin(run, job)

    def recover(self, *, overview=True, ops=("op",), domain="native"):
        pin = self.store.recover()["pin"]
        cold = Workspace(self.connect(), self.store.origin)
        raw = cold.recover(expected=pin)
        snap = raw["inputs"][domain].snapshot()
        generation = raw["task"].generation
        scope = brief.Scope(snap.project_id, domain, snap.revision, snap.fingerprint, generation,
                            raw["task"].mode, self.store.origin)
        access = recovery_brief.ReadAccess(cold, snap.project_id, ("parents", "generation", "pending", "actions"),
                                          pin, (domain,), operation_ids=ops)
        context = recovery_brief.CurrentContext(snap.project_id, generation, MODEL, MODEL, workspace_pin=pin)
        return scope, brief.RecoveryGrant("resume-grant", access, context, overview), raw["inputs"][domain]

    def write(self, *, reconcile):
        pin = self.store.recover()["pin"]
        copy = self.store.write_native(SECOND, approve(pin, SECOND))["copy_id"]
        if reconcile:
            self.store.reconcile("op")
        return self.store.copy_path(copy)

    def current_job(self, data, generation, verdict="FAIL", *, catalogue=(RULE,), frame_scene=SCENE, row=0,
                    name="same-display-run", findings=None):
        run, view, plan = native_queue(data, generation, catalogue, name=name, origin=self.store.origin)
        job = schedule(run, view, plan, row)
        if verdict is not None:
            self.assertIs(run.source.claim(), run.source.get(job.job_id))
            receipt = result(job, verdict, **({} if findings is None else {"findings": findings}))
            self.assertEqual(run.source.finish(job.job_id, receipt), "ACCEPTED")
        frame = brief.Frame(run, view, catalogue, frame_scene)
        grant = brief.CurrentGrant("current-grant", brief.Ticket.pin(run, run.source.get(job.job_id)),
                                   frame, frame.fingerprint())
        return run, job, grant

    def archive(self, run, ticket, receipt):
        return brief.ArchiveGrant("archive-approved", run, ticket, digest(asdict(receipt)))

    def read(self, *keys, scope=None, reader="auditor", access=None):
        return brief.read(brief.Query(scope or self.a.scope, reader, keys), current=access or (lambda: self.a))

    def setup_late(self, *, wrong=False, pending=False, overview=True):
        old, job, ticket = self.old()
        copy = self.write(reconcile=not pending)
        if pending:
            pin = self.store.recover()["pin"]
            self.store.replace_task(replace(TASK, generation=2), expected=pin)
        old_receipt = result(job, input_hash="0" * 64) if wrong else result(job)
        disposition = old.source.finish(job.job_id, old_receipt)
        self.assertIn(disposition, ("stale_binding", "workspace_blocked"))
        scope, recover, data = self.recover(overview=overview)
        queue, actual, current = self.current_job(data, scope.generation)
        self.assertEqual(work(job), work(actual))
        slot = brief.Slot("review-route", work(actual), self.archive(old, ticket, old_receipt), current,
                          brief.WriteLink("op", 1))
        self.a = brief.Access(scope, "auditor", (slot,), recover)
        return old, job, old_receipt, queue, actual, copy

    def test_old_pass_really_archived_and_settled_does_not_close_current_fail(self):
        old, job, receipt, queue, active, copy = self.setup_late()
        self.assertEqual(receipt.verdict, "PASS")
        self.assertEqual(old.source.archive[0][0], job.job_id)
        billing = self.ledger.audit()
        self.assertEqual(billing["cost_micros"], 2)
        before = (self.db.read_bytes(), copy.read_bytes(), self.ledger_path.read_bytes(),
                  queue.source.archive, queue.source.notifications, queue.source.get(active.job_id), old.source.archive)
        report = self.read("review-route")
        self.assertEqual(report, brief.Brief("READ_ONLY", (brief.Row("review-route", "ARCHIVED", "BLOCKED",
                                                                   "NO_PENDING_CONFIRMED", "HOLD"),)))
        self.assertEqual(report, self.read("review-route"))
        self.assertEqual(before, (self.db.read_bytes(), copy.read_bytes(), self.ledger_path.read_bytes(),
                                 queue.source.archive, queue.source.notifications, queue.source.get(active.job_id),
                                 old.source.archive))
        exported = canonical(asdict(report))
        for hidden in (job.job_id, active.job_id, receipt.input_hash, "private raw", "stale_binding", MODEL,
                       str(self.db), self.a.scope.workspace_origin, "actual_micros"):
            self.assertNotIn(hidden, exported)
        self.assertEqual(old.source.finish(job.job_id, receipt), "not_dispatched_or_duplicate")
        self.assertEqual(self.ledger.audit(), billing)
        self.assertEqual(report, self.read("review-route"))

    def test_real_wrong_receipt_and_missing_ticket_or_wrong_run_cannot_answer_for_job(self):
        old, job, receipt, *_ = self.setup_late(wrong=True)
        self.assertEqual(old.source.archive[0][2], receipt)  # Real archive entry, wrong exact input.
        raw = self.read("review-route")
        self.assertEqual((raw.rows[0].archive, raw.rows[0].current), ("UNKNOWN", "BLOCKED"))
        slot = self.a.slots[0]
        self.a = replace(self.a, slots=(replace(slot, archive=replace(slot.archive, receipt_hash="f" * 64)),))
        self.assertEqual(self.read("review-route"), raw)
        alternate = ContinuousVerification(self.store, (RULE,), {"width": Policy("local", 2, 20, 10)},
                                            self.ledger, lambda: SCENE)
        wrong_run = brief.Run(old.instance_id, alternate, self.store.origin)
        self.a = replace(self.a, slots=(replace(slot, archive=replace(slot.archive, run=wrong_run)),))
        self.assertEqual(self.read("review-route"), raw)
        self.a = replace(self.a, slots=(replace(slot, archive=None),))
        self.assertEqual(self.read("review-route"), raw)

    def test_even_same_job_id_in_sibling_queue_is_not_the_same_running_instance(self):
        old, rv, plan = native_queue(FIRST, 1, origin=self.store.origin)
        sibling, sv, sp = native_queue(FIRST, 1, origin=self.store.origin)
        job, sj = schedule(old, rv, plan), schedule(sibling, sv, sp)
        self.assertEqual(job.job_id, sj.job_id)
        old.source.claim()
        sibling.source.claim()
        token = brief.Ticket.pin(old, old.source.get(job.job_id))
        self.write(reconcile=True)
        event = self.store.recover()["events"][-1]
        old.source.committed(event)
        sibling.source.committed(event)
        receipt = result(sj)
        self.assertEqual(sibling.source.finish(sj.job_id, receipt), "stale_binding")
        scope, recover, data = self.recover()
        _, new, current = self.current_job(data, scope.generation)
        wrong = brief.Slot("task", work(new), self.archive(sibling, token, receipt), current)
        self.a = brief.Access(scope, "auditor", (wrong,), recover)
        self.assertEqual(self.read("task").rows[0].archive, "UNKNOWN")
        self.a = replace(self.a, slots=(replace(wrong, archive=self.archive(old, token, receipt)),))
        self.assertEqual(self.read("task").rows[0].archive, "UNKNOWN")
        self.assertEqual(old.source.finish(job.job_id, receipt), "stale_binding")
        self.assertEqual(self.read("task").rows[0].archive, "ARCHIVED")

    def test_pending_native_effect_survives_old_completion_scope_substitution_or_recovery_revocation(self):
        _, _, _, _, _, copy = self.setup_late(pending=True, overview=False)
        before = self.db.read_bytes(), copy.read_bytes()
        row = self.read("review-route").rows[0]
        self.assertEqual(row, brief.Row("review-route", "ARCHIVED", "BLOCKED", "EFFECT_UNKNOWN",
                                        "INSPECT_WRITE_EFFECT"))
        slot, grant = self.a.slots[0], self.a.recovery
        self.a = replace(self.a, slots=(replace(slot, write=replace(slot.write, generation=2)),))
        self.assertEqual(self.read("review-route").rows[0].write, "UNKNOWN")
        self.a = replace(self.a, slots=(slot,), recovery=replace(grant, access=replace(grant.access,
                                                                                     operation_ids=())))
        redacted = self.read("review-route")
        self.assertEqual(redacted.rows[0], brief.Row("review-route", "ARCHIVED", "BLOCKED", "UNKNOWN", "HOLD"))
        self.a = replace(self.a, recovery=None)
        self.assertEqual(self.read("review-route"), redacted)
        self.assertEqual(before, (self.db.read_bytes(), copy.read_bytes()))

    def test_positive_empty_recovery_and_real_current_read_only_scene_guard(self):
        scope, recover, source = self.recover()
        self.a = brief.Access(scope, "auditor", (), recover)
        self.assertEqual(self.read(), brief.Brief("READ_ONLY"))
        self.assertEqual(self.read("no-permission"), brief.Brief("READ_ONLY"))
        self.assertEqual(self.read(reader="other"), brief.Brief())
        run, job, grant = self.current_job(source, scope.generation, "PASS")
        slot = brief.Slot("inspection", work(job), current=grant)
        self.a = replace(self.a, slots=(slot,))
        self.assertEqual(self.read("inspection").rows,
                         (brief.Row("inspection", current="CLEAR", next_action="CONTINUE_READ_ONLY"),))
        bad_scene = replace(grant.frame, scene="other actual scene")
        self.a = replace(self.a, slots=(replace(slot, current=replace(grant, frame=bad_scene,
                                                                       frame_hash=bad_scene.fingerprint())),))
        self.assertEqual(self.read("inspection").rows, (brief.Row("inspection"),))
        self.a = replace(self.a, slots=(slot,), recovery=None)
        self.assertEqual(self.read("inspection"), brief.Brief(rows=(brief.Row("inspection", current="CLEAR"),)))
        self.assertFalse(run.source.archive)

    def test_same_project_current_job_from_another_actual_workspace_and_late_parent_drift(self):
        scope, recover, data = self.recover()
        path = self.home / "other-workspace.db"
        other_db = sqlite3.connect(path)
        self.addCleanup(other_db.close)
        sibling = Workspace.create(other_db, TASK, logical=LOGIC, native=FIRST)
        run, view, plan = native_queue(data, scope.generation, origin=sibling.origin)
        job = schedule(run, view, plan)
        self.assertEqual(run.source.claim().job_id, job.job_id)
        self.assertEqual(run.source.finish(job.job_id, result(job, "FAIL")), "ACCEPTED")
        frame = brief.Frame(run, view, (RULE,), SCENE)
        wrong = brief.CurrentGrant("sibling-right", brief.Ticket.pin(run, run.source.get(job.job_id)),
                                   frame, frame.fingerprint())
        self.a = brief.Access(scope, "auditor", (brief.Slot("inspection", work(job), current=wrong),), recover)
        self.assertEqual(self.read("inspection").rows, ())  # Wrong origin is denial, not missing evidence.
        _, own, good = self.current_job(data, scope.generation)
        self.a = replace(self.a, slots=(brief.Slot("inspection", work(own), current=good),))
        self.assertEqual(self.read("inspection").rows[0].current, "BLOCKED")
        self.write(reconcile=True)  # Same live authority objects, stale expected Workspace tail.
        self.assertEqual(self.read("inspection").rows[0].current, "UNKNOWN")

    def test_problem_scope_open_after_pass_and_only_exact_recheck_closes(self):
        scope, recover, data = self.recover()
        run, job, current = self.current_job(data, scope.generation)
        q = run.source
        old = result(job, "FAIL")
        retry = q.request(job.request, retry=True)
        self.assertEqual(q.claim().job_id, retry.job_id)
        self.assertEqual(q.finish(retry.job_id, result(retry)), "ACCEPTED")
        current = replace(current, ticket=brief.Ticket.pin(run, q.get(retry.job_id)))
        self.a = brief.Access(scope, "auditor", (brief.Slot("route", work(retry), current=current),), recover)
        self.assertEqual(self.read("route").rows[0].current, "RECHECK_REQUIRED")
        explicit = q.request(job.request, retry=True)
        self.assertEqual(q.claim().job_id, explicit.job_id)
        self.assertEqual(q.finish(explicit.job_id, result(explicit, rechecked=(old.findings[0].finding_id,))), "ACCEPTED")
        new = replace(current, ticket=brief.Ticket.pin(run, q.get(explicit.job_id)))
        self.a = replace(self.a, slots=(brief.Slot("route", work(explicit), current=new),))
        self.assertEqual(self.read("route").rows[0].next_action, "CONTINUE_READ_ONLY")

    def test_only_hidden_scope_changes_and_order_do_not_alter_selected_report(self):
        scope, recover, data = self.recover()
        queue, view, plan = native_queue(data, scope.generation, (RULE, OTHER), origin=self.store.origin)
        target_index = next(i for i, x in enumerate(plan["activations"]) if x["object_id"] == TARGET)
        other_index = next(i for i, x in enumerate(plan["activations"]) if x["object_id"] == HIDDEN)
        job = schedule(queue, view, plan, target_index)
        self.assertEqual(queue.source.claim().job_id, job.job_id)
        self.assertEqual(queue.source.finish(job.job_id, result(job)), "ACCEPTED")
        frame = brief.Frame(queue, view, (RULE, OTHER), SCENE)
        current = brief.CurrentGrant("approved", brief.Ticket.pin(queue, queue.source.get(job.job_id)), frame,
                                     frame.fingerprint())
        slot = brief.Slot("allowed", work(job), current=current)
        self.a = brief.Access(scope, "auditor", (slot,), recover)
        before = canonical(asdict(self.read("allowed")))
        concealed = schedule(queue, view, plan, other_index)
        self.assertEqual(queue.source.claim().job_id, concealed.job_id)
        hidden_finding = Finding("other", (HIDDEN,), "run", "PRIVATE DIFFERENT CAUSE", "blocking")
        self.assertEqual(queue.source.finish(concealed.job_id, result(concealed, "FAIL", findings=(hidden_finding,),
                                                                    cost=17)), "ACCEPTED")
        hidden_scope = brief.Slot("not-asked-for", work(concealed))
        self.a = replace(self.a, slots=(hidden_scope, slot))
        self.assertEqual(canonical(asdict(self.read("allowed"))), before)
        self.assertEqual(canonical(asdict(self.read("allowed", "not-asked-for"))), before)
        self.a = replace(self.a, slots=(slot, hidden_scope))
        self.assertEqual(canonical(asdict(self.read("not-asked-for", "allowed"))), before)

    def test_wrong_domain_and_ungranted_same_alias_do_not_shadow_or_read(self):
        self.setup_late(overview=False)
        authority, visible = self.a, self.a.slots[0]
        expected = self.read("review-route")
        self.assertEqual((expected.rows[0].archive, expected.rows[0].current), ("ARCHIVED", "BLOCKED"))
        private = brief.Slot(visible.name, replace(visible.work, roots=("private-other-root",)))
        lv = rule_inputs.project(LOGIC)
        logical = brief.Run("same-display-run", VerificationQueue(lv.facts, SCENE), self.store.origin)
        plan = rules.precheck(lv, (LOGICAL_RULE,))
        old = schedule(logical, lv, plan)
        self.assertEqual(logical.source.claim().job_id, old.job_id)
        ticket = brief.Ticket.pin(logical, logical.source.get(old.job_id))
        logical.source.refresh_generation(2)
        parked = result(old)
        self.assertEqual(logical.source.finish(old.job_id, parked), "stale_binding")
        foreign = brief.Slot(visible.name, work(old), archive=self.archive(logical, ticket, parked))
        # Public queue methods are observed, never replaced with fake facts.
        with patch.object(logical.source, "get", wraps=logical.source.get) as other_read:
            for suspects in ((private, visible, foreign), (foreign, visible, private)):
                self.a = replace(authority, slots=suspects)
                self.assertEqual(self.read("review-route"), expected)
            self.a = replace(authority, slots=(foreign,))
            self.assertEqual(self.read("review-route"), brief.Brief())
            other_read.assert_not_called()

    def test_true_authorized_collision_is_not_a_choice_and_missing_proof_remains_visible(self):
        self.setup_late(overview=False)
        authority, visible = self.a, self.a.slots[0]
        missing = replace(visible, current=None, write=None, archive=replace(visible.archive, receipt_hash=None))
        self.a = replace(authority, slots=(missing,))
        self.assertEqual(self.read(visible.name).rows, (brief.Row(visible.name),))
        # A second genuine permit for the same alias is ambiguous even
        # when this authorized source lacks proof of the actual returned result.
        for entries in ((visible, missing), (missing, visible)):
            self.a = replace(authority, slots=entries)
            self.assertEqual(self.read(visible.name).rows, ())
        self.a = replace(authority, slots=(replace(visible, archive=None, write=None,
                                                    current=replace(visible.current, frame=None, frame_hash=None)),))
        self.assertEqual(self.read(visible.name).rows, (brief.Row(visible.name),))
        # Undelivered evidence changing on an otherwise unchanged, authorized
        # source doesn't justify reading newly pinned material on this read.
        # A live resolver keeps reporting its latest state on subsequent reads.
        repinned = replace(authority, slots=(replace(visible, current=None, write=None),))
        flips = iter((replace(authority, slots=(missing,)), repinned))
        self.assertEqual(self.read(visible.name, access=lambda: next(flips, repinned)).rows, (brief.Row(visible.name),))
        newer = replace(authority, slots=(replace(missing, archive=replace(missing.archive, epoch="new-grant")),))
        revoked = iter((replace(authority, slots=(missing,)), newer))
        self.assertEqual(self.read(visible.name, access=lambda: next(revoked, newer)).rows, ())

    def test_write_only_projection_requires_same_workspace_domain_pending_and_named_scope(self):
        self.setup_late(pending=True, overview=False)
        authority, real = self.a, self.a.slots[0]
        only = replace(real, archive=None, current=None)
        self.a = replace(authority, slots=(only,))
        self.assertEqual(self.read(only.name).rows[0].write, "EFFECT_UNKNOWN")
        g = authority.recovery
        other_db = sqlite3.connect(self.home / "other-authorization.db")
        self.addCleanup(other_db.close)
        other_workspace = Workspace.create(other_db, TASK, logical=LOGIC, native=FIRST)
        other_pin = other_workspace.recover()["pin"]
        with patch.object(other_workspace, "recover", wraps=other_workspace.recover) as read_other:
            for wrong in (replace(g.access, store=other_workspace, workspace_pin=other_pin),
                          replace(g.access, sections=("parents", "generation", "actions")),
                          replace(g.access, domains=("logical",)), replace(g.access, operation_ids=()),
                          replace(g.access, workspace_pin=None)):
                self.a = replace(authority, slots=(only,), recovery=replace(g, access=wrong))
                self.assertEqual(self.read(only.name), brief.Brief())
                self.a = replace(authority, slots=(real, only), recovery=replace(g, access=wrong))
                self.assertEqual(self.read(only.name).rows[0].current, "BLOCKED")
            read_other.assert_not_called()
        self.a = replace(authority, slots=(replace(only, write=replace(only.write, generation=2)),))
        # Right to inspect this operation remains. The different claimed
        # original generation cannot establish the effect and isn't absence.
        self.assertEqual(self.read(only.name).rows, (brief.Row(only.name),))

    def test_current_right_changes_before_access_and_incomplete_archive_no_side_channel(self):
        self.setup_late(overview=False)
        base = self.a
        slot = base.slots[0]
        revoked = replace(base, slots=(replace(slot, archive=None),))
        contexts = iter((base, revoked))
        self.assertEqual(self.read("review-route", access=lambda: next(contexts, revoked)),
                         self.read("review-route", access=lambda: revoked))
        self.assertEqual(self.read("review-route", scope=replace(base.scope, domain="logical")), brief.Brief())
        self.assertEqual(self.read("review-route", scope=replace(base.scope, snapshot_hash="d" * 64)), brief.Brief())
        pending_not_visible = self.read("review-route").rows[0]
        self.assertEqual(pending_not_visible.write, "UNKNOWN")  # Narrow grant never claims absence.


    def test_actual_cold_service_owner_checks_origin_before_any_foreign_read(self):
        # The same trusted origin reopens the *same* synthetic store across handles.
        origin = self.store.origin
        self.store = Workspace(self.connect(), origin)
        old, claimed, _, _, _, _ = self.setup_late(overview=False)
        self.assertIs(old.source._workspace, self.store)
        self.assertEqual(self.a.recovery.access.store.origin, origin)
        self.assertIsNot(self.a.recovery.access.store, self.store)
        authorized, visible = self.a, self.a.slots[0]
        good = self.read(visible.name)
        self.assertEqual((good.rows[0].archive, good.rows[0].current), ("ARCHIVED", "BLOCKED"))
        peer = LateResultBriefTests()
        peer.setUp()
        self.addCleanup(peer.doCleanups)
        peer_origin = peer.store.origin
        peer.store = Workspace(peer.connect(), peer_origin)
        run, job, ticket = peer.old()
        self.assertNotEqual(run.workspace_origin, origin)
        self.assertEqual(job.request.binding.snapshot, claimed.request.binding.snapshot)
        self.assertEqual(work(job), work(claimed))
        candidate = replace(run, workspace_origin=origin)
        with patch.object(run.source, "get", wraps=run.source.get) as gets:
            with self.assertRaises(ValueError):
                brief.Ticket.pin(candidate, job)
            gets.assert_not_called()
        copy = peer.write(reconcile=True)
        receipt = result(job, note="hidden foreign receipt")
        self.assertEqual(run.source.finish(job.job_id, receipt), "stale_binding")
        real_grant = peer.archive(run, ticket, receipt)
        foreign = brief.Slot(visible.name, work(job), archive=real_grant)
        repackaged = replace(foreign, archive=replace(real_grant, run=candidate, ticket=replace(ticket, run=candidate)))
        keep = (peer.db.read_bytes(), peer.ledger_path.read_bytes(), copy.read_bytes())
        with patch.object(run.source, "get", wraps=run.source.get) as gets, patch.object(
                peer.store, "recover", wraps=peer.store.recover) as opened:
            for wrong in (foreign, repackaged):
                self.a = replace(authorized, slots=(wrong,), recovery=None)
                self.assertEqual(self.read(visible.name), brief.Brief())
                for slots in ((visible, wrong), (wrong, visible)):
                    self.a = replace(authorized, slots=slots)
                    self.assertEqual(self.read(visible.name), good)
            gets.assert_not_called()
            opened.assert_not_called()
        own_scope = peer.recover(overview=False)[0]
        peer.a = brief.Access(own_scope, "auditor", (foreign,))
        self.assertEqual(peer.read(visible.name), brief.Brief(rows=(brief.Row(visible.name, archive="ARCHIVED"),)))
        self.assertEqual(keep, (peer.db.read_bytes(), peer.ledger_path.read_bytes(), copy.read_bytes()))

    def test_current_actual_get_revocation_prevents_later_reads_and_stays_revoked(self):
        _, _, _, run, expected, _ = self.setup_late(overview=False)
        full, slot = self.a, self.a.slots[0]
        reduced = replace(full, slots=(replace(slot, current=None),))
        witnessed = []
        get = run.source.get

        def actual_get(job_id):
            job = get(job_id)
            self.assertEqual(job.job_id, expected.job_id)
            witnessed.append("read")
            return job

        def authority():
            if witnessed == ["read"]:
                witnessed.append("withdrawal observed")
                return reduced
            return full  # The earlier read cannot borrow the restored authority.

        with (patch.object(run.source, "get", side_effect=actual_get) as observed,
              patch.object(run.source, "latest", wraps=run.source.latest) as latest,
              patch.object(run.source, "barrier", wraps=run.source.barrier) as barrier):
            out = self.read(slot.name, access=authority)
        self.assertEqual(witnessed, ["read", "withdrawal observed"])
        self.assertEqual(out, brief.Brief(rows=(brief.Row(slot.name, archive="ARCHIVED"),)))
        self.assertEqual(observed.call_count, 1)
        latest.assert_not_called()
        barrier.assert_not_called()

    def test_recovery_header_and_summary_revocations_preserve_only_separately_held_results(self):
        self.setup_late(pending=True, overview=True)
        full, slot = self.a, self.a.slots[0]
        store = full.recovery.access.store
        header = store.recover
        actual_summary = recovery_brief.read

        def header_then_withdraw(**kwargs):
            data = header(**kwargs)
            self.assertEqual(data["task"].generation, full.scope.generation)
            self.a = replace(full, recovery=None)
            return data

        with (patch.object(store, "recover", side_effect=header_then_withdraw) as read_header,
              patch.object(recovery_brief, "read", wraps=actual_summary) as summary):
            out = self.read(slot.name)
        self.assertEqual(read_header.call_count, 1)
        summary.assert_not_called()
        self.assertEqual(out, brief.Brief(rows=(brief.Row(slot.name, "ARCHIVED", "BLOCKED", "UNKNOWN", "HOLD"),)))

        self.a = full
        before = self.read(slot.name)
        self.assertEqual(before.rows[0].write, "EFFECT_UNKNOWN")

        def keep_named_operation_without_summary(*args, **kwargs):
            got = actual_summary(*args, **kwargs)
            self.assertEqual(got.pending[0].operation_id, "op")
            self.a = replace(full, recovery=replace(full.recovery, session_summary=False))
            return got

        with patch.object(recovery_brief, "read", side_effect=keep_named_operation_without_summary) as summary:
            out = self.read(slot.name)
        self.assertEqual(out, before)  # Genuine write uncertainty and current blocker still visible.
        self.assertEqual(summary.call_count, 1)

        self.a = full

        def keep_summary_without_named_operation(*args, **kwargs):
            got = actual_summary(*args, **kwargs)
            self.assertEqual(got.pending[0].operation_id, "op")
            right = replace(full.recovery.access, operation_ids=())
            self.a = replace(full, recovery=replace(full.recovery, access=right))
            return got

        with patch.object(recovery_brief, "read", side_effect=keep_summary_without_named_operation):
            out = self.read(slot.name)
        self.assertEqual(out, brief.Brief(rows=(brief.Row(slot.name, "ARCHIVED", "BLOCKED", "UNKNOWN", "HOLD"),)))

    def test_losing_one_arm_at_actual_barrier_or_archive_never_publishes_stale_classification(self):
        _, _, _, run, _, _ = self.setup_late(overview=False)
        baseline, slot = self.a, self.a.slots[0]
        gate_checker = run.source.barrier
        for arm in ("current", "archive"):
            with self.subTest(arm=arm):
                self.a = baseline

                def actual_barrier(*args, **kwargs):
                    inspected = gate_checker(*args, **kwargs)
                    self.assertIn("receipt_fail", {gap["reason"] for gap in inspected["gaps"]})
                    self.a = replace(baseline, slots=(replace(slot, **{arm: None}),))
                    return inspected

                with patch.object(run.source, "barrier", side_effect=actual_barrier) as called:
                    out = self.read(slot.name)
                called.assert_called_once()
                self.assertEqual(out, brief.Brief(rows=(
                    brief.Row(slot.name, archive="ARCHIVED") if arm == "current" else
                    brief.Row(slot.name, current="BLOCKED", next_action="HOLD"),)))


    def test_actual_workspace_tail_drift_fences_old_queue_before_any_get_even_on_withdrawal(self):
        _, _, _, run, _, _ = self.setup_late(overview=False)
        granted, slot = self.a, self.a.slots[0]
        store = granted.recovery.access.store
        real_get = run.source.get
        real_recover = store.recover
        with patch.object(run.source, "get", wraps=real_get) as current_reads:
            valid = self.read(slot.name)
        self.assertEqual(valid, brief.Brief(rows=(brief.Row(slot.name, "ARCHIVED", "BLOCKED", "UNKNOWN", "HOLD"),)))
        self.assertGreater(current_reads.call_count, 0)

        self.store.replace_task(replace(TASK, generation=granted.scope.generation + 1),
                                expected=granted.recovery.access.workspace_pin)
        with self.assertRaises(ValueError):
            real_recover(expected=granted.recovery.access.workspace_pin)
        self.assertNotEqual(real_recover()["pin"], granted.recovery.access.workspace_pin)
        withdrawn = replace(granted, recovery=None)

        # The request has exact queue authority but no recovery right at the
        # first actual load checkpoint; it must not inspect the absent arm.
        stages = iter((granted, withdrawn))
        with (patch.object(store, "recover", wraps=real_recover) as workspace_reads,
              patch.object(run.source, "get", wraps=real_get) as current_reads):
            earlier = self.read(slot.name, access=lambda: next(stages, withdrawn))
        workspace_reads.assert_not_called()
        self.assertGreater(current_reads.call_count, 0)
        self.assertEqual(earlier, valid)

        expected = brief.Brief(rows=(brief.Row(slot.name, archive="ARCHIVED"),))
        for withdraw_in_recover in (False, True):
            with self.subTest(withdraw_in_recover=withdraw_in_recover):
                self.a = granted
                observed = []

                def read_actual_stale_pin(*args, **kwargs):
                    try:
                        return real_recover(*args, **kwargs)
                    except ValueError:
                        observed.append(kwargs["expected"])
                        if withdraw_in_recover:
                            self.a = withdrawn
                        raise

                with (patch.object(store, "recover", side_effect=read_actual_stale_pin),
                      patch.object(run.source, "get", wraps=real_get) as current_reads,
                      patch.object(run.source, "barrier", wraps=run.source.barrier) as barrier):
                    report = self.read(slot.name)
                self.assertEqual(observed, [granted.recovery.access.workspace_pin])
                current_reads.assert_not_called()
                barrier.assert_not_called()
                self.assertEqual(report, expected)
                self.assertNotIn(granted.recovery.access.workspace_pin, canonical(asdict(report)))


    def test_cold_tail_after_real_archive_and_recovery_is_checked_before_the_current_queue(self):
        for boundary in ("recovery", "archive", "archive_recovery_withdrawn"):
            with self.subTest(boundary=boundary):
                fixture = LateResultBriefTests()
                fixture.setUp()
                self.addCleanup(fixture.doCleanups)
                old, old_job, _, run, _, copy = fixture.setup_late(overview=False)
                granted, slot = fixture.a, fixture.a.slots[0]
                cold = granted.recovery.access.store
                writer = Workspace(fixture.connect(), cold.origin)
                self.assertIsNot(writer, cold)
                pin = granted.recovery.access.workspace_pin
                original = fixture.read(slot.name)
                self.assertEqual(original.rows, (brief.Row(slot.name, "ARCHIVED", "BLOCKED", "UNKNOWN", "HOLD"),))
                real_summary, real_archive, real_recover = recovery_brief.read, old.source.get, cold.recover
                advanced, after_edit, probed = [], [], []

                def edit_version():
                    self.assertFalse(advanced)
                    writer.replace_task(replace(TASK, generation=granted.scope.generation + 1), expected=pin)
                    latest = writer.recover()
                    self.assertNotEqual(latest["pin"], pin)
                    advanced.append(latest["task"].generation)
                    after_edit.append((fixture.db.read_bytes(), fixture.ledger_path.read_bytes(), copy.read_bytes()))

                def recovery_proof(*args, **kwargs):
                    result = real_summary(*args, **kwargs)
                    self.assertEqual(result.generation, granted.scope.generation)
                    if boundary == "recovery":
                        edit_version()
                    return result

                def archive_proof(job_id):
                    job = real_archive(job_id)
                    self.assertEqual(job.job_id, old_job.job_id)
                    if boundary != "recovery":
                        edit_version()
                        if boundary == "archive_recovery_withdrawn":
                            fixture.a = replace(granted, recovery=None)
                    return job

                def observe_cold(**kwargs):
                    if advanced:
                        probed.append(kwargs["expected"])
                    return real_recover(**kwargs)

                with (patch.object(recovery_brief, "read", side_effect=recovery_proof),
                      patch.object(old.source, "get", side_effect=archive_proof),
                      patch.object(cold, "recover", side_effect=observe_cold),
                      patch.object(run.source, "get", wraps=run.source.get) as read_queue,
                      patch.object(run.source, "barrier", wraps=run.source.barrier) as gate):
                    viewed = fixture.read(slot.name)
                self.assertEqual(advanced, [granted.scope.generation + 1])
                if boundary == "archive_recovery_withdrawn":
                    self.assertEqual(probed, [])
                    self.assertEqual(viewed, original)
                    gate.assert_called_once()
                else:
                    self.assertEqual(probed, [pin])
                    read_queue.assert_not_called()
                    gate.assert_not_called()
                    self.assertEqual(viewed, brief.Brief(rows=(brief.Row(slot.name, archive="ARCHIVED"),)))
                self.assertEqual(after_edit, [(fixture.db.read_bytes(), fixture.ledger_path.read_bytes(),
                                               copy.read_bytes())])
                self.assertNotIn(pin, canonical(asdict(viewed)))

    def test_public_queue_generation_and_exact_latest_ticket_gate_the_final_current_result(self):
        for edit in ("generation", "retry", "unchanged"):
            with self.subTest(edit=edit):
                fixture = LateResultBriefTests()
                fixture.setUp()
                self.addCleanup(fixture.doCleanups)
                _, _, _, run, issued, _ = fixture.setup_late(overview=False)
                full, slot = fixture.a, fixture.a.slots[0]
                fixture.a = replace(full, recovery=None)
                queue = run.source
                previous = queue.get(issued.job_id)
                generation = queue.generation
                barrier = queue.barrier
                observed = []

                def actual_barrier_then_change(*args, **kwargs):
                    result = barrier(*args, **kwargs)
                    self.assertIn("receipt_fail", {item["reason"] for item in result["gaps"]})
                    if edit == "generation":
                        queue.refresh_generation(generation + 1)
                    elif edit == "retry":
                        successor = queue.request(previous.request, retry=True)
                        self.assertEqual(successor.state, "QUEUED")
                        self.assertNotEqual(successor.job_id, previous.job_id)
                        self.assertEqual(successor.request, previous.request)
                    observed.append(queue.generation)
                    return result

                with (patch.object(queue, "barrier", side_effect=actual_barrier_then_change),
                      patch.object(full.recovery.access.store, "recover",
                                   wraps=full.recovery.access.store.recover) as read_workspace):
                    viewed = fixture.read(slot.name)
                read_workspace.assert_not_called()
                self.assertEqual(observed, [generation + (edit == "generation")])
                wanted = (brief.Row(slot.name, "ARCHIVED", "BLOCKED", "UNKNOWN", "HOLD")
                          if edit == "unchanged" else brief.Row(slot.name, archive="ARCHIVED"))
                self.assertEqual(viewed, brief.Brief(rows=(wanted,)))
                with patch.object(queue, "get", wraps=queue.get) as getter:
                    self.assertEqual(fixture.read(slot.name), viewed)
                if edit == "generation":
                    getter.assert_not_called()


    def test_final_latest_contradiction_is_shared_only_by_the_exact_actual_job_aliases(self):
        _, _, _, run, issued, _ = self.setup_late(overview=False)
        full, only = self.a, self.a.slots[0]
        queue = run.source
        job = queue.get(issued.job_id)
        renamed = replace(run, instance_id="another-trusted-run-label")
        alternate = replace(only.current.frame, run=renamed)
        first = replace(only, name="a-first", write=None)
        second = replace(first, name="b-second", current=replace(
            first.current, ticket=brief.Ticket.pin(renamed, job), frame=alternate,
            frame_hash=alternate.fingerprint()))
        _, _, data = self.recover(overview=False)
        other_run, other_job, other_grant = self.current_job(data, full.scope.generation)
        self.assertIsNot(other_run.source, queue)
        self.assertEqual((other_job.job_id, other_job.request), (job.job_id, job.request))
        peer = brief.Slot("c-peer", first.work, current=other_grant)
        self.a = replace(full, recovery=None, slots=(peer, second, first))
        names = (peer.name, first.name, second.name)
        current = brief.Row(peer.name, current="BLOCKED", next_action="HOLD")
        expected_before = brief.Brief(rows=(
            brief.Row(first.name, "ARCHIVED", "BLOCKED", "UNKNOWN", "HOLD"),
            brief.Row(second.name, "ARCHIVED", "BLOCKED", "UNKNOWN", "HOLD"), current))
        self.assertEqual(self.read(*names), expected_before)

        actual_latest = queue.latest
        observations, replacements = [], []

        def observe_same_queue(key):
            if len(observations) == 3:  # After both computations and the first final check.
                replacements.append(queue.request(job.request, retry=True))
            actual = actual_latest(key)
            observations.append(actual.job_id)
            return actual

        with (patch.object(queue, "latest", side_effect=observe_same_queue),
              patch.object(full.recovery.access.store, "recover",
                           wraps=full.recovery.access.store.recover) as workspace):
            out = self.read(*names)
        workspace.assert_not_called()
        successor, = replacements
        self.assertEqual(observations, [job.job_id] * 3 + [successor.job_id])
        self.assertEqual((queue.generation, successor.state), (full.scope.generation, "QUEUED"))
        self.assertNotEqual(successor.job_id, job.job_id)
        self.assertEqual(out, brief.Brief(rows=(
            brief.Row(first.name, archive="ARCHIVED"), brief.Row(second.name, archive="ARCHIVED"), current)))
        self.assertEqual(self.read(*names), out)
        self.assertNotIn(successor.job_id, canonical(asdict(out)))

    def test_unavailable_final_observation_does_not_claim_the_job_changed_for_other_aliases(self):
        _, _, _, run, issued, _ = self.setup_late(overview=False)
        full, slot = self.a, self.a.slots[0]
        first = replace(slot, name="first", write=None)
        other = replace(first, name="other")
        self.a = replace(full, recovery=None, slots=(first, other))
        queue = run.source
        actual_latest = queue.latest
        observations = []

        def observe(key):
            current = actual_latest(key)
            observations.append(current.job_id)
            if len(observations) == 4:
                raise OSError("private reader diagnostic from an unavailable observation")
            return current

        with patch.object(queue, "latest", side_effect=observe):
            out = self.read(other.name, first.name)
        self.assertEqual(observations, [issued.job_id] * 4)
        self.assertEqual(out, brief.Brief(rows=(
            brief.Row(first.name, "ARCHIVED", "BLOCKED", "UNKNOWN", "HOLD"),
            brief.Row(other.name, archive="ARCHIVED"))))
        self.assertNotIn("private reader diagnostic", canonical(asdict(out)))


if __name__ == "__main__":
    unittest.main()
