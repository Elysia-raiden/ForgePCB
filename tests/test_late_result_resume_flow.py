"""Public synthetic H86 flow: late completion, cold recovery and current evidence."""
from contextlib import ExitStack, closing, contextmanager
from dataclasses import asdict, replace
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from forgepcb import late_result_brief as brief, recovery_brief, rule_inputs, rules
from forgepcb.context_ledger import Budget, Ledger
from forgepcb.event_inputs import NativeReadback
from forgepcb.events import EventLog
from forgepcb.project import canonical, digest
from forgepcb.receipts import CheckResult, Finding, Usage, assess_evidence
from forgepcb.source_checks import Source
from forgepcb.transaction_inputs import Approval, TaskPackage, input_digest, review_text
from forgepcb.transactions import Workspace
from forgepcb.verification_queue import VerificationQueue, from_activation
from forgepcb.verification_service import ContinuousVerification, Policy
from test_event_inputs import design, native_child, native_root, source


TARGET, MODE, SLOT = "copper/route-a", "run", "authorized width review"
SCENE, MODEL, READER = "unchanged local inspection", "local fixture checker:v1", "local reviewer"
# Human task/run names deliberately stay identical; they are not identity.
TITLE = "Same local width task"
CATALOGUE = (rules.Rule("W", "2", "public fixture clearance contract",
                       rules.Selector(objects=(TARGET,)), (MODE,), "native", "width", "nm",
                       rules.Interval(4, 8), "width", "v1"),)
MINIMUM, MAXIMUM = 4, 8  # independent local reference checker, not taken from report output
HISTORICAL = "synthetic old-execution evidence body"
CURRENT = "synthetic fresh-execution evidence body"


def width(native):
    return next(t.width_nm for t in native.physical.traces if "copper/" + t.copper_id == TARGET)


def measure(job, measurement, note):
    """Deterministic local observation from the claimed descriptor/current saved source."""
    req = job.request
    verdict = "PASS" if MINIMUM <= measurement <= MAXIMUM else "FAIL"
    findings = () if verdict == "PASS" else (
        Finding("W", (TARGET,), MODE, note, "blocking", measurement - MINIMUM, "nm"),)
    return CheckResult(req.binding.snapshot.revision, *req.key, "COMPLETED", verdict,
                       (note,), findings, input_hash=req.input_hash,
                       output_hash=digest([note, measurement]), usage=Usage(cost_micros=0))


def work(job):
    binding = job.request.binding
    return brief.WorkKey(binding.check_id, binding.scope, binding.roots)


@contextmanager
def read_only():
    """Trip only on forbidden side effects, not on any read implementation."""
    with ExitStack() as spies:
        watched = []
        for owner, methods in ((Workspace, ("_save", "_publish")),
                               (ContinuousVerification, ("claim", "finish", "sync")),
                               (VerificationQueue, ("request", "claim", "finish")),
                               (Ledger, ("_reserve", "_finish"))):
            for name in methods:
                watched.append(spies.enter_context(patch.object(
                    owner, name, side_effect=AssertionError("read did not stay read-only: " + name))))
        yield
        for spy in watched:
            spy.assert_not_called()


class Reopened:
    """Separate authorized controllers for fixed local history and live proof."""

    def __init__(self, stack, *, initial_nm, changed_nm=None, note=HISTORICAL):
        home = Path(stack.enter_context(TemporaryDirectory()))
        self.path = home / "observed.sqlite"
        maker = stack.enter_context(closing(sqlite3.connect(self.path)))
        self.ledger_path = home / "simulated-cost.sqlite"
        self.ledger = Ledger.create(self.ledger_path, Budget("demo", "test-zero-price", 10, 100000, 0, 500))
        identity, base, ids = native_root()
        rail, other = base.physical.traces
        before = replace(base.physical, traces=(replace(rail, width_nm=initial_nm), other))
        old_native = NativeReadback(base.history, base.expected, before, before.fingerprint())
        old_logical = design("1", title="authored title before")
        self.display_only = changed_nm is None
        if self.display_only:
            one, two = identity.components
            renamed = replace(identity, components=(replace(one, ref="R17"), two))
            edit = native_child(old_native, renamed)
            key = "symbol/" + ids[one.native_id]
        else:
            edit = native_child(old_native, identity, traces=(replace(rail, width_nm=changed_nm), other))
            key = TARGET
        self.edit_key = key
        self.operation = "confirmed-offline-display" if self.display_only else "confirmed-offline-width"
        sources = tuple((source(label), label) for label in
                        ("logic", "v", "r", "lib", "expect", "stack", "core", "copper", "mask", "capture-1"))
        sources += ((edit.physical.source, edit.physical.source.revision),)
        task = TaskPackage("demo", 1, (("D", TITLE),), (), sources, "tool:fixture-v1", MODE, (("native", key),))
        why = "separately recorded approval for the exact synthetic edit"
        authorization = review_text(task, old_native, edit, operation_id=self.operation, requirement_id="D",
                                    rationale=why, whitelist=(key,))
        ref = Source("synthetic trusted edit review", "1", sha256(authorization.encode()).hexdigest())
        store = Workspace.create(maker, replace(task, sources=sources + ((ref, authorization),)),
                                 logical=old_logical, native=old_native)
        self.original = store.recover()
        origin = store.origin
        service = ContinuousVerification(store, CATALOGUE, {"width": Policy("test", 2, 0, 0)}, self.ledger,
                                         lambda: SCENE, expected=self.original["pin"])
        old_id, decoded = service.claim()
        issued = json.loads(decoded)
        self.old_run = brief.Run(TITLE, service, origin)
        self.old_job = service.get(old_id)
        self.old_ticket = brief.Ticket.pin(self.old_run, self.old_job)
        assert self.old_ticket.observed_claim is True
        assert (issued["job_id"], issued["input_hash"], issued["widths_nm"]) == (
            old_id, self.old_job.request.input_hash, {TARGET: initial_nm})

        approval = Approval(self.original["pin"], input_digest(edit), self.operation, "D", why, ref, (key,))
        assert store.write_native(edit, approval)["state"] == "READBACK_REQUIRED"
        assert store.reconcile(self.operation)["state"] == "COMMITTED"
        # Arrival of the original valid observation after the true commit.
        self.old_receipt = measure(self.old_job, issued["widths_nm"][TARGET], note)
        disposition = service.finish(old_id, self.old_receipt)
        assert disposition == "stale_binding", disposition
        assert service.archive == ((old_id, disposition, self.old_receipt),)
        settled = store.recover()
        self.origin = origin
        self.tail = settled["pin"]
        self.native_files = tuple(sorted(home.glob("isolated-*.json")))
        maker.close()  # The old Workspace connection is not used again.

        disk = stack.enter_context(closing(sqlite3.connect(self.path)))
        self.cold = Workspace(disk, origin)
        self.saved = self.cold.recover(expected=self.tail)
        self.data = self.saved["inputs"]["native"]
        self.view = rule_inputs.project(self.data, mode=MODE)
        self.plan = rules.precheck(self.view, CATALOGUE)
        (activation,) = self.plan["activations"]
        assert (activation["hard"], activation["check_id"], activation["rule_id"], activation["object_id"]) == (
            True, "width", "W", TARGET), activation
        grain = self.saved["task"].generation
        self.queue = VerificationQueue(self.view.facts, SCENE, generation=grain, namespace="new cold inspection")
        self.new_job = self.queue.request(from_activation(self.view.facts, grain, self.plan, activation,
                                                          owner="test", priority=2, budget_micros=0,
                                                          estimate_micros=0))
        self.active_run = brief.Run(TITLE, self.queue, origin)
        self.scope = brief.Scope(self.view.facts.project_id, "native", self.view.facts.revision,
                                 self.view.facts.fingerprint, grain, MODE, origin)
        guard = recovery_brief.ReadAccess(self.cold, self.scope.project,
                                          ("parents", "generation", "pending", "actions"), self.tail, ("native",))
        context = recovery_brief.CurrentContext(self.scope.project, grain, MODEL, MODEL, workspace_pin=self.tail)
        self.recovery = brief.RecoveryGrant("current-whole-synthetic-context", guard, context, True)
        self.archive = brief.ArchiveGrant("current-archive-inspection", self.old_run, self.old_ticket,
                                          digest(asdict(self.old_receipt)))
        self.frame = brief.Frame(self.active_run, self.view, CATALOGUE, SCENE)
        assert work(self.old_job) == work(self.new_job)
        self.query = brief.Query(self.scope, READER, (SLOT,))

    def get_access(self, *, archive=True):
        job = self.queue.get(self.new_job.job_id)
        permit = brief.CurrentGrant("current-execution-inspection", brief.Ticket.pin(self.active_run, job),
                                    self.frame, self.frame.fingerprint())
        slot = brief.Slot(SLOT, work(job), self.archive if archive else None, permit)
        return brief.Access(self.scope, READER, (slot,), self.recovery)

    def review(self, *, archive=True):
        access = self.get_access(archive=archive)
        return brief.read(self.query, current=lambda: access)

    def finish_new(self):
        claim = self.queue.claim()
        assert claim.job_id == self.new_job.job_id
        result = measure(claim, width(self.data), CURRENT)
        assert self.queue.finish(claim.job_id, result) == "ACCEPTED"
        return result

    def barrier(self):
        return self.queue.barrier(self.view, CATALOGUE, observed_scene_ref=SCENE)

    def unchanged_inputs(self):
        return (self.path.read_bytes(), tuple(p.read_bytes() for p in self.native_files),
                self.ledger_path.read_bytes(), self.ledger.audit(),
                self.queue.get(self.new_job.job_id), self.queue.notifications, self.queue.archive,
                self.old_run.source.get(self.old_job.job_id), self.old_run.source.archive)

    def reopened_in_fresh_process(self):
        code = """
from contextlib import closing
import sqlite3,sys,json
from forgepcb.events import EventLog
from forgepcb.transactions import Workspace
p,origin,pin=sys.argv[1:]
with closing(sqlite3.connect(p)) as db:
    restored=Workspace(db,origin).recover(expected=pin)
    log=EventLog.loads(restored["event_log"], expected=restored["checkpoint"])
    native=restored["inputs"]["native"].snapshot()
    assert native == log.head("native")
    refs=sorted(c["ref"] for c in restored["inputs"]["native"].observation()["snapshot"]["components"])
    print(json.dumps([restored["task"].generation,native.revision,
                      restored["inputs"]["logical"].title,log.events[0].after.snapshot_kind,refs]))
"""
        done = subprocess.run([sys.executable, "-B", "-c", code, str(self.path), self.origin, self.tail],
                              capture_output=True, text=True, check=True, timeout=30)
        return json.loads(done.stdout)


class LateResultResumeFlowTests(TestCase):
    def scene(self, **kwargs):
        return Reopened(self.enterContext(ExitStack()), **kwargs)

    def assert_summary_not_body(self, state, outcome):
        text = canonical(asdict(outcome))
        self.assertEqual(set(asdict(outcome)), {"session", "rows"})
        row, = outcome.rows
        self.assertEqual(set(asdict(row)), {"slot", "archive", "current", "write", "next_action"})
        for withheld in (HISTORICAL, CURRENT, state.old_receipt.evidence[0], state.old_job.job_id,
                         state.new_job.job_id, state.old_receipt.output_hash, state.old_receipt.input_hash,
                         state.saved["pin"], str(state.path), state.origin, TITLE):
            self.assertNotIn(withheld, text)

    def test_late_pass_on_same_rule_does_not_clear_new_committed_width_failure(self):
        state = self.scene(initial_nm=5, changed_nm=3)
        log = EventLog.loads(state.saved["event_log"], expected=state.saved["checkpoint"])
        event, = log.events
        self.assertIn(TARGET, event.record()["changed_ids"])
        self.assertEqual(state.old_receipt.verdict, "PASS")
        self.assertEqual(state.old_job.request.key, state.new_job.request.key)
        self.assertEqual(state.old_job.request.binding.checker_version, state.new_job.request.binding.checker_version)
        self.assertNotEqual(state.old_job.request.input_hash, state.new_job.request.input_hash)
        self.assertEqual(state.reopened_in_fresh_process(), [2, "2", "authored title before", "native", ["R1", "R2"]])
        self.assertEqual(state.barrier()["gaps"][0]["reason"], "missing_receipt")
        new = state.finish_new()
        self.assertEqual((new.verdict, new.findings[0].margin), ("FAIL", -1))
        self.assertEqual(state.barrier()["gaps"][0]["reason"], "receipt_fail")
        before = state.unchanged_inputs()
        with read_only():
            expected = brief.Brief("READ_ONLY", (brief.Row(SLOT, "ARCHIVED", "BLOCKED", "UNKNOWN", "HOLD"),))
            self.assertEqual(state.review(), expected)
            self.assertEqual(state.review(), expected)
        self.assertEqual(state.unchanged_inputs(), before)
        self.assert_summary_not_body(state, expected)

    def test_late_proved_failure_is_history_not_a_failure_of_a_fresh_pass(self):
        state = self.scene(initial_nm=3, changed_nm=6)
        original = state.old_run.source.archive[0][2]
        assessment = assess_evidence(original, revision=state.old_job.request.binding.snapshot.revision,
                                     key=state.old_job.request.key, input_hash=state.old_job.request.input_hash)
        self.assertEqual((assessment.validity, assessment.effective_verdict, original.findings[0].margin),
                         ("VALID", "FAIL", -1))
        self.assertEqual(state.barrier()["gaps"][0]["reason"], "missing_receipt")
        self.assertEqual(state.finish_new().verdict, "PASS")
        self.assertFalse(state.barrier()["gaps"])
        before = state.unchanged_inputs()
        with read_only():
            outcome = state.review()
        self.assertEqual(outcome, brief.Brief("READ_ONLY", (
            brief.Row(SLOT, "ARCHIVED", "CLEAR", "UNKNOWN", "CONTINUE_READ_ONLY"),)))
        self.assert_summary_not_body(state, outcome)
        self.assertEqual(state.unchanged_inputs(), before)

    def test_display_only_commit_preserves_native_facts_but_not_old_execution_identity(self):
        state = self.scene(initial_nm=5)
        event, = state.saved["events"]
        changed = set(event.record()["changed_ids"]) - {"identity-head", "physical-readback"}
        self.assertEqual(changed, {state.edit_key})
        self.assertEqual((event.after.snapshot_kind, width(state.data)), ("native", 5))
        native_before = state.original["inputs"]["native"]
        self.assertEqual(state.data.physical.traces, native_before.physical.traces)
        self.assertEqual(state.data.snapshot().index()[TARGET], native_before.snapshot().index()[TARGET])
        self.assertNotEqual(state.data.snapshot().fingerprint, native_before.snapshot().fingerprint)
        self.assertEqual(state.reopened_in_fresh_process(), [2, "2", "authored title before", "native", ["R17", "R2"]])
        self.assertEqual(state.old_job.request.input_hash, state.new_job.request.input_hash)
        self.assertEqual(state.old_run.instance_id, state.active_run.instance_id)
        self.assertIsNot(state.old_run.source, state.active_run.source)
        self.assertNotEqual(state.old_job.job_id, state.new_job.job_id)
        self.assertEqual((state.old_job.request.binding.generation, state.new_job.request.binding.generation), (1, 2))
        self.assertEqual(state.barrier()["gaps"][0]["reason"], "missing_receipt")
        before = state.unchanged_inputs()
        with read_only():
            outcome = state.review()
        self.assertEqual(outcome, brief.Brief("READ_ONLY", (
            brief.Row(SLOT, "ARCHIVED", "UNKNOWN", "UNKNOWN", "VERIFY_EVIDENCE"),)))
        self.assert_summary_not_body(state, outcome)
        self.assertEqual(state.unchanged_inputs(), before)

        self.assertEqual(state.finish_new().verdict, "PASS")
        self.assertFalse(state.barrier()["gaps"])
        with read_only():
            proven = state.review()
        self.assertEqual(proven, brief.Brief("READ_ONLY", (
            brief.Row(SLOT, "ARCHIVED", "CLEAR", "UNKNOWN", "CONTINUE_READ_ONLY"),)))

    def test_withdrawing_only_history_does_not_read_old_archive_or_erase_fresh_failure(self):
        outcomes = []
        for note in ("synthetic previously visible note A", "unrelated different synthetic old note B"):
            state = self.scene(initial_nm=5, changed_nm=3, note=note)
            self.assertEqual(state.finish_new().verdict, "FAIL")
            before = state.unchanged_inputs()
            observed = []
            original_get = ContinuousVerification.get
            original_archive = ContinuousVerification.archive.fget

            def get(service, key):
                if service is state.old_run.source:
                    observed.append("lookup")
                return original_get(service, key)

            def archive(service):
                if service is state.old_run.source:
                    observed.append("archive")
                return original_archive(service)

            with (read_only(), patch.object(ContinuousVerification, "get", get),
                  patch.object(ContinuousVerification, "archive", property(archive))):
                visible = state.review()
                self.assertIn("lookup", observed)
                self.assertIn("archive", observed)
                self.assertEqual((visible.rows[0].archive, visible.rows[0].current), ("ARCHIVED", "BLOCKED"))
                observed.clear()
                withdrawn = state.review(archive=False)
                self.assertEqual(observed, [])
                self.assertEqual(withdrawn, brief.Brief("READ_ONLY", (
                    brief.Row(SLOT, "UNKNOWN", "BLOCKED", "UNKNOWN", "HOLD"),)))
            self.assertEqual(state.unchanged_inputs(), before)
            self.assert_summary_not_body(state, visible)
            self.assert_summary_not_body(state, withdrawn)
            outcomes.append(canonical(asdict(withdrawn)))
        self.assertEqual(outcomes[0], outcomes[1])
