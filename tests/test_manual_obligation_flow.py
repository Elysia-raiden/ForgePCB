"""The same real hard obligation through planner, exact queue and title replay.

The explicit request is issued once by the controlled local fixture using the
public queue, not by a read-only plan, replay, or a fabricated scheduler.
"""
from contextlib import closing, contextmanager
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
import sqlite3
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase

from forgepcb import activation_timeline as timeline, check_plan, check_plan_delta as delta
from forgepcb import receipt_reuse_path as reuse, rule_inputs, rules
from forgepcb.context_ledger import Ledger
from forgepcb.events import EventLog
from forgepcb.receipts import CheckResult
from forgepcb.source_checks import Source
from forgepcb.transaction_inputs import review_text
from forgepcb.transactions import Approval, Workspace, input_digest
from forgepcb.verification_queue import VerificationQueue
from test_event_inputs import design
import test_transaction_workspace as workspace_fixture


MODE = "run"
OWNER = "authorized local review fixture"
SCENE = "independent synthetic site observation"
VALIDATOR = "manual-core-thickness"
POLICY = rules.Rule("synthetic-core-window", "1", "approved independent core policy",
                    rules.Selector(objects=("channel/link",)), (MODE,), "logical",
                    "core_thickness", "nm", rules.Interval(4, 5), VALIDATOR, "1", ("stackup",))
CATALOG = (POLICY,)
_BUDGET = check_plan.DispatchBudget(1, 5)
_EFFECTS = {getattr(VerificationQueue, operation).__code__: operation
            for operation in ("request", "claim", "finish", "cancel", "reference")}
_EFFECTS[Ledger._reserve.__code__] = "reserve"


@contextmanager
def effects():
    """Observe actual calls, even on an unintended queue, without mocking them."""
    previous, calls = sys.getprofile(), []
    def monitor(frame, event, arg):
        if event == "call" and frame.f_code in _EFFECTS:
            calls.append(_EFFECTS[frame.f_code])
    sys.setprofile(monitor)
    try:
        yield calls
    finally:
        sys.setprofile(previous)


def view_input(view, trusted_compilation, generation, execution, *, trigger=(), receipts=()):
    scoped, = trusted_compilation["activations"]
    key = check_plan.activation_key(trusted_compilation, scoped, generation=generation)
    pref = check_plan.ExecutionPreference(key, execution, OWNER, 3, 5, 5)
    return delta.PlanInput(view, CATALOG, trusted_compilation["catalog_hash"], generation,
                           preferences=(pref,), triggered=trigger, budget=_BUDGET, receipts=receipts)


def project(source):
    return check_plan.project(source.view, source.catalog, expected_catalog_hash=source.expected_catalog_hash,
                              generation=source.generation, preferences=source.preferences,
                              triggered=source.triggered, budget=source.budget, receipts=source.receipts)


def manual_checker(item, actual, calls):
    calls.append(item.job_id)
    expected = actual.snapshot()
    request = item.request
    assert expected == request.binding.snapshot and "stackup" in request.binding.roots
    core, = (part for part in actual.stackup.layers if part.kind == "dielectric")
    assert core.thickness_nm.lower == 4 and core.thickness_nm.upper == 5
    # Separate observable interval and independent fixture policy bound.
    ok = 4 <= core.thickness_nm.lower <= core.thickness_nm.upper <= 5
    return CheckResult(expected.revision, *request.key, "COMPLETED", "PASS" if ok else "FAIL",
                       ("synthetic independent core-original interval",), input_hash=request.input_hash)


def erase_if_not_auto(projection):
    """Fault injected only into a detached projection of the real read path."""
    return projection | dict(obligations=tuple(row for row in projection["obligations"]
                                              if row["execution"] == "AUTO"))


def tracked_store(connection, initial, retitled):
    allowed = ("title",)
    task = replace(workspace_fixture.TASK, locks=(), sources=workspace_fixture.SOURCES,
                   rules=(("logical", "title"),))
    original = review_text(task, initial, retitled, operation_id="display-only", requirement_id="D1",
                           rationale="independent display title approval", whitelist=allowed)
    source = Source("controlled title-only approval", "1", sha256(original.encode()).hexdigest())
    task = replace(task, sources=(*task.sources, (source, original)))
    store = Workspace.create(connection, task, logical=initial)
    atom = store.recover()
    approval = Approval(atom["pin"], input_digest(retitled), "display-only", "D1",
                        "independent display title approval", source, allowed)
    return store, atom, approval


class ManualObligationFlowTests(TestCase):
    def assert_obligation(self, plan, key, execution):
        self.assertEqual(len(plan["obligations"]), 1, "execution preferences must not waive hard obligations")
        entry, = plan["obligations"]
        target = entry["target"]
        self.assertEqual((target.check_id, target.scope), key)
        self.assertEqual((entry["hard"], entry["execution"], entry["object_id"], entry["fragment_id"]),
                         (True, execution, "channel/link", "channel"))

    def assert_no_cancellation_or_dispatch(self, result):
        self.assertIs(result["runtime_action_performed"], False)
        self.assertIs(result["authorizes_dispatch"], False)
        self.assertIs(result["authorizes_write"], False)
        self.assertIs(result["budget"]["estimate_only"], True)

    def test_manual_choice_survives_real_title_commit_without_replaying_the_trigger(self):
        original = design()
        caption_only = design("2", title="only a new sheet title")
        declared = rule_inputs.precheck(original, CATALOG)
        compiled_later = rule_inputs.precheck(caption_only, CATALOG)
        rule, = declared["activations"]
        self.assertEqual((rule["rule_id"], rule["object_id"], rule["fragment_id"], rule["hard"]),
                         (POLICY.rule_id, "channel/link", "channel", True))
        key = VALIDATOR, rule["scope"]

        with TemporaryDirectory() as temp, closing(sqlite3.connect(Path(temp) / "workspace.sqlite")) as connection:
            store, at0, approved = tracked_store(connection, original, caption_only)
            native_input = at0["inputs"]["logical"]
            view = rule_inputs.project(native_input)
            worker = VerificationQueue(native_input.snapshot(), SCENE, namespace="same authorized local worker")
            auto = view_input(view, declared, 1, "AUTO")
            manual = view_input(view, declared, 1, "MANUAL")
            trigger, = (pref.target for pref in manual.preferences)
            clicked = replace(manual, triggered=(trigger,))
            local_runs = []

            with effects() as idle:
                before, pending, offered = (project(source) for source in (auto, manual, clicked))
                to_manual = delta.preview(auto, manual, observed_queue=worker)
                to_once = delta.preview(manual, clicked, observed_queue=worker)
            self.assertEqual(idle, [])
            self.assertEqual(local_runs, [])
            self.assertIsNone(worker.latest(key))
            self.assertEqual(worker.notifications, ())
            for plan, choice in ((before, "AUTO"), (pending, "MANUAL"), (offered, "MANUAL")):
                self.assert_obligation(plan, key, choice)
                self.assertEqual((plan["upstream_gate"], plan["coverage_gaps"][0]["reason"]),
                                 ("BLOCKED", "missing_receipt"))
            waiting, = pending["manual_pending"]
            self.assertEqual(waiting["reason"], "manual_trigger_required")
            self.assertEqual((before["budget"]["candidate_calls"], pending["budget"]["candidate_calls"],
                              offered["budget"]["candidate_calls"]), (1, 0, 1))
            self.assertEqual((pending["manual_candidates"], pending["auto_candidates"]),
                             ((), ()))
            issued, = offered["manual_candidates"]
            self.assertEqual(offered["auto_candidates"], ())
            self.assertEqual(issued.binding.snapshot, view.facts)
            self.assertEqual(issued.key, key)
            self.assertEqual(issued.estimate_micros, 5)
            self.assertEqual(to_manual["policy_changes"], (dict(check=key, before="AUTO", after="MANUAL"),))
            self.assertEqual(to_manual["candidate_changes"][0]["change"], "removed")
            self.assertEqual(to_manual["stopped_automatic"][0]["reason"], "manual_trigger_required")
            self.assertEqual(to_once["candidate_changes"][0]["change"], "added")
            for report in (to_manual, to_once):
                self.assert_no_cancellation_or_dispatch(report)
                self.assertEqual((report["new_obligations"], report["withdrawn_obligations"],
                                  report["changed_obligations"]), ((), (), ()))
                still, = report["still_missing_required"]
                self.assertEqual((still["check"], still["after"]["reason"]), (key, "missing_receipt"))

            history = EventLog.loads(at0["event_log"], expected=at0["checkpoint"])
            no_receipt = timeline.Frame(view, CATALOG)
            early = timeline.replay(history, (no_receipt,), authority=timeline.Authority(
                view.facts.project_id, "logical", view.facts.revision, at0["checkpoint"],
                (no_receipt.fingerprint,), (key[1],)))
            initial_due, = early["initial"]["rows"]
            self.assertEqual((early["steps"], initial_due["scope"], initial_due["coverage_gap"]),
                             ((), key[1], "missing_receipt"))

            # Exact descriptor retained at the authorized dispatch boundary.
            # One submit, actual claim, one local checker invocation and one
            # accepted raw result, not a fabricated history entry.
            with effects() as execution:
                posted = worker.request(issued)
                running = worker.claim()
                self.assertEqual(running.job_id, posted.job_id)
                with effects() as observer_only:
                    observed = delta.preview(manual, manual, observed_queue=worker,
                                             issued_requests=(issued,))
                self.assertEqual(observer_only, [])
                live, = observed["running_observations"]
                self.assertEqual((live["job_id"], live["observed_state"], observed["queue_observation"]),
                                 (posted.job_id, "RUNNING", "OBSERVED_BASE"))
                self.assert_no_cancellation_or_dispatch(observed)
                receipt = manual_checker(running, native_input, local_runs)
                self.assertEqual(worker.finish(running.job_id, receipt), "ACCEPTED")
            self.assertEqual(execution, ["request", "claim", "finish"])
            self.assertEqual(local_runs, [running.job_id])
            self.assertEqual(worker.get(running.job_id).state, "DONE")

            accepted = replace(manual, receipts=(receipt,))  # independent controller kept the actually accepted original
            self.assert_obligation(project(accepted), key, "MANUAL")
            self.assertEqual(project(accepted)["upstream_gate"], "READY")
            self.assertEqual(project(accepted)["coverage_gaps"], ())

            moved = store.commit_logical(caption_only, approved)
            self.assertEqual(moved["state"], "COMMITTED")
            self.assertEqual(moved["impact"]["observe_ids"], ("drawing", "title"))
            after = store.recover()
            chain = EventLog.loads(after["event_log"], expected=after["checkpoint"])
            event, = chain.events
            worker.committed(event)  # receipt does not become current by an event notification
            actual_after = after["inputs"]["logical"]
            next_view = rule_inputs.project(actual_after)
            new = view_input(next_view, compiled_later, 2, "MANUAL", trigger=(trigger,))
            with effects() as only_read:
                later = project(new)
                comparison = delta.preview(accepted, new, observed_queue=worker)
                self.assert_obligation(later, key, "MANUAL")
                full = rule_inputs.stage_full(actual_after, CATALOG)
                stale = rule_inputs.stage_full(actual_after, CATALOG, receipts=(receipt,))
                self.assertEqual((full["gate"], full["gaps"][0]["reason"]), ("BLOCKED", "missing_receipt"))
                self.assertEqual((stale["gate"], stale["gaps"][0]["reason"]), ("BLOCKED", "stale_receipt"))
                self.assertEqual((later["unused_triggers"], later["manual_candidates"]), ((trigger,), ()))
                self.assertEqual(later["manual_pending"][0]["reason"], "manual_trigger_required")
                self.assertEqual(comparison["after"]["gate"], "BLOCKED")
                self.assertEqual((comparison["new_obligations"], comparison["withdrawn_obligations"],
                                  comparison["changed_obligations"]), ((), (), ()))
                self.assertEqual(comparison["new_missing_required"][0]["check"], key)
                self.assertEqual(comparison["queue_observation"], "UNVERIFIED_BASE_BINDING")
                self.assert_no_cancellation_or_dispatch(comparison)

                frames = (timeline.Frame(view, CATALOG, receipts=(receipt,)), timeline.Frame(next_view, CATALOG))
                pin = timeline.Authority(view.facts.project_id, "logical", next_view.facts.revision,
                                        after["checkpoint"], tuple(f.fingerprint for f in frames), (key[1],))
                real_committed = rules.committed(event, view, next_view, CATALOG)
                replay = timeline.replay(chain, frames, authority=pin, observed=(
                    timeline.Observation(event.event_id, real_committed),))
                self.assertEqual((replay["status"], replay["first_deviations"]), ("REPLAYED", ()))
                start, = replay["initial"]["rows"]
                last, = replay["steps"][0]["rows"]
                self.assertEqual((start["scope"], start["coverage_gap"], last["scope"], last["coverage_gap"]),
                                 (key[1], None, key[1], "missing_receipt"))
                self.assertEqual((last["transition"], last["state"], replay["steps"][0]["observation"]),
                                 ("UNCHANGED", "READY", "COMPARED"))

                evidence_frames = (
                    reuse.Frame(0, native_input, CATALOG, declared["catalog_hash"], 1, SCENE),
                    reuse.Frame(1, actual_after, CATALOG, compiled_later["catalog_hash"], 2, SCENE),
                )
                scope = reuse.Scope(POLICY.rule_id, key[1], "channel/link", "channel")
                access = reuse.Authority(view.facts.project_id, "logical", MODE, scope, OWNER, worker,
                                        after["checkpoint"], tuple((f.sequence, f.fingerprint)
                                        for f in evidence_frames), (running.job_id,))
                answer = reuse.explain(chain, evidence_frames, authority=access, source_job=running.job_id)
                self.assertEqual((answer["status"], answer["original"], answer["current"]),
                                 ("REUSABLE_BASIS", dict(verdict="PASS", coverage="COMPLETE"), None))
                self.assertIs(answer["authorizes_action"], False)
                unapproved = replace(access, visible_jobs=())
                self.assertEqual(reuse.explain(chain, evidence_frames, authority=unapproved,
                                               source_job=running.job_id)["status"], "UNKNOWN")
            self.assertEqual(only_read, [])
            self.assertEqual(local_runs, [running.job_id])
            self.assertEqual(worker.latest(key).request.binding.generation, 1)
            self.assertIsNone(worker.candidate())
            self.assertEqual(store.recover(expected=after["pin"])["checkpoint"], after["checkpoint"])

    def test_only_mutating_visible_obligation_projection_by_switch_violates_independent_oracle(self):
        original = design()
        view = rule_inputs.project(original)
        compiled = rules.precheck(view, CATALOG)
        active, = compiled["activations"]
        key = VALIDATOR, active["scope"]
        automatic = project(view_input(view, compiled, 1, "AUTO"))
        manual = project(view_input(view, compiled, 1, "MANUAL"))
        disabled = project(view_input(view, compiled, 1, "DISABLED"))
        for result, label in ((automatic, "AUTO"), (manual, "MANUAL"), (disabled, "DISABLED")):
            self.assert_obligation(result, key, label)
            self.assertEqual(result["upstream_gate"], "BLOCKED")
        for result, label in ((manual, "MANUAL"), (disabled, "DISABLED")):
            altered = erase_if_not_auto(result)
            self.assertEqual(altered["coverage_gaps"], result["coverage_gaps"])
            with self.assertRaises(AssertionError):
                self.assert_obligation(altered, key, label)
            self.assert_obligation(result, key, label)
