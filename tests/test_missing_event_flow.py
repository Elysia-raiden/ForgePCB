"""X07/Y07: real two-domain history, independent full scan and delivery evidence."""
from contextlib import contextmanager
from dataclasses import replace
import json
import sys
from unittest import TestCase

from forgepcb import policy_evidence, rule_inputs, rules
from forgepcb.event_inputs import record_commit
from forgepcb.events import EventLog
from forgepcb.project import canonical
from forgepcb.verification_queue import VerificationQueue, from_activation
from test_policy_evidence import authority, captured_receipts, find, frame
from test_rule_inputs import capture, channel, line, path, policy, port, required


LOGICAL = (replace(port, rule_id="logical-channel", domain="logical",
                   selector=rules.Selector(roles=("channel",)), modes=("run", "sleep")),)
SCENE = "public synthetic review scene"


@contextmanager
def observe_writes():
    """Record callers of the original mutators, including other instances."""
    methods = (EventLog.append, record_commit, VerificationQueue.committed, VerificationQueue.request,
               VerificationQueue.claim, VerificationQueue.finish, VerificationQueue.reference,
               VerificationQueue.cancel, VerificationQueue.refresh_generation)
    by_code = {method.__code__: method.__qualname__ for method in methods}
    previous, calls = sys.getprofile(), []

    def trace(call, event, arg):
        if event == "call" and call.f_code in by_code:
            calls.append(by_code[call.f_code])
        if previous is not None:
            previous(call, event, arg)

    sys.setprofile(trace)
    try:
        yield calls
    finally:
        sys.setprofile(previous)


class MissingEventFlowTests(TestCase):
    def setUp(self):
        self.n0 = capture(fill=10)
        self.n1 = capture(self.n0, fill=10, title="label only")
        self.n2 = capture(self.n1, fill=17, title="label only")
        self.l0, self.l1 = channel("logical-a", "run"), channel("logical-b", "sleep")
        self.initial = (self.n0.snapshot(), self.l0.snapshot())

        origin = EventLog(*self.initial)
        self.initial_anchor = self.saved(origin)
        self.a = self.commit(origin, self.n0, self.n1, policy, kind="native_readback", mode="run")
        self.b = self.commit(origin, self.n1, self.n2, policy, kind="native_readback", mode="run")
        self.c = self.commit(origin, self.l0, self.l1, LOGICAL, kind="logic_committed")
        self.assertEqual(tuple(e.sequence for e in origin.events), (1, 2, 3))
        self.assertEqual(origin.head("native"), self.n2.snapshot())
        self.assertEqual(origin.head("logical"), self.l1.snapshot())

        self.old = frame(self.n1, policy, generation=12, choices={"line": "AUTO"})
        self.new = frame(self.n2, policy, generation=13, choices={"line": "DISABLED"})
        self.before_receipts = captured_receipts(self.old)
        self.after_receipts = captured_receipts(self.new, adverse=("path",))
        self.native_binding = authority(self.b[1], self.b[0], self.old, self.new, prior=self.before_receipts,
                                        current=self.after_receipts)

    @staticmethod
    def saved(log):
        # This is kept at the authoritative producer, separately from the
        # envelope later delivered to the observer.
        return log.dumps(), log.checkpoint

    def commit(self, origin, before, after, catalog, *, kind, mode=None):
        n = len(origin.events) + 1
        parent = origin.events[-1].event_id if n > 1 else None
        event, impact = record_commit(origin, before, after, kind=kind, sequence=n, parent_event_id=parent,
                                      operation_id=f"public-operation-{n}", cause_id="fixture edit")
        self.assertIsNotNone(impact)
        saved = self.saved(origin)
        trusted = EventLog.loads(saved[0], expected=saved[1])
        increment = rule_inputs.committed(trusted, trusted.events[-1], before, after, catalog, mode=mode)
        return event, trusted, json.loads(canonical(increment)), saved

    def native_review(self, supplied=None, **settings):
        args = dict(authority=self.native_binding, prior_receipts=self.before_receipts,
                    current_receipts=self.after_receipts, delivered_incremental=supplied)
        return policy_evidence.review(self.b[1], self.b[0], self.n1, self.n2, self.old, self.new,
                                      **(args | settings))

    def assert_valid_failure(self, report):
        row = find(report, "path")
        self.assertEqual((row["current"]["domain"], row["current"]["object_id"]), ("native", "copper/line"))
        self.assertEqual((row["current_evidence"]["verdict"], row["current_evidence"]["evidence_current"],
                          row["current_evidence"]["reason"]), ("FAIL", True, "receipt_fail"))
        self.assertEqual(report["upstream_gate"], "BLOCKED")
        self.assertFalse(report["runtime_action_performed"] or report["authorizes_action"]
                         or report["authorizes_dispatch"])
        self.assertNotIn("nonpublic-proof:", repr(report))

    def test_only_later_observation_can_locate_path_and_catchup_does_not_remove_actual_failure(self):
        a, b = self.a[2], self.b[2]
        # Independent factual control: only the return trace changed between
        # the first and second received facts. UI title and watched trace do not.
        traces_a = {t.copper_id: t for t in self.n1.physical.traces}
        traces_b = {t.copper_id: t for t in self.n2.physical.traces}
        self.assertEqual(traces_a["line"], traces_b["line"])
        self.assertEqual((traces_a["return"].vertices_nm[-1], traces_b["return"].vertices_nm[-1]),
                         ((10, 1), (17, 1)))
        self.assertEqual(self.a[0].parent_event_id, None)
        self.assertEqual((self.b[0].before, self.b[0].parent_event_id), (self.a[0].after, self.a[0].event_id))

        first = rule_inputs.stage_full(self.n1, policy, mode="run", receipts=self.before_receipts, incremental=a)
        self.assertEqual((first["gate"], first["drift"], first["gaps"]), ("READY", [], []))
        self.assertEqual(required(first).keys(), {"port", "line", "path"})
        compiled = rules.stage_full(rule_inputs.project(self.n2, mode="run"), policy,
                                    receipts=self.after_receipts)
        fresh = rule_inputs.stage_full(self.n2, policy, mode="run", receipts=self.after_receipts)
        self.assertEqual(compiled, fresh)
        self.assertIsNone(fresh["drift"])  # no delivery observation, not a match
        self.assertEqual([(g["rule_id"], g["reason"]) for g in fresh["gaps"]], [("path", "receipt_fail")])
        self.assertEqual({r["rule_id"] for r in b["reconsider"]}, {"path"})
        self.assertEqual({r["rule_id"] for r in b["invalidated"]}, {"path"})

        # The observer only has the last delivered result when commit two's
        # delivery is dropped. Full current hardware facts exist independently
        # here; without those, an ordinal gap alone cannot identify the cause.
        comparison = rule_inputs.stage_full(self.n2, policy, mode="run", receipts=self.after_receipts, incremental=a)
        only_located, = [item for item in comparison["drift"] if "scope" in item]
        self.assertEqual((only_located["reason"], only_located["rule_id"], only_located["object_id"]),
                         ("changed_activation", "path", "copper/line"))
        self.assertEqual(comparison["gaps"], fresh["gaps"])

        # A real prior running request is used for observation, not execution.
        queue = VerificationQueue(self.b[0].before, SCENE, generation=self.old.generation,
                                  peers=(self.l0.snapshot(),), namespace="prior work")
        precheck = rules.precheck(self.old.view, self.old.catalog)
        actual = required(precheck)["line"]
        request = from_activation(queue.snapshot, queue.generation, precheck, actual, owner="authorized checker",
                                  priority=4, budget_micros=10, estimate_micros=5)
        queued = queue.request(request)
        running = queue.claim()
        self.assertEqual(running.job_id, queued.job_id)
        live = policy_evidence.LiveRun("public-prior-run", SCENE, queue)
        issued = policy_evidence.IssuedTicket(running.job_id, request, live)
        pinned = replace(self.native_binding, issued=(issued,), run=live)
        observed_before = (queue.snapshot, queue.generation, queue.get(running.job_id), queue.archive,
                           queue.notifications, self.b[1].dumps())

        with observe_writes() as calls:
            missed = self.native_review(authority=pinned, observed_queue=queue)
            wrong_event = self.native_review(a, authority=pinned, observed_queue=queue)
            incomplete = b | {"reconsider": []}
            partial = self.native_review(incomplete, authority=pinned, observed_queue=queue)
            duplicated = b | {"activations": [*b["activations"], b["activations"][0]]}
            duplicate_row = self.native_review(duplicated, authority=pinned, observed_queue=queue)
            caught_up = self.native_review(b, authority=pinned, observed_queue=queue)
            replay_again = self.native_review(b, authority=pinned, observed_queue=queue)
        self.assertEqual(calls, [])
        self.assertEqual(caught_up, replay_again)
        self.assertEqual((queue.snapshot, queue.generation, queue.get(running.job_id), queue.archive,
                          queue.notifications, self.b[1].dumps()), observed_before)
        self.assertEqual((missed["delivery"], missed["delivery_gate"], missed["delivery_drift"]),
                         ("NOT_SUPPLIED", None, ()))
        self.assertEqual((wrong_event["delivery"], wrong_event["delivery_gate"], wrong_event["delivery_drift"]),
                         ("UNKNOWN", "BLOCKED", ({"reason": "delivery_event_mismatch"},)))
        self.assertEqual((partial["delivery"], partial["delivery_gate"]), ("DRIFT", "BLOCKED"))
        self.assertEqual(find(partial, "path")["delivery_drift"],
                         ({"reason": "delivery_diff_missing", "field": "reconsider"},))
        self.assertEqual((duplicate_row["delivery"], duplicate_row["delivery_gate"],
                          duplicate_row["delivery_drift"]),
                         ("UNKNOWN", "BLOCKED", ({"reason": "delivery_format_unverified"},)))
        self.assertEqual(tuple(row | {"delivery_drift": ()} for row in partial["scopes"]), caught_up["scopes"])
        self.assertEqual((caught_up["delivery"], caught_up["delivery_gate"], caught_up["delivery_drift"]),
                         ("MATCH", "BLOCKED", ()))
        seen, = caught_up["policy_preview"]["running_observations"]
        self.assertEqual(seen["job_id"], running.job_id)
        for observed in (missed, wrong_event, partial, duplicate_row, caught_up):
            self.assert_valid_failure(observed)

    def test_real_sequence_gap_duplicate_and_wrong_parent_require_independent_prefix_not_guessed_cause(self):
        ae, _, _, a_pin = self.a
        be, _, _, _ = self.b
        ce, _, delivery, c_pin = self.c
        recipient = EventLog(*self.initial)
        recipient.append(ae)
        self.assertIsNone(recipient.append(ae))
        self.assertEqual((recipient.events, self.saved(recipient)), ((ae,), a_pin))
        with self.assertRaisesRegex(ValueError, "序号缺口"):
            recipient.append(ce)  # the second event really never arrived
        self.assertEqual(recipient.events, (ae,))
        with self.assertRaisesRegex(ValueError, "缺号"):
            _ = recipient.checkpoint
        with self.assertRaisesRegex(ValueError, "重新|全量"):
            recipient.append(be)  # late event alone cannot repair a frozen log

        # Known, independently complete logical inputs remain a separate
        # stage scan; they don't prove the received history.
        old_logical, now_logical = (frame(item, LOGICAL, generation=i) for i, item in
                                    enumerate((self.l0, self.l1), start=30))
        prior, signed = captured_receipts(old_logical), captured_receipts(now_logical)
        full = rule_inputs.stage_full(self.l1, LOGICAL, receipts=signed)
        self.assertEqual((full["gate"], full["drift"], full["mode"]), ("READY", None, "sleep"))
        logical_binding = authority(self.c[1], ce, old_logical, now_logical, prior=prior, current=signed)

        def review(log, event, **settings):
            args = dict(authority=logical_binding, prior_receipts=prior, current_receipts=signed,
                        delivered_incremental=delivery)
            return policy_evidence.review(log, event, self.l0, self.l1, old_logical, now_logical,
                                          **(args | settings))

        with observe_writes() as calls:
            with self.assertRaises(ValueError):
                rule_inputs.committed(recipient, ce, self.l0, self.l1, LOGICAL)
            with self.assertRaises(ValueError):
                review(recipient, ce)
        self.assertEqual(calls, [])
        # Checkpoint comparison uses the separately captured complete chain.
        with self.assertRaises(ValueError):
            EventLog.loads(a_pin[0], expected=c_pin[1])
        recovered = EventLog.loads(c_pin[0], expected=c_pin[1])
        forged_parent = replace(ce, parent_event_id=ae.event_id)
        intact_prefix = EventLog.loads(self.b[3][0], expected=self.b[3][1])
        with self.assertRaisesRegex(ValueError, "父"):
            intact_prefix.append(forged_parent)
        self.assertEqual(intact_prefix.events, (ae, be))
        self.assertIsNotNone(intact_prefix.append(ce))  # wrong parent did not rewrite valid history
        self.assertIsNone(intact_prefix.append(ce))   # exact duplicate really is idempotent
        self.assertEqual(self.saved(intact_prefix), c_pin)
        with observe_writes() as calls:
            with self.assertRaises(ValueError):
                review(recovered, forged_parent)
            matched = review(recovered, ce)
        self.assertEqual(calls, [])
        self.assertEqual((matched["domain"], matched["delivery"], matched["delivery_gate"],
                          matched["upstream_gate"]), ("logical", "MATCH", "READY", "READY"))
        self.assertEqual({current["current"]["rule_id"] for current in matched["scopes"] if current["current"]},
                         {"logical-channel"})
        self.assertNotIn("copper/line", repr(matched))
        self.assert_valid_failure(self.native_review(self.b[2]))

    def test_same_snapshot_different_catalog_does_not_reuse_signature_or_erase_other_failure(self):
        event, log, delivered, _ = self.b
        catalog = (port, replace(line, version="2"), path)
        alternative = frame(self.n2, catalog, generation=self.new.generation)
        registered = authority(log, event, self.old, alternative, prior=self.before_receipts,
                               current=self.after_receipts)
        self.assertEqual((registered.after.snapshot_sha256, alternative.view), (
            self.native_binding.after.snapshot_sha256, self.new.view))
        self.assertNotEqual(registered.after.catalog_sha256, self.native_binding.after.catalog_sha256)
        actual = rule_inputs.committed(log, event, self.n1, self.n2, catalog, mode="run", previous_rules=policy)

        def read(source, independent, delivered):
            return policy_evidence.review(log, event, self.n1, self.n2, self.old, source, authority=independent,
                                          prior_receipts=self.before_receipts, current_receipts=self.after_receipts,
                                          delivered_incremental=delivered)

        with observe_writes() as calls:
            with self.assertRaises(ValueError):
                read(alternative, self.native_binding, delivered)
            mismatch = read(alternative, registered, delivered)
            aligned = read(alternative, registered, json.loads(canonical(actual)))
            reversed_catalog = read(replace(alternative, catalog=catalog[::-1]), registered,
                                    json.loads(canonical(actual)))
        self.assertEqual(calls, [])
        self.assertEqual((mismatch["delivery"], mismatch["delivery_gate"]), ("DRIFT", "BLOCKED"))
        self.assertEqual((aligned["delivery"], aligned["delivery_gate"]), ("MATCH", "BLOCKED"))
        self.assertEqual(reversed_catalog, aligned)
        changed, = actual["rule_changes"]
        self.assertEqual((changed["rule_id"], changed["before"]["version"], changed["after"]["version"]),
                         ("line", "1", "2"))
        full = rule_inputs.stage_full(self.n2, catalog, mode="run", receipts=self.after_receipts)
        self.assertEqual({gap["rule_id"]: gap["reason"] for gap in full["gaps"]},
                         {"line": "stale_receipt", "path": "receipt_fail"})
        for report in (mismatch, aligned):
            self.assert_valid_failure(report)
            row = find(report, "line")
            self.assertEqual((row["prior"]["scope"], row["prior"]["check_id"]),
                             (row["current"]["scope"], row["current"]["check_id"]))
            self.assertEqual((row["prior"]["version"], row["current"]["version"]), ("1", "2"))
            self.assertEqual((row["current_evidence"]["verdict"], row["current_evidence"]["reason"]),
                             ("UNKNOWN", "stale_receipt"))
            self.assertIn("rule_catalog_changed", row["reasons"])

    def test_withheld_independent_receipt_anchor_is_not_restored_by_an_old_delivery(self):
        fail, = (r for r in self.after_receipts if r.verdict == "FAIL")
        recorded = self.native_binding
        self.assertTrue(any(r.verdict == "PASS" for r in self.after_receipts))
        withholding = replace(recorded, after=replace(recorded.after,
            receipts_sha256=policy_evidence.receipt_set_fingerprint((fail,))))
        with observe_writes() as calls:
            with self.assertRaises(ValueError):
                self.native_review(self.b[2], authority=withholding)
            with self.assertRaises(ValueError):
                self.native_review(self.b[2], current_receipts=(fail,))
            current = self.native_review(self.b[2], authority=withholding, current_receipts=(fail,))
        self.assertEqual(calls, [])
        self.assert_valid_failure(current)
        self.assertEqual((current["delivery"], current["delivery_gate"]), ("MATCH", "BLOCKED"))
        line_now = find(current, "line")
        self.assertEqual((line_now["current_evidence"]["verdict"], line_now["current_evidence"]["reason"]),
                         ("UNKNOWN", "missing_receipt"))
