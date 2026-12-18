"""真实规范工程提交、规则增量/全量及实际签收的公开合成对照。"""
from copy import deepcopy
from dataclasses import replace
import json
from unittest import TestCase
from unittest.mock import patch

from forgepcb import evidence_delta, rule_inputs, rules
from forgepcb.events import EventLog
from forgepcb.receipts import CheckResult, Finding
from forgepcb.verification_queue import VerificationQueue, from_activation

from test_rule_inputs import capture, channel, deliver, line, path, policy, port


def compile_input(data, catalog=policy, *, mode="run", exceptions=()):
    return rule_inputs.precheck(data, catalog, mode=mode, exceptions=exceptions)


def ready(plan):
    return {r["rule_id"]: r for r in plan["activations"] if r["execution"] == "READY"}


def accept(data, plan, *, fail=(), incomplete=()):
    """由真实当前队列领取和签收，不用通过状态或假规则输入。"""
    view = rule_inputs.project(data, mode=plan["mode"] if plan["activations"][0]["domain"] == "native" else None)
    queue = VerificationQueue(view.facts, "independent:test observation")
    by_key = {}
    for row in ready(plan).values():
        req = from_activation(view.facts, queue.generation, plan, row, owner="measure", priority=0,
                              budget_micros=10, estimate_micros=3)
        queue.request(req)
        by_key[req.key] = row
    results = []
    while (job := queue.claim()) is not None:
        row = by_key[job.request.key]
        findings = ((Finding(row["rule_id"], (row["object_id"],), row["mode"], "observed", "blocking"),)
                    if row["rule_id"] in fail else ())
        result = CheckResult(view.facts.revision, *job.request.key, "COMPLETED", "FAIL" if findings else "PASS",
                             ("private-test-source:" + job.job_id,), findings,
                             gap="partial scope" if row["rule_id"] in incomplete else "",
                             input_hash=job.request.input_hash)
        assert queue.finish(job.job_id, result) == "ACCEPTED"
        results.append(result)
    return tuple(results)


def lookup(output, plan, rule_id):
    scope = ready(plan)[rule_id]["scope"]
    return next(r for r in output["scopes"] if r["scope"] == scope)


class EvidenceDeltaTests(TestCase):
    def prepare(self, *, edit=None, catalog=policy, old_catalog=None, exceptions=(), old_exceptions=None):
        before = capture()
        after = capture(before, **(edit or {"title": "new drawing name"}))
        log = EventLog(before.snapshot())
        event = deliver(log, before, after)
        prior = compile_input(before, catalog if old_catalog is None else old_catalog,
                              exceptions=exceptions if old_exceptions is None else old_exceptions)
        current = compile_input(after, catalog, exceptions=exceptions)
        args = dict(expected_checkpoint=log.checkpoint, previous_catalog_hash=prior["catalog_hash"],
                    current_catalog_hash=current["catalog_hash"], mode="run", previous_catalog=old_catalog,
                    exceptions=exceptions, previous_exceptions=old_exceptions)
        return log, event, before, after, catalog, prior, current, args

    def test_unrelated_title_preserves_basis_but_old_generation_pass_cannot_cover_current(self):
        log, event, before, after, catalog, prior, current, args = self.prepare()
        old_pass, current_pass = accept(before, prior), accept(after, current)
        bytes_before = log.dumps()
        row = ready(prior)["line"]
        q = VerificationQueue(event.before, "independent observation")
        req = from_activation(q.snapshot, q.generation, prior, row, owner="measure", priority=0,
                              budget_micros=10, estimate_micros=3)
        q.request(req)
        old_running = q.claim()
        q.committed(event)
        late = next(r for r in old_pass if r.key == old_running.request.key)
        self.assertEqual(q.finish(old_running.job_id, late), "stale_binding")
        archive_before = q.archive
        no_current = evidence_delta.explain(log, event, before, after, catalog, **args,
                                            prior_receipts=old_pass, current_receipts=(late,))
        self.assertEqual(no_current["upstream_gate"], "BLOCKED")
        self.assertEqual(no_current["delivery"], "NOT_SUPPLIED")
        detail = lookup(no_current, current, "line")
        self.assertTrue(detail["unchanged_input"])
        self.assertEqual(detail["disposition"], "RECHECK")
        self.assertEqual(detail["prior_evidence"]["verdict"], "PASS")
        self.assertEqual(detail["current_evidence"]["reason"], "stale_receipt")
        self.assertEqual(detail["current_evidence"]["ignored_wrong_binding"], 1)
        self.assertEqual(detail["current_evidence"]["verdict"], "UNKNOWN")
        with patch.object(rules, "committed", wraps=rules.committed) as delta, \
                patch.object(rules, "stage_full", wraps=rules.stage_full) as stage:
            actual = evidence_delta.explain(log, event, before, after, catalog, **args,
                                            prior_receipts=old_pass, current_receipts=current_pass + (late,))
            delta.assert_called_once()
            self.assertEqual(stage.call_count, 2)
        self.assertEqual({r["disposition"] for r in actual["scopes"]}, {"CONTINUES"})
        self.assertEqual(actual["upstream_gate"], "READY")
        self.assertFalse(actual["authorizes_action"])
        self.assertEqual(actual["snapshot_hash"], event.after.fingerprint)
        self.assertEqual(actual["previous_revision"], event.before.revision)
        self.assertEqual(actual["revision"], event.after.revision)
        self.assertEqual(actual["event_id"], event.event_id)
        self.assertEqual(log.dumps(), bytes_before)
        self.assertEqual(q.archive, archive_before)
        self.assertNotIn("private-test-source", repr(actual))

    def test_actual_input_change_is_local_and_fresh_fail_not_hidden_by_partial_coverage(self):
        log, event, before, after, catalog, prior, current, args = self.prepare(edit=dict(fill=11))
        prior_pass = accept(before, prior)
        observed = accept(after, current, fail=("path",), incomplete=("path",))
        wrong_path_hash = replace(next(r for r in prior_pass if r.check_id == "return"), revision=event.after.revision)
        actual = evidence_delta.explain(log, event, before, after, catalog, **args, prior_receipts=prior_pass,
                                        current_receipts=observed + (wrong_path_hash,))
        line_item = lookup(actual, current, "line")
        path_item = lookup(actual, current, "path")
        self.assertEqual(line_item["disposition"], "CONTINUES")
        self.assertEqual(path_item["disposition"], "CURRENT_EVIDENCE")
        self.assertIn("observed_dependency_changed", path_item["reasons"])
        self.assertIn("rule-input/return", path_item["affected_roots"])
        self.assertNotEqual(path_item["prior"]["input_hash"], path_item["current"]["input_hash"])
        self.assertEqual(path_item["current_evidence"],
                         dict(verdict="FAIL", evidence_current=True, reason="receipt_fail",
                              coverage="INCOMPLETE", ignored_wrong_binding=1))
        self.assertEqual(actual["upstream_gate"], "BLOCKED")
        ambiguous = evidence_delta.explain(log, event, before, after, catalog, **args,
                                           current_receipts=observed + accept(after, current))
        observed_fail = lookup(ambiguous, current, "path")["current_evidence"]
        self.assertEqual(observed_fail["verdict"], "FAIL")
        self.assertEqual(observed_fail["reason"], "ambiguous_receipt")
        self.assertFalse(observed_fail["evidence_current"])

    def test_rule_replacement_and_naturally_expired_exception_report_exact_sources(self):
        waiver = rules.ExceptionGrant("pilot-only", "approval:review", "line", "1", "1", "run",
                                     "copper/line", "whole-trace", "top", 10, rules.Interval(2, 6))
        new_policy = (replace(port, version="2", validator="reviewed-depth", source="policy:port-v2"), line, path)
        log, event, before, after, catalog, prior, current, args = self.prepare(
            catalog=new_policy, old_catalog=policy, exceptions=(waiver,), old_exceptions=(waiver,))
        report = evidence_delta.explain(log, event, before, after, catalog, **args,
                                       prior_receipts=accept(before, prior))
        self.assertEqual(report["upstream_gate"], "BLOCKED")
        depth, width = (lookup(report, current, rule_id) for rule_id in ("port", "line"))
        self.assertEqual((depth["prior"]["source"], depth["current"]["source"]), ("policy:port", "policy:port-v2"))
        self.assertEqual((depth["prior"]["check_id"], depth["current"]["check_id"]), ("depth", "reviewed-depth"))
        self.assertIn("rule_catalog_changed", depth["reasons"])
        self.assertIn("prior_input_invalidated", depth["reasons"])
        self.assertIn("applied_exception_changed", width["reasons"])
        self.assertEqual(width["exception_sources"], (
            dict(grant_id="pilot-only",
                 before=dict(source="approval:review", revision="1", reason=None, applied=True),
                 after=dict(source="approval:review", revision="1", reason="stale_or_outside_mode", applied=False)),))
        self.assertEqual(lookup(report, current, "path")["reasons"], ())

    def test_delivery_omission_is_detected_against_true_full_even_with_actual_passes(self):
        log, event, before, after, catalog, old, now, args = self.prepare(edit=dict(width=5))
        actual = rule_inputs.committed(log, event, before, after, catalog, mode="run")
        actual = json.loads(json.dumps(actual))
        real = accept(after, now)
        match = evidence_delta.explain(log, event, before, after, catalog, **args,
                                       current_receipts=real, delivered_incremental=actual)
        self.assertEqual((match["delivery"], match["upstream_gate"], match["delivery_gate"]),
                         ("MATCH", "READY", "READY"))
        omitted = deepcopy(actual)
        chosen = ready(now)["path"]["scope"]
        for key in ("activations", "reconsider"):
            omitted[key] = [row for row in omitted[key] if row["scope"] != chosen]
        report = evidence_delta.explain(log, event, before, after, catalog, **args,
                                       current_receipts=real, delivered_incremental=omitted)
        item = lookup(report, now, "path")
        self.assertEqual((report["delivery"], report["upstream_gate"], report["delivery_gate"]),
                         ("DRIFT", "READY", "BLOCKED"))
        self.assertEqual(item["current_evidence"]["verdict"], "PASS")
        self.assertIn(dict(reason="missing_activation"), item["delivery_drift"])
        self.assertIn(dict(reason="delivery_diff_missing", field="reconsider"), item["delivery_drift"])
        self.assertEqual(item["current"]["source"], "policy:path")
        invalid = evidence_delta.explain(log, event, before, after, catalog, **args,
                                        current_receipts=real, delivered_incremental=omitted | {"event_id": "old"})
        self.assertEqual((invalid["delivery"], invalid["delivery_gate"]), ("UNKNOWN", "BLOCKED"))
        self.assertEqual(invalid["delivery_drift"], (dict(reason="delivery_event_mismatch"),))

    def test_withdrawal_is_not_pass_and_missing_withdrawal_is_located(self):
        log, event, before, after, catalog, prior, current, args = self.prepare(edit=dict(wired=False))
        original = rule_inputs.committed(log, event, before, after, catalog, mode="run")
        delivery = {k: v for k, v in original.items() if k != "withdrawn"}
        report = evidence_delta.explain(log, event, before, after, catalog, **args,
                                       current_receipts=accept(after, current), prior_receipts=accept(before, prior),
                                       delivered_incremental=delivery)
        for name in ("line", "path"):
            removed = lookup(report, prior, name)
            self.assertEqual(removed["disposition"], "WITHDRAWN")
            self.assertIn("scope_withdrawn", removed["reasons"])
            self.assertIn(dict(reason="delivery_diff_missing", field="withdrawn"), removed["delivery_drift"])
            self.assertIsNone(removed["current_evidence"])
        self.assertEqual(report["delivery_gate"], "BLOCKED")
        self.assertEqual(report["upstream_gate"], "READY")

    def test_unknown_trace_collection_does_not_prove_old_scope_removed(self):
        before = capture()
        clean = capture(before, title="partially observed scene")
        physical = replace(clean.physical, traces=None)
        after = replace(clean, physical=physical, expected_physical_sha256=physical.fingerprint())
        log = EventLog(before.snapshot())
        event = deliver(log, before, after)
        prior, current = compile_input(before), compile_input(after)
        result = evidence_delta.explain(log, event, before, after, policy, mode="run",
                                        expected_checkpoint=log.checkpoint,
                                        previous_catalog_hash=prior["catalog_hash"],
                                        current_catalog_hash=current["catalog_hash"])
        self.assertEqual(result["upstream_gate"], "BLOCKED")
        old_line = lookup(result, prior, "line")
        self.assertEqual(old_line["disposition"], "RECHECK")
        self.assertIn("scope_observation_unknown", old_line["reasons"])
        placeholder = next(r for r in result["scopes"] if r["current"] and r["current"]["rule_id"] == "line")
        self.assertEqual(placeholder["current"]["missing"], ["trace-coverage"])
        self.assertEqual(placeholder["current_evidence"]["verdict"], "UNKNOWN")

    def test_independent_event_checkpoint_and_both_directories_required(self):
        log, event, before, after, catalog, prior, current, args = self.prepare()
        for changed in (dict(expected_checkpoint="0" * 64), dict(previous_catalog_hash="1" * 64),
                        dict(current_catalog_hash="2" * 64)):
            with self.assertRaises(ValueError):
                evidence_delta.explain(log, event, before, after, catalog, **(args | changed))
        with self.assertRaises(ValueError):
            evidence_delta.explain(log, event, before, after, (port,), **args)
        orphan = EventLog(before.snapshot())
        with self.assertRaises(ValueError):
            evidence_delta.explain(orphan, event, before, after, catalog, **(args | dict(expected_checkpoint=orphan.checkpoint)))
        with self.assertRaises(ValueError):
            evidence_delta.explain(log, event, before, capture(before, width=6), catalog, **args)
        with self.assertRaises(ValueError):
            evidence_delta.explain(log, event, before, channel("2"), catalog, **args)
        later = capture(after, width=6)
        deliver(log, after, later)
        with self.assertRaises(ValueError):
            evidence_delta.explain(log, event, before, after, catalog, **(args | dict(expected_checkpoint=log.checkpoint)))

    def test_logical_title_change_uses_authoritative_mode_without_native_receipt_matching(self):
        previous = channel("logic-1")
        after = replace(channel("logic-2"), title="new title")
        item = replace(port, domain="logical", selector=rules.Selector(roles=("channel",)), hard=False)
        catalog = (item,)
        log = EventLog(previous.snapshot())
        event = deliver(log, previous, after)
        prior = compile_input(previous, catalog, mode=None)
        current = compile_input(after, catalog, mode=None)
        report = evidence_delta.explain(log, event, previous, after, catalog,
                                       expected_checkpoint=log.checkpoint,
                                       previous_catalog_hash=prior["catalog_hash"],
                                       current_catalog_hash=current["catalog_hash"],
                                       prior_receipts=accept(previous, prior), current_receipts=accept(after, current))
        self.assertEqual((report["domain"], report["mode"], report["upstream_gate"]),
                         ("logical", "run", "NOT_REQUESTED"))
        self.assertEqual(lookup(report, current, "port")["disposition"], "CONTINUES")
        self.assertNotEqual(event.before.fingerprint, event.after.fingerprint)
