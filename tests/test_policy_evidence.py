"""Z03/Y04: real committed normalized inputs, real policy and receipt gates, no EDA."""
from dataclasses import replace
import json
from unittest import TestCase
from unittest.mock import patch

from forgepcb import check_plan, check_plan_delta, evidence_delta, policy_evidence as joined, rule_inputs, rules
from forgepcb.event_inputs import NativeReadback
from forgepcb.events import EventLog
from forgepcb.receipts import CheckResult, Finding
from forgepcb.verification_queue import VerificationQueue, from_activation
from test_rule_inputs import capture, channel, deliver, line, path, policy, port


def frame(data, catalog, *, generation, mode="run", choices=None, receipts=()):
    view = rule_inputs.project(data, mode=mode if type(data) is NativeReadback else None)
    compiled = rules.precheck(view, catalog)
    preferences = tuple(check_plan.ExecutionPreference(
        check_plan.activation_key(compiled, row, generation=generation), choices[row["rule_id"]],
        owner="authorized checker", priority=4, budget_micros=10, estimate_micros=5)
        for row in compiled["activations"] if row["rule_id"] in (choices or {}))
    return check_plan_delta.PlanInput(view, catalog, compiled["catalog_hash"], generation, preferences,
                                     budget=check_plan.DispatchBudget(4, 30), receipts=receipts)


def captured_receipts(frame, *, adverse=(), namespace="measured"):
    compiled = rules.precheck(frame.view, frame.catalog, exceptions=frame.exceptions)
    executor = VerificationQueue(frame.view.facts, "protected test scene", generation=frame.generation,
                                 namespace=namespace)
    expected = {}
    for row in compiled["activations"]:
        if row["execution"] != "READY":
            continue
        req = from_activation(frame.view.facts, frame.generation, compiled, row, owner="actual signed source",
                              priority=1, budget_micros=10, estimate_micros=2)
        expected[req.key] = row
        executor.request(req)
    found = []
    while (job := executor.claim()) is not None:
        row = expected[job.request.key]
        failure = row["rule_id"] in adverse
        findings = ((Finding(row["rule_id"], (row["object_id"],), row["mode"], "actual", "blocking"),)
                    if failure else ())
        result = CheckResult(frame.view.facts.revision, *job.request.key, "COMPLETED",
                             "FAIL" if failure else "PASS", ("nonpublic-proof:" + job.job_id,),
                             findings, input_hash=job.request.input_hash)
        assert executor.finish(job.job_id, result) == "ACCEPTED"
        found.append(result)
    return tuple(found)


def authority(log, event, a, b, *, prior=(), current=(), issued=(), run=None):
    # Synthetic trusted controller, separate from available forecast and queue observations.
    def epoch(source, actual):
        facts = source.view.facts
        return joined.Epoch(facts.revision, source.view.mode, source.generation, facts.fingerprint,
                            source.expected_catalog_hash, joined.receipt_set_fingerprint(actual))
    return joined.Authority(event.after.project_id, event.after.snapshot_kind, event.event_id, log.checkpoint,
                            epoch(a, prior), epoch(b, current), issued, run)


def find(report, rule, *, side="current"):
    selected, = [scope for scope in report["scopes"] if scope[side] and scope[side]["rule_id"] == rule]
    return selected


class PolicyEvidenceTests(TestCase):
    def setUp(self):
        self.a = capture()
        self.b = capture(self.a, title="display title only")
        self.log = EventLog(self.a.snapshot())
        self.event = deliver(self.log, self.a, self.b)
        self.old = frame(self.a, policy, generation=13, choices={"line": "AUTO"})
        self.new = frame(self.b, policy, generation=14, choices={"line": "AUTO"})

    def report(self, old=None, new=None, *, receipts=((), ()), issued=(), run=None, registry=None, **options):
        src_a = self.old if old is None else old
        src_b = self.new if new is None else new
        prior, current = receipts
        pinned = registry or authority(self.log, self.event, src_a, src_b, prior=prior, current=current,
                                       issued=issued, run=run)
        return joined.review(self.log, self.event, self.a, self.b, src_a, src_b, authority=pinned,
                             prior_receipts=prior, current_receipts=current, **options)

    def test_display_change_preserves_real_scoped_basis_and_uses_both_upstreams(self):
        old = replace(self.old, receipts=None)
        now = self.new
        previous, actual = captured_receipts(old), captured_receipts(now)
        before = self.log.dumps()
        with (patch.object(check_plan_delta, "preview", wraps=check_plan_delta.preview) as preview,
              patch.object(evidence_delta, "explain", wraps=evidence_delta.explain) as explain):
            result = self.report(old, now, receipts=(previous, actual))
        preview.assert_called_once()
        explain.assert_called_once()
        self.assertEqual(preview.call_args.args, (old, now))
        self.assertEqual(explain.call_args.kwargs["current_receipts"], actual)
        self.assertEqual(result["upstream_gate"], "READY")
        forecast = result["policy_preview"]
        self.assertEqual((forecast["before"]["entry"], forecast["after"]["gate"]), ("PRECHECK", "BLOCKED"))
        self.assertEqual(result["policy_receipt_basis"], {"before": "PRECHECK_ONLY", "after": "DIFFERENT_FROM_ACTUAL"})
        self.assertEqual((result["delivery"], result["delivery_gate"]), ("NOT_SUPPLIED", None))
        self.assertFalse(result["authorizes_dispatch"] or result["authorizes_action"] or result["runtime_action_performed"])
        self.assertEqual(forecast["changed_obligations"], ())
        for row in result["scopes"]:
            self.assertEqual(row["disposition"], "CONTINUES")
            self.assertEqual(row["prior"]["input_hash"], row["current"]["input_hash"])
            self.assertEqual(row["current_evidence"]["verdict"], "PASS")
        line_scope = find(result, "line")
        rebound, = [item for item in line_scope["policy_effects"] if item["kind"] == "candidate_changes"]
        self.assertEqual((rebound["sides"], rebound["item"]["change"]), (("before", "after"), "rebound"))
        self.assertEqual((self.log.dumps(), result["event_id"]), (before, self.event.event_id))
        self.assertNotIn("nonpublic-proof:", repr(result))

    def test_running_disable_can_only_report_independent_same_ticket_without_cancelling(self):
        disabled = frame(self.b, policy, generation=14, choices={"line": "DISABLED"})
        compiled = rules.precheck(self.old.view, self.old.catalog)
        activation = next(row for row in compiled["activations"] if row["rule_id"] == "line")
        req = from_activation(self.old.view.facts, self.old.generation, compiled, activation,
                              owner="authorized checker", priority=4, budget_micros=10, estimate_micros=5)
        req = replace(req, runtime_epoch=8)
        actual = VerificationQueue(self.event.before, "local scene", generation=13, namespace="active-controller")
        job = actual.request(req)
        self.assertEqual(actual.claim().job_id, job.job_id)
        run = joined.LiveRun("trusted controller issuance", "local scene", actual)
        ticket = joined.IssuedTicket(job.job_id, req, run)
        peer = VerificationQueue(self.event.before, "other scene", generation=13, namespace="another-controller")
        other = peer.request(req)
        peer.claim()
        self.assertNotEqual(other.job_id, job.job_id)
        frozen = actual.get(job.job_id), actual.archive, actual.notifications
        with (patch.object(VerificationQueue, "request", side_effect=AssertionError("no scheduling")),
              patch.object(VerificationQueue, "claim", side_effect=AssertionError("no claim")),
              patch.object(VerificationQueue, "cancel", side_effect=AssertionError("no cancel")),
              patch.object(VerificationQueue, "refresh_generation", side_effect=AssertionError("no mutation")),
              patch.object(VerificationQueue, "finish", side_effect=AssertionError("no finish"))):
            output = self.report(new=disabled, run=run, issued=(ticket,), observed_queue=actual)
            unbound = self.report(new=disabled, run=run, observed_queue=actual)
            lookalike = self.report(new=disabled, run=run, issued=(ticket,), observed_queue=peer)
            wrong_epoch = self.report(new=disabled, run=run, issued=(replace(ticket, request=replace(
                req, runtime_epoch=9)),), observed_queue=actual)
        observation, = output["policy_preview"]["running_observations"]
        self.assertEqual(observation, dict(check=req.key, job_id=job.job_id, observed_state="RUNNING",
                                          generation=13, requires_runtime_reconciliation=True))
        detail = find(output, "line")
        self.assertEqual(detail["disposition"], "RECHECK")
        stopped, = [item for item in detail["policy_effects"] if item["kind"] == "stopped_automatic"]
        self.assertEqual((stopped["sides"], stopped["item"]["reason"]), (("before",), "disabled"))
        self.assertIn(observation, [item["item"] for item in detail["policy_effects"]])
        for denied in (unbound, lookalike, wrong_epoch):
            plan = denied["policy_preview"]
            self.assertEqual((plan["queue_observation"], plan["running_observations"]),
                             ("PARTIALLY_OBSERVED_BASE", ()))
            self.assertNotIn(other.job_id, repr(denied))
        self.assertEqual((actual.get(job.job_id), actual.archive, actual.notifications), frozen)
        self.assertEqual(actual.get(job.job_id).state, "RUNNING")

    def test_canonical_running_shape_without_issued_ticket_is_unverified(self):
        compiled = rules.precheck(self.old.view, self.old.catalog)
        row = next(row for row in compiled["activations"] if row["rule_id"] == "line")
        req = from_activation(self.old.view.facts, 13, compiled, row, owner="authorized checker",
                              priority=4, budget_micros=10, estimate_micros=5)
        runtime = VerificationQueue(self.event.before, "unchanged descriptor", generation=13)
        runtime.request(req)
        job = runtime.claim()
        baseline = check_plan_delta.preview(self.old, self.new, observed_queue=runtime)
        self.assertEqual(baseline["running_observations"][0]["job_id"], job.job_id)
        checked = self.report(observed_queue=runtime)
        self.assertEqual(checked["policy_preview"]["running_observations"], ())
        self.assertEqual(checked["policy_preview"]["queue_observation"], "PARTIALLY_OBSERVED_BASE")
        self.assertNotIn(job.job_id, repr(checked))
        run = joined.LiveRun("trusted descriptor inception", "unchanged descriptor", runtime)
        verified = self.report(run=run, issued=(joined.IssuedTicket(job.job_id, req, run),), observed_queue=runtime)
        self.assertEqual(verified["policy_preview"]["running_observations"][0]["job_id"], job.job_id)

    def test_true_default_namespace_collider_is_not_read_and_cannot_report_alpha_runtime(self):
        compiled = rules.precheck(self.old.view, self.old.catalog)
        line_row = next(row for row in compiled["activations"] if row["rule_id"] == "line")
        req = replace(from_activation(self.old.view.facts, self.old.generation, compiled, line_row,
                                      owner="authorized checker", priority=4, budget_micros=10, estimate_micros=5),
                      runtime_epoch=441)

        def active(scene):
            q = VerificationQueue(self.event.before, scene, generation=13)
            requested = q.request(req)
            job = q.claim()
            self.assertEqual(job.job_id, requested.job_id)
            return q, job

        alpha, job_a = active("recognized alpha scene")
        beta, job_b = active("separate secret beta scene")
        copy, job_c = active("recognized alpha scene")
        # Neither differing scene labels nor reusing the exact same display
        # scene change the id or descriptor used by the default queue.
        self.assertEqual(job_a, job_b)
        self.assertEqual(job_a, job_c)
        chosen = joined.LiveRun("issuer independently selected run alpha", "recognized alpha scene", alpha)
        beta_run = joined.LiveRun("issuer independently selected run beta", "separate secret beta scene", beta)
        ticket = joined.IssuedTicket(job_a.job_id, req, chosen)
        unanchored = replace(ticket, run=None)
        wrong_scene = replace(chosen, scene_ref="previous alpha scene")
        live_latest = VerificationQueue.latest
        live_get = VerificationQueue.get

        def guarded_latest(q, key):
            self.assertIs(q, alpha, "unverified queue must not be read by preview")
            return live_latest(q, key)

        def guarded_get(q, key):
            self.assertIs(q, alpha, "unverified queue must not be read for tickets")
            return live_get(q, key)

        with (patch.object(VerificationQueue, "latest", guarded_latest),
              patch.object(VerificationQueue, "get", guarded_get),
              patch.object(check_plan_delta, "preview", wraps=check_plan_delta.preview) as preview):
            verified = self.report(run=chosen, issued=(ticket,), observed_queue=alpha)
            self.assertIs(preview.call_args.kwargs["observed_queue"], alpha)
            self.assertEqual(verified["policy_preview"]["running_observations"][0]["job_id"], job_a.job_id)
            unseen = []
            for run, record, q in (
                (chosen, ticket, beta), (chosen, ticket, copy),
                (beta_run, ticket, beta), (None, ticket, alpha),
                (chosen, unanchored, alpha), (wrong_scene, replace(ticket, run=wrong_scene), alpha),
            ):
                result = self.report(run=run, issued=(record,), observed_queue=q)
                self.assertIsNone(preview.call_args.kwargs["observed_queue"])
                self.assertEqual(preview.call_args.kwargs["issued_requests"], ())
                plan = result["policy_preview"]
                self.assertEqual((plan["queue_observation"], plan["running_observations"]),
                                 ("PARTIALLY_OBSERVED_BASE", ()))
                self.assertNotIn(job_a.job_id, repr(result))
                self.assertNotIn("separate secret beta scene", repr(result))
                self.assertNotIn("issuer independently selected run beta", repr(result))
                unseen.append(result)
            self.assertTrue(all(result == unseen[0] for result in unseen))
        self.assertEqual(alpha.get(job_a.job_id).state, "RUNNING")
        self.assertEqual(beta.get(job_b.job_id).state, "RUNNING")

    def test_queue_scene_changed_after_preview_does_not_publish_a_stale_runtime(self):
        compiled = rules.precheck(self.old.view, self.old.catalog)
        line_row = next(row for row in compiled["activations"] if row["rule_id"] == "line")
        req = from_activation(self.old.view.facts, self.old.generation, compiled, line_row,
                              owner="authorized checker", priority=4, budget_micros=10, estimate_micros=5)
        q = VerificationQueue(self.event.before, "old controller scene", generation=13)
        job = q.request(req)
        self.assertEqual(q.claim().job_id, job.job_id)
        run = joined.LiveRun("known runtime", "old controller scene", q)
        ticket = joined.IssuedTicket(job.job_id, req, run)
        original = evidence_delta.explain

        def concurrent_scene(*args, **kwargs):
            out = original(*args, **kwargs)
            # External controller changes its running state; the review
            # itself has no callback or authority to perform that action.
            q.refresh_generation(14, scene_ref="new controller scene")
            return out

        with patch.object(evidence_delta, "explain", side_effect=concurrent_scene):
            result = self.report(run=run, issued=(ticket,), observed_queue=q)
        self.assertEqual((result["policy_preview"]["queue_observation"],
                          result["policy_preview"]["running_observations"]), ("PARTIALLY_OBSERVED_BASE", ()))
        self.assertFalse(result["runtime_action_performed"])
        self.assertNotIn(job.job_id, repr(result))

    def test_late_old_pass_cannot_mask_a_fresh_authorized_fail_even_when_forecast_is_ready(self):
        old_check = rules.precheck(self.old.view, self.old.catalog)
        line_row = next(row for row in old_check["activations"] if row["rule_id"] == "line")
        q = VerificationQueue(self.event.before, "late test", generation=13)
        request = from_activation(q.snapshot, q.generation, old_check, line_row, owner="measure",
                                  priority=0, budget_micros=10, estimate_micros=5)
        q.request(request)
        job = q.claim()
        q.committed(self.event)
        late = CheckResult(self.event.before.revision, *request.key, "COMPLETED", "PASS",
                           ("intentionally late source",), input_hash=request.input_hash)
        self.assertEqual(q.finish(job.job_id, late), "stale_binding")
        before_archive = q.archive
        potentially_good = captured_receipts(self.new, namespace="hypothetical")
        new = replace(self.new, receipts=potentially_good)
        adverse = captured_receipts(self.new, adverse=("line",), namespace="actually observed")
        report = self.report(new=new, receipts=(captured_receipts(self.old), (late, *adverse)))
        detail = find(report, "line")
        self.assertTrue(detail["unchanged_input"])
        self.assertEqual(detail["current_evidence"]["verdict"], "FAIL")
        self.assertEqual(detail["current_evidence"]["ignored_wrong_binding"], 1)
        self.assertEqual((report["upstream_gate"], report["policy_preview"]["after"]["gate"]), ("BLOCKED", "READY"))
        self.assertEqual(report["policy_receipt_basis"]["after"], "DIFFERENT_FROM_ACTUAL")
        self.assertNotIn("intentionally late source", repr(report))
        self.assertEqual(q.archive, before_archive)

        stale_only = self.report(new=new, receipts=((), (late,)))
        self.assertEqual(find(stale_only, "line")["current_evidence"]["reason"], "stale_receipt")
        self.assertEqual(find(stale_only, "line")["disposition"], "RECHECK")

    def test_restart_fresh_signed_evidence_does_not_repair_a_separate_delivery_gap(self):
        fresh = capture(self.a, width=5)
        log = EventLog(self.a.snapshot())
        event = deliver(log, self.a, fresh)
        new = frame(fresh, policy, generation=14)
        old_received = captured_receipts(self.old)
        local = authority(log, event, self.old, new, prior=old_received)
        replay = EventLog.loads(log.dumps(), expected=local.checkpoint)
        missing = joined.review(replay, replay.events[-1], self.a, fresh, self.old, new,
                                authority=local, prior_receipts=old_received)
        self.assertEqual((missing["upstream_gate"], missing["delivery"]), ("BLOCKED", "NOT_SUPPLIED"))
        received = captured_receipts(new, namespace="restarted and verified at generation 14")
        restored = replace(local, after=replace(local.after, receipts_sha256=joined.receipt_set_fingerprint(received)))
        true_delivery = rule_inputs.committed(replay, replay.events[-1], self.a, fresh, policy, mode="run")
        delivery = json.loads(json.dumps(true_delivery))
        selected = next(item["scope"] for item in delivery["reconsider"] if item["rule_id"] == "line")
        malformed = delivery | {"reconsider": [item for item in delivery["reconsider"]
                                                if item["scope"] != selected]}
        def read(blob):
            return joined.review(replay, replay.events[-1], self.a, fresh, self.old, new, authority=restored,
                                 prior_receipts=old_received, current_receipts=received, delivered_incremental=blob)
        drift = read(malformed)
        okay = read(delivery)
        self.assertEqual((drift["upstream_gate"], drift["delivery"], drift["delivery_gate"]),
                         ("READY", "DRIFT", "BLOCKED"))
        self.assertEqual((okay["upstream_gate"], okay["delivery"], okay["delivery_gate"]),
                         ("READY", "MATCH", "READY"))
        line_now = find(drift, "line")
        self.assertEqual(line_now["current_evidence"]["verdict"], "PASS")
        self.assertIn(dict(reason="delivery_diff_missing", field="reconsider"), line_now["delivery_drift"])
        self.assertEqual((log.checkpoint, replay.checkpoint), (local.checkpoint, local.checkpoint))

    def test_new_hard_rule_and_same_scope_validator_replacement_use_each_side_key(self):
        prior_catalog = (*policy, replace(path, rule_id="obligation", validator="extra", hard=False))
        latest_catalog = (replace(port, version="2", validator="depth-with-new-contract", source="controlled:v2"),
                          line, path, replace(prior_catalog[-1], hard=True))
        old = frame(self.a, prior_catalog, generation=13, choices={"port": "AUTO"})
        now = frame(self.b, latest_catalog, generation=14, choices={"port": "AUTO"})
        result = self.report(old, now, receipts=(captured_receipts(old), ()))
        changed = find(result, "port")
        self.assertEqual((changed["prior"]["check_id"], changed["current"]["check_id"]),
                         ("depth", "depth-with-new-contract"))
        self.assertIn("rule_catalog_changed", changed["reasons"])
        self.assertEqual(changed["disposition"], "RECHECK")
        prior_effect, = [e for e in changed["policy_effects"] if e["kind"] == "withdrawn_obligations"]
        next_effect, = [e for e in changed["policy_effects"] if e["kind"] == "new_obligations"]
        self.assertEqual((prior_effect["sides"], prior_effect["item"]["check"][0]), (("before",), "depth"))
        self.assertEqual((next_effect["sides"], next_effect["item"]["check"][0]),
                         (("after",), "depth-with-new-contract"))
        added = find(result, "obligation")
        self.assertEqual((added["prior"]["hard"], added["current"]["hard"]), (False, True))
        self.assertIn("new_missing_required", {e["kind"] for e in added["policy_effects"]})
        self.assertNotEqual(result["current_catalog_hash"], result["previous_catalog_hash"])

    def test_same_check_and_scope_do_not_carry_a_receipt_across_catalog_version(self):
        after_catalog = (replace(port, version="2"), line, path)
        now = frame(self.b, after_catalog, generation=14)
        old_sig = next(r for r in captured_receipts(self.old) if r.check_id == port.validator)
        mislabeled = replace(old_sig, revision=self.event.after.revision)
        result = self.report(new=now, receipts=((old_sig,), (mislabeled,)))
        row = find(result, "port")
        self.assertEqual((row["prior"]["check_id"], row["prior"]["scope"]),
                         (row["current"]["check_id"], row["current"]["scope"]))
        self.assertEqual((row["prior"]["version"], row["current"]["version"]), ("1", "2"))
        self.assertNotEqual(row["prior"]["input_hash"], row["current"]["input_hash"])
        self.assertEqual(row["current_evidence"]["reason"], "stale_receipt")
        self.assertEqual(row["current_evidence"]["verdict"], "UNKNOWN")
        self.assertEqual(result["upstream_gate"], "BLOCKED")
        self.assertIn("rule_catalog_changed", row["reasons"])

    def test_mixed_views_directories_generations_and_receipt_sets_are_not_joined(self):
        pinned = authority(self.log, self.event, self.old, self.new)
        forged = replace(self.new.view, missing_collections=("concealed capture",))
        self.assertEqual(forged.facts.fingerprint, self.new.view.facts.fingerprint)
        for prior, tail, other in (
            (self.old, replace(self.new, view=forged), pinned),
            (self.old, replace(self.new, generation=15), pinned),
            (self.old, replace(self.new, view=replace(self.new.view, mode="sleep")), pinned),
            (replace(self.old, expected_catalog_hash="1" * 64), self.new, pinned),
            (self.old, self.new, replace(pinned, checkpoint="0" * 64)),
            (self.old, self.new, replace(pinned, project_id="another project")),
            (self.old, self.new, replace(pinned, domain="logical")),
        ):
            with (self.subTest(prior=prior.generation, tail=tail.generation, registry=other.domain),
                  patch.object(check_plan_delta, "preview", wraps=check_plan_delta.preview) as preview,
                  patch.object(evidence_delta, "explain", wraps=evidence_delta.explain) as explain):
                with self.assertRaises(ValueError):
                    self.report(prior, tail, registry=other)
                preview.assert_not_called()
                explain.assert_not_called()

        altered_catalog = replace(self.new, catalog=(replace(port, version="2"), line, path))
        with self.assertRaises(ValueError):
            self.report(new=altered_catalog, registry=pinned)
        with self.assertRaises(ValueError):
            self.report(registry=pinned, receipts=((), captured_receipts(self.new)))

    def test_logical_mode_comes_from_committed_view_not_a_label(self):
        before = channel("old", "run")
        after = channel("new", "sleep")
        log = EventLog(before.snapshot())
        event = deliver(log, before, after)
        logical = replace(port, domain="logical", selector=rules.Selector(roles=("channel",)),
                          modes=("run", "sleep"))
        old = frame(before, (logical,), generation=1)
        new = frame(after, (logical,), generation=2)
        give = authority(log, event, old, new)
        report = joined.review(log, event, before, after, old, new, authority=give)
        self.assertEqual((report["domain"], report["previous_mode"], report["mode"]),
                         ("logical", "run", "sleep"))
        former = find(report, "port", side="prior")
        current = find(report, "port")
        self.assertNotEqual(former["scope"], current["scope"])
        self.assertEqual(former["disposition"], "WITHDRAWN")
        self.assertEqual(current["disposition"], "RECHECK")
        self.assertIn("withdrawn_obligations", {e["kind"] for e in former["policy_effects"]})
        self.assertIn("new_obligations", {e["kind"] for e in current["policy_effects"]})
