"""Real check_plan and VerificationQueue, in-memory public synthetic workflows only."""
from dataclasses import replace
import json
from unittest import TestCase
from unittest.mock import patch

from forgepcb import check_plan, context_ledger, plan_queue_audit as audit, rules, verification_queue
from forgepcb.events import EngineeringEvent, Fact
from test_check_plan import keys, preference, receipt, rule, view
from test_check_plan_delta import key_of, project, source


def queue_for(plan):
    return verification_queue.VerificationQueue(plan.view.facts, "audited-test-scene",
                                                generation=plan.generation,
                                                namespace="synthetic-controller-A")


def authority(plan, queue, checks, issued=()):
    return audit.Authority(plan.view.facts.project_id, plan.view.facts.snapshot_kind,
                           audit.plan_digest(plan), "synthetic-controller-A", audit.queue_checkpoint(queue),
                           tuple(checks), tuple(i.fingerprint for i in issued))


def review(plan, queue, checks, issued=()):
    report = audit.audit(plan, queue, authority=authority(plan, queue, checks, issued), issued=issued)
    assert report["status"] == "AUDITED", report
    return report, {row["check"]: row for row in report["rows"]}


class PlanQueueAuditTests(TestCase):
    def setUp(self):
        self.board = view()
        self.catalog = (rule(), rule("advisory", hard=False, selector=rules.Selector(objects=("b",))))

    def new(self, *modes, **kwargs):
        return source(self.board, self.catalog, modes=modes, **kwargs)

    def test_posted_missing_and_disabled_optional_and_hard_keep_stage_barrier_readonly(self):
        plan = self.new((("width", "a"), "AUTO", {}), (("width", "b"), "MANUAL", {}),
                        (("advisory", "b"), "DISABLED", {}), triggers=(("width", "b"),))
        expected = project(plan)
        runtime = queue_for(plan)
        auto, = expected["auto_candidates"]
        manual, = expected["manual_candidates"]
        job = runtime.request(auto)  # real queue submission, not external execution
        advisory = key_of(plan, "advisory", "b")
        auth = authority(plan, runtime, (auto.key, manual.key, advisory))
        with (patch.object(check_plan, "project", wraps=check_plan.project) as engine,
              patch.object(verification_queue.VerificationQueue, "request") as request,
              patch.object(verification_queue.VerificationQueue, "claim") as claim,
              patch.object(verification_queue.VerificationQueue, "cancel") as cancel,
              patch.object(verification_queue.VerificationQueue, "finish") as finish,
              patch.object(context_ledger.Ledger, "_reserve") as reserve):
            outcome = audit.audit(plan, runtime, authority=auth)
        engine.assert_called_once()
        for forbidden in (request, claim, cancel, finish, reserve):
            forbidden.assert_not_called()
        self.assertEqual(audit.queue_checkpoint(runtime), auth.queue_sha256)
        self.assertEqual(outcome["upstream_gate"], "BLOCKED")
        rows = {r["check"]: r for r in outcome["rows"]}
        self.assertEqual((rows[auto.key]["submission"], rows[auto.key]["jobs"][0]["job_id"],
                          rows[auto.key]["jobs"][0]["state"]), ("POSTED", job.job_id, "QUEUED"))
        self.assertEqual((rows[manual.key]["submission"], rows[manual.key]["jobs"]), ("MISSING", ()))
        self.assertEqual((rows[advisory]["plan_reason"], rows[advisory]["submission"], rows[advisory]["jobs"]),
                         ("disabled", "NOT_EXPECTED", ()))

        a_disabled = self.new((("width", "a"), "DISABLED", {}), (("advisory", "b"), "DISABLED", {}))
        other = queue_for(a_disabled)
        report, observations = review(a_disabled, other, (auto.key, advisory))
        self.assertEqual(report["upstream_gate"], "BLOCKED")
        self.assertEqual((observations[auto.key]["hard_obligation"], observations[auto.key]["coverage_gap"],
                          observations[auto.key]["jobs"]), (True, "missing_receipt", ()))

    def test_actual_same_name_wrong_requester_cannot_cover_missing_request(self):
        plan = self.new((("width", "a"), "AUTO", {}))
        good, = project(plan)["auto_candidates"]
        other = replace(good, owner="same-visible-rule-foreign-requester")
        runtime = queue_for(plan)
        fake = runtime.request(other)
        self.assertEqual(good.key, other.key)
        self.assertEqual(good.estimate_micros, other.estimate_micros)
        denied, first = review(plan, runtime, (good.key,))
        self.assertEqual(first[good.key]["submission"], "MISSING")
        self.assertEqual(first[good.key]["jobs"][0]["match"], "REQUEST_MISMATCH")
        self.assertNotIn(other.owner, json.dumps(denied))
        posted = runtime.request(good)
        _, both = review(plan, runtime, (good.key,))
        rows = {r["job_id"]: r for r in both[good.key]["jobs"]}
        self.assertEqual(both[good.key]["submission"], "POSTED")
        self.assertEqual((rows[fake.job_id]["match"], rows[fake.job_id]["state"]), ("REQUEST_MISMATCH", "CANCELLED"))
        self.assertEqual(rows[posted.job_id]["match"], "MATCHED_REQUEST")

    def test_manual_trigger_consumed_retains_actual_claim_only_with_exact_issuance(self):
        initial = self.new((("width", "a"), "MANUAL", {}), triggers=(("width", "a"),))
        req, = project(initial)["manual_candidates"]
        pending = replace(initial, triggered=())
        stale = replace(pending.preferences[0], target=replace(pending.preferences[0].target, generation=9),
                        owner="wrong-old-preference")
        pending = replace(pending, preferences=(*pending.preferences, stale))
        runtime = queue_for(pending)
        submitted = runtime.request(req)
        claimed = runtime.claim()
        self.assertEqual(submitted.job_id, claimed.job_id)
        issued = audit.Issued(claimed.job_id, initial, req)
        _, preserved = review(pending, runtime, (req.key,), (issued,))
        current = preserved[req.key]
        self.assertEqual((current["plan_reason"], current["submission"]), ("manual_trigger_required", "NOT_EXPECTED"))
        job, = current["jobs"]
        self.assertEqual((job["state"], job["match"], job["independently_issued"]),
                         ("RUNNING", "EARLIER_MANUAL_ISSUANCE", True))
        _, unverified = review(pending, runtime, (req.key,))
        job, = unverified[req.key]["jobs"]
        self.assertEqual((job["state"], job["match"], job["independently_issued"]),
                         ("RUNNING", "MANUAL_AUTHORITY_UNVERIFIED", False))

        no_trigger = audit.Issued(claimed.job_id, pending, req)
        _, unsupported = review(pending, runtime, (req.key,), (no_trigger,))
        self.assertEqual(unsupported[req.key]["jobs"][0]["match"], "MANUAL_AUTHORITY_UNVERIFIED")
        # A true q.retry can create a second job, but a consumed earlier
        # trigger bound to the first job never authorizes the second.
        runtime.cancel(claimed.job_id)
        retried = runtime.request(req, retry=True)
        self.assertNotEqual(retried.job_id, claimed.job_id)
        _, repeated = review(pending, runtime, (req.key,), (issued,))
        first, second = repeated[req.key]["jobs"]
        self.assertEqual(first["match"], "EARLIER_MANUAL_ISSUANCE")
        self.assertEqual((second["match"], second["repeated_exact_request"]),
                         ("MANUAL_AUTHORITY_UNVERIFIED", True))

    def test_true_manual_trigger_refused_by_planner_budget_is_not_a_delivery_authority(self):
        allowed = self.new((("width", "a"), "MANUAL", {}), triggers=(("width", "a"),))
        req, = project(allowed)["manual_candidates"]
        refused = replace(allowed, budget=check_plan.DispatchBudget(0, 0))
        self.assertEqual(project(refused)["manual_candidates"], ())
        q = queue_for(refused)
        job = q.request(req)  # raw queue permits requests independently of planner ceilings
        outcome, rows = review(refused, q, (req.key,))
        self.assertEqual(outcome["upstream_gate"], "BLOCKED")
        self.assertEqual((rows[req.key]["submission"], rows[req.key]["plan_reason"]),
                         ("NOT_EXPECTED", "over_call_budget"))
        posted, = rows[req.key]["jobs"]
        self.assertEqual((posted["job_id"], posted["match"]),
                         (job.job_id, "MANUAL_NOT_AUTHORIZED_BY_PLAN"))

    def test_exact_runtime_epoch_must_be_proven_by_distinct_issued_record(self):
        plan = self.new((("width", "a"), "AUTO", {}))
        plain, = project(plan)["auto_candidates"]
        actual = replace(plain, runtime_epoch=9)
        runtime = queue_for(plan)
        job = runtime.request(actual)
        runtime.claim()
        _, unknown = review(plan, runtime, (actual.key,))
        self.assertEqual(unknown[actual.key]["submission"], "MISSING")
        exact = audit.Issued(job.job_id, plan, actual)
        _, known = review(plan, runtime, (actual.key,), (exact,))
        self.assertEqual(known[actual.key]["submission"], "POSTED")
        wrong = replace(exact, request=replace(actual, runtime_epoch=10))
        _, wrong_epoch = review(plan, runtime, (actual.key,), (wrong,))
        self.assertEqual(wrong_epoch[actual.key]["jobs"][0]["match"], "REQUEST_MISMATCH")
        swapped = replace(exact, request=replace(actual, owner="foreign-operator"))
        _, wrong_owner = review(plan, runtime, (actual.key,), (swapped,))
        self.assertEqual(wrong_owner[actual.key]["submission"], "MISSING")

    def test_distinct_repeated_jobs_are_not_same_job_merge_counts(self):
        plan = self.new((("width", "a"), "AUTO", {}))
        req, = project(plan)["auto_candidates"]
        runtime = queue_for(plan)
        job = runtime.request(req)
        self.assertEqual(runtime.request(req).job_id, job.job_id)
        self.assertEqual(runtime.request(req).merged, 2)
        _, first = review(plan, runtime, (req.key,))
        same, = first[req.key]["jobs"]
        self.assertEqual((first[req.key]["distinct_matching_jobs"], same["same_job_merges"],
                          same["repeated_exact_request"]), (1, 2, False))
        runtime.claim()
        runtime.cancel(job.job_id)
        next_ = runtime.request(req, retry=True)
        _, again = review(plan, runtime, (req.key,))
        one, two = again[req.key]["jobs"]
        self.assertEqual(again[req.key]["distinct_matching_jobs"], 2)
        self.assertEqual((one["match"], one["same_job_merges"]), ("MATCHED_REQUEST", 2))
        self.assertEqual((two["job_id"], two["match"], two["same_job_merges"],
                          two["repeated_exact_request"]), (next_.job_id, "REPEATED_EXACT_REQUEST", 0, True))

    def test_current_candidate_budget_wait_and_planner_budget_exclusion_are_separate(self):
        plan = self.new((("width", "a"), "AUTO", {"priority": 3}),
                        (("width", "b"), "AUTO", {"priority": 2}),
                        budget=check_plan.DispatchBudget(1, 20))
        runtime = queue_for(plan)
        first, = project(plan)["auto_candidates"]
        job = runtime.request(first)
        runtime.budget_available(job.job_id, False)
        self.assertIsNone(runtime.claim())
        latter = key_of(plan, "width", "b")
        report, rows = review(plan, runtime, (first.key, latter))
        self.assertEqual(rows[first.key]["submission"], "POSTED")
        self.assertEqual((rows[first.key]["jobs"][0]["state"], rows[first.key]["jobs"][0]["queue_reason"]),
                         ("WAITING", "budget_reservation_denied"))
        self.assertEqual(rows[latter]["plan_reason"], "over_call_budget")
        self.assertEqual((rows[latter]["submission"], rows[latter]["jobs"]), ("NOT_EXPECTED", ()))
        self.assertEqual(report["upstream_gate"], "BLOCKED")

    def test_older_cancelled_job_is_observed_and_does_not_cover_new_generation(self):
        before = self.new((("width", "a"), "AUTO", {}))
        req, = project(before)["auto_candidates"]
        runtime = queue_for(before)
        first = runtime.request(req)
        runtime.claim()
        record = audit.Issued(first.job_id, before, req)
        runtime.refresh_generation(2)
        fresh = self.new((("width", "a"), "AUTO", {}), generation=2)
        report, rows = review(fresh, runtime, (req.key,), (record,))
        self.assertEqual(report["generation"], 2)
        self.assertEqual(rows[req.key]["submission"], "MISSING")
        old, = rows[req.key]["jobs"]
        self.assertEqual((old["generation"], old["state"], old["match"], old["independently_issued"]),
                         (1, "CANCELLED", "OTHER_GENERATION", True))
        with self.assertRaises(ValueError):
            runtime.request(req)
        new, = project(fresh)["auto_candidates"]
        runtime.request(new)
        _, later = review(fresh, runtime, (req.key,), (record,))
        self.assertEqual(later[req.key]["submission"], "POSTED")

    def test_inherited_merge_counter_is_not_new_generation_repeated_delivery(self):
        before = self.new((("width", "a"), "AUTO", {}))
        req, = project(before)["auto_candidates"]
        q = queue_for(before)
        initial = q.request(req)
        self.assertEqual(q.request(req).merged, 1)
        b = replace(self.board, facts=replace(self.board.facts, revision="rev-2",
                                             facts=(Fact("a", "new-fact", ()), Fact("b", "b-observed", ()))))
        q.committed(EngineeringEvent("event", "edit", 1, "edit", self.board.facts, b.facts))
        after = source(b, self.catalog, modes=((("width", "a"), "AUTO", {}),), generation=2)
        next_req, = project(after)["auto_candidates"]
        following = q.request(next_req)
        self.assertEqual(following.merged, 2)
        _, seen = review(after, q, (req.key,))
        latest = seen[req.key]["jobs"][1]
        self.assertEqual((latest["same_job_merges"], latest["repeated_exact_request"]), (0, False))
        q.request(next_req)
        _, seen = review(after, q, (req.key,))
        old, new = seen[req.key]["jobs"]
        self.assertEqual((old["job_id"], old["match"], old["same_job_merges"]),
                         (initial.job_id, "OTHER_GENERATION", 1))
        self.assertEqual((new["job_id"], new["match"], new["same_job_merges"]),
                         (following.job_id, "MATCHED_REQUEST", 1))

    def test_unknown_applicability_and_late_inapplicable_queue_entry_cannot_imply_coverage(self):
        found = view(a_role=None, b_role="power")
        required = rule(require_match=False)
        catalog = (required,)
        plan = source(found, catalog, modes=((("width", "a"), "AUTO", {}),))
        check = key_of(plan, "width", "a")
        q = queue_for(plan)
        _, rows = review(plan, q, (check,))
        self.assertEqual((rows[check]["plan_reason"], rows[check]["coverage_gap"],
                          rows[check]["hard_obligation"]), ("applicability_undetermined", "waiting_for_inputs", True))
        earlier = source(self.board, catalog, modes=((("width", "a"), "AUTO", {}),))
        unauthorized, = project(earlier)["auto_candidates"]
        self.assertEqual(unauthorized.key, check)
        q.request(unauthorized)
        outcome, rows = review(plan, q, (check,))
        self.assertEqual((outcome["upstream_gate"], rows[check]["plan_reason"],
                          rows[check]["jobs"][0]["match"]),
                         ("BLOCKED", "applicability_undetermined", "NOT_SELECTED"))

    def test_bindings_are_required_and_unknown_does_not_claim_zero_dispatch(self):
        plan = self.new((("width", "a"), "AUTO", {}))
        req, = project(plan)["auto_candidates"]
        q = queue_for(plan)
        pin = authority(plan, q, (req.key,))
        different = verification_queue.VerificationQueue(q.snapshot, "audited-test-scene",
                                                          namespace="synthetic-controller-B")
        result = audit.audit(plan, different, authority=pin)
        self.assertEqual((result["status"], result["reason"], result["rows"]),
                         ("UNKNOWN", "queue_head_mismatch", ()))
        job = q.request(req)
        result = audit.audit(plan, q, authority=pin)
        self.assertEqual(result["reason"], "queue_observation_unverified")
        current = authority(plan, q, (req.key,))
        altered = replace(plan, budget=check_plan.DispatchBudget(0, 0))
        self.assertEqual(audit.audit(altered, q, authority=current)["reason"], "plan_binding_mismatch")
        issued = audit.Issued(job.job_id, plan, req)
        self.assertEqual(audit.audit(plan, q, authority=current, issued=(issued,))["reason"],
                         "issuance_binding_mismatch")
        later = replace(self.board.facts, revision="rev-3", facts=(Fact("a", "new", ()), Fact("b", "b", ())))
        with self.assertRaises(ValueError):
            q.committed(EngineeringEvent("gap", "change", 2, "cause", self.board.facts, later))
        result = audit.audit(plan, q, authority=authority(plan, q, (req.key,)))
        self.assertEqual((result["reason"], result["rows"]), ("queue_observation_unverified", ()))

    def test_accepted_and_referenced_are_queue_facts_not_new_authorization(self):
        start = self.new((("width", "a"), "AUTO", {}))
        req, = project(start)["auto_candidates"]
        q = queue_for(start)
        original = q.request(req)
        q.claim()
        old_act = next(r for r in rules.precheck(self.board, self.catalog)["activations"]
                       if r["scope"] == req.binding.scope)
        positive = receipt(old_act)
        self.assertEqual(q.finish(original.job_id, positive), "ACCEPTED")
        after = replace(start, receipts=(positive,))
        outcome, rows = review(after, q, (req.key,))
        self.assertEqual(rows[req.key]["plan_reason"], "already_covered")
        self.assertEqual(rows[req.key]["jobs"][0]["state"], "DONE")
        self.assertFalse(rows[req.key]["jobs"][0]["independently_issued"])
        self.assertIsNone(rows[req.key]["coverage_gap"])
        self.assertEqual(outcome["upstream_gate"], "BLOCKED")  # another hard scope still lacks evidence
        self.assertNotIn(positive.evidence[0], json.dumps(outcome))

        # Reuse follows the actual queue reference path, not a second claim.
        independent = replace(self.board, facts=replace(self.board.facts, revision="rev-2",
                                                       facts=(Fact("a", "a-observed", ()),
                                                              Fact("b", "changed-unrelated", ()))))
        q.committed(EngineeringEvent("title-event", "title-edit", 1, "edit",
                                    self.board.facts, independent.facts))
        next_plan = source(independent, self.catalog, generation=2,
                           modes=((("width", "a"), "AUTO", {}),))
        new, = project(next_plan)["auto_candidates"]
        target = q.request(new)
        self.assertTrue(q.reference(original.job_id, target.job_id))
        _, rows = review(next_plan, q, (new.key,))
        self.assertEqual(rows[new.key]["submission"], "POSTED")
        referenced = rows[new.key]["jobs"][-1]
        self.assertEqual((referenced["job_id"], referenced["state"], referenced["match"]),
                         (target.job_id, "REFERENCED", "MATCHED_REQUEST"))
        self.assertIsNone(q.claim())
