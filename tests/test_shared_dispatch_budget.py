"""Actual check-plan inputs, explicit execution alternatives and local queue witnesses."""
from dataclasses import replace
from unittest import TestCase
from unittest.mock import patch

from forgepcb import check_plan, events, plan_queue_audit, rules, shared_dispatch_budget as shared
from forgepcb.check_plan_delta import PlanInput
from forgepcb.verification_queue import VerificationQueue


PROJECT, REVISION, DOMAIN = "shared-estimate-fixture", "reviewed-revision", "native"
ACCOUNT = shared.Account(PROJECT, REVISION, "one-session-pool", "CNY", "approved verification")
LIVE = shared.Window(10, 30)
OBJECT = "copper/explicit-trace"
ROLE, SCENE, NAMESPACE = "fixture quality role", "independent scene", "trusted local queue"


def make_plan(label, *, mode="run", estimate=6, generation=7, revision=REVISION, account=ACCOUNT,
              owner="synthetic checker", execution="AUTO", approval=True, hard=True, local_ceiling=100):
    facts = events.Snapshot(PROJECT, revision, DOMAIN, (events.Fact(OBJECT, "verified trace", ()),
                                                        events.Fact("title", "caption:" + revision, ())))
    view = rules.View(facts, mode, (rules.Subject(OBJECT, "trace", (), (rules.Fragment("whole", "interior", "top"),)),))
    rule = rules.Rule("reviewed-width", "v1", "fixed public policy", rules.Selector(objects=(OBJECT,)),
                      (mode,), DOMAIN, "width", "nm", rules.Interval(1, 10), "width-check", "checker-v1", hard=hard)
    compiled = rules.precheck(view, (rule,))
    row, = compiled["activations"]
    key = check_plan.activation_key(compiled, row, generation=generation)
    preference = check_plan.ExecutionPreference(key, execution, owner=owner, budget_micros=100,
                                               estimate_micros=estimate)
    invoked = (key,) if execution == "MANUAL" and approval else ()
    input_ = PlanInput(view, (rule,), compiled["catalog_hash"], generation, (preference,), invoked,
                       check_plan.DispatchBudget(10, local_ceiling), receipts=())
    where = shared.Route(mode, DOMAIN, SCENE, ROLE, NAMESPACE)
    return shared.Plan(label, account, where, input_)


def real_plan(plan):
    source = plan.source
    return check_plan.project(source.view, source.catalog, expected_catalog_hash=source.expected_catalog_hash,
                              generation=source.generation, preferences=source.preferences,
                              triggered=source.triggered, budget=source.budget, exceptions=source.exceptions,
                              receipts=source.receipts)


def only_request(plan):
    selected = real_plan(plan)
    request, = (*selected["auto_candidates"], *selected["manual_candidates"])
    return request


def permit(plan, validity=LIVE):
    return shared.Grant(plan.plan_id, plan.account, plan.route, plan_queue_audit.plan_digest(plan.source), validity)


def trusted(plans, *groups, calls=10, cost=100, **changes):
    if not groups:
        groups = (shared.Group("observed execution window", tuple(plan.plan_id for plan in plans), True),)
    fields = dict(account=ACCOUNT, budget=check_plan.DispatchBudget(calls, cost), at=20, validity=LIVE,
                  groups=groups, exhaustive=True, grants=tuple(map(permit, plans)))
    return shared.Authority(**(fields | changes))


def bind_queue(authority, queue, *plans):
    names = {plan.plan_id for plan in plans}
    return replace(authority, grants=tuple(replace(g, queue=queue) if g.plan_id in names else g
                                           for g in authority.grants))


def budgets(report):
    return (report["status"], report["calls_lower"], report["calls_upper"],
            report["estimate_lower_micros"], report["estimate_upper_micros"])


def queue_for(plan):
    return VerificationQueue(plan.source.view.facts, plan.route.scene, generation=plan.source.generation,
                             namespace=plan.route.queue_namespace)


def witnessed(authority, members, plan, queue, job):
    return shared.Merge(authority.groups[0].group_id, authority.account, members,
                        shared.request_fingerprint(only_request(plan)), queue,
                        plan_queue_audit.queue_checkpoint(queue), job.job_id, LIVE)


class SharedDispatchBudgetTests(TestCase):
    def assert_read_only(self, out):
        self.assertIsNone(out["actual_spend_micros"])
        self.assertFalse(out["authorizes_dispatch"])
        self.assertFalse(out["authorizes_reservation"])

    def test_true_coexistence_exceeds_shared_budget_and_explicit_alternatives_are_not_summed(self):
        first, second = make_plan("run check"), make_plan("startup check", mode="startup")
        for plan in (first, second):
            upstream = real_plan(plan)
            self.assertEqual((upstream["budget"]["candidate_calls"],
                              upstream["budget"]["candidate_estimate_micros"], upstream["upstream_gate"]),
                             (1, 6, "BLOCKED"))
        self.assertNotEqual(only_request(first).key, only_request(second).key)
        together = trusted((first, second), calls=1, cost=10)
        self.assertEqual(budgets(shared.evaluate((first, second), authority=together)), ("REJECT", 2, 2, 12, 12))
        exclusive = trusted((first, second), shared.Group("one allowed run alternative", ("run check",), True),
                            shared.Group("one allowed boot alternative", ("startup check",), True), calls=1, cost=10)
        out = shared.evaluate((first, second), authority=exclusive)
        self.assertEqual(budgets(out), ("WITHIN_ESTIMATE", 1, 1, 6, 6))
        self.assertEqual(out, shared.evaluate((second, first), authority=replace(
            exclusive, groups=tuple(reversed(exclusive.groups)), grants=tuple(reversed(exclusive.grants)))))
        self.assertEqual(budgets(shared.evaluate((first, second), authority=replace(exclusive, exhaustive=False))),
                         ("UNKNOWN", 1, None, 6, None))
        self.assert_read_only(out)

    def test_exact_duplicate_range_only_shrinks_after_actual_same_job_and_independent_witness(self):
        first = make_plan("origin one")
        # The other independently fixed plan produces the identical complete
        # descriptor, not a request matched only by labels or fee.
        second = replace(first, plan_id="origin two")
        req = only_request(first)
        self.assertEqual(req, only_request(second))
        authority = trusted((first, second), calls=1, cost=6)
        no_proof = shared.evaluate((first, second), authority=authority)
        self.assertEqual(budgets(no_proof), ("UNKNOWN", 1, 2, 6, 12))
        queue = queue_for(first)
        bound = bind_queue(authority, queue, first, second)
        one = queue.request(req)
        once = witnessed(authority, (first.plan_id, second.plan_id), first, queue, one)
        self.assertEqual(shared.evaluate((first, second), authority=replace(bound, merges=(once,))), no_proof)
        both = queue.request(only_request(second))
        self.assertEqual((both.job_id, both.merged), (one.job_id, 1))
        proof = witnessed(authority, (first.plan_id, second.plan_id), first, queue, both)
        trusted_with_merge = replace(bound, merges=(proof,))
        before = plan_queue_audit.queue_checkpoint(queue), queue.notifications, queue.archive
        with (patch.object(plan_queue_audit, "audit", wraps=plan_queue_audit.audit) as audit,
              patch.object(VerificationQueue, "request", side_effect=AssertionError("no dispatch")),
              patch.object(VerificationQueue, "claim", side_effect=AssertionError("no dispatch"))):
            observed = shared.evaluate((first, second), authority=trusted_with_merge)
        audit.assert_called_once()
        self.assertEqual(budgets(observed), ("WITHIN_ESTIMATE", 1, 1, 6, 6))
        self.assertEqual((plan_queue_audit.queue_checkpoint(queue), queue.notifications, queue.archive), before)
        self.assert_read_only(observed)
        for proof_variant in (
                once, replace(proof, validity=shared.Window(10, 20)),
                replace(proof, validity=replace(LIVE, withdrawn=True)),
                replace(proof, job_id="a" * 64), replace(proof, group_id="unrelated window"),
                replace(proof, account=replace(ACCOUNT, currency="USD")),
                replace(proof, members=(first.plan_id, "unrelated member"))):
            with self.subTest(proof=proof_variant):
                self.assertEqual(shared.evaluate((first, second), authority=replace(bound, merges=(proof_variant,))),
                                 no_proof)
        for private in (req.input_hash, "origin one", "origin two", proof.queue_sha256, proof.job_id):
            self.assertNotIn(private, repr(observed))

    def test_identical_queue_labels_job_ids_and_bytes_are_not_live_run_identity(self):
        first = make_plan("one admitted occurrence")
        second = replace(first, plan_id="another admitted occurrence")
        spec = only_request(first)
        a, b = queue_for(first), queue_for(first)
        self.assertIsNot(a, b)
        a.request(spec)
        b.request(spec)
        j_a, j_b = a.request(spec), b.request(spec)
        self.assertEqual(j_a.job_id, j_b.job_id)
        self.assertEqual(plan_queue_audit.queue_checkpoint(a), plan_queue_audit.queue_checkpoint(b))
        declared = trusted((first, second), calls=1, cost=6)

        # Both independently owned queues exist, possibly already merging
        # other repeat submissions. Same checkpoint/hash does not merge runs.
        owned = bind_queue(bind_queue(declared, a, first), b, second)
        transplant = witnessed(owned, (first.plan_id, second.plan_id), first, a, j_a)
        out = shared.evaluate((first, second), authority=replace(owned, merges=(transplant,)))
        self.assertEqual(budgets(out), ("REJECT", 2, 2, 12, 12))
        # Proof captured on B cannot lower the upper bound of members that
        # have both been independently placed on A.
        same_run = bind_queue(declared, a, first, second)
        wrong_object = replace(transplant, queue=b)
        out = shared.evaluate((first, second), authority=replace(same_run, merges=(wrong_object,)))
        self.assertEqual(budgets(out), ("UNKNOWN", 1, 2, 6, 12))
        out = shared.evaluate((first, second), authority=replace(same_run, merges=(transplant,)))
        self.assertEqual(budgets(out), ("WITHIN_ESTIMATE", 1, 1, 6, 6))

    def test_same_labels_zero_cost_do_not_merge_other_generations_roles_or_scenes(self):
        first = make_plan("first", estimate=0)
        q = queue_for(first)
        q.request(only_request(first))
        same_job = q.request(only_request(first))
        alternatives = (
            make_plan("second", estimate=0, generation=8),
            replace(first, plan_id="second", route=replace(first.route, role="different independent role")),
            replace(first, plan_id="second", route=replace(first.route, scene="different scene")),
            replace(first, plan_id="second", route=replace(first.route, runtime_epoch=2)),
            make_plan("second", estimate=0, owner="different checker owner"),
        )
        for second in alternatives:
            with self.subTest(route=second.route, generation=second.source.generation):
                authority = bind_queue(trusted((first, second), calls=1, cost=0), q, first, second)
                wrong_merge = witnessed(authority, (first.plan_id, second.plan_id), first, q, same_job)
                observed = shared.evaluate((first, second), authority=replace(authority, merges=(wrong_merge,)))
                self.assertEqual(budgets(observed), ("REJECT", 2, 2, 0, 0))
                self.assert_read_only(observed)
        one = shared.evaluate((first,), authority=trusted((first,), calls=0, cost=0))
        self.assertEqual(budgets(one), ("REJECT", 1, 1, 0, 0))

    def test_unsupported_estimate_keeps_known_call_and_cost_bounds_without_erasing_hard_overrun(self):
        a = make_plan("run known", estimate=5)
        b = make_plan("startup known", mode="startup", estimate=5)
        c = make_plan("maintenance not yet estimated", mode="maintenance", estimate=None)
        actual = real_plan(c)
        self.assertEqual(actual["auto_candidates"], ())
        self.assertEqual([row["reason"] for row in actual["exclusions"]], ["missing_estimate"])
        incompatible_cost = shared.evaluate((a, c), authority=trusted((a, c), calls=5, cost=9))
        self.assertEqual(budgets(incompatible_cost), ("UNKNOWN", 1, 2, 5, None))
        all_ = shared.evaluate((a, b, c), authority=trusted((a, b, c), calls=5, cost=9))
        self.assertEqual(budgets(all_), ("REJECT", 2, 3, 10, None))
        self.assertTrue(all_["groups"][0]["visible_required_not_planned"])

        skipped_locally = make_plan("blocked by own plan budget", mode="maintenance", estimate=8, local_ceiling=7)
        self.assertEqual(real_plan(skipped_locally)["exclusions"][0]["reason"], "over_cost_budget")
        local_unknown = shared.evaluate((a, skipped_locally), authority=trusted((a, skipped_locally)))
        self.assertEqual(budgets(local_unknown), ("UNKNOWN", 1, None, 5, None))
        self.assertTrue(local_unknown["groups"][0]["visible_required_not_planned"])

    def test_manual_not_triggered_and_disabled_hard_keep_obligation_without_consuming_forecast(self):
        manual = make_plan("manual candidate", mode="service", estimate=4, execution="MANUAL", approval=False)
        disabled = make_plan("required disabled", mode="start", execution="DISABLED")
        optional = make_plan("optional disabled", mode="run", execution="DISABLED", hard=False)
        self.assertEqual(len(real_plan(manual)["manual_pending"]), 1)
        self.assertEqual(len(real_plan(disabled)["obligations"]), 1)
        for p in (disabled, manual, optional):
            out = shared.evaluate((p,), authority=trusted((p,), calls=0, cost=0))
            self.assertEqual(budgets(out), ("WITHIN_ESTIMATE", 0, 0, 0, 0))
            self.assertEqual(out["groups"][0]["visible_required_not_planned"], p is not optional)
            self.assert_read_only(out)
        manual = make_plan("manual candidate", mode="service", estimate=4, execution="MANUAL", approval=True)
        out = shared.evaluate((manual,), authority=trusted((manual,), calls=1, cost=3))
        self.assertEqual(budgets(out), ("REJECT", 1, 1, 4, 4))
        self.assertFalse(out["groups"][0]["visible_required_not_planned"])

    def test_expired_revoked_or_foreign_declarations_do_not_influence_the_visible_projection(self):
        a = make_plan("permitted", estimate=6)
        b = make_plan("hidden distinct plan", mode="startup", estimate=73)
        policy = trusted((a, b), calls=1, cost=5)
        for rejected in (
                permit(b, shared.Window(10, 20)), permit(b, replace(LIVE, withdrawn=True)),
                replace(permit(b), account=replace(ACCOUNT, currency="USD")),
                replace(permit(b), account=replace(ACCOUNT, purpose="a different purpose")),
                replace(permit(b), route=replace(b.route, scene="unapproved scene")),
                replace(permit(b), input_sha256="a" * 64)):
            with self.subTest(grant=rejected):
                authority = replace(policy, grants=(permit(a), rejected))
                known = shared.evaluate((a,), authority=authority)
                self.assertEqual(budgets(known), ("REJECT", 1, None, 6, None))
                out = shared.evaluate((b, a), authority=authority)
                self.assertEqual(out, known)
                self.assertNotIn("hidden distinct plan", repr(out))
                self.assertNotIn("73", repr(out))
        fx = replace(ACCOUNT, currency="USD")
        foreign_a = replace(a, account=fx)
        no_conversion = shared.evaluate((foreign_a,), authority=replace(
            trusted((a,)), account=fx))
        self.assertEqual(budgets(no_conversion), ("UNKNOWN", None, None, None, None))
        withdrawn = shared.evaluate((a, b), authority=replace(policy, validity=replace(LIVE, withdrawn=True)))
        self.assertEqual((withdrawn["status"], withdrawn["groups"], withdrawn["currency"]), ("UNKNOWN", (), None))

    def test_old_generation_merge_count_carry_does_not_prove_actual_current_coalescence(self):
        old = make_plan("old history", revision="prior-revision", generation=6)
        now = make_plan("current one", generation=7)
        other = replace(now, plan_id="current two")
        queue = queue_for(old)
        pending = queue.request(only_request(old))
        event = events.EngineeringEvent("change-title", "actual-commit", 1, "caption", queue.snapshot,
                                        now.source.view.facts)
        queue.committed(event)
        self.assertEqual(queue.get(pending.job_id).state, "STALE")
        only = queue.request(only_request(now))
        self.assertEqual(only.merged, 1)  # carry, not a second current submit
        permit_all = bind_queue(trusted((now, other), calls=1, cost=6), queue, now, other)
        old_carry = witnessed(permit_all, (now.plan_id, other.plan_id), now, queue, only)
        outcome = shared.evaluate((now, other), authority=replace(permit_all, merges=(old_carry,)))
        self.assertEqual(budgets(outcome), ("UNKNOWN", 1, 2, 6, 12))
        true_merge = queue.request(only_request(other))
        actual = witnessed(permit_all, (now.plan_id, other.plan_id), now, queue, true_merge)
        self.assertEqual(budgets(shared.evaluate((now, other), authority=replace(permit_all, merges=(actual,)))),
                         ("WITHIN_ESTIMATE", 1, 1, 6, 6))
