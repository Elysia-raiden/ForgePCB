"""Z01: fixed real planning window, independent authorized plans, no dispatch."""
from dataclasses import replace
import sys
import unittest

from forgepcb import check_plan, plan_pressure, plan_queue_audit, rules
from forgepcb import shared_dispatch_budget as shared
from forgepcb.check_plan_delta import PlanInput
from forgepcb.context_ledger import Ledger
from forgepcb.events import Fact, Snapshot
from forgepcb.project import canonical
from forgepcb.verification_queue import VerificationQueue


ACCOUNT = shared.Account("synthetic review fixture", "accepted sample version", "review estimates only",
                         "CNY", "software comparison")
MODE, DOMAIN = "review", "logical"
ROUTE = shared.Route(MODE, DOMAIN, "known static scene", "fixture controller", "empty review queue")
WINDOW = shared.Window(10, 30)
CAP = check_plan.DispatchBudget(3, 10)
MANUAL, EXISTING, OPTIONAL = "manual safeguard", "existing mandatory", "background diagnostic"
GROUP = shared.Group("same fixed window", (MANUAL, EXISTING, OPTIONAL), True)
OBJECT = "fixture-input"
VIEW = rules.View(Snapshot(ACCOUNT.project, ACCOUNT.revision, DOMAIN, (
    Fact(OBJECT, "independent synthetic observation", ()),
)), MODE, (rules.Subject(OBJECT, "public fixture", (), (rules.Fragment("complete-fixture"),)),))
GENERATION = 5


def fixture_plan(name, *, execution, estimate, trigger=False):
    rule = rules.Rule(name, "reviewed-r1", "independent synthetic requirement",
                      rules.Selector(objects=(OBJECT,)), (MODE,), DOMAIN, "inputs", "count",
                      rules.Interval(1, 1), "review-" + name, "1", hard=name != OPTIONAL)
    compiled = rules.precheck(VIEW, (rule,))
    row, = compiled["activations"]
    key = check_plan.activation_key(compiled, row, generation=GENERATION)
    choice = check_plan.ExecutionPreference(key, execution, "fixture assessor",
                                           budget_micros=25, estimate_micros=estimate)
    fixed = PlanInput(VIEW, (rule,), compiled["catalog_hash"], GENERATION,
                      (choice,), (key,) if trigger else (), check_plan.DispatchBudget(3, 25),
                      receipts=())
    return shared.Plan(name, ACCOUNT, ROUTE, fixed)


def scoped_read_grants(plans):
    # The fixture control plane pre-pins only the submitted complete PlanInput
    # records. This neither authorizes dispatch nor registers any real grant.
    return tuple(shared.Grant(plan.plan_id, plan.account, plan.route,
                             plan_queue_audit.plan_digest(plan.source), WINDOW) for plan in plans)


def by_name(report):
    return {row["plan"]: row for row in report["plans"]}


def totals(forecast):
    return tuple(forecast[k] for k in ("status", "calls_lower", "calls_upper",
                                       "estimate_lower_micros", "estimate_upper_micros"))


_SIDE_EFFECTS = {getattr(VerificationQueue, name).__code__: name
                 for name in ("request", "claim", "cancel", "finish", "reference")}
_SIDE_EFFECTS.update({getattr(Ledger, name).__code__: name for name in ("_reserve", "_finish")})


class PlanPressurePermissionFlowTests(unittest.TestCase):
    def evaluate(self, plans, *, grants=None):
        if grants is None:
            grants = scoped_read_grants(plans)
        scope = shared.Authority(ACCOUNT, CAP, 20, WINDOW, (GROUP,), True, grants)
        q = VerificationQueue(VIEW.facts, ROUTE.scene, generation=GENERATION, namespace=ROUTE.queue_namespace)
        checkpoint = plan_queue_audit.queue_checkpoint(q)
        by_grant = {g.plan_id: g for g in grants}
        planned, audited = {}, {}

        calls, previous_profile = [], sys.getprofile()

        def profile(frame, event, arg):
            if event == "call" and frame.f_code in _SIDE_EFFECTS:
                calls.append(_SIDE_EFFECTS[frame.f_code])

        sys.setprofile(profile)
        try:
            forecast = shared.evaluate(plans, authority=scope)
            report = plan_pressure.explain(plans, authority=scope)
            for plan in plans:
                s = plan.source
                existing = check_plan.project(s.view, s.catalog, expected_catalog_hash=s.expected_catalog_hash,
                                              generation=s.generation, preferences=s.preferences,
                                              triggered=s.triggered, budget=s.budget, receipts=s.receipts)
                key, = (pref.target for pref in s.preferences)
                independent = plan_queue_audit.Authority(
                    ACCOUNT.project, DOMAIN, by_grant[plan.plan_id].input_sha256,
                    ROUTE.queue_namespace, checkpoint, ((key.check_id, key.scope),))
                observed = plan_queue_audit.audit(s, q, authority=independent)
                planned[plan.plan_id], audited[plan.plan_id] = existing, observed
        finally:
            sys.setprofile(previous_profile)
        self.assertEqual(calls, [], "an explanation must neither dispatch nor reserve or settle")
        self.assertEqual((plan_queue_audit.queue_checkpoint(q), q.notifications, q.archive),
                         (checkpoint, (), ()))
        for payload in (forecast, report):
            self.assertIsNone(payload["actual_spend_micros"])
            self.assertFalse(payload["authorizes_dispatch"])
            self.assertFalse(payload["authorizes_reservation"])
        self.assertEqual(report["dispatch_forecast"], forecast["status"])
        for local in report["plans"]:
            self.assertEqual(local["upstream_gate"], planned[local["plan"]]["upstream_gate"])
        for name, audit in audited.items():
            self.assertEqual(audit["status"], "AUDITED")
            row, = audit["rows"]
            self.assertFalse(row["jobs"])
            self.assertEqual(row["hard_obligation"], name != OPTIONAL)
            self.assertEqual(row["coverage_gap"], None if name == OPTIONAL else "missing_receipt")
            self.assertEqual(audit["upstream_gate"], "NOT_REQUESTED" if name == OPTIONAL else "BLOCKED")
        return forecast, report, planned, audited

    def scenario(self, *, manual_call=True, manual_policy="MANUAL", manual_estimate=6,
                 background_policy="MANUAL"):
        return (fixture_plan(MANUAL, execution=manual_policy, estimate=manual_estimate, trigger=manual_call),
                fixture_plan(EXISTING, execution="AUTO", estimate=4),
                fixture_plan(OPTIONAL, execution=background_policy, estimate=2))

    def test_fixed_window_exact_or_background_overrun_does_not_erase_manual_obligation(self):
        waiting_sources = self.scenario(manual_call=False)
        starting_sources = self.scenario()
        self.assertEqual(starting_sources[1:], waiting_sources[1:])
        self.assertEqual(replace(starting_sources[0].source, triggered=()), waiting_sources[0].source)
        waiting, waiting_why, plans_before, _ = self.evaluate(waiting_sources)
        self.assertEqual(totals(waiting), ("WITHIN_ESTIMATE", 1, 1, 4, 4))
        self.assertEqual(waiting_why["status"], "UNKNOWN")
        self.assertEqual(by_name(waiting_why)[MANUAL]["evidence_gaps"][0]["reason"], "manual_trigger_required")
        self.assertEqual(len(plans_before[MANUAL]["obligations"]), 1)
        self.assertFalse(plans_before[MANUAL]["manual_candidates"])

        forecast, fit, selected, audit = self.evaluate(starting_sources)
        self.assertEqual(totals(forecast), ("WITHIN_ESTIMATE", 2, 2, 10, 10))
        self.assertEqual(fit["status"], "NO_PRESSURE_WITNESSED")
        self.assertEqual(selected[MANUAL]["obligations"], plans_before[MANUAL]["obligations"])
        request, = selected[MANUAL]["manual_candidates"]
        self.assertEqual((request.estimate_micros, audit[MANUAL]["rows"][0]["submission"]), (6, "MISSING"))
        self.assertFalse(fit["groups"][0]["witnesses"])

        # Only the optional plan starts in this legitimate configuration.
        more_sources = self.scenario(background_policy="AUTO")
        self.assertEqual(more_sources[:2], starting_sources[:2])
        forecast, combined, some, checked = self.evaluate(more_sources)
        self.assertEqual(totals(forecast), ("REJECT", 3, 3, 12, 12))
        self.assertEqual(combined["status"], "NO_PRESSURE_WITNESSED")
        self.assertFalse(combined["groups"][0]["witnesses"])
        self.assertFalse(some[OPTIONAL]["obligations"])
        self.assertEqual(some[MANUAL]["obligations"], selected[MANUAL]["obligations"])
        self.assertFalse(checked[OPTIONAL]["rows"][0]["jobs"])

        # Explicitly declining automatic launch does not satisfy the rule
        # and is not an implicit recommendation to remove the obligation.
        disabled_sources = self.scenario(manual_call=False, manual_policy="DISABLED")
        forecast, disabled, policies, audits = self.evaluate(disabled_sources)
        self.assertEqual(totals(forecast), ("WITHIN_ESTIMATE", 1, 1, 4, 4))
        self.assertEqual(len(policies[MANUAL]["obligations"]), 1)
        self.assertEqual(audits[MANUAL]["rows"][0]["coverage_gap"], "missing_receipt")
        self.assertEqual(by_name(disabled)[MANUAL]["evidence_gaps"][0]["reason"], "disabled")
        self.assertEqual(disabled["status"], "UNKNOWN")

    def test_independent_approved_hard_estimate_exceeds_same_cap(self):
        baseline = self.scenario()
        alternatives = self.scenario(manual_estimate=7)
        self.assertEqual(alternatives[1:], baseline[1:])
        prior, = baseline[0].source.preferences
        self.assertEqual(replace(alternatives[0].source, preferences=(prior,)), baseline[0].source)
        forecast, explanation, _, actual = self.evaluate(alternatives)
        self.assertEqual(totals(forecast), ("REJECT", 2, 2, 11, 11))
        self.assertEqual(explanation["status"], "PRESSURE")
        witness, = explanation["groups"][0]["witnesses"]
        self.assertEqual((witness["axis"], witness["limit"], witness["lower"]), ("estimate_micros", 10, 11))
        costs = {r["plan"]: r["estimate_micros"] for r in witness["contributors"]}
        self.assertEqual(costs, {MANUAL: 7, EXISTING: 4})
        self.assertGreater(sum(costs.values()), CAP.max_cost_micros)
        for omitted in costs:
            self.assertLessEqual(sum(v for k, v in costs.items() if k != omitted), CAP.max_cost_micros)
        self.assertEqual(actual[MANUAL]["upstream_gate"], "BLOCKED")

    def test_genuinely_unknown_fee_is_not_approved_zero(self):
        sources = self.scenario(manual_estimate=None)
        result, why, plans, audit = self.evaluate(sources)

        def assert_unknown_money(forecast, explanation):
            self.assertIsNone(forecast["estimate_upper_micros"], "unknown fee was silently treated as zero")
            self.assertEqual(totals(forecast), ("UNKNOWN", 1, 2, 4, None))
            self.assertEqual((explanation["status"], explanation["dispatch_forecast"]), ("UNKNOWN", "UNKNOWN"))
            self.assertEqual(by_name(explanation)[MANUAL]["evidence_gaps"][0]["reason"], "missing_estimate")
            self.assertFalse(explanation["groups"][0]["witnesses"])

        assert_unknown_money(result, why)
        self.assertEqual(len(plans[MANUAL]["obligations"]), 1)
        self.assertEqual(audit[MANUAL]["rows"][0]["coverage_gap"], "missing_receipt")
        # Only an in-memory disclosure projection is changed: an unknown
        # estimate contributes zero to its upper bound in the faulty display.
        # No current authority, budget journal, rule, or worker is modified.
        mutant = result | {"estimate_upper_micros": result["estimate_lower_micros"]}
        with self.assertRaisesRegex(AssertionError, "unknown fee was silently treated as zero"):
            assert_unknown_money(mutant, why)

        free_sources = self.scenario(manual_estimate=0)
        self.assertEqual(free_sources[1:], sources[1:])
        real_zero, zero_why, plans, _ = self.evaluate(free_sources)
        self.assertEqual(totals(real_zero), ("WITHIN_ESTIMATE", 2, 2, 4, 4))
        self.assertEqual(zero_why["status"], "NO_PRESSURE_WITNESSED")
        only, = plans[MANUAL]["manual_candidates"]
        self.assertEqual(only.estimate_micros, 0)
        with self.assertRaisesRegex(AssertionError, "unknown fee was silently treated as zero"):
            assert_unknown_money(real_zero, zero_why)

    def test_normal_disclosure_withdrawal_retains_allowed_lower_bound_without_hidden_content(self):
        all_sources = self.scenario(manual_estimate=7, background_policy="AUTO")
        grants = scoped_read_grants(all_sources)
        # Only still-authorized complete plans are offered. Both the source
        # and its grants are absent from the read of this current window.
        visible = all_sources[1:]
        reduced, result, _, audited = self.evaluate(visible, grants=grants[1:])
        self.assertEqual(totals(reduced), ("UNKNOWN", 2, None, 6, None))
        self.assertEqual(result["status"], "UNKNOWN")
        self.assertEqual(set(by_name(result)), {EXISTING, OPTIONAL})
        self.assertEqual(set(audited), {EXISTING, OPTIONAL})
        self.assertTrue(result["groups"][0]["incomplete"])
        self.assertNotIn(MANUAL, canonical((reduced, result)))

        # Loss of a different plan's explanation needn't erase an already
        # sufficient hard witness, but still leaves the whole upper unknown.
        kept = all_sources[:2]
        forecast, definite, _, _ = self.evaluate(kept, grants=grants[:2])
        self.assertEqual(totals(forecast), ("REJECT", 2, None, 11, None))
        self.assertEqual(definite["status"], "PRESSURE")
        self.assertTrue(definite["groups"][0]["incomplete"])
        witness, = definite["groups"][0]["witnesses"]
        self.assertEqual({row["plan"] for row in witness["contributors"]}, {MANUAL, EXISTING})
        self.assertNotIn(OPTIONAL, canonical((forecast, definite)))
