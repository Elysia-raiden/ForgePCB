"""Use the actual planner, whole-plan grant and shared dispatch reducer."""
from dataclasses import replace
import unittest
from unittest.mock import patch

from forgepcb import check_plan, events, plan_queue_audit, plan_pressure, project, rules
from forgepcb import shared_dispatch_budget as shared
from forgepcb.verification_queue import VerificationQueue

if __package__:
    from . import test_shared_dispatch_budget as fixture
    from .test_check_plan import receipt
else:
    import test_shared_dispatch_budget as fixture
    from test_check_plan import receipt


def local_plan(policies, *, budget, covered=(), name="actual multiple-check plan"):
    """Each independent object is matched by its own true rule and preference."""
    base = fixture.make_plan(name)
    facts = replace(base.source.view.facts, facts=tuple(events.Fact(key, "synthetic " + key, ()) for key in policies))
    subjects = tuple(rules.Subject(key, "trace", (), (rules.Fragment("whole", "interior", "top"),)) for key in policies)
    view = replace(base.source.view, facts=facts, subjects=subjects)
    template, = base.source.catalog
    catalog = tuple(replace(template, rule_id="width/" + obj, selector=rules.Selector(objects=(obj,)))
                    for obj in policies)
    compiled = rules.precheck(view, catalog)
    triggers, prefs = [], []
    for row in compiled["activations"]:
        obj = row["object_id"]
        config = policies[obj]
        target = check_plan.activation_key(compiled, row, generation=base.source.generation)
        prefs.append(check_plan.ExecutionPreference(target, config.get("execution", "AUTO"), "synthetic checker",
                                                    config.get("priority", 0), config.get("per_cap", 20),
                                                    config["estimate"]))
        if config.get("trigger", False):
            triggers.append(target)
    observed = tuple(receipt(row, revision=facts.revision) for row in compiled["activations"]
                     if row["object_id"] in covered)
    source = replace(base.source, view=view, catalog=catalog, expected_catalog_hash=compiled["catalog_hash"],
                     preferences=tuple(prefs), triggered=tuple(triggers), budget=budget, receipts=observed)
    return replace(base, source=source)


def by_axis(row):
    return {witness["axis"]: witness for witness in row["witnesses"]}


def names(witness):
    return {row["plan"] for row in witness["contributors"]}


class PlanPressureTests(unittest.TestCase):
    def assert_no_authority(self, out):
        self.assertFalse(out["authorizes_dispatch"])
        self.assertFalse(out["authorizes_reservation"])
        self.assertIsNone(out["actual_spend_micros"])

    def assert_minimal(self, witness):
        values = [1 if witness["axis"] == "calls" else item["estimate_micros"]
                  for item in witness["contributors"]]
        self.assertTrue(values)
        self.assertEqual(witness["lower"], sum(values))
        self.assertGreater(sum(values), witness["limit"])
        self.assertTrue(all(sum(values) - value <= witness["limit"] for value in values))

    def test_local_limits_and_current_real_coverage(self):
        policies = {"a": dict(estimate=7, priority=20), "b": dict(estimate=4, priority=10),
                    "c": dict(estimate=3), "zero": dict(estimate=0, priority=5)}
        plan = local_plan(policies, budget=check_plan.DispatchBudget(2, 9))
        upstream = fixture.real_plan(plan)
        self.assertEqual({r["reason"] for r in upstream["exclusions"]},
                         {"over_call_budget", "over_cost_budget"})
        auth = fixture.trusted((plan,))
        with (patch.object(check_plan, "project", wraps=check_plan.project) as planned,
              patch.object(shared, "evaluate", wraps=shared.evaluate) as evaluated):
            out = plan_pressure.explain((plan,), authority=auth)
        self.assertGreater(planned.call_count, 0)
        evaluated.assert_called_once_with((plan,), authority=auth)
        local, = out["plans"]
        self.assertEqual((out["status"], local["upstream_gate"]), ("PRESSURE", "BLOCKED"))
        axes = by_axis(local)
        self.assertEqual(len(axes["calls"]["contributors"]), 3)
        self.assertEqual({t["object_id"] for t in axes["estimate_micros"]["contributors"]}, {"a", "b"})
        for witness in axes.values():
            self.assert_minimal(witness)

        # A separately authorized actual same-version PASS removes only 'a'
        # from unmet demand; a stale receipt cannot do so.
        fresh = local_plan(policies, budget=plan.source.budget, covered=("a",))
        clean = plan_pressure.explain((fresh,), authority=fixture.trusted((fresh,)))
        now = by_axis(clean["plans"][0])
        self.assertEqual(set(now), {"calls"})
        self.assertNotIn("a", {t["object_id"] for t in now["calls"]["contributors"]})
        stale = replace(fresh, source=replace(fresh.source, receipts=(replace(fresh.source.receipts[0],
                                                                            revision="previous"),)))
        old = plan_pressure.explain((stale,), authority=fixture.trusted((stale,)))
        self.assertEqual(by_axis(old["plans"][0]), axes)
        self.assert_no_authority(out)

    def test_unpriced_per_check_disabled_and_manual_are_distinct(self):
        plan = local_plan({"expensive": dict(estimate=12, per_cap=10), "cost unknown": dict(estimate=None),
                           "not triggered": dict(estimate=4, execution="MANUAL"),
                           "still required": dict(estimate=5, execution="DISABLED"),
                           "zero": dict(estimate=0)}, budget=check_plan.DispatchBudget(1, 0))
        upstream = fixture.real_plan(plan)
        self.assertEqual(len(upstream["obligations"]), 5)
        self.assertEqual((upstream["budget"]["candidate_calls"], upstream["budget"]["candidate_estimate_micros"]), (1, 0))
        out = plan_pressure.explain((plan,), authority=fixture.trusted((plan,)))
        one, = out["plans"][0]["witnesses"]
        self.assertEqual((one["axis"], one["limit"], one["lower"]), ("per_check_estimate_micros", 10, 12))
        self.assert_minimal(one)
        reasons = {row["object_id"]: row["reason"] for row in out["plans"][0]["evidence_gaps"]}
        self.assertEqual(reasons, {"cost unknown": "missing_estimate", "not triggered": "manual_trigger_required",
                                   "still required": "disabled"})
        self.assertTrue(out["plans"][0]["incomplete"])
        self.assertFalse(out["groups"][0]["witnesses"])

    def test_shared_certificates_are_minimal_and_never_sum_alternatives(self):
        one = fixture.make_plan("first", estimate=7)
        two = fixture.make_plan("second", mode="startup", estimate=5)
        three = fixture.make_plan("third", mode="maintenance", estimate=2)
        plans = one, two, three
        auth = fixture.trusted(plans, calls=2, cost=10)
        report = plan_pressure.explain(plans, authority=auth)
        axes = by_axis(report["groups"][0])
        self.assertEqual(report["dispatch_forecast"], "REJECT")
        self.assertEqual(names(axes["calls"]), {"first", "second", "third"})
        self.assertEqual(names(axes["estimate_micros"]), {"first", "second"})
        for witness in axes.values():
            self.assert_minimal(witness)
            selected = tuple(p for p in plans if p.plan_id in names(witness))
            for index in range(len(selected)):
                remainder = selected[:index] + selected[index+1:]
                genuine = shared.evaluate(remainder, authority=fixture.trusted(remainder, calls=2, cost=10))
                field = {"calls": "calls_lower", "estimate_micros": "estimate_lower_micros"}[witness["axis"]]
                self.assertLessEqual(genuine[field], witness["limit"])
        alternatives = tuple(shared.Group("only/" + p.plan_id, (p.plan_id,), True) for p in plans)
        separate = fixture.trusted(plans, *alternatives, calls=2, cost=10)
        independent = plan_pressure.explain(plans, authority=separate)
        self.assertEqual((independent["status"], independent["dispatch_forecast"]),
                         ("NO_PRESSURE_WITNESSED", "WITHIN_ESTIMATE"))
        self.assertEqual(independent, plan_pressure.explain(tuple(reversed(plans)), authority=replace(
            separate, groups=tuple(reversed(separate.groups)), grants=tuple(reversed(separate.grants)))))
        incomplete = plan_pressure.explain(plans, authority=replace(separate, exhaustive=False))
        self.assertEqual(incomplete["status"], "UNKNOWN")

    def test_optional_pressure_is_not_a_mandatory_certificate_missing_estimate_is_not_zero(self):
        mandatory = fixture.make_plan("required", estimate=4)
        optional = fixture.make_plan("advisory", mode="startup", estimate=60, hard=False)
        missing = fixture.make_plan("needs price", mode="next", estimate=None)
        out = plan_pressure.explain((mandatory, optional), authority=fixture.trusted(
            (mandatory, optional), calls=1, cost=4))
        self.assertEqual((out["status"], out["dispatch_forecast"]), ("NO_PRESSURE_WITNESSED", "REJECT"))
        self.assertFalse(out["groups"][0]["witnesses"])
        known_bounds = plan_pressure.explain((mandatory, missing), authority=fixture.trusted(
            (mandatory, missing), calls=1, cost=4))
        self.assertEqual((known_bounds["status"], known_bounds["dispatch_forecast"]), ("UNKNOWN", "UNKNOWN"))
        self.assertFalse(known_bounds["groups"][0]["witnesses"])
        self.assertTrue(any(gap["reason"] == "missing_estimate" for row in known_bounds["plans"]
                            for gap in row["evidence_gaps"]))
        real = plan_pressure.explain((mandatory, missing), authority=fixture.trusted(
            (mandatory, missing), calls=4, cost=3))
        known, = real["groups"][0]["witnesses"]
        self.assertEqual((real["status"], known["axis"], names(known)), ("PRESSURE", "estimate_micros", {"required"}))

    def test_real_queue_coalescence_and_separate_queues_not_identical_labels(self):
        one = fixture.make_plan("one", estimate=6)
        two = replace(one, plan_id="two")
        plans = one, two
        auth = fixture.trusted(plans, calls=1, cost=6)
        self.assertEqual(plan_pressure.explain(plans, authority=auth)["status"], "UNKNOWN")
        one_queue, other_queue = fixture.queue_for(one), fixture.queue_for(two)
        first = one_queue.request(fixture.only_request(one))
        other_queue.request(fixture.only_request(two))
        two_in_one = one_queue.request(fixture.only_request(two))
        self.assertEqual((two_in_one.job_id, two_in_one.merged), (first.job_id, 1))
        merged = fixture.bind_queue(auth, one_queue, one, two)
        proof = fixture.witnessed(merged, ("one", "two"), one, one_queue, two_in_one)
        independent = fixture.bind_queue(merged, other_queue, two)
        checkpoints = tuple(map(plan_queue_audit.queue_checkpoint, (one_queue, other_queue)))
        with (patch.object(VerificationQueue, "request", side_effect=AssertionError("no enqueue")),
              patch.object(VerificationQueue, "claim", side_effect=AssertionError("no dispatch"))):
            real = plan_pressure.explain(plans, authority=replace(merged, merges=(proof,)))
            different = plan_pressure.explain(plans, authority=replace(independent, merges=(proof,)))
        self.assertEqual(real["dispatch_forecast"], "WITHIN_ESTIMATE")
        self.assertFalse(real["groups"][0]["witnesses"])
        self.assertEqual(different["status"], "PRESSURE")
        self.assertEqual(names(by_axis(different["groups"][0])["calls"]), {"one", "two"})
        self.assertEqual(tuple(map(plan_queue_audit.queue_checkpoint, (one_queue, other_queue))), checkpoints)
        other_queue.refresh_generation(other_queue.generation + 1)
        stale = plan_pressure.explain(plans, authority=independent)
        self.assertEqual(stale["status"], "UNKNOWN")
        self.assertFalse(stale["groups"][0]["witnesses"])

    def test_true_trigger_and_zero_cost_do_not_hide_call_pressure(self):
        waiting = fixture.make_plan("manual gate", estimate=0, execution="MANUAL", approval=False)
        no_slot = fixture.trusted((waiting,), calls=0, cost=0)
        untriggered = plan_pressure.explain((waiting,), authority=no_slot)
        self.assertEqual(untriggered["status"], "UNKNOWN")
        self.assertEqual(untriggered["plans"][0]["evidence_gaps"][0]["reason"], "manual_trigger_required")
        self.assertFalse(untriggered["groups"][0]["witnesses"])
        invoked = fixture.make_plan("manual gate", estimate=0, execution="MANUAL", approval=True)
        self.assertEqual(len(fixture.real_plan(invoked)["manual_candidates"]), 1)
        pressure = plan_pressure.explain((invoked,), authority=fixture.trusted((invoked,), calls=0, cost=0))
        only, = pressure["groups"][0]["witnesses"]
        self.assertEqual((only["axis"], only["limit"], only["lower"]), ("calls", 0, 1))
        self.assertEqual(only["contributors"][0]["estimate_micros"], 0)
        self.assert_no_authority(pressure)

    def test_ungranted_changed_fact_and_expiry_cannot_affect_narrow_pressure(self):
        visible = fixture.make_plan("known permitted", estimate=6)
        masked = fixture.make_plan("private control label", mode="startup", estimate=10)
        auth = fixture.trusted((visible, masked), calls=1, cost=5)
        allowed, hidden = auth.grants
        for defect in (replace(hidden, validity=shared.Window(10, 20)),
                       replace(hidden, validity=replace(fixture.LIVE, withdrawn=True)),
                       replace(hidden, input_sha256="0" * 64),
                       replace(hidden, account=replace(hidden.account, revision="another-version"))):
            permitted = replace(auth, grants=(allowed, defect))
            initial = plan_pressure.explain((visible,), authority=permitted)
            for decoy in (masked, fixture.make_plan(masked.plan_id, mode="other", estimate=999)):
                actual = plan_pressure.explain((decoy, visible), authority=permitted)
                self.assertEqual(project.canonical(initial), project.canonical(actual))
                self.assertNotIn(masked.plan_id, project.canonical(actual))
                self.assertEqual(actual["status"], "PRESSURE")
                self.assertTrue(actual["groups"][0]["incomplete"])
        expired = plan_pressure.explain((visible, masked), authority=replace(auth, at=auth.validity.end))
        self.assertEqual((expired["status"], expired["plans"], expired["groups"]), ("UNKNOWN", (), ()))
        self.assert_no_authority(expired)


if __name__ == "__main__":
    unittest.main()
