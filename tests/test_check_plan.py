"""真实规则激活、只读投影与现有队列的合成对照。"""
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from forgepcb import check_plan as planner, context_ledger, rules, verification_queue as queue
from forgepcb.events import Fact, Snapshot
from forgepcb.receipts import CheckResult, Finding


def view(*, scenario="boot", revision="rev-1", a_role="signal", b_role="signal"):
    facts = Snapshot("project", revision, "native", (Fact("a", "a-observed", ()), Fact("b", "b-observed", ())))
    return rules.View(facts, scenario, (
        rules.Subject("a", a_role, (), (rules.Fragment("seg", layer="top"),)),
        rules.Subject("b", b_role, (), (rules.Fragment("seg", layer="top"),)),
    ))


def rule(rule_id="width", *, hard=True, **changes):
    return rules.Rule(rule_id, "1", "independent:" + rule_id,
                      changes.pop("selector", rules.Selector(roles=("signal",))), ("boot", "sleep"),
                      "native", "width", "nm", rules.Interval(10, None), "width-check", "validator-1",
                      hard=hard, **changes)


def keys(compiled, generation=1):
    return {(row["rule_id"], row["object_id"]): planner.activation_key(compiled, row, generation=generation)
            for row in compiled["activations"]}


def preference(target, mode="AUTO", **changes):
    return planner.ExecutionPreference(target, mode, **(dict(
        owner="declared-tool", estimate_micros=10, budget_micros=15) | changes))


def receipt(row, *, revision="rev-1", verdict="PASS", gap=""):
    findings = (Finding(row["rule_id"], (row["object_id"],), row["mode"], "width", "blocking"),)
    return CheckResult(revision, row["check_id"], row["scope"], "COMPLETED", verdict,
                       evidence=("independent:measurement",) if verdict in ("PASS", "FAIL") else (),
                       findings=findings if verdict == "FAIL" else (), gap=gap, input_hash=row["input_hash"])


class CheckPlanTests(TestCase):
    def setUp(self):
        self.board = view()
        self.catalog = (rule(), rule("advisory", hard=False, selector=rules.Selector(objects=("b",))))
        self.compiled = rules.precheck(self.board, self.catalog)
        self.targets = keys(self.compiled)
        self.budget = planner.DispatchBudget(10, 100)

    def project(self, *, catalog=None, **kwargs):
        args = dict(expected_catalog_hash=self.compiled["catalog_hash"], generation=1, budget=self.budget)
        return planner.project(self.board, self.catalog if catalog is None else catalog, **(args | kwargs))

    def test_disabled_optional_has_zero_queue_calls_or_reservations_and_hard_remains_due(self):
        chosen = tuple(preference(key, "DISABLED") for key in self.targets.values())
        with TemporaryDirectory() as work:
            ledger = context_ledger.Ledger.create(Path(work) / "budget.sqlite", context_ledger.Budget(
                "project", "declared-pool", 5, 2048, 512, 100))
            before = ledger.audit()
            with patch.object(queue, "from_activation", wraps=queue.from_activation) as from_activation, \
                    patch.object(context_ledger.Ledger, "_reserve", autospec=True) as reserve:
                plan = self.project(preferences=chosen, receipts=(), triggered=(self.targets["advisory", "b"],))
                from_activation.assert_not_called()
                reserve.assert_not_called()
            actual_queue = queue.VerificationQueue(self.board.facts, "boot")
            for request in plan["auto_candidates"] + plan["manual_candidates"]:
                actual_queue.request(request)
            self.assertIsNone(actual_queue.claim())
            self.assertEqual(ledger.audit(), before)
        self.assertEqual(plan["auto_candidates"], ())
        self.assertEqual(plan["manual_candidates"], ())
        self.assertEqual({item["reason"] for item in plan["exclusions"]}, {"disabled"})
        self.assertEqual({item["object_id"] for item in plan["obligations"]}, {"a", "b"})
        self.assertEqual({item["rule_id"] for item in plan["obligations"]}, {"width"})
        self.assertEqual({item["reason"] for item in plan["coverage_gaps"]}, {"missing_receipt"})
        self.assertEqual(plan["upstream_gate"], "BLOCKED")
        self.assertEqual((plan["budget"]["candidate_calls"], plan["budget"]["candidate_estimate_micros"]), (0, 0))
        self.assertEqual(plan["unused_triggers"], (self.targets["advisory", "b"],))

    def test_same_rule_separate_objects_manual_explicit_and_real_queue_consumer(self):
        a, b = (self.targets["width", key] for key in ("a", "b"))
        chosen = (preference(a), preference(b, "MANUAL"))
        before = self.project(preferences=chosen)
        self.assertEqual(before["upstream_entry"], "PRECHECK")
        self.assertEqual([item["target"] for item in before["manual_pending"]], [b])
        self.assertEqual({item["reason"] for item in before["coverage_gaps"]}, {"not_verified"})
        self.assertEqual(before["manual_candidates"], ())

        plan = self.project(preferences=chosen, triggered=(b,), receipts=())
        self.assertEqual(plan["upstream_gate"], "BLOCKED")
        self.assertEqual(tuple(req.key[1] for req in plan["auto_candidates"]), (a.scope,))
        self.assertEqual(tuple(req.key[1] for req in plan["manual_candidates"]), (b.scope,))
        self.assertEqual(plan["manual_pending"], ())
        self.assertEqual(plan["unused_triggers"], ())
        actual_queue = queue.VerificationQueue(self.board.facts, "boot")
        evidence = []
        specs = {row["scope"]:row for row in self.compiled["activations"]}
        for req in plan["auto_candidates"] + plan["manual_candidates"]:
            row = specs[req.key[1]]
            self.assertEqual(req.input_hash, row["input_hash"])
            self.assertEqual(queue.from_activation(self.board.facts, 1, self.compiled, row,
                                                   owner="declared-tool", priority=0, budget_micros=15,
                                                   estimate_micros=10), req)
            self.assertEqual(actual_queue.request(req).state, "QUEUED")
        for _ in range(2):
            job = actual_queue.claim()
            observed = receipt(specs[job.request.key[1]])
            self.assertEqual(actual_queue.finish(job.job_id, observed), "ACCEPTED")
            evidence.append(observed)
        self.assertIsNone(actual_queue.claim())
        completed = self.project(preferences=chosen, receipts=tuple(evidence))
        self.assertEqual(completed["coverage_gaps"], ())
        self.assertEqual(completed["upstream_gate"], "READY")
        self.assertEqual(completed["auto_candidates"], ())
        self.assertEqual({item["reason"] for item in completed["exclusions"]},
                         {"already_covered", "no_execution_preference"})

    def test_same_net_rule_in_another_scene_or_generation_cannot_inherit_preference_or_trigger(self):
        a, b = (self.targets["width", key] for key in ("a", "b"))
        chosen = (preference(a), preference(b, "MANUAL"))
        sleep = view(scenario="sleep")
        self.assertEqual(sleep.facts, self.board.facts)
        changed_projection = replace(self.board, subjects=(
            replace(self.board.subjects[0], fragments=(rules.Fragment("seg", layer="bottom"),)),
            self.board.subjects[1]))
        for candidate, generation, b_current in ((sleep, 1, False), (self.board, 2, False),
                                                 (view(revision="rev-2"), 1, False), (changed_projection, 1, True)):
            with self.subTest(mode=candidate.mode, generation=generation, revision=candidate.facts.revision):
                projected = planner.project(candidate, self.catalog,
                                            expected_catalog_hash=self.compiled["catalog_hash"],
                                            generation=generation, preferences=chosen, triggered=(b,), budget=self.budget)
                self.assertEqual(projected["auto_candidates"], ())
                self.assertEqual(tuple(req.key[1] for req in projected["manual_candidates"]),
                                 (b.scope,) if b_current else ())
                self.assertIn(a, projected["unmatched_preferences"])
                self.assertEqual(len(projected["obligations"]), 2)
                self.assertEqual(b in projected["unused_triggers"], not b_current)

    def test_known_nonmatch_unknown_applicability_and_missing_input_remain_distinct(self):
        board = view(a_role=None, b_role="power")
        required = rule(required_inputs=("measure:input",), require_match=False,
                        selector=rules.Selector(objects=("b",)))
        maybe = rule("uncertain", require_match=False, selector=rules.Selector(roles=("signal",)))
        none = rule("none", require_match=False, selector=rules.Selector(objects=("absent",)))
        catalog = (maybe, required, none)
        current = rules.precheck(board, catalog)
        plan = planner.project(board, catalog, expected_catalog_hash=current["catalog_hash"], generation=1,
                               preferences=tuple(preference(key) for key in keys(current).values()),
                               budget=self.budget, receipts=())
        self.assertEqual(plan["auto_candidates"], ())
        self.assertEqual({(r["rule_id"], r["reason"]) for r in plan["exclusions"]},
                         {("none", "no_match"), ("uncertain", "applicability_undetermined"),
                          ("width", "waiting_for_inputs")})
        self.assertEqual({row["rule_id"] for row in plan["obligations"]}, {"uncertain", "width"})
        self.assertEqual({(r["rule_id"], r["input_gap"], r["missing"]) for r in plan["coverage_gaps"]},
                         {("uncertain", "applicability_undetermined", ("role",)),
                          ("width", "waiting_for_inputs", ("input:measure:input",))})

    def test_candidate_budget_filters_estimates_without_removing_obligations(self):
        a, b, soft = (self.targets[key] for key in (("width", "a"), ("width", "b"), ("advisory", "b")))
        policies = (preference(a, priority=1), preference(b, priority=3),
                    preference(soft, priority=4, estimate_micros=None))
        for limit, reason in ((planner.DispatchBudget(1, 100), "over_call_budget"),
                              (planner.DispatchBudget(10, 10), "over_cost_budget")):
            with self.subTest(limit=limit):
                plan = self.project(preferences=policies, budget=limit)
                self.assertEqual([r.key[1] for r in plan["auto_candidates"]], [b.scope])
                self.assertEqual({(r["target"], r["reason"]) for r in plan["exclusions"]},
                                 {(a, reason), (soft, "missing_estimate")})
                self.assertEqual(plan["budget"]["candidate_estimate_micros"], 10)
                self.assertEqual(len(plan["obligations"]), 2)
        no_call = self.project(preferences=(preference(b, estimate_micros=0),), budget=planner.DispatchBudget())
        self.assertEqual(no_call["auto_candidates"], ())
        self.assertIn("over_call_budget", {item["reason"] for item in no_call["exclusions"]})
        excessive = self.project(preferences=(preference(b, budget_micros=9),))
        self.assertIn("over_per_check_budget", {item["reason"] for item in excessive["exclusions"]})

    def test_manual_and_optional_share_budget_without_making_optional_mandatory(self):
        a, soft = self.targets["width", "a"], self.targets["advisory", "b"]
        report = self.project(preferences=(preference(a, "MANUAL", priority=3), preference(soft)),
                              triggered=(a,), budget=planner.DispatchBudget(1, 10))
        self.assertEqual([req.key[1] for req in report["manual_candidates"]], [a.scope])
        self.assertEqual(report["auto_candidates"], ())
        self.assertIn((soft, "over_call_budget"),
                      {(row["target"], row["reason"]) for row in report["exclusions"]})
        catalog = (self.catalog[1],)
        initial = rules.precheck(self.board, catalog)
        target = keys(initial)["advisory", "b"]
        optional = planner.project(self.board, catalog, expected_catalog_hash=initial["catalog_hash"],
                                   generation=1, preferences=(preference(target),), receipts=(),
                                   budget=planner.DispatchBudget(1, 10))
        self.assertEqual(optional["obligations"], ())
        self.assertEqual(optional["coverage_gaps"], ())
        self.assertEqual(optional["upstream_gate"], "NOT_REQUESTED")
        self.assertEqual([req.key[1] for req in optional["auto_candidates"]], [target.scope])

    def test_only_current_complete_optional_auto_pass_suppresses_repeat(self):
        a, soft = self.targets["width", "a"], self.targets["advisory", "b"]
        row = next(row for row in self.compiled["activations"] if row["scope"] == soft.scope)
        good = receipt(row)
        policies = (preference(a, priority=1, estimate_micros=2), preference(soft, priority=5, estimate_micros=2))
        budget = planner.DispatchBudget(2, 4)
        for label, records, reuse in (
                ("current complete", (good,), True),
                ("current with separate stale history", (replace(good, revision="old"), good), True),
                ("missing", (), False),
                ("wrong revision", (replace(good, revision="old"),), False),
                ("wrong input", (replace(good, input_hash="different-binding"),), False),
                ("different checker", (replace(good, check_id="other-validator"),), False),
                ("declared stale", (receipt(row, verdict="STALE"),), False),
                ("incomplete", (replace(good, gap="missing readback"),), False),
                ("current failure", (receipt(row, verdict="FAIL"),), False),
                ("multiple current", (good, replace(good, gap="missing readback")), False)):
            with self.subTest(label=label):
                planned = self.project(preferences=policies, budget=budget, receipts=records)
                actual_queue = queue.VerificationQueue(self.board.facts, "boot")
                for candidate in planned["auto_candidates"]:
                    actual_queue.request(candidate)
                got = actual_queue.claim()
                self.assertEqual(got.request.key[1], a.scope if reuse else soft.scope)
                if not reuse:
                    self.assertEqual(actual_queue.claim().request.key[1], a.scope)
                self.assertIsNone(actual_queue.claim())
                self.assertEqual({(item["target"], item["reason"]) for item in planned["exclusions"]
                                  if item["target"] in (a, soft)},
                                 {(soft, "already_covered")} if reuse else set())
                self.assertIn(a, {item["target"] for item in planned["obligations"]})
                self.assertEqual(planned["upstream_gate"], "BLOCKED")
                self.assertIn((a, "missing_receipt"),
                              {(item["target"], item["reason"]) for item in planned["coverage_gaps"]})
                self.assertEqual(planned["budget"]["candidate_estimate_micros"], 2 if reuse else 4)
        manual = self.project(preferences=(policies[0], replace(policies[1], execution="MANUAL")),
                              triggered=(soft,), budget=budget, receipts=(good,))
        actual_queue = queue.VerificationQueue(self.board.facts, "boot")
        for candidate in manual["auto_candidates"] + manual["manual_candidates"]:
            self.assertEqual(actual_queue.request(candidate).state, "QUEUED")
        self.assertEqual(actual_queue.claim().request.key[1], soft.scope)
        self.assertEqual(actual_queue.claim().request.key[1], a.scope)
        self.assertIsNone(actual_queue.claim())
        self.assertEqual(manual["budget"]["candidate_estimate_micros"], 4)

    def test_uncovered_hard_admits_before_covered_manual_and_optional_in_shared_budget(self):
        catalog = (*self.catalog, rule("extra", hard=False, selector=rules.Selector(objects=("a",))))
        compiled = rules.precheck(self.board, catalog)
        targets = keys(compiled)
        a, b = (targets["width", obj] for obj in ("a", "b"))
        soft, extra = targets["advisory", "b"], targets["extra", "a"]
        specs = {row["scope"]: row for row in compiled["activations"]}
        covered = (receipt(specs[a.scope]), receipt(specs[soft.scope]))
        others = (preference(a, "MANUAL", priority=90), preference(soft, "MANUAL", priority=100),
                  preference(extra, priority=80))
        for execution in ("AUTO", "MANUAL"):
            triggers = (a, soft, b) if execution == "MANUAL" else (a, soft)
            for budget, reason in ((planner.DispatchBudget(1, 40), "over_call_budget"),
                                   (planner.DispatchBudget(4, 10), "over_cost_budget")):
                with self.subTest(execution=execution, reason=reason):
                    plan = self.project(catalog=catalog, expected_catalog_hash=compiled["catalog_hash"],
                                        preferences=(*others, preference(b, execution, priority=1)),
                                        triggered=triggers, receipts=covered, budget=budget)
                    self.assertEqual(plan["upstream_gate"], "BLOCKED")
                    self.assertEqual([(gap["target"], gap["reason"]) for gap in plan["coverage_gaps"]],
                                     [(b, "missing_receipt")])
                    self.assertEqual({(item["target"], item["reason"]) for item in plan["exclusions"]},
                                     {(a, reason), (soft, reason), (extra, reason)})
                    self.assertEqual((plan["budget"]["candidate_calls"],
                                      plan["budget"]["candidate_estimate_micros"]), (1, 10))
                    self.assertEqual(len(plan["manual_candidates"]), int(execution == "MANUAL"))
                    actual_queue = queue.VerificationQueue(self.board.facts, "boot")
                    for candidate in plan["auto_candidates"] + plan["manual_candidates"]:
                        self.assertEqual(actual_queue.request(candidate).state, "QUEUED")
                    job = actual_queue.claim()
                    self.assertEqual((job.request.key[1], job.request.priority), (b.scope, 1))
                    self.assertIsNone(actual_queue.claim())
                    observed = receipt(specs[b.scope])
                    self.assertEqual(actual_queue.finish(job.job_id, observed), "ACCEPTED")
                    projected = self.project(catalog=catalog, expected_catalog_hash=compiled["catalog_hash"],
                                             receipts=(*covered, observed))
                    self.assertEqual(projected["upstream_gate"], "READY")

        # 有余量时，低优先级必检仍入选，余下槽按原显式优先级；已证必检不再有额外特权。
        plan = self.project(catalog=catalog, expected_catalog_hash=compiled["catalog_hash"],
                            preferences=(*others, preference(b, priority=1)), triggered=(a, soft),
                            receipts=covered, budget=planner.DispatchBudget(2, 20))
        self.assertEqual([(req.key[1], req.priority) for req in plan["auto_candidates"]], [(b.scope, 1)])
        self.assertEqual([(req.key[1], req.priority) for req in plan["manual_candidates"]], [(soft.scope, 100)])
        self.assertEqual(plan["budget"]["candidate_estimate_micros"], 20)

    def test_only_gate_accepted_coverage_demotes_hard_manual_and_equal_tier_keeps_priority(self):
        a, b, soft = (self.targets[key] for key in (("width", "a"), ("width", "b"), ("advisory", "b")))
        spec = next(row for row in self.compiled["activations"] if row["scope"] == a.scope)
        current = receipt(spec)
        chosen = (preference(b, priority=1), preference(soft, priority=100),
                  preference(a, "MANUAL", priority=20))
        for proof, expected, gap in (
                (current, b, None),
                (replace(current, gap="partial measurement"), a, "receipt_coverage_incomplete"),
                (replace(current, input_hash="another-input"), a, "stale_receipt"),
                (receipt(spec, verdict="FAIL"), a, "receipt_fail")):
            with self.subTest(gap=gap):
                plan = self.project(preferences=chosen, triggered=(a,), receipts=(proof,),
                                    budget=planner.DispatchBudget(1, 10))
                actual_queue = queue.VerificationQueue(self.board.facts, "boot")
                for candidate in plan["auto_candidates"] + plan["manual_candidates"]:
                    self.assertEqual(actual_queue.request(candidate).state, "QUEUED")
                self.assertEqual(actual_queue.claim().request.key[1], expected.scope)
                self.assertIsNone(actual_queue.claim())
                self.assertEqual(next((item["reason"] for item in plan["coverage_gaps"]
                                       if item["target"] == a), None), gap)
                self.assertEqual(plan["upstream_gate"], "BLOCKED")

    def test_equal_priority_in_same_tier_keeps_stable_order_for_reordered_preferences(self):
        a, b, soft = (self.targets[key] for key in (("width", "a"), ("width", "b"), ("advisory", "b")))
        first = min((a, b), key=lambda key: (key.check_id, key.scope))
        declared = (preference(a, priority=5), preference(b, priority=5), preference(soft, priority=80))
        for choices in (declared, declared[::-1]):
            plan = self.project(preferences=choices, receipts=(), budget=planner.DispatchBudget(1, 10))
            actual_queue = queue.VerificationQueue(self.board.facts, "boot")
            for candidate in plan["auto_candidates"]:
                self.assertEqual(actual_queue.request(candidate).state, "QUEUED")
            claimed = actual_queue.claim().request
            self.assertEqual((claimed.key, claimed.priority), ((first.check_id, first.scope), 5))
            self.assertIsNone(actual_queue.claim())
            self.assertEqual(plan["budget"]["candidate_estimate_micros"], 10)

    def test_non_dispatchable_hard_releases_slots_without_clearing_required_gaps(self):
        needs_input = rule("no-measurement", selector=rules.Selector(objects=("a",)),
                           required_inputs=("measurement:missing",))
        catalog = (*self.catalog, needs_input)
        compiled = rules.precheck(self.board, catalog)
        targets = keys(compiled)
        a, missing, soft = targets["width", "a"], targets["no-measurement", "a"], targets["advisory", "b"]
        for policy, reason in (
                (preference(a, "MANUAL"), None),
                (preference(a, "DISABLED"), "disabled"),
                (preference(a, estimate_micros=None), "missing_estimate"),
                (preference(a, estimate_micros=15, budget_micros=12), "over_per_check_budget"),
                (preference(a, estimate_micros=15), "over_cost_budget")):
            with self.subTest(reason=reason):
                plan = self.project(catalog=catalog, expected_catalog_hash=compiled["catalog_hash"],
                                    preferences=(policy, preference(missing), preference(soft, priority=100)),
                                    receipts=(), budget=planner.DispatchBudget(1, 10))
                self.assertEqual(plan["upstream_gate"], "BLOCKED")
                self.assertEqual(plan["manual_candidates"], ())
                self.assertEqual([req.key[1] for req in plan["auto_candidates"]], [soft.scope])
                self.assertEqual((plan["budget"]["candidate_calls"],
                                  plan["budget"]["candidate_estimate_micros"]), (1, 10))
                gaps = {(r["target"], r["reason"]) for r in plan["coverage_gaps"] if r["target"] in (a, missing)}
                self.assertEqual(gaps, {(a, "missing_receipt"), (missing, "waiting_for_inputs")})
                excluded = {item["target"]: item["reason"] for item in plan["exclusions"]}
                self.assertEqual((excluded.get(a), excluded[missing]), (reason, "waiting_for_inputs"))
                self.assertEqual([item["target"] for item in plan["manual_pending"]],
                                 [a] if reason is None else [])

    def test_receipt_obligations_rechecked_by_original_stage_even_when_disabled(self):
        width = [r for r in self.compiled["activations"] if r["hard"]]
        a, b = map(receipt, width)
        locked_off = tuple(preference(target, "DISABLED") for target in self.targets.values())
        for results, expected in (
                ((a,), "missing_receipt"),
                ((a, replace(b, revision="old")), "stale_receipt"),
                ((a, replace(b, input_hash="another-dependency")), "stale_receipt"),
                ((a, receipt(width[1], verdict="STALE")), "receipt_stale"),
                ((a, replace(b, gap="partially measured")), "receipt_coverage_incomplete"),
                ((a, receipt(width[1], verdict="FAIL")), "receipt_fail"),
                ((a, b, b), "ambiguous_receipt"),
                ((a, b), None)):
            with self.subTest(expected=expected):
                old = rules.stage_full(self.board, self.catalog, receipts=results)
                plan = self.project(preferences=locked_off, receipts=results)
                self.assertEqual(plan["upstream_gate"], old["gate"])
                self.assertEqual([item["reason"] for item in plan["coverage_gaps"]],
                                 [expected] if expected else [])
                self.assertEqual({item["object_id"] for item in plan["obligations"]}, {"a", "b"})
                self.assertEqual(plan["auto_candidates"], ())
                self.assertEqual(plan["budget"]["candidate_calls"], 0)

    def test_client_cannot_drop_or_substitute_the_independently_pinned_catalog(self):
        with self.assertRaisesRegex(ValueError, "独立固定"):
            planner.project(self.board, self.catalog[1:], expected_catalog_hash=self.compiled["catalog_hash"],
                            generation=1, budget=self.budget)
        with self.assertRaisesRegex(ValueError, "独立固定"):
            planner.project(self.board, (replace(self.catalog[0], hard=False), self.catalog[1]),
                            expected_catalog_hash=self.compiled["catalog_hash"], generation=1, budget=self.budget)
        a = preference(self.targets["width", "a"])
        with self.assertRaisesRegex(ValueError, "重复"):
            self.project(preferences=(a, replace(a, execution="DISABLED")))
