"""Logical precheck only: no workspace, signing or solver."""
from copy import deepcopy
from dataclasses import asdict, replace
from unittest import TestCase
from unittest.mock import patch

import test_configuration_workflow as fixture
from forgepcb import circuit_evidence as ce, configuration_minimum as minimum
from forgepcb import configuration_verification as plans, configuration_workflow as workflow
from forgepcb import context_ledger, rules, verification_queue
from forgepcb.project import canonical, digest
from forgepcb.transaction_inputs import input_digest


class MinimumTests(TestCase):
    def setUp(self):
        self.f = fixture.ConfigurationWorkflowTests()
        self.f.setUp()
        case, = self.f.logical.cases
        self.data = replace(self.f.logical, cases=(replace(case, id="alpha"),
                                                   replace(case, id="beta", corner="second")))
        self.draft = self.f.draft | {"checks": {}}
        self.policy = self.f.policy | {"checks": {
            k: dict(required=k != "opt", default="AUTO")
            for k in ("width", ce.CHECK_ID, "project", "opt")}}
        self.w = rules.Rule("W", "1", "minimum:1", rules.Selector(objects=("channel/link",)),
                            ("run",), "logical", "width", "nm", rules.Interval(10, None), "width", "1")
        self.a = rules.Rule("A", "1", "minimum:2", rules.Selector(objects=("case/test/alpha",)),
                            ("run",), "logical", "sense", "mV", rules.Interval(0, 100),
                            ce.CHECK_ID, ce.VERSION)
        self.b = replace(self.a, rule_id="B", source="project:b",
                         selector=rules.Selector(objects=("case/test/beta",)))
        self.extra = replace(self.w, rule_id="P", source="project:p", validator="project", metric="p")
        self.opt = replace(self.w, rule_id="O", source="project:o", validator="opt", hard=False)
        self.catalog = (self.w, self.a, self.b, self.extra, self.opt)
        self.minimum = dict(
            format=minimum.FORMAT, logical_sha256=input_digest(self.data), revision="1",
            rules=[asdict(self.a), asdict(self.w)],
            scopes=[dict(rule_id="W", object_id="channel/link", fragment_id="channel"),
                    dict(rule_id="A", object_id="case/test/alpha", fragment_id="case")])

    def package(self, *, catalog=None, floor=None, plan=None, policy=None):
        task = self.f.task(policy=self.policy if policy is None else policy)
        pin, = [p for p, _ in task.sources if p.reference == workflow.POLICY_REFERENCE]
        common = dict(project_id="demo", mode="run", generation=3, domain="logical", policy=asdict(pin))
        lower = fixture.original(minimum.REFERENCE, "edition-1", canonical(common | self.minimum | (floor or {})))
        docs = [asdict(rule) for rule in (self.catalog if catalog is None else catalog)]
        options = {k: dict(owner="test", priority=0, budget_micros=9, estimate_micros=5)
                   for k in self.policy["checks"]}
        upper = common | dict(format=plans.PLAN_FORMAT, rules=docs, execution=options,
                              catalog_sha256=digest([sorted(docs, key=lambda r: r["rule_id"]), []]),
                              budget=dict(max_calls=5, max_cost_micros=50))
        bound = fixture.original(plans.PLAN_REFERENCE, "plan-1", canonical(upper | (plan or {})))
        return replace(task, sources=task.sources + (lower, bound)), lower[0]

    def inspect(self, expected, checks=None, *, pair=None, data=None, draft=None, **kwargs):
        task, pin = pair or self.package(**kwargs)
        result = minimum.precheck(task, data or self.data, draft or self.draft | {"checks": checks or {}},
                                  expected_minimum=pin)
        self.assertEqual(result["status"], expected, result)
        self.assertEqual(result["gate"], "BLOCKED")
        self.assertFalse(result["authorizes_dispatch"] or result["authorizes_engineering_release"])
        self.assertNotIn("auto_candidates", result)
        return result

    def test_real_preview_settings_are_read_only_and_scope_is_not_validator_identity(self):
        before = deepcopy(self.draft)
        with patch.object(verification_queue.VerificationQueue, "request", side_effect=AssertionError), \
                patch.object(context_ledger.Ledger, "_reserve", side_effect=AssertionError):
            baseline = self.inspect("COVERED")
            self.assertEqual({(x["rule_id"], x["object_id"]) for x in baseline["obligations"]},
                             {("A", "case/test/alpha"), ("W", "channel/link")})
            for changes in ({"project": "MANUAL"}, {"opt": "DISABLED"}, {"project": "DISABLED"}):
                result = self.inspect("COVERED", changes)
                self.assertEqual(result["obligations"], baseline["obligations"])
                self.assertNotEqual(result["binding"]["preview_digest"], baseline["binding"]["preview_digest"])
            reversed_rules = self.inspect("COVERED", catalog=self.catalog[::-1])
            self.assertEqual(reversed_rules["obligations"], baseline["obligations"])
            self.assertEqual(before, self.draft)

    def test_disable_by_draft_or_policy_and_restore(self):
        disabled = self.inspect("CONFLICT", {ce.CHECK_ID: "DISABLED"})
        conflict, = disabled["conflicts"]
        self.assertEqual((conflict["setting_source"], conflict["object_id"]), ("draft", "case/test/alpha"))
        old = self.package()
        self.policy["checks"]["width"]["default"] = "DISABLED"
        new = self.package()
        self.assertNotEqual(old[1], new[1])
        self.inspect("UNKNOWN", pair=(new[0], old[1]))
        self.assertEqual(self.inspect("CONFLICT", pair=new)["conflicts"][0]["setting_source"], "policy")
        self.inspect("COVERED", {"width": "AUTO"}, pair=new)

    def test_cannot_import_previous_preview_or_override_minimum(self):
        prior = self.inspect("COVERED")
        for key in ("preview", "minimum"):
            self.inspect("UNKNOWN", draft=self.draft | {key: prior})
        self.inspect("UNKNOWN", data=replace(self.data, title="new"))

    def test_mismatched_real_scope_and_missing_sources(self):
        task, pin = self.package()
        for change in (dict(project_id="other"), dict(mode="sleep"), dict(generation=4),
                       dict(blockers=("pending",)), dict(sources=task.sources[1:]),
                       dict(sources=task.sources[:-2] + task.sources[-1:]),
                       dict(sources=task.sources[:-1]), dict(sources=task.sources + (task.sources[-2],))):
            with self.subTest(change=tuple(change)):
                self.inspect("UNKNOWN", pair=(replace(task, **change), pin))
        self.inspect("UNKNOWN", pair=(task, replace(pin, revision="edition-0")))
        self.inspect("UNKNOWN", data=replace(self.data, models=self.data.models[:1]))

    def test_scope_shape_and_literal_objects(self):
        rows = self.minimum["scopes"]
        for mod in (dict(scopes=[]), dict(scopes=rows[:1]), dict(scopes=rows + rows),
                    dict(scopes=[rows[0], rows[1] | dict(object_id="case/test/beta")]),
                    dict(rules=[]), dict(revision="other"), dict(generation=True),
                    dict(mode="sleep"), dict(policy={}), dict(format="v0"), dict(extra=1)):
            with self.subTest(mod=mod):
                self.inspect("UNKNOWN", floor=mod)
        for mod in (dict(catalog_sha256="other"), dict(policy={}), dict(rules=[]), dict(generation=4)):
            self.inspect("UNKNOWN", plan=mod)

    def test_changed_or_removed_rule_same_validator_cannot_substitute(self):
        self.inspect("UNKNOWN", catalog=(self.w, self.b, self.extra, self.opt))
        for mod in (dict(version="2"), dict(source="other"), dict(validator_version="old"),
                    dict(selector=self.b.selector), dict(interval=rules.Interval(0, 999)),
                    dict(hard=False), dict(modes=("sleep",))):
            with self.subTest(mod=mod):
                self.inspect("UNKNOWN", catalog=(self.w, replace(self.a, **mod), self.b, self.extra, self.opt))

    def test_non_case_validator_on_a_case_is_a_proven_no_match(self):
        other = replace(self.a, validator="project")
        result = self.inspect("CONFLICT", catalog=(self.w, other, self.b, self.extra, self.opt))
        issue, = result["conflicts"]
        self.assertEqual((issue["issue"]["rule_id"], issue["issue"]["reason"]), ("A", "no_match"))
        self.assertIn("minimum_rule_changed", [row["reason"] for row in result["gaps"]])

    def test_undetermined_applies_to_neither_side_as_a_pass(self):
        unknown = replace(self.w, selector=rules.Selector(endpoints=("p",)))
        result = self.inspect("UNKNOWN", catalog=(unknown, *self.catalog[1:]),
                              floor=dict(rules=[asdict(unknown), asdict(self.a)]))
        self.assertIn("minimum_applicability_unverified", [x["reason"] for x in result["gaps"]])

    def test_disabled_conflict_survives_missing_companion_or_missing_plan(self):
        task, pin = self.package()
        for pair in (self.package(catalog=self.catalog[1:]), (replace(task, sources=task.sources[:-1]), pin)):
            row = self.inspect("CONFLICT", {ce.CHECK_ID: "DISABLED"}, pair=pair)
            self.assertEqual([x["reason"] for x in row["conflicts"]], ["minimum_disabled"])
            self.assertTrue(row["gaps"])

    def test_proven_interval_conflict_survives_unrelated_pending_input(self):
        ceiling = replace(self.w, rule_id="limit", interval=rules.Interval(None, 9))
        waiting = replace(self.extra, required_inputs=("unobserved",))
        row = self.inspect("CONFLICT", catalog=(self.w, self.a, self.b, waiting, self.opt, ceiling))
        self.assertEqual({x["issue"]["rule_id"] for x in row["conflicts"]}, {"W", "limit"})
        self.assertTrue(row["gaps"])
