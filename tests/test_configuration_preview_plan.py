"""A draft can describe work but cannot impersonate a confirmation or issue it."""
from copy import deepcopy
from dataclasses import replace
import json
from unittest import TestCase
from unittest.mock import patch

import test_configuration_minimum as fixture
from forgepcb import check_plan, circuit_evidence, configuration_minimum as minimum
from forgepcb import configuration_verification as plans
from forgepcb import context_ledger, verification_queue
from forgepcb.project import canonical


class DraftPlanTests(TestCase):
    def setUp(self):
        self.f = fixture.MinimumTests()
        self.f.setUp()
        self.task, self.anchor = self.f.package()
        self.controls = next(json.loads(text)["execution"] for source, text in self.task.sources
                             if source.reference == plans.PLAN_REFERENCE)

    def read(self, checks=None, *, pair=None, draft=None, **changes):
        task, anchor = pair or self.f.package(**changes)
        user = draft if draft is not None else self.f.draft | {"checks": checks or {}}
        before = deepcopy(user)
        result = minimum.preview_plan(task, self.f.data, user, expected_minimum=anchor)
        self.assertEqual(user, before)
        self.assertEqual(result["gate"], "BLOCKED")
        self.assertEqual(result["runtime_accounting"], "NOT_READ")
        self.assertFalse(result["authorizes_dispatch"] or result["authorizes_engineering_release"])
        self.assertNotIn("auto_candidates", result)
        self.assertNotIn("execution", result)
        if result["status"] != "PREVIEWED":
            self.assertIsNone(result["projection"])
        else:
            self.assertEqual(result["minimum"]["status"], "COVERED")
            self.assertEqual(result["projection"]["gate"], "BLOCKED")
        return result

    def test_read_only_real_projection_and_unchanged_coverage(self):
        with patch.object(verification_queue.VerificationQueue, "request", side_effect=AssertionError), \
                patch.object(verification_queue.VerificationQueue, "claim", side_effect=AssertionError), \
                patch.object(context_ledger.Ledger, "_reserve", side_effect=AssertionError), \
                patch.object(plans, "dispatch_inputs", side_effect=AssertionError):
            result = self.read()
        self.assertEqual(result["status"], "PREVIEWED")
        expected = minimum.precheck(self.task, self.f.data, self.f.draft, expected_minimum=self.anchor)
        self.assertEqual(expected, result["minimum"])
        plan = result["projection"]
        self.assertEqual(plan["candidate_budget"]["candidate_calls"], 5)
        self.assertEqual(plan["candidate_budget"]["candidate_estimate_micros"], 25)
        self.assertEqual({x["rule_id"] for x in plan["coverage_gaps"]}, {"A", "B", "P", "W"})
        self.assertEqual(len({x["scope"] for x in plan["auto_candidates"]
                              if x["check_id"] == circuit_evidence.CHECK_ID}), 2)
        lookup = {(x["rule_id"], x["object_id"]): x["target"]["scope"] for x in plan["obligations"]}
        for item in expected["obligations"]:
            self.assertEqual(item["scope"], lookup[item["rule_id"], item["object_id"]])
        self.assertEqual(plan, self.read(catalog=self.f.catalog[::-1])["projection"])
        self.assertTrue(canonical(result))

    def test_draft_default_and_manual_selection_are_not_reused(self):
        optional = self.read({"opt": "DISABLED"})
        policy = deepcopy(self.f.policy)
        policy["checks"]["opt"]["default"] = "DISABLED"
        by_default = self.read(policy=policy)
        for result in (optional, by_default):
            self.assertEqual(result["projection"]["candidate_budget"]["candidate_calls"], 4)
            self.assertEqual([x["rule_id"] for x in result["projection"]["exclusions"]], ["O"])
        self.assertNotEqual(optional["minimum"]["binding"]["preview_digest"],
                            by_default["minimum"]["binding"]["preview_digest"])
        manual = self.read({"project": "MANUAL"})["projection"]
        self.assertEqual([x["rule_id"] for x in manual["manual_pending"]], ["P"])
        self.assertEqual(manual["manual_candidates"], [])
        self.assertEqual(len(manual["coverage_gaps"]), 4)
        self.assertEqual(self.read()["projection"]["candidate_budget"]["candidate_calls"], 5)

    def test_minimum_denial_precedes_planning_even_with_broken_controls(self):
        with patch.object(check_plan, "project", side_effect=AssertionError):
            rejected = self.read({circuit_evidence.CHECK_ID: "DISABLED"}, plan={"budget": {}})
            self.assertEqual(rejected["status"], "CONFLICT")
            issue, = rejected["minimum"]["conflicts"]
            self.assertEqual(issue["object_id"], "case/test/alpha")
            other = replace(self.f.a, version="2")
            bad = self.read(catalog=(other, self.f.b, self.f.w, self.f.opt, self.f.extra))
            self.assertEqual(bad["reason"], "minimum_not_covered")
            self.assertEqual(self.read(pair=(self.task, replace(self.anchor, revision="old")))["status"],
                             "UNKNOWN")
            self.assertEqual(self.read(draft=self.f.draft | {"minimum": bad["minimum"]})["status"], "UNKNOWN")

    def test_invalid_controls_do_not_become_a_free_or_empty_plan(self):
        invalid = [dict(budget={}), dict(budget=dict(max_calls=True, max_cost_micros=1)),
                   dict(execution={k: v for k, v in self.controls.items() if k != "opt"})]
        for change in (dict(priority=-1), dict(owner=" "), dict(budget_micros=True),
                       dict(estimate_micros=-2), dict(unknown=0)):
            invalid.append(dict(execution=self.controls | {"opt": self.controls["opt"] | change}))
        with patch.object(check_plan, "project", side_effect=AssertionError):
            for item in invalid:
                with self.subTest(change=item):
                    result = self.read({"opt": "DISABLED"}, plan=item)
                    self.assertEqual(result["minimum"]["status"], "COVERED")
                    self.assertEqual(result["status"], "UNKNOWN")
                    self.assertEqual(result["reason"], "planning_controls_invalid")

    def test_budget_limits_do_not_shrink_obligations(self):
        for slots, cost, count in ((0, 50, 0), (10, 0, 0), (1, 50, 1), (5, 10, 2)):
            with self.subTest(slots=slots, cost=cost):
                plan = self.read(plan=dict(budget=dict(max_calls=slots, max_cost_micros=cost)))["projection"]
                self.assertEqual(len(plan["auto_candidates"]), count)
                self.assertEqual(len(plan["coverage_gaps"]), 4)
                self.assertEqual(plan["candidate_budget"]["candidate_estimate_micros"], count * 5)
        changed = self.controls | {"width": self.controls["width"] | dict(estimate_micros=None)}
        plan = self.read(plan={"execution": changed})["projection"]
        excluded, = plan["exclusions"]
        self.assertEqual((excluded["rule_id"], excluded["reason"]), ("W", "missing_estimate"))

    def test_outside_mode_project_requirement_not_hidden(self):
        extra = replace(self.f.extra, modes=("sleep",))
        plan = self.read(catalog=(self.f.w, self.f.a, self.f.b, extra, self.f.opt))["projection"]
        gap, = plan["uncovered_required_checks"]
        self.assertEqual((gap["check_id"], gap["reason"]), ("project", "no_current_applicable_obligation"))
        self.assertEqual(plan["gate"], "BLOCKED")
