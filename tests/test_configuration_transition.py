"""Isolated logical workspaces. The preview cannot stand in for the actual confirmation."""
from copy import deepcopy
from dataclasses import replace
import json
from pathlib import Path
import tempfile
from unittest import TestCase
from unittest.mock import patch

import test_configuration_minimum as fixture
from forgepcb import circuit_evidence, configuration_minimum, configuration_transition as transition
from forgepcb import configuration_verification as plans, context_ledger, rules, verification_queue
from forgepcb.configuration_service import ConfigurationService
from forgepcb.project import canonical
from forgepcb.transaction_inputs import encode, input_digest


class TransitionTests(TestCase):
    def setUp(self):
        self.f = fixture.MinimumTests()
        self.f.setUp()

    def prepare(self, checks=None, *, remove=None, permitted=True, extra=None, policy=None,
                floor=None, plan=None, catalog=None):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        folder = Path(work.name)
        task, lower = self.f.package(floor=dict(generation=1) | (floor or {}),
                                     plan=dict(generation=2) | (plan or {}), policy=policy, catalog=catalog)
        higher, = [p for p, _ in task.sources if p.reference == plans.PLAN_REFERENCE]
        records = tuple((p, raw) for p, raw in task.sources if p.reference != remove)
        if extra:
            p, raw = next((p, text) for p, text in task.sources if p.reference == extra)
            records += ((replace(p, revision="second"), raw),)
        task = replace(task, generation=1, sources=records,
                       rules=(("logical", "configuration"),) if permitted else ())
        self.db, self.origin = folder / "p.sqlite", folder / "origin"
        bundle = json.loads(canonical(dict(task=encode(task), logical=encode(self.f.data))))
        initial = ConfigurationService.initialize(self.db, self.origin, bundle)
        self.service = ConfigurationService.open(self.db, self.origin)
        self.draft = self.f.draft | {"checks": checks or {}}
        self.preview = self.service.preview(self.draft, expected_pin=initial["pin"])
        self.bound = transition.Transition(initial["pin"], "demo", "run", "1", input_digest(self.f.data),
                                           1, 2, lower, higher, "operator", "op-1",
                                           self.preview["preview_digest"])

    def files(self):
        return [(p.read_bytes(), p.stat().st_mtime_ns) for p in (self.db, self.origin)]

    def inspect(self, status, *, expected=None, actor="operator", operation_id="op-1"):
        before = self.files()
        previous = deepcopy(self.draft)
        report = transition.preview_transition(self.service, self.draft, expected=expected or self.bound,
                                               actor=actor, operation_id=operation_id)
        self.assertEqual(before, self.files())
        self.assertEqual(previous, self.draft)
        self.assertEqual(report["status"], status, report)
        self.assertEqual(report["gate"], "BLOCKED")
        self.assertFalse(any(report[k] for k in
                             ("authorizes_dispatch", "authorizes_write", "authorizes_engineering_release")))
        if status != "SIMULATED":
            self.assertIsNone(report["target"])
        return report

    def confirm(self):
        self.service.confirm(self.draft, expected_pin=self.bound.parent_pin,
                             operation_id=self.bound.operation_id, actor=self.bound.actor,
                             preview_digest=self.bound.preview_digest)

    def test_post_state_matches_separate_confirmation_and_cold_read(self):
        for checks, count in (({}, 5), ({"opt": "DISABLED"}, 4), ({"project": "MANUAL"}, 4)):
            with self.subTest(checks=checks):
                self.prepare(checks)
                with patch.object(verification_queue.VerificationQueue, "request", side_effect=AssertionError), \
                        patch.object(verification_queue.VerificationQueue, "claim", side_effect=AssertionError), \
                        patch.object(context_ledger.Ledger, "_reserve", side_effect=AssertionError), \
                        patch.object(ConfigurationService, "confirm", side_effect=AssertionError):
                    target = self.inspect("SIMULATED")["target"]
                self.assertEqual(self.service.show()["events"], [])
                self.assertEqual(target["projection"]["candidate_budget"]["candidate_calls"], count)
                self.assertEqual(len(target["projection"]["coverage_gaps"]), 4)
                self.confirm()
                cold = ConfigurationService.open(self.db, self.origin).show()
                self.assertEqual(len(cold["events"]), 1)
                self.assertEqual(cold["generation"], target["generation"])
                self.assertEqual(cold["revision"], target["revision"])
                live = cold["verification_plan"]
                self.assertEqual(live["status"], "PLANNED")
                self.assertEqual(live["binding"]["snapshot_sha256"], target["snapshot_sha256"])
                self.assertEqual({k: live[k] for k in target["projection"]}, target["projection"])
                self.inspect("UNKNOWN")

    def test_forbidden_controls_keep_scope_and_other_gap(self):
        self.prepare({circuit_evidence.CHECK_ID: "DISABLED"}, remove=plans.PLAN_REFERENCE)
        row = self.inspect("CONFLICT")
        self.assertEqual(row["reason"], "plan_source_missing")
        conflict, = row["conflicts"]
        self.assertEqual((conflict["reason"], conflict["object_id"]), ("minimum_disabled", "case/test/alpha"))
        policy = deepcopy(self.f.policy)
        policy["checks"]["width"]["default"] = "DISABLED"
        self.prepare(policy=policy)
        self.assertEqual(self.inspect("CONFLICT")["conflicts"][0]["setting_source"], "policy")

    def test_independent_intent_and_draft_are_not_interchangeable(self):
        self.prepare()
        for key, value in (("parent_pin", "0"*64), ("mode", "off"), ("project_id", "other"),
                           ("revision", "0"), ("logical_sha256", "1"*64), ("generation", True),
                           ("target_generation", 3), ("minimum", replace(self.bound.minimum, revision="old")),
                           ("plan", replace(self.bound.plan, revision="old"))):
            with self.subTest(key=key):
                self.inspect("UNKNOWN", expected=replace(self.bound, **{key: value}))
        self.inspect("UNKNOWN", actor="other")
        self.inspect("UNKNOWN", operation_id="op-2")
        self.draft["checks"]["project"] = "MANUAL"
        self.assertEqual(self.inspect("UNKNOWN")["reason"], "preview_mismatch")

    def test_wrong_originals_unsupported_generations_and_incomplete_scope(self):
        for options in (dict(plan=dict(generation=1)), dict(plan=dict(generation=3)),
                        dict(plan=dict(generation=True)), dict(plan=dict(catalog_sha256="bad")),
                        dict(floor=dict(generation=2)), dict(permitted=False),
                        dict(floor=dict(scopes=self.f.minimum["scopes"][:1])),
                        dict(catalog=self.f.catalog[1:]),
                        dict(catalog=(self.f.w, self.f.b, self.f.extra, self.f.opt)),
                        dict(remove=configuration_minimum.REFERENCE),
                        dict(extra=configuration_minimum.REFERENCE), dict(extra=plans.PLAN_REFERENCE)):
            with self.subTest(options=tuple(options)):
                self.prepare(**options)
                self.inspect("UNKNOWN")
                self.assertEqual(self.service.show()["events"], [])

    def test_known_hard_conflict_not_erased_by_unknown_obligation(self):
        ceiling = replace(self.f.w, rule_id="max", interval=rules.Interval(None, 9))
        waiting = replace(self.f.extra, required_inputs=("missing",))
        self.prepare(catalog=(self.f.w, self.f.a, self.f.b, waiting, self.f.opt, ceiling))
        self.assertEqual({x["issue"]["rule_id"] for x in self.inspect("CONFLICT")["conflicts"]}, {"W", "max"})

    def test_budget_zero_differs_from_invalid_and_incomplete_controls(self):
        for bad in (dict(budget=dict(max_calls=False, max_cost_micros=50)), dict(execution={})):
            self.prepare(plan=bad)
            self.assertEqual(self.inspect("UNKNOWN")["reason"], "planning_controls_invalid")
        self.prepare(plan=dict(budget=dict(max_calls=0, max_cost_micros=0)))
        projection = self.inspect("SIMULATED")["target"]["projection"]
        self.assertEqual(projection["auto_candidates"], [])
        self.assertEqual(len(projection["obligations"]), 4)

    def test_concurrent_commit_discards_proposed_projection(self):
        self.prepare()
        project = plans._project
        other = ConfigurationService.open(self.db, self.origin)

        def advance(*args):
            result = project(*args)
            other.confirm(self.draft, expected_pin=self.bound.parent_pin, operation_id="another",
                          actor="second", preview_digest=self.bound.preview_digest)
            return result

        with patch.object(plans, "_project", side_effect=advance):
            result = transition.preview_transition(self.service, self.draft, expected=self.bound,
                                                   actor="operator", operation_id="op-1")
        self.assertEqual(result["reason"], "parent_changed")
        self.assertIsNone(result["target"])
        self.assertEqual(result["conflicts"], [])
        self.assertEqual(len(other.show()["events"]), 1)
