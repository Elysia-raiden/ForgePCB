"""Versioned first confirmation, using the actual service, journal and cold replay."""
from contextlib import closing
from copy import deepcopy
from dataclasses import replace
import json
from pathlib import Path
import sqlite3
import tempfile
from unittest import TestCase
from unittest.mock import patch

import test_configuration_minimum as fixture
from forgepcb import check_plan, circuit_evidence as ce, configuration_verification as plans, rules
from forgepcb.configuration_service import ConfigurationService
from forgepcb.configuration_transition import FirstChecks
from forgepcb.project import canonical
from forgepcb.transaction_inputs import encode, input_digest
from forgepcb.transactions import Workspace


class FirstConfigurationTests(TestCase):
    def setUp(self):
        self.f = fixture.MinimumTests()
        self.f.setUp()

    def prepare(self, *, legacy=False, catalog=None, plan=None, policy=None, wrong_pin=False):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.db = Path(temp.name) / "project.sqlite"
        self.origin = Path(temp.name) / "origin"
        task, minimum = self.f.package(catalog=catalog, floor=dict(generation=1),
                                       plan=dict(generation=2) | (plan or {}), policy=policy)
        self.task = replace(task, generation=1, rules=(("logical", "configuration"),))
        source, = [s for s, _ in task.sources if s.reference == plans.PLAN_REFERENCE]
        if wrong_pin:
            minimum = replace(minimum, revision="other")
        self.contract = FirstChecks(input_digest(self.f.data), minimum, source)
        self.bundle = json.loads(canonical(dict(task=encode(self.task), logical=encode(self.f.data))))
        root = ConfigurationService.initialize(self.db, self.origin, self.bundle,
                                               first_checks=None if legacy else self.contract)
        self.pin = root["pin"]
        self.service = ConfigurationService.open(self.db, self.origin)

    def files(self):
        return [(p.read_bytes(), p.stat().st_mtime_ns) for p in (self.db, self.origin)]

    def arguments(self, preview):
        return dict(expected_pin=self.pin, operation_id="first", actor="operator",
                    preview_digest=preview["preview_digest"])

    def test_preview_and_write_agree_even_when_preflight_is_skipped(self):
        policy = deepcopy(self.f.policy)
        policy["checks"]["width"]["default"] = "DISABLED"
        weak = replace(self.f.w, interval=rules.Interval(1, None))
        for edits, options in [
                ({"width": "DISABLED"}, {}), ({ce.CHECK_ID: "DISABLED"}, {}), ({}, dict(policy=policy)),
                ({}, dict(catalog=(weak, *self.f.catalog[1:]))),
                ({}, dict(catalog=(self.f.w, self.f.b, self.f.extra, self.f.opt))),
                ({}, dict(plan=dict(execution={}))), ({}, dict(plan=dict(rules=[])))]:
            with self.subTest(edits=edits, options=tuple(options)):
                self.prepare(**options)
                draft = self.f.draft | dict(checks=edits)
                before = self.files()
                shown = self.service.preview(draft, expected_pin=self.pin)
                self.assertFalse(shown["can_confirm"])
                self.assertTrue(shown["confirmation_blockers"])
                self.assertNotEqual(shown["status"], "READY")
                if edits or "policy" in options:
                    self.assertEqual(shown["status"], "CONFLICT")
                    self.assertEqual(shown["conflicts"][0]["conflicts"][0]["reason"], "minimum_disabled")
                with self.assertRaises(ValueError):
                    self.service.confirm(draft, **self.arguments(shown))
                with closing(sqlite3.connect(self.db)) as conn:
                    w = Workspace(conn, self.service.workspace_origin)
                    with self.assertRaises(ValueError):
                        w.confirm_configuration(draft, pin=self.pin, operation_id="direct",
                                                actor="op", preview_digest=shown["preview_digest"])
                self.assertEqual(self.service.show()["events"], [])
                self.assertEqual(self.files(), before)

    def test_first_commit_precise_retry_and_replay_without_running_the_planner(self):
        for checks, budget, count in (({}, 5, 5), ({"opt": "DISABLED"}, 5, 4),
                                      ({"project": "MANUAL"}, 5, 4), ({}, 0, 0)):
            with self.subTest(checks=checks, calls=budget):
                self.prepare(plan=dict(budget=dict(max_calls=budget, max_cost_micros=30)))
                draft = self.f.draft | dict(checks=checks)
                with patch.object(check_plan, "project", side_effect=AssertionError("unexpected scheduling")):
                    shown = self.service.preview(draft, expected_pin=self.pin)
                    self.assertTrue(shown["can_confirm"])
                    args = self.arguments(shown)
                    ack = self.service.confirm(draft, **args)
                    self.assertEqual(ack["state"], "COMMITTED")
                    saved = self.files()
                    other = ConfigurationService.open(self.db, self.origin)
                    self.assertEqual(ack, other.confirm(draft, **args))
                    with self.assertRaises(ValueError):
                        other.confirm(draft, **(args | {"actor": "another"}))
                report = other.show()
                self.assertEqual(report["generation"], 2)
                self.assertEqual(len(report["events"]), 1)
                self.assertEqual(report["verification_plan"]["gate"], "BLOCKED")
                self.assertEqual(report["verification_plan"]["candidate_budget"]["candidate_calls"], count)
                revised = self.f.draft | dict(checks={"width": "DISABLED"})
                next_preview = other.preview(revised)
                self.assertFalse(next_preview["can_confirm"])
                with self.assertRaises(ValueError):
                    other.confirm(revised, expected_pin=report["pin"], operation_id="second",
                                  actor="operator", preview_digest=next_preview["preview_digest"])
                self.assertEqual(self.files(), saved)

    def test_legacy_is_not_reinterpreted_from_the_presence_of_sources(self):
        self.prepare(legacy=True)
        draft = self.f.draft | dict(checks={"width": "DISABLED"})
        old = self.service.preview(draft)
        self.assertTrue(old["can_confirm"])
        self.service.confirm(draft, **self.arguments(old))
        state = ConfigurationService.open(self.db, self.origin).show()
        self.assertEqual(state["configuration_status"], "CONFIRMED_CURRENT")
        self.assertEqual(state["verification_plan"]["gate"], "BLOCKED")

    def test_scope_change_does_not_fall_back_to_legacy(self):
        self.prepare()
        before = self.files()
        with closing(sqlite3.connect(self.db)) as conn:
            with self.assertRaises(ValueError):
                Workspace.create(conn, self.task, logical=self.f.data)
            with self.assertRaises(ValueError):
                Workspace(conn, self.service.workspace_origin).replace_task(
                    replace(self.task, generation=2), expected=self.pin)
        self.assertEqual(self.files(), before)

    def test_invalid_root_fails_before_creating_files(self):
        for spec in (dict(wrong_pin=True), dict(plan={"generation": 1}), dict(plan={"generation": True})):
            with self.subTest(spec=spec), self.assertRaises(ValueError):
                self.prepare(**spec)
            self.assertFalse(self.db.exists())
            self.assertFalse(self.origin.exists())

    def test_preview_or_stale_request_cannot_authorize_changed_draft(self):
        self.prepare()
        old = self.service.preview(self.f.draft)
        self.assertTrue(old["can_confirm"])
        before = self.files()
        for changes in ({"project": "MANUAL"}, {"width": "DISABLED"}):
            with self.assertRaises(ValueError):
                self.service.confirm(self.f.draft | dict(checks=changes), **self.arguments(old))
        with self.assertRaises(ValueError):
            self.service.confirm(self.f.draft, **(self.arguments(old) | {"expected_pin": "0" * 64}))
        self.assertEqual(self.files(), before)
