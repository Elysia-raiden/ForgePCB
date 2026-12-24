"""First-confirmation preview, using the existing logical CLI and disk Workspace."""
from contextlib import closing
from dataclasses import replace
import sqlite3
from unittest import TestCase
from unittest.mock import patch

from forgepcb import configuration_quick_plan as quick, circuit_evidence as ce
from forgepcb import context_ledger, verification_queue
from forgepcb.project import canonical
from forgepcb.transactions import Workspace
import test_first_configuration as fixture
import test_checked_init as cli_fixture


class QuickPlanTests(TestCase):
    def work(self, *, legacy=False, controls=None, checks=None):
        f = fixture.FirstConfigurationTests()
        self.addCleanup(f.doCleanups)
        f.setUp()
        options = {k: dict(owner="test", priority=0, budget_micros=9, estimate_micros=5)
                   for k in f.f.policy["checks"]}
        for key, changes in (controls or {}).items():
            options[key].update(changes)
        f.prepare(legacy=legacy, plan=dict(execution=options))
        draft = f.f.draft | dict(checks={"project": "MANUAL", "opt": "DISABLED"} | (checks or {}))
        ready = f.service.preview(draft, expected_pin=f.pin)
        f.service.confirm(draft, **f.arguments(ready))
        return f

    def test_cli_same_checker_distinct_scopes_and_zero_budget(self):
        f = cli_fixture.CheckedInitTests()
        self.addCleanup(f.doCleanups)
        f.setUp()
        root = f.create()
        args = ("--pin", root["pin"], "--draft", f.draft)
        f.draft.write_text(canonical(f.settings | dict(checks={"project": "MANUAL", "opt": "DISABLED"})),
                           encoding="utf8")
        ready = f.cli("config", "preview", *args)
        f.cli("config", "confirm", *args, "--actor", "test", "--operation-id", "first",
              "--preview-digest", ready["preview_digest"])
        state = f.cli("config", "show")
        before = f.unchanged()
        for limit, expected in ((0, []), (1, ["A"]), (2, ["A", "W"]), (5, ["A", "W", "B"])):
            trial = f.cli("config", "quick-plan", "--pin", state["pin"],
                          "--max-calls", str(limit), "--max-cost-micros", "50")
            self.assertEqual(trial["status"], "PREVIEWED")
            self.assertEqual(trial["pin"], state["pin"])
            self.assertEqual(trial["gate"], "BLOCKED")
            self.assertEqual(trial["candidate_budget"]["candidate_calls"], len(expected))
            self.assertEqual([r["rule_id"] for r in trial["order"]], expected)
            rows = trial["order"] + trial["deferred"]
            self.assertCountEqual([r["rule_id"] for r in rows], ["A", "B", "P", "W", "O"])
            self.assertEqual({r["object_id"] for r in rows if r["minimum"]}, {"case/test/alpha", "channel/link"})
            parked = {r["rule_id"]: r["reason"] for r in trial["deferred"]}
            self.assertEqual((parked["P"], parked["O"]), ("manual_trigger_required", "disabled"))
            self.assertFalse(trial["authorizes_dispatch"] or trial["authorizes_engineering_release"])
            self.assertEqual(trial["runtime_accounting"], "NOT_READ")
        self.assertEqual(f.cli("config", "show"), state)
        self.assertEqual(f.unchanged(), before)

    def test_eligibility_and_order_within_the_minimum_set(self):
        for changes, checks, cost, reason in [
                ({"width": {"priority": 2}}, {}, 50, "over_call_budget"),
                ({ce.CHECK_ID: {"estimate_micros": None}}, {}, 50, "missing_estimate"),
                ({ce.CHECK_ID: {"budget_micros": 0}}, {}, 50, "over_per_check_budget"),
                ({ce.CHECK_ID: {"estimate_micros": 8}}, {}, 5, "over_cost_budget"),
                ({}, {ce.CHECK_ID: "MANUAL"}, 50, "manual_trigger_required")]:
            with self.subTest(reason=reason):
                f = self.work(controls=changes, checks=checks)
                pin = f.service.show()["pin"]
                before = f.files()
                with patch.object(verification_queue.VerificationQueue, "request", side_effect=AssertionError), \
                        patch.object(verification_queue.VerificationQueue, "claim", side_effect=AssertionError), \
                        patch.object(context_ledger.Ledger, "_reserve", side_effect=AssertionError):
                    trial = quick.preview(f.service, expected_pin=pin, max_calls=1, max_cost_micros=cost)
                self.assertEqual([row["rule_id"] for row in trial["order"]], ["W"])
                self.assertEqual({row["rule_id"]: row["reason"] for row in trial["deferred"]}["A"], reason)
                self.assertEqual(f.files(), before)

    def test_stale_legacy_or_budget_increase_is_not_zero_work(self):
        f = self.work()
        old = self.work(legacy=True)
        current = f.service.show()["pin"]
        for service, pin, calls, cost in [(f.service, f.pin, 1, 5), (f.service, current, 6, 0),
                                          (f.service, current, 1, 51),
                                          (old.service, old.service.show()["pin"], 1, 5)]:
            result = quick.preview(service, expected_pin=pin, max_calls=calls, max_cost_micros=cost)
            self.assertEqual(result["status"], "UNKNOWN")
            self.assertIsNone(result["order"])
            self.assertIsNone(result["candidate_budget"])
        for invalid in (True, -1, 1.0):
            with self.assertRaises(ValueError):
                quick.preview(f.service, expected_pin=current, max_calls=invalid, max_cost_micros=0)

    def test_new_generation_during_read_discards_preview(self):
        f = self.work()
        pin = f.service.show()["pin"]
        original = quick._summary

        def advance(state, limit):
            result = original(state, limit)
            self.assertTrue(result["order"])
            with closing(sqlite3.connect(f.db)) as db:
                Workspace(db, f.service.workspace_origin).replace_task(replace(f.task, generation=3), expected=pin)
            return result

        with patch.object(quick, "_summary", side_effect=advance):
            result = quick.preview(f.service, expected_pin=pin, max_calls=1, max_cost_micros=5)
        self.assertEqual(result["status"], "UNKNOWN")
        self.assertIsNone(result["order"])
        self.assertEqual(f.service.show()["generation"], 3)
