"""Read plan recovery through the public configuration CLI on a real SQLite workspace."""
import json
from pathlib import Path
import subprocess
import sys

import test_configuration_plan_recovery_requirements as fixtures


class PlanRecoveryCLITests(fixtures.ConfirmedCase):
    def run_cli(self, action="plan-recovery", *, pin=None, origin=None, include_pin=True):
        argv = [sys.executable, "-X", "utf8", "-B", "-m", "forgepcb", "config", action,
                "--db", str(self.db), "--origin", str(self.origin if origin is None else origin)]
        if include_pin:
            argv.extend(("--pin", self.head["pin"] if pin is None else pin))
        return subprocess.run(argv, cwd=Path(__file__).resolve().parents[1], text=True, encoding="utf-8", capture_output=True, timeout=20)

    def payload(self, completed, code):
        self.assertEqual(completed.returncode, code, completed.stderr)
        return json.loads(completed.stdout)

    def disk(self):
        return self.db.read_bytes(), self.db.stat().st_mtime_ns, self.origin.read_bytes()

    def test_missing_plan_cold_recovery_without_second_confirmation(self):
        self.replace_plans()
        stale = self.head["pin"]
        expected_event = self.committed["event"]["event_id"]
        before = self.disk()
        report = self.payload(self.run_cli(), 0)
        self.assertEqual(report["plan"]["reason"], "planning_source_missing")
        self.assertEqual(report["plan"]["gate"], "UNKNOWN")
        self.assertEqual(report["configuration_action"], "KEEP_CONFIRMATION")
        self.assertEqual(report["preserved_settings"]["locks"], {"serial": "TX0"})
        self.assertEqual(report["confirmation"]["event_id"], expected_event)
        self.assertEqual(report["requirements"][0]["next_task_binding"]["generation"], 4)
        for name in ("authorizes_write", "authorizes_dispatch", "authorizes_engineering_release"):
            self.assertFalse(report[name])
        self.assertEqual(self.disk(), before)
        self.replace_plans(self.replacement_plan(4, "cli-recovered"))
        before = self.disk()
        old = self.payload(self.run_cli(pin=stale), 1)
        self.assertEqual(old["reason"], "workspace_pin_mismatch")
        self.assertTrue(all(old[k] is None for k in ("cut", "confirmation", "preserved_settings", "plan", "requirements")))
        report = self.payload(self.run_cli(), 0)
        self.assertEqual((report["plan"]["status"], report["plan"]["gate"]), ("PLANNED", "BLOCKED"))
        self.assertEqual(report["requirements"], [])
        self.assertEqual(report["confirmation"]["event_id"], expected_event)
        history = self.payload(self.run_cli("history"), 0)
        self.assertEqual(history["history"]["confirmation_count"], 1)
        self.assertEqual(self.disk(), before)

    def test_ambiguous_and_wrong_generation_are_not_resolved_by_cli(self):
        self.replace_plans(self.replacement_plan(3, "a"), self.replacement_plan(3, "b"))
        before = self.disk()
        report = self.payload(self.run_cli(), 0)
        self.assertEqual(report["plan"]["reason"], "planning_source_ambiguous")
        self.assertIsNone(report["plan"]["source"])
        self.assertEqual(self.disk(), before)
        self.replace_plans(self.replacement_plan(3, "old-generation"))
        before = self.disk()
        report = self.payload(self.run_cli(), 0)
        self.assertEqual(report["plan"]["reason"], "planning_scope_mismatch")
        self.assertIsNone(report["plan"]["source"])
        self.assertEqual(self.disk(), before)

    def test_independent_origin_and_explicit_pin_required(self):
        before = self.disk()
        unrelated = self.db.with_name("unrelated-origin")
        unrelated.write_text("f" * 64 + "\n", encoding="ascii")
        denied = self.payload(self.run_cli(origin=unrelated), 1)
        self.assertEqual(denied["status"], "UNKNOWN")
        self.assertTrue(all(denied[k] is None for k in ("cut", "confirmation", "preserved_settings", "plan", "requirements")))
        incomplete = self.run_cli(include_pin=False)
        self.assertEqual(incomplete.returncode, 2)
        self.assertEqual(incomplete.stdout, "")
        self.assertEqual(self.disk(), before)
