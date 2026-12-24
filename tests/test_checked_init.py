"""Cold processes over the same temporary logical workspace. No GUI or scheduler."""
from dataclasses import replace
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from unittest import TestCase

import test_configuration_minimum as fixture
from forgepcb import configuration_verification as plans
from forgepcb.configuration_transition import FirstChecks
from forgepcb.project_host import LogicalHost
from forgepcb.project import canonical, digest
from forgepcb.transaction_inputs import encode, input_digest


class CheckedInitTests(TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.db = self.root / "demo.sqlite"
        self.origin = self.root / "origin"
        self.bundle = self.root / "bundle.json"
        self.checks = self.root / "registration.json"
        self.draft = self.root / "draft.json"
        f = fixture.MinimumTests()
        f.setUp()
        task, floor = f.package(floor=dict(generation=1), plan=dict(generation=2))
        task = replace(task, generation=1, rules=(("logical", "configuration"),))
        plan, = [s for s, _ in task.sources if s.reference == plans.PLAN_REFERENCE]
        self.original = dict(task=encode(task), logical=encode(f.data))
        self.registration = dict(format="forgepcb.first-configuration/1", bundle_sha256=digest(self.original),
                                 checks=encode(FirstChecks(input_digest(f.data), floor, plan)))
        self.expected = digest(self.registration)
        self.bundle.write_text(canonical(self.original), encoding="utf8")
        self.checks.write_text(json.dumps(self.registration, indent=2), encoding="utf8")
        self.settings = f.draft

    def cli(self, *args, error=False, refused=False):
        result = subprocess.run([sys.executable, "-B", "-X", "utf8", "-m", "forgepcb",
                                 *args, "--db", self.db, "--origin", self.origin],
                                cwd=Path(__file__).resolve().parents[1], capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 2 if error else int(refused), (args, result.stderr, result.stdout))
        if not error:
            return json.loads(result.stdout)

    def create(self, *, expected=None, error=False):
        return self.cli("config", "init-checked", "--bundle", self.bundle, "--first-checks", self.checks,
                        "--expect", self.expected if expected is None else expected, error=error)

    def unchanged(self):
        return [(p.read_bytes(), p.stat().st_mtime_ns) for p in (self.db, self.origin)]

    def test_unverified_or_changed_registration_never_downgrades_to_init(self):
        record = self.registration
        other = record["checks"] | dict(plan=record["checks"]["plan"] | dict(revision="other"))
        for doc in (record | dict(format="other"), record | dict(extra=True), record | dict(checks=other),
                    record | dict(checks=None), record | dict(bundle_sha256="0" * 64)):
            with self.subTest(keys=tuple(doc)):
                self.checks.write_text(canonical(doc), encoding="utf8")
                self.create(expected=digest(doc), error=True)
                self.assertEqual((self.db.exists(), self.origin.exists()), (False, False))
        for bad in ("", "{}", '{"format":"other",' + canonical(record)[1:]):
            self.checks.write_text(bad, encoding="utf8")
            self.create(error=True)
            self.assertFalse(self.db.exists() or self.origin.exists())
        self.checks.unlink()
        self.create(error=True)
        self.checks.write_text(canonical(record), encoding="utf8")
        self.create(expected="f" * 64, error=True)
        self.cli("config", "init-checked", "--bundle", self.bundle, "--expect", self.expected, error=True)
        self.cli("config", "init-checked", "--bundle", self.bundle, "--first-checks", self.checks, error=True)
        self.cli("config", "init", "--bundle", self.bundle, "--first-checks", self.checks, error=True)
        self.assertFalse(self.db.exists() or self.origin.exists())

    def test_task_change_outside_logical_digest_requires_a_new_registration(self):
        changed = self.original | dict(task=self.original["task"] | dict(tool_version="other"))
        self.bundle.write_text(canonical(changed), encoding="utf8")
        self.create(error=True)
        updated = self.registration | dict(bundle_sha256=digest(changed))
        self.checks.write_text(canonical(updated), encoding="utf8")
        self.create(error=True)
        self.assertFalse(self.db.exists() or self.origin.exists())
        self.assertEqual(self.create(expected=digest(updated))["generation"], 1)

    def test_checked_creation_and_pinned_reads_share_one_history(self):
        initial = self.create()
        pin = initial["pin"]
        observed = self.cli("host", "--pin", pin)
        self.assertEqual(observed["logical"]["configuration_status"], "NOT_CONFIGURED")
        before = self.unchanged()
        self.cli("config", "init", "--bundle", self.bundle, error=True)
        for bad in (True, False):
            edits = {"width": "DISABLED"} if bad else {"opt": "DISABLED", "project": "MANUAL"}
            self.draft.write_text(canonical(self.settings | dict(checks=edits)), encoding="utf8")
            preview = self.cli("config", "preview", "--pin", pin, "--draft", self.draft, refused=bad)
            self.assertIs(preview["can_confirm"], not bad)
            args = ("config", "confirm", "--pin", pin, "--draft", self.draft, "--operation-id", "first",
                    "--actor", "operator", "--preview-digest", preview["preview_digest"])
            receipt = self.cli(*args, error=bad)
            if bad:
                self.assertEqual(self.unchanged(), before)
        self.assertEqual(receipt["state"], "COMMITTED")
        after = self.unchanged()
        self.assertEqual(self.cli(*args), receipt)
        self.cli("host", "--pin", pin, error=True)
        self.cli("config", "show", "--pin", pin, error=True)
        current = self.cli("config", "show")
        self.assertEqual(len(current["events"]), 1)
        self.assertEqual(current["verification_plan"]["gate"], "BLOCKED")
        self.assertEqual(current["verification_plan"]["candidate_budget"]["candidate_calls"], 3)
        self.assertNotEqual(current["pin"], pin)
        live = self.cli("host", "--pin", current["pin"])
        self.assertFalse(live["engineering_approval"])
        self.assertEqual(live["logical"]["configuration_status"], "CONFIRMED_CURRENT")
        self.assertEqual(live["logical"], {k: current[k] for k in live["logical"]})
        host = LogicalHost(self.db, self.origin, current["pin"])
        key = host.request({"op": "observe"})["observation_id"]
        for target in ("check/width", "check/project", "check/opt"):
            result = host.request(dict(op="query", observation_id=key, target=target))
            cli = self.cli("config", "query", "--pin", current["pin"], "--target", target)
            self.assertEqual(result["status"], "OK")
            self.assertEqual(json.loads(canonical(result["result"])), cli)
        self.assertEqual(self.unchanged(), after)
