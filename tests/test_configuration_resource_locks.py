"""An explicit project lock travels through the same CLI confirmation as the configuration."""
from contextlib import closing
from copy import deepcopy
from dataclasses import asdict, replace
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest

from forgepcb.project import canonical, digest
from forgepcb.source_checks import Source
from forgepcb.transaction_inputs import TaskPackage, encode
from forgepcb.transactions import Workspace
from test_event_inputs import design, source


ROOT = Path(__file__).resolve().parents[1]
POLICY = "forgepcb.configuration-policy"
PINMUX = "resource-lock-test-pinmux"


def exact_source(reference, revision, document):
    text = canonical(document)
    return Source(reference, revision, sha256(text.encode("utf-8")).hexdigest()), text


class ConfigurationResourceLockTests(unittest.TestCase):
    def setUp(self):
        area = tempfile.TemporaryDirectory()
        self.addCleanup(area.cleanup)
        self.area = Path(area.name)
        self.db = self.area / "state.sqlite"
        self.anchor = self.area / "origin.txt"
        self.lib = dict(device="TestIC", package="Test4", supply_mv=[3000, 3600],
                        source=dict(url="https://example.test/synthetic", revision="1",
                                    sha256="8" * 64, pinout="table 1"),
                        pads={"1": ["P1"], "2": ["P2"], "3": ["P3"], "4": ["P4"]},
                        functions={"UART_A": {"TX": ["P1", 1, "out"]},
                                   "UART_B": {"TX": ["P2", 2, "out"]},
                                   "AUX": {"TX": ["P3", 3, "out"]}})
        self.sources = tuple((source(key), key) for key in (
            "logic", "v", "r", "lib", "expect", "stack", "core", "copper", "mask"))
        self.requirements = dict(device="TestIC", package="Test4", supply_mv=3300,
                                 fixed={}, pullups={}, modes={"run": ["console", "monitor"]},
                                 ports={"console": dict(instances=["UART_A", "UART_B"],
                                                        signals={"TX": "CON"}, peer={"TX": "in"}),
                                        "monitor": dict(instances=["AUX"], signals={"TX": "MON"},
                                                        peer={"TX": "in"})})
        self.task, self.draft = self.inputs(self.lib, 1, {"monitor": "AUX"})
        self.initial = self.call("init", "--bundle", self.write("bundle", {
            "task": encode(self.task), "logical": encode(design())}))

    def inputs(self, lib, generation, policy_locks):
        library = exact_source(PINMUX, str(generation), lib)
        policy = exact_source(POLICY, str(generation), dict(library=asdict(library[0]),
                                                            locks=policy_locks, checks={}))
        task = TaskPackage("demo", generation, (("F02", "Lock an explicit resource"),), (),
                           self.sources + (library, policy), "lock-test", "run",
                           (("logical", "configuration"),))
        return task, dict(requirements=deepcopy(self.requirements), library=asdict(library[0]), checks={})

    def write(self, name, value):
        path = self.area / f"{name}.json"
        path.write_text(canonical(value), encoding="utf-8")
        return path

    def call(self, action, *args, code=0):
        child = subprocess.run(
            [sys.executable, "-X", "utf8", "-B", "-m", "forgepcb", "config", action,
             "--db", str(self.db), "--origin", str(self.anchor), *map(str, args)],
            cwd=ROOT, capture_output=True, text=True, encoding="utf-8", timeout=20)
        self.assertEqual((child.returncode, child.stderr), (code, ""), child.stdout)
        return json.loads(child.stdout)

    def preview(self, draft, code=0):
        return self.call("preview", "--draft", self.write("draft", draft), code=code)

    def confirm(self, draft, preview, op="lock-1", code=0):
        return self.call("confirm", "--draft", self.write("draft", draft), "--pin", preview["pin"],
                         "--preview-digest", preview["preview_digest"], "--operation-id", op,
                         "--actor", "owner", code=code)

    def rebind(self, task):
        before = self.call("show")
        task = replace(task, generation=before["generation"] + 1)
        with closing(sqlite3.connect(self.db)) as connection:
            Workspace(connection, self.anchor.read_text(encoding="ascii").strip()).replace_task(
                task, expected=before["pin"])

    def test_explicit_lock_is_only_committed_once_and_survives_cold_read(self):
        initial_bytes = self.db.read_bytes()
        proposed = self.draft | {"locks": {"console": "UART_B"}}
        preview = self.preview(proposed)
        self.assertEqual(preview["configuration"]["effective_requirements"]["ports"]["console"]["instances"],
                         ["UART_B"])
        self.assertIsNone(self.call("show")["configuration"])
        unlocked = self.preview(self.draft)
        self.assertEqual(unlocked["configuration"]["assignment"]["assignments"]["console"]["instance"], "UART_A")
        self.assertNotEqual(unlocked["preview_digest"], preview["preview_digest"])
        self.confirm(self.draft, preview, code=2)
        self.assertEqual(initial_bytes, self.db.read_bytes())

        locked = self.confirm(proposed, preview)
        self.assertEqual(locked["impact"]["changed_ids"], ["configuration"])
        row = locked["configuration"]["resource_locks"]["console"]
        self.assertEqual((row["instance"], row["source"]), ("UART_B", dict(
            reference="forgepcb.configuration-lock-intent", revision=self.initial["revision"],
            sha256=digest(proposed), locator="/locks/console")))
        self.assertEqual(row["library"], self.draft["library"] | {"locator": "/functions/UART_B"})
        committed_bytes = self.db.read_bytes()
        self.assertEqual(self.confirm(proposed, preview), locked)
        self.confirm(proposed, preview, op="new-operation-on-old-parent", code=2)
        saved = self.call("show")
        self.assertEqual(saved["events"], [locked["event"]])
        self.assertEqual(saved["configuration"]["resource_locks"]["console"], row)
        self.assertEqual(self.db.read_bytes(), committed_bytes)

        inherited = self.preview(self.draft | {"locks": {}}, code=1)
        self.assertEqual(inherited["status"], "READY")
        self.assertFalse(inherited["can_confirm"])
        self.assertEqual(inherited["configuration"]["locks"]["console"]["instance"], "UART_B")
        conflicting = deepcopy(self.draft)
        conflicting["requirements"]["fixed"]["2"] = "OTHER"
        conflict = self.preview(conflicting, code=1)["conflicts"][0]
        self.assertEqual((conflict["code"], conflict["resource"]), ("pad", "2"))
        self.assertIn(row["source"], [side.get("lock_source") for side in conflict["sides"]])
        excluded = deepcopy(self.draft)
        excluded["requirements"]["ports"]["console"]["instances"] = ["UART_A"]
        self.assertEqual(self.preview(excluded, code=1)["conflicts"][0]["code"], "locked_instance_excluded")
        for changes in ({"console": "UART_A"}, {"monitor": "UART_A"}):
            self.assertEqual(self.preview(self.draft | {"locks": changes}, code=1)["conflicts"][0]["code"],
                             "resource_lock_replacement")
        self.assertEqual(saved, self.call("show"))
        self.assertEqual(self.db.read_bytes(), committed_bytes)

    def test_no_explicit_lock_keeps_a_singleton_assignment_changeable(self):
        singleton = deepcopy(self.draft)
        singleton["requirements"]["ports"]["console"]["instances"] = ["UART_A"]
        committed = self.confirm(singleton, self.preview(singleton))
        self.assertNotIn("resource_locks", committed["configuration"])
        self.assertNotIn("console", committed["configuration"]["locks"])
        alternative = deepcopy(self.draft)
        alternative["requirements"]["ports"]["console"]["instances"] = ["UART_B"]
        preview = self.preview(alternative)
        self.assertTrue(preview["can_confirm"])
        updated = self.confirm(alternative, preview, op="change-unlocked")
        self.assertEqual(updated["configuration"]["assignment"]["assignments"]["console"]["instance"], "UART_B")

    def test_current_policy_cannot_replace_a_confirmed_lock_or_rebind_its_pad(self):
        proposed = self.draft | {"locks": {"console": "UART_B"}}
        committed = self.confirm(proposed, self.preview(proposed))

        task, draft = self.inputs(self.lib, 3, {"console": "UART_A"})
        self.rebind(task)
        collision = self.preview(draft, code=1)["conflicts"][0]
        self.assertEqual((collision["code"], collision["instance"], collision["expected"]),
                         ("resource_lock_policy_conflict", "UART_B", "UART_A"))
        self.assertEqual(collision["policy_source"]["locator"], "/locks/console")

        other = deepcopy(self.lib)
        other["functions"]["UART_B"]["TX"] = ["P4", 2, "out"]
        task, draft = self.inputs(other, 4, {})
        self.rebind(task)
        self.assertEqual(self.preview(draft, code=1)["conflicts"][0]["code"], "resource_lock_binding_changed")

        other["functions"]["UART_B"]["TX"] = ["P2", 2, "out"]
        other["functions"]["UART_A"]["TX"] = ["P4", 1, "out"]
        task, draft = self.inputs(other, 5, {})
        self.rebind(task)
        preview = self.preview(draft)
        self.assertTrue(preview["can_confirm"])
        self.assertEqual(preview["configuration"]["resource_locks"],
                         committed["configuration"]["resource_locks"])
        self.assertEqual(self.call("show")["events"], [committed["event"]])
        updated = self.confirm(draft, preview, op="refresh-library")
        self.assertEqual(updated["previous_configuration"]["resource_locks"],
                         updated["configuration"]["resource_locks"])
        self.assertEqual(self.call("show")["events"], [committed["event"], updated["event"]])

    def test_invalid_or_unavailable_lock_intent_has_no_commit(self):
        initial = self.db.read_bytes()
        for locks, reason in ((None, "invalid_draft"), ({"console": []}, "invalid_draft"),
                              ({"console": "NONE"}, "resource_lock_instance_not_in_library"),
                              ({"no_such_port": "UART_B"}, "locked_instance_excluded")):
            with self.subTest(locks=locks):
                request = self.draft | {"locks": locks}
                preview = self.preview(request, code=1)
                self.assertEqual(preview["conflicts"][0]["code"], reason)
                self.confirm(request, preview, code=2)
        self.assertEqual(self.call("show")["events"], [])
        self.assertEqual(self.db.read_bytes(), initial)
