"""SI1: an independent process per CLI call, with inputs prepared before the first call."""
from copy import deepcopy
from dataclasses import asdict
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from forgepcb.source_checks import Source
from forgepcb.transaction_inputs import TaskPackage, encode
from test_event_inputs import design, source


ROOT = Path(__file__).resolve().parent.parent
POLICY = "forgepcb.configuration-policy"
POLICY_VERSION = "synthetic-1"
PINOUT = "public:control-pinout"
PINOUT_VERSION = "repo-fixture-1"
ACTOR = "人工确认·试配"


def _write(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False), encoding="utf-8")


def prepare_fixture(directory, *, lock="USART2"):
    """Write only independent public example inputs, not previews, events or receipts."""
    directory = Path(directory)
    directory.mkdir()
    public = ROOT / "examples" / "control"
    spec = json.loads((public / "board.json").read_text(encoding="utf-8"))
    text = (public / "stm32g030f6p6.json").read_text(encoding="utf-8")
    library = Source(PINOUT, PINOUT_VERSION, sha256(text.encode("utf-8")).hexdigest())
    policy = {
        "library": asdict(library), "locks": {"console": lock},
        "checks": {"timing": {"required": True, "default": "MANUAL"},
                   "spice": {"required": False, "default": "AUTO"}},
    }
    policy_text = json.dumps(policy, ensure_ascii=False)
    authority = Source(POLICY, POLICY_VERSION, sha256(policy_text.encode("utf-8")).hexdigest())
    sources = tuple((source(key), key) for key in
                    ("logic", "v", "r", "lib", "expect", "stack", "core", "copper", "mask"))
    task = TaskPackage("demo", 1, (("configuration", "保留资源锁和检查要求"),),
                       (("logical", "title", "图签非本次变更范围"),),
                       sources + ((library, text), (authority, policy_text)), "fixture:1",
                       "run", (("logical", "configuration"),))
    draft = {"requirements": spec, "library": asdict(library), "checks": {"spice": "DISABLED"}}
    conflict = deepcopy(draft)
    conflict["requirements"]["ports"]["console"]["instances"] = ["USART1"]
    _write(directory / "bundle.json", {"task": encode(task), "logical": encode(design())})
    _write(directory / "ready.json", draft)
    _write(directory / "conflict.json", conflict)
    return authority, library


class ConfigurationCliTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.inputs = root / "inputs"
        self.policy, self.library = prepare_fixture(self.inputs)
        self.workspace = root / "配置 # workspace"
        self.workspace.mkdir()
        self.db = self.workspace / "project.sqlite"
        self.anchor = self.workspace / "origin.txt"
        self.ready = self.inputs / "ready.json"
        self.conflict = self.inputs / "conflict.json"

    def _run(self, *args, code=0):
        child = subprocess.run([sys.executable, "-B", "-m", "forgepcb", *map(str, args)],
                               cwd=ROOT, capture_output=True, encoding="utf-8", timeout=20)
        self.assertEqual(child.returncode, code, (child.stdout, child.stderr))
        self.assertEqual(child.stderr, "")
        self.assertEqual(len(child.stdout.splitlines()), 1)
        return json.loads(child.stdout)

    def _call(self, action, *args, code=0):
        return self._run("config", action, "--db", self.db, "--origin", self.anchor, *args, code=code)

    def _init(self):
        return self._call("init", "--bundle", self.inputs / "bundle.json")

    def _files(self):
        return {entry.name: (entry.read_bytes(), entry.stat().st_mtime_ns)
                for entry in self.workspace.iterdir()}

    def _confirm(self, draft, base, probe, operation, *, actor=ACTOR, code=0):
        return self._call("confirm", "--draft", draft, "--pin", base, "--preview-digest", probe,
                          "--operation-id", operation, "--actor", actor, code=code)

    def test_cross_process_preview_abandon_confirm_retry_stale_and_cold_read(self):
        initial = self._init()
        self.assertEqual((initial["status"], initial["revision"], initial["configuration"], initial["events"]),
                         ("INITIALIZED", "1", None, []))
        before = self._files()
        self.assertEqual(set(before), {"project.sqlite", "origin.txt"})
        parent = initial["pin"]

        trial = self._call("preview", "--draft", self.conflict, code=1)
        self.assertEqual((trial["status"], trial["pin"], trial["can_confirm"]), ("CONFLICT", parent, False))
        (diagnostic,) = trial["conflicts"]
        self.assertEqual((diagnostic["code"], diagnostic["port"], diagnostic["instance"],
                          diagnostic["draft_locator"]),
                         ("locked_instance_excluded", "console", "USART2",
                          "/requirements/ports/console/instances"))
        self.assertEqual(diagnostic["source"], asdict(self.policy) | {"locator": "/locks/console"})

        # Withdrawing a transient draft is simply not confirming it. No cleanup write exists.
        abandoned = self._call("show", "--pin", parent)
        self.assertEqual(abandoned, initial | {"status": "OK"})
        self.assertEqual(self._files(), before)

        trial = self._call("preview", "--draft", self.ready)
        self.assertEqual((trial["status"], trial["pin"], trial["can_confirm"]), ("READY", parent, True))
        self.assertEqual(trial, self._call("preview", "--draft", self.ready))
        self.assertEqual(self._files(), before)
        digest = trial["preview_digest"]
        for draft, submitted in ((self.ready, "0" * 64), (self.conflict, digest)):
            self.assertEqual(self._confirm(draft, parent, submitted, "not-applied", code=2)["status"], "ERROR")
            self.assertEqual(self._files(), before)

        committed = self._confirm(self.ready, parent, digest, "confirmation-1")
        self.assertEqual(committed["state"], "COMMITTED")
        self.assertEqual(committed["impact"]["changed_ids"], ["configuration"])
        self.assertIsNone(committed["previous_configuration"])
        self.assertEqual({key: committed["confirmation"][key]
                          for key in ("actor", "operation_id", "pin", "preview_digest")},
                         {"actor": ACTOR, "operation_id": "confirmation-1", "pin": parent,
                          "preview_digest": digest})
        after = self._files()
        self.assertEqual(set(after), set(before))
        self.assertEqual(after["origin.txt"], before["origin.txt"])
        self.assertNotEqual(after["project.sqlite"][0], before["project.sqlite"][0])

        self.assertEqual(self._confirm(self.ready, parent, digest, "confirmation-1"), committed)
        for op, actor in (("confirmation-1", "另一操作者"), ("stale-new-operation", ACTOR)):
            self.assertEqual(self._confirm(self.ready, parent, digest, op, actor=actor, code=2)["status"], "ERROR")
        self.assertEqual(self._call("show", "--pin", parent, code=2)["status"], "ERROR")
        self.assertEqual(self._files(), after)

        saved = self._call("show")
        self.assertNotEqual(saved["pin"], parent)
        self.assertNotEqual(saved["event_checkpoint"], initial["event_checkpoint"])
        self.assertEqual(saved["events"], [committed["event"]])
        self.assertEqual(saved["revision"], committed["event"]["revision"])
        self.assertEqual(committed["event"]["parent_revision"], "1")
        self.assertEqual(saved["last_confirmation"], committed)
        self.assertEqual(saved["configuration"], trial["configuration"])
        self.assertEqual(saved["configuration_status"], "CONFIRMED_CURRENT")
        self.assertEqual(saved["sources"], trial["sources"])
        self.assertEqual(saved["verification"], trial["verification"])
        timing = saved["configuration"]["checks"]["timing"]
        spice = saved["configuration"]["checks"]["spice"]
        self.assertEqual((timing["required"], timing["execution"], spice["required"], spice["execution"]),
                         (True, "MANUAL", False, "DISABLED"))
        self.assertEqual(saved["verification"]["gate"], "BLOCKED")
        self.assertEqual([item["check_id"] for item in saved["verification"]["obligations"]], ["timing"])
        self.assertTrue(all(saved["verification"][key] == 0 for key in
                            ("candidates", "jobs", "calls", "reservations", "spend_micros")))
        self.assertEqual(self._files(), after)

        unchanged = self._call("preview", "--draft", self.ready, code=1)
        self.assertEqual(unchanged["confirmation_blockers"], ["configuration_unchanged"])
        self.assertEqual(self._files(), after)
        next_draft = self.inputs / "next.json"
        new_settings = json.loads(self.ready.read_text(encoding="utf-8"))
        new_settings["checks"]["spice"] = "AUTO"
        _write(next_draft, new_settings)
        next_preview = self._call("preview", "--draft", next_draft)
        second = self._confirm(next_draft, saved["pin"], next_preview["preview_digest"], "confirmation-2")
        latest = self._call("show")
        self.assertEqual(latest["events"], [committed["event"], second["event"]])
        self.assertEqual(latest["last_confirmation"]["previous_configuration"], saved["configuration"])
        self.assertEqual(latest["configuration"]["checks"]["spice"]["execution"], "AUTO")
        self.assertEqual(latest["verification"]["jobs"], 0)

    def test_real_pad_conflict_locates_both_sides_and_time_pinned_sources(self):
        inputs = self.inputs.with_name("contended_inputs")
        authority, library = prepare_fixture(inputs, lock="USART1")
        self._call("init", "--bundle", inputs / "bundle.json")
        before = self._files()
        report = self._call("preview", "--draft", inputs / "ready.json", code=1)
        self.assertEqual(report["status"], "CONFLICT")
        pads = {row["resource"]: row for row in report["conflicts"] if row["code"] == "pad"}
        self.assertEqual(set(pads), {"1", "20"})
        row = pads["20"]
        sides = {side["port"]: side for side in row["sides"]}
        self.assertEqual({port: (side["instance"], side["role"], side["gpio"]) for port, side in sides.items()},
                         {"console": ("USART1", "TX", "PB6"), "sensor": ("I2C1", "SCL", "PB6")})
        self.assertEqual(sides["console"]["lock_source"], asdict(authority) | {"locator": "/locks/console"})
        self.assertEqual(sides["sensor"]["pin_source"], asdict(library) | {"locator": "/functions/I2C1/SCL"})
        self.assertEqual(sides["sensor"]["pad_source"], asdict(library) | {"locator": "/pads/20"})
        self.assertEqual(self._files(), before)

    def test_existing_only_and_legacy_assign_unchanged(self):
        self.assertEqual(self._call("show", code=2)["status"], "ERROR")
        self.assertEqual(self._files(), {})
        self.anchor.write_text("f" * 64, encoding="ascii")
        before = self._files()
        self.assertEqual(self._call("preview", "--draft", self.ready, code=2)["status"], "ERROR")
        self.assertEqual(self._call("init", "--bundle", self.inputs / "bundle.json", code=2)["status"], "ERROR")
        self.assertEqual(self._files(), before)

        public = ROOT / "examples" / "control"
        out = self.inputs / "legacy-assignment.json"
        result = self._run("assign", public / "board.json", "--library", public / "stm32g030f6p6.json",
                           "--out", out)
        self.assertEqual(result["status"], "PASS")
        self.assertTrue(out.is_file())

    def test_missing_write_scope_and_invalid_bootstrap_never_commit(self):
        original = json.loads((self.inputs / "bundle.json").read_text(encoding="utf-8"))
        prefilled = deepcopy(original)
        prefilled["logical"]["configuration"] = "{}"
        invalid = self.inputs / "prefilled.json"
        _write(invalid, prefilled)
        self.assertEqual(self._call("init", "--bundle", invalid, code=2)["status"], "ERROR")
        self.assertEqual(self._files(), {})

        original["task"]["rules"] = []
        readonly = self.inputs / "readonly.json"
        _write(readonly, original)
        initialized = self._call("init", "--bundle", readonly)
        before = self._files()
        preview = self._call("preview", "--draft", self.ready, code=1)
        self.assertEqual((preview["status"], preview["confirmation_blockers"], preview["can_confirm"]),
                         ("READY", ["configuration_not_allowed"], False))
        refused = self._confirm(self.ready, initialized["pin"], preview["preview_digest"],
                                "outside-rules", code=2)
        self.assertEqual(refused["status"], "ERROR")
        self.assertEqual(self._files(), before)


if __name__ == "__main__":
    unittest.main()
