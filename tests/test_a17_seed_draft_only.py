"""The published CLI handoff from verified seed to read-only preview."""
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase

from forgepcb.context_ledger import Budget, Ledger
from test_a10_configuration_seed import prepare_seed_fixture
from test_configuration_cli import ROOT


class _Workspace:
    def __init__(self, test, root, *, case="valid"):
        self.test = test
        self.area = root / "工程 中文 # 一"
        self.area.mkdir(parents=True)
        self.files = root / "独立资料 中文"
        bundle, _, _, _ = prepare_seed_fixture(self.files, case=case, console="USART2")
        self.db, self.origin = self.area / "逻辑工程.sqlite", self.area / "独立来源.txt"
        self.initial = self.call("init", "--bundle", bundle)
        self.budget = Ledger.create(self.area / "独立预算.sqlite", Budget(
            self.initial["project_id"], "a17-seed-only", max_calls=3, max_bytes=8192,
            max_input_tokens=1000, max_cost_micros=5000))

    def run(self, action, *args, origin=None):
        return subprocess.run(
            [sys.executable, "-X", "utf8", "-B", "-m", "forgepcb", "config", action,
             "--db", str(self.db), "--origin", str(self.origin if origin is None else origin), *map(str, args)],
            cwd=ROOT, capture_output=True, timeout=30,
        )

    def call(self, action, *args, status=0):
        result = self.run(action, *args)
        self.test.assertEqual((result.returncode, result.stderr), (status, b""), result.stdout)
        self.test.assertEqual(len(result.stdout.splitlines()), 1)
        return json.loads(result.stdout)

    def file(self, name, payload):
        path = self.files / name
        path.write_bytes(payload)
        return path

    def stable(self):
        physical = {p.name: (p.read_bytes(), p.stat().st_mtime_ns, p.stat().st_ino)
                    for p in self.area.iterdir()}
        return physical, self.budget.audit()

    def confirm_debug_lock(self):
        seed = self.call("seed", "--pin", self.initial["pin"])
        draft = seed["draft"]
        draft["locks"] = {"debug": "SWD"}
        draft["requirements"]["ports"]["sensor"]["instances"] = ["I2C2"]
        path = self.file("旧版已独立确认的草稿.json", json.dumps(draft).encode("utf-8"))
        preview = self.call("preview", "--draft", path, "--pin", self.initial["pin"])
        self.test.assertTrue(preview["can_confirm"])
        receipt = self.call("confirm", "--draft", path, "--pin", preview["pin"],
                            "--preview-digest", preview["preview_digest"], "--operation-id", "a17-synthetic-lock",
                            "--actor", "合成操作人")
        self.test.assertEqual(receipt["state"], "COMMITTED")
        return self.call("show")


class A17SeedDraftOnlyTests(TestCase):
    def test_unicode_paths_plain_stdout_goes_into_unmodified_preview_and_never_writes_project(self):
        with TemporaryDirectory() as tmp:
            f = _Workspace(self, Path(tmp))
            head = f.confirm_debug_lock()
            pin = head["pin"]
            self.assertNotEqual(pin, f.initial["pin"])
            lock = head["configuration"]["resource_locks"]["debug"]
            self.assertEqual(lock["instance"], "SWD")
            self.assertEqual(len(head["events"]), 1)
            before = f.stable()
            help_result = f.run("seed", "--help")
            self.assertEqual((help_result.returncode, help_result.stderr), (0, b""))
            self.assertIn(b"--draft-only", help_result.stdout)
            default = f.run("seed", "--pin", pin)
            self.assertEqual((default.returncode, default.stderr), (0, b""))
            full = json.loads(default.stdout)
            self.assertEqual((full["state"], full["pin"]), ("AVAILABLE", pin))
            self.assertEqual({row["role"] for row in full["sources"]},
                             {"configuration_seed", "configuration_policy", "pinmux_library"})
            self.assertIn("check_defaults", full)

            exported = f.run("seed", "--draft-only", "--pin", pin)
            self.assertEqual((exported.returncode, exported.stderr), (0, b""))
            self.assertEqual(len(exported.stdout.splitlines()), 1)
            pure = json.loads(exported.stdout.decode("ascii"))
            self.assertEqual(set(pure), {"requirements", "library", "checks"})
            self.assertEqual(pure, full["draft"])
            saved = f.file("标准输出原字节草稿.json", exported.stdout)
            preview = f.call("preview", "--draft", saved, "--pin", pin)
            self.assertTrue(preview["can_confirm"])
            self.assertEqual(preview["configuration"]["resource_locks"]["debug"], lock)
            self.assertEqual(preview["configuration"]["requirements"]["ports"]["sensor"]["instances"],
                             ["I2C1", "I2C2"])
            self.assertEqual(tuple(preview["verification"][key] for key in
                                   ("jobs", "calls", "reservations", "spend_micros")), (0, 0, 0, 0))
            self.assertEqual(saved.read_bytes(), exported.stdout)

            envelope = f.file("完整回包仍不是草稿.json", default.stdout)
            rejected = f.call("preview", "--draft", envelope, "--pin", pin, status=1)
            self.assertEqual([fact["code"] for fact in rejected["conflicts"]], ["invalid_draft"])
            self.assertFalse(rejected["can_confirm"])
            self.assertEqual(f.call("seed", "--pin", pin), full)
            self.assertEqual(f.call("show", "--pin", pin), head)
            self.assertEqual(f.stable(), before)

    def test_missing_ambiguous_legacy_and_independent_origin_fail_without_reusable_stdout(self):
        with TemporaryDirectory() as tmp:
            area = Path(tmp)
            for case in ("missing", "ambiguous"):
                with self.subTest(case=case):
                    f = _Workspace(self, area / case, case=case)
                    before = f.stable()
                    pin = f.initial["pin"]
                    reason = "seed_source_" + case
                    ordinary = f.call("seed", "--pin", pin, status=1)
                    self.assertEqual((ordinary["state"], ordinary["reason"], ordinary["draft"]),
                                     ("UNAVAILABLE", reason, None))
                    failed = f.run("seed", "--pin", pin, "--draft-only")
                    self.assertEqual((failed.returncode, failed.stdout), (1, b""))
                    self.assertIn(reason.encode("ascii"), failed.stderr)
                    self.assertEqual(f.stable(), before)

            current = _Workspace(self, area / "current")
            other = _Workspace(self, area / "other")
            observed = current.confirm_debug_lock()
            self.assertNotEqual(other.origin.read_bytes(), current.origin.read_bytes())
            before = (current.stable(), other.stable())
            pin = observed["pin"]

            for label, options, original in (
                ("缺尾针", (), None),
                ("旧可信尾针", ("--pin", current.initial["pin"]), None),
                ("不同工程独立锚", ("--pin", pin), other.origin),
                ("不存在锚", ("--pin", pin), current.area / "缺失锚.txt"),
            ):
                with self.subTest(label=label):
                    failed = current.run("seed", "--draft-only", *options, origin=original)
                    self.assertEqual((failed.returncode, failed.stdout), (2, b""))
                    self.assertTrue(failed.stderr)
                    self.assertEqual((current.stable(), other.stable()), before)

            self.assertEqual(current.call("seed", "--pin", current.initial["pin"], status=2)["status"], "ERROR")
            self.assertEqual(current.call("show", "--pin", pin), observed)
            self.assertEqual((current.stable(), other.stable()), before)
