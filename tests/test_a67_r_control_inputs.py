"""Use the real control CLI, but never dispatch a renderer or external process."""

from contextlib import ExitStack, redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from forgepcb import builder, control
from forgepcb.__main__ import main


_FIXTURE = Path(__file__).resolve().parents[1] / "examples" / "control"
_NAMES = {"source": "board.json", "library": "stm32g030f6p6.json",
          "layout": "layout.json", "firmware": "firmware.json"}


class A67ControlInputTests(TestCase):
    def setUp(self):
        self.scene()

    def scene(self):
        self.root = Path(self.enterContext(TemporaryDirectory(prefix="a67-control-")))
        self.out = self.root / "out"
        self.paths = {role: self.root / name for role, name in _NAMES.items()}
        for role, path in self.paths.items():
            shutil.copyfile(_FIXTURE / _NAMES[role], path)

    def edit_scl(self):
        path = self.paths["source"]
        raw = path.read_bytes()
        self.assertEqual(raw.count(b'"SCL":4700'), 1)
        path.write_bytes(raw.replace(b'"SCL":4700', b'"SCL":6800'))

    def cli(self, *hooks, firmware=True):
        argv = ["control", self.paths["source"], "--library", self.paths["library"],
                "--layout", self.paths["layout"], "--scripts", self.root / "unused-scripts",
                "--format-dir", self.root / "unused-format", "--out", self.out]
        if firmware:
            argv += ["--firmware", self.paths["firmware"]]
        self.requests, self.opened = [], []
        real_open = Path.open

        def observed_open(path, *args, **kwargs):
            if path in self.paths.values():
                self.opened.append(path)
            return real_open(path, *args, **kwargs)

        def stop_before_external(argv):
            self.requests.append(Path(argv[1]).name)
            self.assertEqual(argv[-1], "--geometry")
            shape = json.loads(Path(argv[-2]).read_bytes())
            self.shape_r1 = next(row["value"] for row in shape["parts"] if row["id"] == "R1")
            raise RuntimeError("A67 offline observation stop before subprocess")

        stdout, stderr = StringIO(), StringIO()
        with ExitStack() as stack:
            for context in (redirect_stdout(stdout), redirect_stderr(stderr),
                            patch.object(Path, "open", observed_open),
                            patch.object(builder, "build", wraps=builder.build),
                            patch.object(builder, "run", side_effect=stop_before_external),
                            patch("subprocess.Popen", side_effect=AssertionError("external process prohibited")), *hooks):
                stack.enter_context(context)
            rc = main(list(map(str, argv)))
            self.build_invocations = builder.build.call_count
        self.assertEqual(stderr.getvalue(), "")
        return rc, json.loads(stdout.getvalue())

    def after_plan(self, callback):
        genuine = control.plan

        def plan_then(*args, **kwargs):
            circuit = genuine(*args, **kwargs)
            callback()
            return circuit

        return patch.object(control, "plan", side_effect=plan_then)

    def check_refusal(self, result, role, phase, detail="已变化"):
        rc, body = result
        self.assertEqual((rc, body["status"]), (2, "ERROR"))
        for item in ("输入 " + role, phase, detail):
            self.assertIn(item, body["reason"])
        self.assertEqual((self.build_invocations, self.requests), (0, []))

    def test_public_a64_replay_preopen_new_good_postplan_change_stops_before_output(self):
        self.edit_scl()
        self.cli()
        self.assertEqual((self.build_invocations, self.requests, self.shape_r1), (1, ["build.js"], "6800R"))
        self.assertEqual(json.loads((self.out / "circuit.json").read_bytes())["parts"]["R1"]["value"], "6800R")
        self.scene()
        self.check_refusal(self.cli(self.after_plan(self.edit_scl)), "source", "创建输出前")
        self.assertFalse(self.out.exists())

    def test_each_other_selected_role_is_checked(self):
        for role in ("library", "layout", "firmware"):
            with self.subTest(role=role):
                self.scene()
                changed = self.paths[role]
                untouched = {p: p.read_bytes() for p in self.paths.values() if p != changed}
                self.check_refusal(
                    self.cli(self.after_plan(lambda: changed.write_bytes(changed.read_bytes() + b" "))),
                    role, "创建输出前")
                self.assertFalse(self.out.exists())
                self.assertEqual({p: p.read_bytes() for p in untouched}, untouched)

    def test_same_bytes_replacement_and_lost_original_both_reject(self):
        library = self.paths["library"]
        replacement = self.root / "same bytes.json"
        shutil.copyfile(library, replacement)
        self.check_refusal(self.cli(self.after_plan(lambda: replacement.replace(library))), "library", "创建输出前")
        self.assertFalse(self.out.exists())
        self.scene()
        self.check_refusal(self.cli(self.after_plan(self.paths["layout"].unlink)), "layout", "创建输出前", "无法")
        self.assertFalse(self.out.exists())

    def test_open_failure_after_plan_rejects_even_if_original_still_exists(self):
        selected = self.paths["layout"]
        original_open = Path.open
        failed = []
        started = False

        def arm():
            nonlocal started
            started = True

        def unavailable(path, *args, **kwargs):
            if path == selected and started:
                failed.append(path)
                raise PermissionError("synthetic input read denied")
            return original_open(path, *args, **kwargs)

        result = self.cli(self.after_plan(arm), patch.object(Path, "open", unavailable))
        self.check_refusal(result, "layout", "创建输出前", "无法")
        self.assertEqual(failed, [selected])
        self.assertTrue(selected.is_file())
        self.assertFalse(self.out.exists())

    def test_same_bytes_replacement_during_actual_parse_is_not_rebound(self):
        source = self.paths["source"]
        original = source.read_bytes()
        replacement = self.root / "same board bytes.json"
        shutil.copyfile(source, replacement)
        genuine = json.loads

        def parse_then(data, *args, **kwargs):
            parsed = genuine(data, *args, **kwargs)
            if data == original and replacement.exists():
                replacement.replace(source)
            return parsed

        self.check_refusal(self.cli(patch.object(json, "loads", side_effect=parse_then)), "source", "解析")
        self.assertFalse(self.out.exists())

    def test_drift_after_mkdir_and_after_first_save_stops_next_action_without_cleanup(self):
        mkdir = Path.mkdir

        def make_then_change(path, *args, **kwargs):
            mkdir(path, *args, **kwargs)
            if path == self.out:
                self.edit_scl()

        self.check_refusal(self.cli(patch.object(Path, "mkdir", make_then_change)), "source", "写入 circuit.json 前")
        self.assertEqual(list(self.out.iterdir()), [])

        self.scene()
        save = builder.save

        def save_then_change(path, value):
            save(path, value)
            if path == self.out / "circuit.json":
                self.edit_scl()

        self.check_refusal(self.cli(patch.object(builder, "save", side_effect=save_then_change)),
                           "source", "进入构建前")
        self.assertEqual([p.name for p in self.out.iterdir()], ["circuit.json"])
        self.assertEqual(json.loads((self.out / "circuit.json").read_bytes())["parts"]["R1"]["value"], "4700R")

    def test_handle_change_time_is_compared_only_with_the_same_clock(self):
        # Windows can report creation time via stat and change time via fstat.
        # Model the two clocks even on filesystems where they happen to agree.
        from types import SimpleNamespace

        real_fstat = control.fstat
        offset = 1

        def handle_info(fd):
            info = real_fstat(fd)
            fields = ("st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns")
            return SimpleNamespace(**{k: getattr(info, k) for k in fields},
                                   st_ctime_ns=info.st_ctime_ns + offset)

        def change_metadata():
            nonlocal offset
            offset += 1

        self.cli(patch.object(control, "fstat", side_effect=handle_info))
        self.assertEqual(self.requests, ["build.js"])
        self.scene()
        self.check_refusal(self.cli(patch.object(control, "fstat", side_effect=handle_info),
                                    self.after_plan(change_metadata)), "source", "创建输出前")
        self.assertFalse(self.out.exists())

    def test_existing_parser_still_rejects_duplicate_keys(self):
        path = self.paths["source"]
        raw = path.read_bytes()
        self.assertEqual(raw.count(b'"supply_mv": 3300,'), 1)
        path.write_bytes(raw.replace(b'"supply_mv": 3300,', b'"supply_mv": 3300, "supply_mv": 3301,'))
        status, body = self.cli()
        self.assertEqual((status, body["status"], self.requests), (2, "ERROR", []))
        self.assertIn("JSON 键重复：supply_mv", body["reason"])
        self.assertFalse(self.out.exists())

    def test_unselected_firmware_remains_unopened_and_good_inputs_reach_boundary(self):
        # The other three roles must still reach real builder.generate; the
        # first external geometry request is intercepted and never sent.
        unused = self.paths["firmware"]
        unused.write_bytes(b"not JSON")
        self.cli(firmware=False)
        self.assertEqual((self.build_invocations, self.requests, self.shape_r1), (1, ["build.js"], "4700R"))
        self.assertNotIn(unused, self.opened)

    def test_existing_output_bytes_and_mtime_are_not_touched(self):
        self.out.mkdir()
        sentinel = self.out / "circuit.json"
        sentinel.write_bytes(b"retained output\n")
        frozen = (sentinel.read_bytes(), sentinel.stat().st_mtime_ns)
        for hooks in ((), (self.after_plan(self.edit_scl),)):
            with self.subTest(late_change=bool(hooks)):
                rc, body = self.cli(*hooks)
                self.assertEqual((rc, body["status"], self.build_invocations, self.requests), (2, "ERROR", 0, []))
                self.assertEqual([p.name for p in self.out.iterdir()], ["circuit.json"])
                self.assertEqual((sentinel.read_bytes(), sentinel.stat().st_mtime_ns), frozen)
