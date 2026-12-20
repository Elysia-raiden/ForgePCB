"""Public opening guidance is discoverable and does not invoke any host."""
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase

from forgepcb.configuration_service import ConfigurationService
from forgepcb.workbench_gui import Workbench
from test_configuration_cli import prepare_fixture
import test_workbench_gui as gui_fixture


class A16PublicEntryHelpTests(TestCase):
    def _help(self, *words):
        command = subprocess.run(
            [sys.executable, "-B", "-X", "utf8", "-m", "forgepcb", *words, "--help"],
            capture_output=True, encoding="utf-8", check=True,
        )
        return " ".join(command.stdout.split())

    def test_workbench_help_distinguishes_opening_and_initialization(self):
        text = self._help("workbench")
        self.assertIn("打开已初始化的逻辑工作区", text)
        self.assertIn("python -m forgepcb config init --db DB --origin ORIGIN --bundle BUNDLE", text)
        self.assertIn("不会授权读取独立结果或建议", text)

    def test_seed_help_distinguishes_a_draft_from_the_whole_command_response(self):
        text = self._help("config", "seed")
        self.assertIn("state 为 AVAILABLE", text)
        self.assertIn("不要把完整回复作为草稿", text)
        self.assertIn("只保存 draft 字段", self._help("config", "preview"))


class A16PublicEntryTkTests(TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.fixture_root = Path(directory.name)
        gui_fixture.WorkbenchTkTests.setUp(self)

    def test_landing_and_opened_sources_keep_entry_separate_from_results(self):
        root = self.fixture_root
        authored = root / "authored"
        prepare_fixture(authored)
        bundle = json.loads((authored / "bundle.json").read_text(encoding="utf-8"))
        database, origin = root / "workspace.sqlite", root / "independent.origin"
        ConfigurationService.initialize(database, origin, bundle)
        before = {p: (p.read_bytes(), p.stat().st_mtime_ns) for p in (database, origin)}
        calls = []

        def independent_reader(_store):
            calls.append("read")
            return None

        app = Workbench(self.window, ConfigurationService.open, si3_authorize=independent_reader)
        self.window.geometry("620x440")
        self.window.update()
        text = app.overview.get("1.0", "end-1c")
        self.assertIn("先打开已有逻辑工作区", text)
        self.assertIn("config init", text)
        self.assertNotIn("已配置读取入口", text)
        self.assertEqual(calls, [])

        self.assertTrue(app.open_workspace(database, origin))
        self.window.update()
        text = app.overview.get("1.0", "end-1c")
        self.assertIn("SI3 检查结果：已配置读取入口，仍须显式读取并核验", text)
        self.assertIn("任务接续：未接独立宿主，保持未核", text)
        self.assertIn("当前主动请求：未接独立宿主，保持未核", text)
        self.assertEqual(calls, [])

        app.refresh()
        self.window.update()
        self.assertEqual(calls, [])
        self.assertEqual({p: (p.read_bytes(), p.stat().st_mtime_ns) for p in (database, origin)}, before)
