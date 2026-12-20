"""Installed read entries remain separate from permission and from each other."""
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from forgepcb.configuration_service import ConfigurationService
from forgepcb.workbench_gui import Workbench
import test_workbench_gui as tk_fixture
from test_a16_hostless_user_journey import _Journey
import test_a12_periodic_consumption as periodic_fixture
from test_a12_periodic_workbench import _reader


class A17WorkbenchSourceGuidanceTests(TestCase):
    def setUp(self):
        tk_fixture.WorkbenchTkTests.setUp(self)

    def _guidance(self, app, *, direct, anomaly, periodic):
        text = app.overview.get("1.0", "end-1c")
        self.assertIn("不是已核结果或授权", text)
        for name, configured in (
                ("方向建议（直接读取）", direct), ("异常复核", anomaly), ("周期方向", periodic)):
            value = "已配置读取入口，仍须显式读取并核验" if configured else "未接独立宿主，保持未核"
            self.assertIn(name + "：" + value, text)

    def test_real_periodic_host_does_not_advertise_direct_or_anomaly_read(self):
        fixture = periodic_fixture.PeriodicFixture()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        ref, policy = fixture.enroll(), fixture.policy(threshold=2)
        provider = _reader(fixture, ref, policy)
        observations = []

        def read(service):
            observations.append(service)
            return provider(service)

        app = Workbench(self.window, ConfigurationService.open, periodic_reader=read)
        self.window.geometry("620x440")
        self.assertTrue(app.open_workspace(fixture.ws.db, fixture.ws.origin))
        self.window.update()
        self._guidance(app, direct=False, anomaly=False, periodic=True)
        before = (fixture.ws.snapshot(), ref.path.read_bytes())
        app.refresh()
        self.assertEqual(observations, [])
        app.tabs.select(app.decision_page)
        self.window.update()
        app.decision_view.periodic_actions.read_button.invoke()
        self.assertTrue(observations)
        self.assertIn("完成 0 窗", app.decision_view.detail.get("1.0", "end-1c"))
        self.assertEqual((fixture.ws.snapshot(), ref.path.read_bytes()), before)

    def test_unavailable_anomaly_host_on_reopen_is_not_direct_read(self):
        with TemporaryDirectory() as directory:
            base = Path(directory)
            a = _Journey(self, base / "项目甲")
            b = _Journey(self, base / "项目乙")
            data = a.disk(), b.disk()
            observations = []

            def unavailable(service, *, expected_pin):
                observations.append((service.database_path, expected_pin))
                return None

            app = Workbench(self.window, ConfigurationService.open, anomaly_reader=unavailable)
            self.window.geometry("620x440")
            for workspace in (a, b, a):
                self.assertTrue(app.open_workspace(workspace.db, workspace.origin))
                app.refresh()
                self.window.update()
                self._guidance(app, direct=False, anomaly=True, periodic=False)
                self.assertEqual(observations, [])
            self.assertFalse(app.decision_view.read_anomaly())
            self.assertEqual(observations, [(a.db.resolve(), app.snapshot["pin"])])
            self.assertNotIn("已核通过", app.decision_view.detail.get("1.0", "end-1c"))
            self.assertEqual((a.disk(), b.disk()), data)
