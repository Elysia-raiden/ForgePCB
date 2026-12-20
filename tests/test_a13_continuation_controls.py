"""Logical P04 user/model entry replay in the same real synthetic workspace."""

from contextlib import redirect_stdout
from io import StringIO
import json
from unittest import TestCase

from forgepcb.__main__ import main
from forgepcb.configuration_service import ConfigurationService
from forgepcb.workbench_gui import Workbench

import test_a08_p04_logical_continuation as p04_fixture
from test_workbench_gui import WorkbenchTkTests


def _fixture(test):
    fixture = p04_fixture.A08P04ContinuationTests()
    fixture.setUp()
    test.addCleanup(fixture.doCleanups)
    return fixture, fixture.ws.cli("show")


class ContinuationCliSurfaceTests(TestCase):
    def test_overview_detail_and_hostless_cli_same_real_workflow(self):
        f, snap = _fixture(self)
        before = f.ws.snapshot()
        base = ["config", "continuation", "--db", str(f.ws.db), "--origin", str(f.ws.origin), "--pin", snap["pin"]]
        observed = []

        def host(ws):
            observed.append(ws)
            return f.authority(ws, snap)

        def call(options=(), grant=None):
            out = StringIO()
            with redirect_stdout(out):
                rc = main([*base, *options], continuation_authorize=grant)
            return rc, json.loads(out.getvalue())

        zero, first = call(grant=host)
        self.assertEqual((zero, first["status"]), (0, "CURRENT"))
        event_id = f.first["event"]["event_id"]
        self.assertIn("接口锁 console：USART2", first["text"])
        self.assertNotIn(event_id, first["text"])
        self.assertEqual(first["metrics"]["utf8_bytes"], len(first["text"].encode("utf-8")))
        mark = len(observed)
        flags = ("--section", "locks", "--view-anchor", first["view_anchor"])
        zero, second = call(flags, grant=host)
        self.assertEqual((zero, second["status"]), (0, "CURRENT"))
        self.assertIn(event_id, second["text"])
        self.assertEqual(second["metrics"]["utf8_bytes"], len(second["text"].encode("utf-8")))
        self.assertIsNot(observed[0], observed[mark])
        one, absent = call(flags)
        self.assertEqual((one, absent["status"]), (1, "UNVERIFIED"))
        self.assertNotIn("view_anchor", absent)
        self.assertNotIn(event_id, absent["text"])
        self.assertIsNone(absent["metrics"]["shown_objects"])
        self.assertEqual(f.ws.snapshot(), before)
        f.ws.assert_no_runtime()


class ContinuationTkSurfaceTests(TestCase):
    def setUp(self):
        WorkbenchTkTests.setUp(self)

    def test_actual_gui_expands_only_when_asked_and_clears_detail_after_normal_host_withdrawal(self):
        f, snap = _fixture(self)
        calls = []
        permitted = [True]

        def host(ws):
            calls.append(ws)
            return f.authority(ws, snap) if permitted[0] else None

        app = Workbench(self.window, ConfigurationService.open, continuation_authorize=host)
        self.assertTrue(app.open_workspace(f.ws.db, f.ws.origin))
        app.tabs.select(app.decision_page)
        self.window.geometry("650x460")
        self.window.update()
        page = app.decision_view
        self.assertEqual(calls, [])
        self.assertIn("任务接续：已接读取入口；尚未读取", page.detail.get("1.0", "end"))
        before = f.ws.snapshot()
        page.buttons["continuation"].invoke()
        self.window.update()  # Let Tk map the frame before checking its visibility.
        controls = page.continuation_controls
        self.assertIn("接口锁 console：USART2", page.detail.get("1.0", "end"))
        event_id = f.first["event"]["event_id"]
        self.assertNotIn(event_id, page.detail.get("1.0", "end"))
        self.assertTrue(controls.picker.winfo_viewable())
        self.assertIn(f"{len(page.detail.get('1.0', 'end-1c').encode('utf-8'))} 字节", controls.metrics.get())
        label = next(title for title, key in controls.sections.items() if key == "locks")
        observed = len(calls)
        controls.picker.set(label)
        controls.picker.event_generate("<<ComboboxSelected>>")
        self.window.update()
        self.assertEqual(len(calls), observed)
        controls.expand.invoke()
        self.assertIn(event_id, page.detail.get("1.0", "end"))
        self.assertGreater(len(calls), observed)
        self.assertIn(f"{len(page.detail.get('1.0', 'end-1c').encode('utf-8'))} 字节", controls.metrics.get())
        permitted[0] = False
        controls.expand.invoke()
        self.assertIn("未核", page.detail.get("1.0", "end"))
        self.assertNotIn(event_id, page.detail.get("1.0", "end"))
        self.assertIsNone(controls.anchor)
        self.assertEqual(f.ws.snapshot(), before)
        f.ws.assert_no_runtime()
