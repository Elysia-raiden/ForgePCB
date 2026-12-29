"""Explicit REQUESTED observations use true P05 and actual host originals."""
from unittest import TestCase
from unittest.mock import patch

from forgepcb.configuration_service import ConfigurationService
from forgepcb.workbench_decisions import hosted_requested_direction_reader
from forgepcb.workbench_gui import Workbench
import test_a17_logical_requested as fixture
import test_workbench_gui as tk_fixture
from test_workbench_decisions import _pane
from test_workbench_results import _UnmappedResults


class A17RequestedWorkbenchServiceTests(TestCase):
    def test_host_adapter_delivers_current_and_keeps_legacy_only_read(self):
        scene = fixture.RequestedScene(self)
        name = "explicit-request"
        source = scene.original(name)
        first = scene.issue(name, source)
        scene.permit(name, source, first)
        app = _UnmappedResults(scene.reopened())
        decision = _pane(app)
        adapter = hosted_requested_direction_reader(observe=scene.observe(name))
        order = []
        check = decision._check_window_pin

        def inspect_window_pin(*args):
            order.append("window")
            return check(*args)

        def observed(service):
            result = adapter(service)
            order.append("host_returned")
            return result

        decision._check_window_pin = inspect_window_pin
        decision.current_request_reader = observed
        saved = scene.snapshot()
        self.assertTrue(decision.read_current_request())
        self.assertEqual(order, ["window", "host_returned"])
        self.assertIn("宿主独立登记的新请求已核", decision.detail.get())
        self.assertIn("主动请求处理：未核", decision.detail.get())
        self.assertEqual(scene.snapshot(), saved)

        def legacy(service):
            from forgepcb.logical_direction_triggers import read_triggers
            return read_triggers(service, authorize=lambda ws: scene.sample.grant(
                ws, requested=(scene.sample.request("untouched-legacy"),)))

        decision.current_request_reader = legacy
        self.assertTrue(decision.read_current_request())
        self.assertIn("request/untouched-legacy", decision.detail.get())
        self.assertIn("不支持续签或记录处理", decision.detail.get())
        self.assertEqual(scene.snapshot(), saved)


class A17RequestedWorkbenchTkTests(TestCase):
    def setUp(self):
        tk_fixture.WorkbenchTkTests.setUp(self)

    def test_real_selected_reason_checks_latest_independent_renewal_and_revocation(self):
        scene = fixture.RequestedScene(self)
        ws = scene.sample.ws
        name = "explicit-tk-request"
        source = scene.original(name)
        first = scene.issue(name, source)
        scene.permit(name, source, first)
        reader = hosted_requested_direction_reader(observe=scene.observe(name))
        app = Workbench(self.window, ConfigurationService.open, current_request_reader=reader)
        self.window.geometry("620x440")
        self.assertTrue(app.open_workspace(ws.db, ws.origin))
        app.tabs.select(app.decision_page)
        shelf = app.decision_view.reason_shelf
        detail = app.decision_view.detail

        def select():
            app.tabs.select(app.decision_page)
            shelf.items.selection_set("requested")
            self.window.update()

        def read():
            self.assertFalse(shelf.read_button.instate(("disabled",)))
            shelf.read_button.invoke()
            self.window.update()
            return detail.get("1.0", "end-1c")

        select()
        self.assertEqual((self.window.winfo_width(), self.window.winfo_height()), (620, 440))
        self.assertEqual(scene.observations, [])
        saved = scene.snapshot()
        first_text = read()
        self.assertIn("新请求已核", first_text)
        self.assertIn("主动请求处理：未核", first_text)
        self.assertEqual(scene.snapshot(), saved)

        old_pin = app.snapshot["pin"]
        scene.sample.confirmation("a17-workbench-unrelated", **{"power.timing": "DISABLED"})
        scene.observations.clear()
        decision = app.decision_view
        # A refresh revalidates the old selection once. Merely selecting the
        # row again is not an explicit read and must not consult the owner.
        with patch.object(decision, "_request_advice", wraps=decision._request_advice) as recheck:
            app.refresh()
            self.window.update()
            self.assertNotEqual(app.snapshot["pin"], old_pin)
            recheck.assert_called_once()
            self.assertNotIn("requested", shelf.items.selection())
            self.assertNotIn("新请求已核", detail.get("1.0", "end-1c"))
            observations = tuple(scene.observations)
            self.assertTrue(observations)
            select()
            recheck.assert_called_once()
            self.assertEqual(tuple(scene.observations), observations)
        self.assertIn("主动请求：未核", read())
        current = scene.issue(name, source, first)
        scene.permit(name, source, current)
        saved = scene.snapshot()
        current_text = read()
        self.assertIn("宿主独立续签已核", current_text)
        self.assertIn("主动请求处理：未核", current_text)
        self.assertEqual(tuple(shelf.items.item("requested", "values")), ("已核只读建议；处理未核", ""))
        scene.enabled = False
        last = read()
        self.assertIn("主动请求：未核", last)
        self.assertNotIn("续签已核", last)
        self.assertEqual(tuple(shelf.items.item("requested", "values")), ("未核", ""))
        self.assertEqual(scene.snapshot(), saved)
        ws.assert_no_runtime()
