"""Same synthetic cut: read-only current request and two independent prior records."""
from unittest import TestCase

from forgepcb.configuration_service import ConfigurationService
from forgepcb.logical_continuation import Access
from forgepcb.workbench_gui import Workbench

from test_a13_same_cut_direction_reasons import REQUEST_ID, SameCutReasonFixture
from test_workbench_gui import WorkbenchTkTests


class SameCutReasonWorkbenchTests(TestCase):
    def setUp(self):
        WorkbenchTkTests.setUp(self)

    def test_three_reason_rows_remain_independent_and_continuation_is_on_demand(self):
        f = SameCutReasonFixture(self)
        enabled = [True]
        observations = []
        raw, periodic, milestone = f.open_hosts(request_is_current=lambda: enabled[0])

        def current_request(service):
            observations.append("request")
            return raw(service)

        def continuation(store):
            observations.append("continuation")
            return Access(store, f.head["project_id"], f.head["pin"], ("configuration",),
                          ("port/debug", "port/console", "port/sensor", "check/circuit.early_sim"), ("title",))

        p, m = periodic.read(f.service), milestone.read(f.service)
        self.assertEqual(periodic.act(f.service, expected=p.item.ticket, action="HANDLE",
                                      operation_id="explicit-window-handled").state, "RECORDED")
        self.assertEqual(milestone.act(f.service, expected=m.ticket, action="DEFER",
                                       operation_id="explicit-milestone-deferred").state, "RECORDED")
        settled = f.adjuncts()
        app = Workbench(self.window, ConfigurationService.open, current_request_reader=current_request,
                        periodic_processing=periodic, milestone_processing=milestone,
                        continuation_authorize=continuation)
        self.assertTrue(app.open_workspace(f.db, f.origin))
        app.tabs.select(app.decision_page)
        self.window.geometry("650x460")
        self.window.update()
        page, shelf = app.decision_view, app.decision_view.reason_shelf

        def select(reason):
            shelf.items.selection_set(reason)
            self.window.update()

        def label(reason):
            return shelf.items.item(reason, "values")[0]

        for reason in ("milestone", "periodic", "requested"):
            select(reason)
            self.assertEqual(observations, [])
            if reason != "requested":
                shelf.read_button.invoke()
        self.assertIn("延期", label("milestone"))
        self.assertIn("已处理", label("periodic"))
        self.assertEqual(label("requested"), "未核")
        self.assertNotIn(REQUEST_ID, page.detail.get("1.0", "end"))

        for reason, actions in (("milestone", page.milestone_actions), ("periodic", page.periodic_actions)):
            select(reason)
            shelf.read_button.invoke()
            self.window.update()
            self.assertIsNotNone(actions.bound)
            self.assertTrue(actions.panel.winfo_viewable())
            page.buttons["continuation"].invoke()
            self.window.update()
            self.assertIsNone(actions.bound)
            self.assertFalse(actions.panel.winfo_viewable())
            self.assertIn("任务接续：当前切点", page.detail.get("1.0", "end"))
        self.assertTrue(observations)
        self.assertEqual(observations, ["continuation"] * len(observations))
        observations.clear()
        select("requested")
        shelf.read_button.invoke()
        self.assertEqual(observations, ["request"])
        self.assertIn("已核只读建议；处理未核", label("requested"))
        self.assertIn(REQUEST_ID, page.detail.get("1.0", "end"))
        self.assertNotIn("记已处理", page.detail.get("1.0", "end"))
        self.assertFalse(page.periodic_actions.panel.winfo_viewable())
        self.assertFalse(page.milestone_actions.panel.winfo_viewable())

        page.buttons["continuation"].invoke()
        self.window.update()
        self.assertIn("continuation", observations)
        self.assertIn("任务接续：当前切点", page.detail.get("1.0", "end"))
        self.assertNotIn(REQUEST_ID, page.detail.get("1.0", "end"))
        enabled[0] = False
        select("requested")
        shelf.read_button.invoke()
        self.assertEqual(label("requested"), "未核")
        self.assertNotIn(REQUEST_ID, page.detail.get("1.0", "end"))
        self.assertIn("延期", label("milestone"))
        self.assertIn("已处理", label("periodic"))
        self.assertEqual(f.adjuncts(), settled)
        self.assertEqual(f.ws.snapshot(), f.baseline)
        f.ws.assert_no_runtime()
