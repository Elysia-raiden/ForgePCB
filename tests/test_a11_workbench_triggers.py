"""Explicit trigger reads in the decision page; no implicit processing."""
from dataclasses import replace
from unittest import TestCase

from forgepcb.configuration_service import ConfigurationService
from forgepcb.workbench_decisions import hosted_trigger_direction_reader
from forgepcb.workbench_gui import Workbench
import test_a11_logical_direction_triggers as synthetic
from test_workbench_decisions import _pane
import test_workbench_gui as tk
from test_workbench_results import _UnmappedResults


def _fixture(test):
    sample = synthetic.A11DirectionTriggers()
    sample.setup_project()
    test.addCleanup(sample.doCleanups)
    entered = []
    active = {"allowed": True, "requested": ()}
    policy = sample.policy(threshold=2)
    sample.confirmation("a11-window-direct", **{"power.timing": "DISABLED"})

    def grant(store):
        entered.append(store)
        return sample.grant(store, requested=active["requested"], periodic=policy) if active["allowed"] else None

    return sample, entered, active, hosted_trigger_direction_reader(authorize=grant)


class TriggerPageTests(TestCase):
    def test_verified_waiting_and_active_request_only_after_explicit_read(self):
        sample, called, permission, provider = _fixture(self)
        before = sample.ws.snapshot()
        board = _UnmappedResults(sample.service)
        page = _pane(board, direction_reader=provider)
        self.assertEqual(called, [])
        page.read("direction")
        text = page.detail.get()
        self.assertIn("尚未达到周期触发", text)
        self.assertIn("处理状态：未核", text)
        self.assertIn("阈值 2", text)
        permission["requested"] = (sample.request("a11-workbench-registered"),)
        page.read("direction")
        self.assertIn("request/a11-workbench-registered", page.detail.get())
        self.assertIn("处理状态：未核", page.detail.get())
        current = provider(sample.service)
        page.readers["direction"] = lambda _: replace(current, reason="current_review_authority_unavailable")
        page.read("direction")
        self.assertNotIn("a11-workbench-registered", page.detail.get())
        self.assertNotIn("阈值 2", page.detail.get())
        page.readers["direction"] = provider
        permission["allowed"] = False
        page.read("direction")
        denied = page.detail.get()
        self.assertNotIn("a11-workbench-registered", denied)
        self.assertNotIn("阈值 2", denied)
        self.assertEqual(sample.ws.snapshot(), before)
        sample.ws.assert_no_runtime()


class TriggerPageTkTests(tk.WorkbenchTkTests):
    def test_a11_explicit_trigger_button_waits_and_revokes(self):
        sample, called, permission, provider = _fixture(self)
        board = Workbench(self.window, ConfigurationService.open, direction_reader=provider)
        self.assertTrue(board.open_workspace(sample.ws.db, sample.ws.origin))
        board.tabs.select(board.decision_page)
        self.window.update()
        self.assertEqual(called, [])
        page = board.decision_view
        page.buttons["direction"].invoke()
        self.assertIn("阈值 2", page.detail.get("1.0", "end"))
        permission["requested"] = (sample.request("a11-workbench-registered"),)
        page.buttons["direction"].invoke()
        self.assertIn("request/a11-workbench-registered", page.detail.get("1.0", "end"))
        permission["allowed"] = False
        page.buttons["direction"].invoke()
        self.assertNotIn("request/a11-workbench-registered", page.detail.get("1.0", "end"))
        self.assertNotIn("阈值 2", page.detail.get("1.0", "end"))
