"""Explicit milestone receipt control with real independently hosted synthetic data."""

from unittest import TestCase
from unittest.mock import patch

from forgepcb.configuration_service import ConfigurationService
from forgepcb.logical_direction_consumption import Consumption
from forgepcb.workbench_consumption import MilestoneActions
from forgepcb.workbench_gui import Workbench
from forgepcb.workbench_processing_display import ProcessingDisplayState
from test_a14_processing_presentation import _Page
import test_a17_milestone_original_receipt as original_fixture
import test_workbench_gui as tk_fixture


def _sample(test):
    sample = original_fixture.MilestoneOriginalReceiptTests()
    sample.setUp()
    test.addCleanup(sample.doCleanups)
    return sample


def _lose_reply(pane, label):
    actual = Consumption.act
    attempts = []

    def delivered_but_lost(controller, service, **intent):
        outcome = actual(controller, service, **intent)
        if outcome.state != "RECORDED":
            raise AssertionError(outcome)
        attempts.append(controller.receipt_clue(intent["expected"], action=intent["action"],
                                               operation_id=intent["operation_id"]))
        raise OSError("synthetic transport withheld one real successful action reply")

    pane.command.set(label)
    pane._selected()
    with patch.object(Consumption, "act", delivered_but_lost):
        pane.act()
    if len(attempts) != 1 or attempts[0] is None:
        raise AssertionError("expected one clue from one actual action")
    return attempts[0]


class A17MilestoneReceiptWorkbenchTests(TestCase):
    def test_one_click_clears_only_one_pending_original_and_keeps_current_status(self):
        sample = _sample(self)
        page = _Page(sample.service)
        pane = MilestoneActions(page, None, sample.control)
        pane.read()
        self.assertEqual(pane.receipt_button["state"], "disabled")
        first = _lose_reply(pane, "记已读")
        self.assertTrue(pane.display_state.pending_reply)
        self.assertIn("上次读取", pane.label.get())
        self.assertEqual(sample.observed, [])
        pane.read()
        later = _lose_reply(pane, "记已处理")
        self.assertEqual(first.item_sha, later.item_sha)
        self.assertNotEqual(first.operation_id, later.operation_id)
        pane.read()
        self.assertEqual(sample.observed, [])
        self.assertEqual(pane.display_state, ProcessingDisplayState("CURRENT", "HANDLED", "VERIFIED", pending_reply=True))

        current_label, before = pane.label.get(), sample.stable()
        with patch.object(Consumption, "act", side_effect=AssertionError("receipt check must not send an action")) as act:
            self.assertFalse(pane.verify_receipt())  # Existing ordinary read/write grants do not disclose receipts.
            self.assertTrue(pane.display_state.pending_reply)
            self.assertIn("不表示未记入", pane.receipt_message.get())
            self.assertEqual(sample.observed[-1].clue, first)
            self.assertEqual(pane.label.get(), current_label)
            sample.approved_clues.add(first)
            self.assertTrue(pane.verify_receipt())
            self.assertEqual(sample.observed[-1].clue, first)
            self.assertTrue(pane.display_state.pending_reply)
            self.assertEqual(pane.receipt_button["state"], "normal")
            self.assertIn("另有原回执待核", pane.receipt_message.get())
            self.assertEqual(pane.label.get(), current_label)
            sample.approved_clues.add(later)
            self.assertTrue(pane.verify_receipt())
            self.assertEqual(sample.observed[-1].clue, later)
            self.assertEqual(pane.display_state, ProcessingDisplayState("CURRENT", "HANDLED", "VERIFIED"))
            self.assertEqual(pane.label.get(), current_label)
            self.assertEqual(pane.receipt_button["state"], "disabled")
            self.assertIn("不等于工程问题已解决", pane.receipt_message.get())
            act.assert_not_called()
        self.assertEqual(sample.stable(), before)
        sample.ws.assert_no_runtime()

    def test_outstanding_pre_action_binding_is_cleared_without_implicit_current_read(self):
        sample = _sample(self)
        pane = MilestoneActions(_Page(sample.service), None, sample.control)
        pane.read()
        clue = _lose_reply(pane, "记已读")
        self.assertEqual(pane.display_state, ProcessingDisplayState("LAST_READ", "PENDING", "VERIFIED", pending_reply=True))
        self.assertIn("上次读取", pane.label.get())
        self.assertNotIn("未核", pane.label.get())
        sample.approved_clues.add(clue)
        before = sample.stable()
        with (patch.object(Consumption, "read", side_effect=AssertionError("must not refresh current status")) as read,
              patch.object(Consumption, "act", side_effect=AssertionError("must not resend the original")) as act):
            self.assertTrue(pane.verify_receipt())
            self.assertIsNone(pane.pending)
            self.assertIsNone(pane.bound)
            self.assertEqual(pane.record_button["state"], "disabled")
            self.assertEqual(pane.receipt_button["state"], "disabled")
            self.assertIn("显式重读当前状态", pane.label.get())
            self.assertIn("原回执已核", pane.receipt_message.get())
            self.assertEqual(pane.display_state, ProcessingDisplayState("LAST_READ", "PENDING", "VERIFIED"))
            read.assert_not_called()
            act.assert_not_called()
        pane.read()
        self.assertEqual(pane.display_state, ProcessingDisplayState("CURRENT", "VIEWED", "VERIFIED"))
        self.assertEqual(pane.receipt_message.get(), "")
        self.assertEqual(sample.stable(), before)

    def test_switch_during_disclosure_never_clears_original_and_new_controller_cannot_reuse_it(self):
        sample, other = _sample(self), _sample(self)
        page = _Page(sample.service)
        pane = MilestoneActions(page, None, sample.control)
        pane.read()
        clue = _lose_reply(pane, "记已处理")
        sample.approved_clues.add(clue)
        before, other_before = sample.stable(), other.stable()

        def switch_after_host_observed_old_project():
            page.app.service, page.app.snapshot = other.service, other.service.show()
            pane.reset()

        sample.paired_hook = switch_after_host_observed_old_project
        self.assertFalse(pane.verify_receipt())
        self.assertEqual(pane.receipt_message.get(), "")
        self.assertEqual(pane.receipt_button["state"], "disabled")
        self.assertFalse(pane.display_state.pending_reply)
        self.assertFalse(pane.verify_receipt())
        sample.paired_hook = None
        self.assertEqual(len(sample.observed), 1)

        reopened = ConfigurationService.open(sample.ws.db, sample.ws.origin)
        page.app.service, page.app.snapshot = reopened, reopened.show()
        pane.controller = sample.controller(disclose=True)
        pane.read()
        self.assertEqual(pane.display_state, ProcessingDisplayState("CURRENT", "HANDLED", "VERIFIED"))
        self.assertEqual(pane.receipt_button["state"], "disabled")
        self.assertFalse(pane.verify_receipt())
        self.assertEqual(len(sample.observed), 1)

        pane.controller = sample.control
        pane.read()
        self.assertTrue(pane.display_state.pending_reply)
        self.assertTrue(pane.verify_receipt())
        self.assertFalse(pane.display_state.pending_reply)
        self.assertEqual(sample.stable(), before)
        self.assertEqual(other.stable(), other_before)


class A17MilestoneReceiptWorkbenchTkTests(TestCase):
    def setUp(self):
        tk_fixture.WorkbenchTkTests.setUp(self)

    def test_narrow_actual_tk_button_is_explicit_and_does_not_resend(self):
        sample = _sample(self)
        app = Workbench(self.window, ConfigurationService.open, milestone_processing=sample.control)
        self.window.geometry("620x440")
        self.assertTrue(app.open_workspace(sample.ws.db, sample.ws.origin))
        app.tabs.select(app.decision_page)
        self.window.update()
        pane = app.decision_view.milestone_actions
        pane.read_button.invoke()
        self.assertTrue(pane.receipt_button.instate(("disabled",)))
        clue = _lose_reply(pane, "记已读")
        self.window.update()
        self.assertFalse(pane.receipt_button.instate(("disabled",)))
        self.assertEqual(sample.observed, [])
        self.assertTrue(pane.receipt_button.winfo_ismapped())
        sample.approved_clues.add(clue)
        before = sample.stable()
        with patch.object(Consumption, "act", side_effect=AssertionError("explicit receipt control must not retry")) as act:
            pane.receipt_button.invoke()
            self.window.update()
            self.assertEqual(len(sample.observed), 1)
            act.assert_not_called()
        self.assertEqual(pane.display_state, ProcessingDisplayState("LAST_READ", "PENDING", "VERIFIED"))
        self.assertIn("显式重读当前状态", pane.label.get())
        self.assertIn("原回执已核", pane.receipt_message.get())
        self.assertTrue(pane.receipt_button.instate(("disabled",)))
        self.assertEqual(sample.stable(), before)
        sample.ws.assert_no_runtime()
