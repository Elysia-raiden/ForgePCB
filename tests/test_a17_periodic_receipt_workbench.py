"""The receipt button never sends a write or acknowledges a different operation."""
from unittest import TestCase
from unittest.mock import patch

from forgepcb.configuration_service import ConfigurationService
from forgepcb.logical_periodic_consumption import PeriodicConsumption
from forgepcb.workbench_gui import Workbench
from forgepcb.workbench_periodic import PeriodicActions
import test_a17_periodic_original_receipt as originals
from test_a14_processing_presentation import _Page
import test_workbench_gui as tk_fixture


def _sample(test):
    sample = originals.PeriodicOriginalReceiptTests()
    sample.setUp()
    test.addCleanup(sample.doCleanups)
    return sample


def _commit_without_return(pane, sample, expected_label):
    actual = PeriodicConsumption.act
    issued = []

    def lost(controller, service, **intent):
        reply = actual(controller, service, **intent)
        if reply.state != "RECORDED":
            raise AssertionError(reply)
        clue = controller.receipt_clue(intent["expected"], action=intent["action"],
                                       operation_id=intent["operation_id"])
        issued.append(clue)
        raise OSError("synthetic transport withheld a successful reply")

    pane.command.set(expected_label)
    pane._selected()
    with patch.object(PeriodicConsumption, "act", lost):
        pane.act()
    if len(issued) != 1:
        raise AssertionError("exactly one ordinary operation expected")
    return issued[0]


class A17PeriodicReceiptWorkbenchTests(TestCase):
    def test_explicit_read_only_check_leaves_other_pending_operation_and_current_state(self):
        sample = _sample(self)
        page = _Page(sample.service)
        pane = PeriodicActions(page, None, sample.control)
        pane.read()
        alpha = _commit_without_return(pane, sample, "记已读")
        later = sample.control.read(sample.service).item.ticket
        self.assertEqual(sample.control.act(sample.service, expected=later, action="HANDLE",
                                          operation_id="a17-ordinary-later-handle").state, "RECORDED")
        sample.active_policy = sample.beta_policy
        pane.read()
        beta = _commit_without_return(pane, sample, "记已处理")
        self.assertNotEqual(alpha.item_sha, beta.item_sha)
        sample.active_policy = sample.alpha_policy
        pane.read()
        self.assertEqual(pane.display_state.item_state, "HANDLED")
        self.assertTrue(pane.display_state.pending_reply)
        self.assertEqual(pane.receipt_button["state"], "normal")
        before = sample.stable()
        with patch.object(PeriodicConsumption, "act", side_effect=AssertionError("must not resend")) as act:
            self.assertFalse(pane.verify_receipt())
            self.assertTrue(pane.display_state.pending_reply)
            self.assertIn("不表示未记入", page.messages[-1])
            sample.approved_clues.add(alpha)
            self.assertTrue(pane.verify_receipt())
            self.assertEqual(pane.display_state.item_state, "HANDLED")
            self.assertTrue(pane.display_state.pending_reply)
            self.assertEqual(pane.receipt_button["state"], "disabled")
            self.assertIn("不等于工程问题已解决", page.messages[-1])
            sample.active_policy = sample.beta_policy
            pane.read()
            self.assertTrue(pane.display_state.pending_reply)
            self.assertEqual(pane.receipt_button["state"], "normal")
            sample.approved_clues.add(beta)
            self.assertTrue(pane.verify_receipt())
            self.assertFalse(pane.display_state.pending_reply)
            act.assert_not_called()
        self.assertEqual(sample.stable(), before)


class A17PeriodicReceiptWorkbenchTkTests(TestCase):
    def setUp(self):
        tk_fixture.WorkbenchTkTests.setUp(self)

    def test_real_narrow_button_verifies_only_explicitly_after_lost_reply(self):
        sample = _sample(self)
        app = Workbench(self.window, ConfigurationService.open, periodic_processing=sample.control)
        self.window.geometry("620x440")
        self.assertTrue(app.open_workspace(sample.ws.db, sample.ws.origin))
        app.tabs.select(app.decision_page)
        self.window.update()
        pane = app.decision_view.periodic_actions
        pane.read_button.invoke()
        self.assertTrue(pane.receipt_button.instate(("disabled",)))
        clue = _commit_without_return(pane, sample, "记已读")
        self.window.update()
        self.assertFalse(pane.receipt_button.instate(("disabled",)))
        x = pane.receipt_button.winfo_rootx()
        self.assertGreaterEqual(x, app.decision_page.winfo_rootx())
        self.assertLessEqual(x + pane.receipt_button.winfo_width(),
                             app.decision_page.winfo_rootx() + app.decision_page.winfo_width())
        self.assertEqual(sample.observed, [])
        before = sample.stable()
        sample.approved_clues.add(clue)
        with patch.object(PeriodicConsumption, "act", side_effect=AssertionError("must not resend")) as act:
            pane.receipt_button.invoke()
            act.assert_not_called()
        self.assertTrue(sample.observed)
        self.assertIn("原回执已核", pane.label.get())
        self.assertNotIn("结果未核", pane.label.get())
        self.assertFalse(pane.display_state.pending_reply)
        self.assertTrue(pane.receipt_button.instate(("disabled",)))
        self.assertEqual(sample.stable(), before)
