"""Real Workbench columns distinguish current matter from an unverified reply."""
from dataclasses import replace
from unittest import TestCase
from unittest.mock import patch

from forgepcb.configuration_service import ConfigurationService
from forgepcb.workbench_gui import Workbench
from test_a14_processing_presentation import _Fixture as ProcessingFixture
import test_workbench_gui as gui_fixture


class A15ReceiptColumnsTkTests(TestCase):
    setUp = gui_fixture.WorkbenchTkTests.setUp

    def test_columns_remain_distinct_after_reread_and_reset_on_workspace_change(self):
        source = ProcessingFixture(self)
        other = ProcessingFixture(self)
        app = Workbench(self.window, ConfigurationService.open, periodic_processing=source.periodic,
                        periodic_reader=source.reader, reason_shelf=True)
        self.assertTrue(app.open_workspace(source.ws.db, source.ws.origin))
        self.window.geometry("620x440")
        app.tabs.select(app.decision_page)
        self.window.update()
        shelf = app.decision_view.reason_shelf
        periodic = app.decision_view.periodic_actions
        before = source.adjuncts()
        other_before = other.adjuncts()

        def current_row():
            return tuple(shelf.items.item("periodic", "values"))

        def select(reason):
            shelf.items.selection_set(reason)
            self.window.update()

        self.assertEqual(tuple(shelf.items["columns"]), ("state", "receipt"))
        receipt_box = shelf.items.bbox("periodic", "receipt")
        self.assertTrue(receipt_box)
        self.assertLessEqual(receipt_box[0] + receipt_box[2], shelf.items.winfo_width())
        self.assertEqual(current_row(), ("未核", ""))

        select("periodic")
        shelf.read_button.invoke()
        self.assertEqual(current_row(), ("待提示", ""))
        alpha = periodic.bound[-1].ticket
        initial_policy = source.policy
        periodic.picker.current(tuple(periodic.picker["values"]).index("记已处理"))
        periodic.picker.event_generate("<<ComboboxSelected>>")
        self.window.update()
        self.assertEqual(str(periodic.record_button["state"]), "normal")
        original_act = type(periodic.controller).act
        confirmed = []

        def lose_reply(backend, service, **action):
            result = original_act(backend, service, **action)
            confirmed.append(result.state)
            return replace(result, receipt=None)

        with patch.object(type(periodic.controller), "act", lose_reply):
            periodic.record_button.invoke()
        self.assertEqual(confirmed, ["RECORDED"])
        self.assertEqual(current_row(), ("上次读取：待提示", "有操作回执未核"))
        after = source.adjuncts()
        self.assertNotEqual(after[0], before[0])
        self.assertEqual(after[1], before[1])

        calls = list(source.calls)
        select("anomaly")
        self.assertIsNone(periodic.bound)
        self.assertEqual(str(periodic.record_button["state"]), "disabled")
        select("periodic")
        self.assertEqual(source.calls, calls)
        source.policy = source.other_policy
        shelf.read_button.invoke()
        beta = periodic.bound[-1].ticket
        self.assertEqual((beta.ledger_id, beta.cut), (alpha.ledger_id, alpha.cut))
        self.assertNotEqual(beta.item_sha, alpha.item_sha)
        self.assertEqual(current_row(), ("待提示", "有操作回执未核"))
        self.assertIsNone(periodic.pending)
        self.assertEqual(str(periodic.record_button["state"]), "disabled")
        source.policy = initial_policy
        shelf.read_button.invoke()
        self.assertEqual(periodic.bound[-1].ticket.item_sha, alpha.item_sha)
        self.assertEqual(current_row(), ("已处理", "有操作回执未核"))
        self.assertEqual(source.adjuncts(), after)

        calls = list(source.calls)
        self.assertTrue(app.open_workspace(other.ws.db, other.ws.origin))
        self.window.update()
        self.assertEqual(current_row(), ("未核", ""))
        self.assertEqual(source.calls, calls)
        self.assertIsNone(periodic.bound)
        self.assertEqual(source.adjuncts(), after)
        self.assertEqual(other.adjuncts(), other_before)
        source.ws.assert_no_runtime()
        other.ws.assert_no_runtime()
