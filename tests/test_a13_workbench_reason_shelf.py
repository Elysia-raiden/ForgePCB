"""Actual two-reason Workbench with independent stores in a single synthetic Workspace."""

from dataclasses import replace
from unittest import TestCase

from forgepcb.configuration_service import ConfigurationService
from forgepcb.logical_direction_consumption import Consumption, Delivery, provision
from forgepcb.logical_direction_review import Access, Cause
from forgepcb.project import digest
from forgepcb.workbench_gui import Workbench
from forgepcb.workbench_processing_display import ProcessingDisplayState
from forgepcb.workbench_reasons import _processing_summary, _receipt_summary

from test_a12_periodic_consumption import PeriodicFixture
from test_a14_processing_presentation import _Fixture as ProcessingFixture
from test_workbench_gui import WorkbenchTkTests


class ReasonShelfStatusTests(TestCase):
    def test_processing_status_does_not_equate_unknown_absent_and_uncertain(self):
        initial = ProcessingDisplayState()
        self.assertEqual(_processing_summary(initial), "未核")
        self.assertEqual(_processing_summary(replace(initial, reason="NO_CURRENT_ITEM")), "未核")
        empty = replace(initial, freshness="CURRENT", reason="NO_CURRENT_ITEM")
        self.assertEqual(_processing_summary(empty), "当前无待处理事项")
        self.assertEqual(_processing_summary(replace(empty, freshness="LAST_READ")), "上次读取：无待处理事项")
        self.assertNotEqual(_processing_summary(replace(initial, reason="AUTHORITY_UNAVAILABLE")),
                            _processing_summary(replace(initial, reason="READ_UNVERIFIED")))
        last = replace(initial, freshness="LAST_READ", reason="VERIFIED", item_state="HANDLED")
        self.assertEqual(_processing_summary(last), "上次读取：已处理")
        unknown = replace(last, pending_reply=True)
        self.assertEqual(_processing_summary(unknown), "上次读取：已处理")
        self.assertEqual(_receipt_summary(unknown), "有操作回执未核")
        refused = replace(initial, outcome="RECORD_NOT_WRITTEN")
        self.assertEqual(_processing_summary(refused), "未核")
        self.assertEqual(_receipt_summary(refused), "本次操作未记入")
        self.assertEqual(_receipt_summary(replace(refused, pending_reply=True)), "本次未记入；仍有回执未核")


class ReasonShelfTkTests(TestCase):
    def setUp(self):
        WorkbenchTkTests.setUp(self)

    def test_authoritative_empty_state_becomes_previous_read_on_reason_switch(self):
        fixture = ProcessingFixture(self, waiting=True)
        app = Workbench(self.window, ConfigurationService.open, periodic_processing=fixture.periodic,
                        periodic_reader=fixture.reader, reason_shelf=True)
        self.assertTrue(app.open_workspace(fixture.ws.db, fixture.ws.origin))
        app.tabs.select(app.decision_page)
        self.window.update()
        shelf = app.decision_view.reason_shelf
        before = fixture.adjuncts()
        snapshot = fixture.ws.snapshot()

        def summary():
            return shelf.items.item("periodic", "values")[0]

        self.assertEqual(summary(), "未核")
        shelf.items.selection_set("periodic")
        self.window.update()
        self.assertEqual(summary(), "未核")
        shelf.read_button.invoke()
        self.assertEqual(summary(), "当前无待处理事项")
        self.assertIsNone(app.decision_view.periodic_actions.bound)
        self.assertEqual(str(app.decision_view.periodic_actions.record_button["state"]), "disabled")
        shelf.items.selection_set("anomaly")
        self.window.update()
        self.assertEqual(summary(), "上次读取：无待处理事项")
        self.assertIsNone(app.decision_view.periodic_actions.bound)
        self.assertFalse(app.decision_view.periodic_actions.panel.winfo_viewable())
        self.assertEqual(fixture.adjuncts(), before)
        self.assertEqual(fixture.ws.snapshot(), snapshot)
        fixture.ws.assert_no_runtime()

    def test_explicit_selected_reason_keeps_respective_states_and_no_read_or_write_on_switch(self):
        sample = PeriodicFixture()
        sample.setUp()
        self.addCleanup(sample.doCleanups)
        periodic_ref = sample.enroll()
        policy = sample.policy(threshold=1)
        sample.advance("ready-one-periodic-window", **{"circuit.early_sim": "AUTO"})
        periodic = sample.host(periodic_ref, policy=policy)

        binding = replace(sample.binding.project, authority_id="synthetic-independent-milestone")
        milestone_ref = provision(sample.path.with_name("milestone-separate.sqlite"), service=sample.service,
                                  binding=binding, originals=sample.originals)
        last_event = sample.f.current["events"][-1]
        cause = Cause("MILESTONE", "commit/" + last_event["event_id"], digest(last_event),
                      sample.f.current["pin"])
        grants = []

        def milestone_authorize(store):
            grants.append("milestone")
            access = sample.f.grant(store)
            return Access(access.continuation, (cause,), access.basis)

        def permitted(intent):
            return intent.binding == binding

        milestone = Consumption(milestone_ref, binding=binding, originals=sample.originals,
                                direction_authorize=milestone_authorize, permits=permitted,
                                deliver=lambda store, ask: Delivery(ask, milestone_authorize(store),
                                                                     permitted(ask.intent)))
        before = (periodic_ref.path.read_bytes(), milestone_ref.path.read_bytes())
        untouched = sample.ws.snapshot()
        app = Workbench(self.window, ConfigurationService.open, milestone_processing=milestone,
                        periodic_processing=periodic, reason_shelf=True)
        self.assertTrue(app.open_workspace(sample.ws.db, sample.ws.origin))
        app.tabs.select(app.decision_page)
        self.window.geometry("620x440")
        self.window.update()
        page = app.decision_view
        shelf = page.reason_shelf
        self.assertEqual(shelf.items.get_children(), ("milestone", "periodic", "requested", "anomaly"))
        self.assertTrue(shelf.read_button.winfo_viewable())
        self.assertEqual(grants, [])

        def select(reason):
            shelf.items.selection_set(reason)
            self.window.update()

        def state(reason):
            return shelf.items.item(reason, "values")[0]

        def record(ctrl, text):
            ctrl.picker.current(tuple(ctrl.picker["values"]).index(text))
            ctrl.picker.event_generate("<<ComboboxSelected>>")
            self.window.update()
            self.assertEqual(str(ctrl.record_button["state"]), "normal")
            ctrl.record_button.invoke()
            self.window.update()

        select("milestone")
        self.assertEqual(grants, [])
        self.assertIn("未核", state("milestone"))
        shelf.read_button.invoke()
        self.assertIn("待提示", state("milestone"))
        row = state("milestone")
        page.milestone_actions.label.set("无关提示：任意标点：不应改行")
        self.assertEqual(state("milestone"), row)
        self.assertEqual((periodic_ref.path.read_bytes(), milestone_ref.path.read_bytes()), before)
        record(page.milestone_actions, "延期到重评")
        self.assertIn("延期", state("milestone"))
        n = len(grants)
        mark_m = milestone_ref.path.read_bytes()

        select("periodic")
        self.assertEqual(len(grants), n)
        self.assertEqual(state("milestone"), "上次读取：已延期")
        self.assertFalse(page.milestone_actions.panel.winfo_viewable())
        self.assertIsNone(page.milestone_actions.bound)
        shelf.read_button.invoke()
        self.assertIn("待提示", state("periodic"))
        record(page.periodic_actions, "记已处理")
        self.assertIn("已处理", state("periodic"))
        self.assertIn("延期", state("milestone"))
        self.assertEqual(len(grants), n)
        mark_p = periodic_ref.path.read_bytes()

        for reason in ("requested", "anomaly"):
            select(reason)
            self.assertEqual(str(shelf.read_button["state"]), "disabled")
            self.assertIn("未核", state(reason))
            self.assertFalse(page.periodic_actions.panel.winfo_viewable())
            self.assertIsNone(page.periodic_actions.bound)
            self.assertEqual(state("periodic"), "上次读取：已处理")
        self.assertEqual((periodic_ref.path.read_bytes(), milestone_ref.path.read_bytes()), (mark_p, mark_m))
        self.assertEqual(sample.ws.snapshot(), untouched)
        sample.ws.assert_no_runtime()
