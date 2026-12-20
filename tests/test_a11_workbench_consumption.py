"""Synthetic host processing control; handling does not mark resolved."""
from unittest import TestCase

from forgepcb.configuration_service import ConfigurationService
from forgepcb.workbench_gui import Workbench
import test_a11_logical_direction_consumption as fixture
import test_workbench_gui as tk


def _fix(test):
    sample = fixture.A11LogicalDirectionConsumption()
    sample.setUp()
    test.addCleanup(sample.doCleanups)
    return sample


class MilestoneActionContractTests(TestCase):
    def test_unattached_host_does_not_provision(self):
        sample = _fix(self)
        before = sample.ws.snapshot()
        self.assertEqual(sample.host(None).read(sample.service).state, "UNVERIFIED")
        self.assertFalse(sample.path.exists())
        self.assertEqual(sample.ws.snapshot(), before)


class MilestoneActionTkTests(tk.WorkbenchTkTests):
    def test_actual_explicit_processing_controls_cold_read(self):
        sample = _fix(self)
        ref = sample.provision()
        before = sample.ws.snapshot()
        unmarked = ref.path.read_bytes()
        host = sample.host(ref)
        app = Workbench(self.window, ConfigurationService.open, milestone_processing=host)
        self.assertTrue(app.open_workspace(sample.ws.db, sample.ws.origin))
        app.tabs.select(app.decision_page)
        self.window.geometry("620x440")
        self.window.update()
        controls = app.decision_view.milestone_actions
        self.assertIsNotNone(controls)
        self.assertIn("未核", controls.label.get())
        self.assertEqual(ref.path.read_bytes(), unmarked)
        controls.read_button.invoke()
        self.assertIn("待提示", controls.label.get())
        self.assertEqual(ref.path.read_bytes(), unmarked)

        for label, state in (("记已提示", "已提示"), ("记已读", "已读"),
                             ("延期到重评", "条件变化时重评"), ("记已处理", "已处理（不等于已解决）")):
            self.assertIn(label, controls.picker["values"])
            self.assertEqual(str(controls.record_button["state"]), "disabled")
            controls.picker.current(list(controls.picker["values"]).index(label))
            controls.picker.event_generate("<<ComboboxSelected>>")
            self.window.update()
            self.assertEqual(str(controls.record_button["state"]), "normal")
            controls.record_button.invoke()
            self.window.update()
            self.assertIn(state, controls.label.get())

        recorded = ref.path.read_bytes()
        self.assertNotEqual(recorded, unmarked)
        app.tabs.destroy()
        other = Workbench(self.window, ConfigurationService.open, milestone_processing=sample.host(ref))
        self.assertTrue(other.open_workspace(sample.ws.db, sample.ws.origin))
        other.tabs.select(other.decision_page)
        follow = other.decision_view.milestone_actions
        self.assertIn("未核", follow.label.get())
        follow.read_button.invoke()
        self.assertIn("已处理（不等于已解决）", follow.label.get())
        self.assertEqual(ref.path.read_bytes(), recorded)
        self.assertEqual(sample.ws.snapshot(), before)
        sample.ws.assert_no_runtime()
        self.window.update_idletasks()
