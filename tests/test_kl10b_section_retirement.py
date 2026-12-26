"""Existing P04 service and real synchronous section selection, without a Tk window."""
from unittest import TestCase

from forgepcb.workbench_continuation_controls import ContinuationControls
from forgepcb.workbench_decisions import DecisionPage
from test_a09_workbench_draft import _Window
from test_workbench_results import _Value
import test_a13_workbench_continuation_entry as entry_fixture


class Sink(_Value):
    def grid(self):
        pass

    def grid_remove(self):
        pass


class SectionRetirementTests(TestCase):
    def setUp(self):
        self.f = entry_fixture.A13ContinuationEntryTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.calls = []
        self.active = True

        def authorize(workspace):
            self.calls.append(workspace)
            return self.f.fixture.authority(workspace, self.f.snapshot) if self.active else None

        app = _Window(self.f.service)
        self.board = app
        page = DecisionPage.__new__(DecisionPage)
        page.app, page.detail = app, Sink()
        page.requested_status = None
        controls = ContinuationControls.__new__(ContinuationControls)
        controls.page, controls.authorize = page, authorize
        for widget in ("frame", "section", "picker", "expand", "more", "metrics"):
            setattr(controls, widget, Sink())
        page.continuation_controls = controls
        self.page, self.controls = page, controls
        controls.hide()
        app.query_target.set("port/console")
        app._query_target_changed()
        app.query()
        self.ordinary = app.query_result.get()
        self.overview = app.overview.get()
        self.before = self.f.ws.snapshot()
        self.confirmation = self.f.fixture.first["event"]["event_id"]

    def choose(self, key):
        label, = (value for value, section in self.controls.sections.items() if section == key)
        self.controls.section.set(label)
        self.controls._chosen()

    def assert_independent_panels(self):
        self.assertEqual(self.board.query_result.get(), self.ordinary)
        self.assertEqual(self.board.overview.get(), self.overview)
        self.assertEqual(self.f.ws.snapshot(), self.before)

    def test_summary_then_locks_then_targets_retires_real_confirmation(self):
        ctl = self.controls
        ctl.summary()
        anchor, summary, stats = ctl.anchor, self.page.detail.get(), ctl.metrics.get()
        count = len(self.calls)
        self.choose("locks")
        self.assertEqual((self.page.detail.get(), ctl.metrics.get(), len(self.calls)),
                         (summary, stats, count))
        ctl.read_selected()
        self.assertIn(self.confirmation, self.page.detail.get())
        self.assertTrue(ctl.metrics.get())
        count = len(self.calls)
        self.choose("targets")
        self.assertNotIn(self.confirmation, self.page.detail.get())
        self.assertEqual(ctl.metrics.get(), "")
        self.assertIsNone(ctl.follow)
        self.assertEqual((ctl.anchor, len(self.calls), ctl.expand.state), (anchor, count, "normal"))
        ctl.read_selected()
        self.assertIn("对象", self.page.detail.get())
        self.assertGreater(len(self.calls), count)
        self.assert_independent_panels()

    def test_leave_unfinished_page_and_explicitly_return(self):
        ctl = self.controls
        ctl.summary()
        self.choose("targets")
        ctl.read_selected()
        old, stats, follow = self.page.detail.get(),ctl.metrics.get(),ctl.follow
        self.assertIsNotNone(follow)
        count = len(self.calls)
        self.choose("targets")
        self.assertEqual((ctl.follow,self.page.detail.get(),ctl.metrics.get(),len(self.calls)),
                         (follow,old,stats,count))
        self.choose("locks")
        self.assertIsNone(ctl.follow)
        self.assertNotEqual(self.page.detail.get(),old)
        self.assertEqual(ctl.metrics.get(),"")
        ctl.read_next()
        self.choose("targets")
        self.assertEqual(len(self.calls),count)
        self.assertNotEqual(self.page.detail.get(),old)
        ctl.read_selected()
        self.assertEqual(self.page.detail.get(),old)
        self.assertGreater(len(self.calls),count)
        self.assert_independent_panels()

    def test_withdrawal_after_choice_and_unrelated_detail(self):
        ctl = self.controls
        ctl.summary()
        self.choose("locks")
        ctl.read_selected()
        self.assertIn(self.confirmation,self.page.detail.get())
        self.active = False
        self.choose("targets")
        self.assertNotIn(self.confirmation,self.page.detail.get())
        ctl.read_selected()
        self.assertIsNone(ctl.anchor)
        self.assertIsNone(ctl.follow)
        self.assertNotIn(self.confirmation,self.page.detail.get())
        self.page._write(self.ordinary,kind="direction")  # Real ordinary data, separate pane owner.
        separate, count = self.page.detail.get(),len(self.calls)
        ctl.section.set("锁")
        ctl._chosen()
        self.assertEqual((self.page.detail.get(), len(self.calls)),(separate,count))
        self.assertEqual(ctl.expand.state,"disabled")
        self.assert_independent_panels()
