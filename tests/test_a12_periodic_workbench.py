"""Real optional Tk route on the same persisted synthetic Workspace and host ledger."""

from forgepcb.configuration_service import ConfigurationService
from forgepcb.logical_direction_matters import MatterAuthority, PeriodicAccess
from forgepcb.workbench_gui import Workbench
from forgepcb.workbench_periodic import _progress_projection, _project, periodic_direction_reader

from test_a12_periodic_consumption import PeriodicFixture
import test_workbench_gui as tk_fixture


def _reader(sample, ref, policy):
    authority = MatterAuthority(ref.ledger_id, sample.binding.subject_id, sample.binding.lineage_id)

    def authorize(store):
        grant = sample.f.grant(store, periodic=policy)
        return PeriodicAccess(authority, grant.continuation, grant.basis, policy, sample.ws.db.resolve())

    return periodic_direction_reader(authorize=authorize)


class A12PeriodicProjectionTests(PeriodicFixture):
    def test_read_only_real_waiting_progress_then_exact_cut_not_stale_advice(self):
        ref, policy = self.enroll(), self.policy(threshold=1)
        read = _reader(self, ref, policy)
        original = ref.path.read_bytes()
        first = self.service.show()
        waiting = read(self.service)
        self.assertIn("完成 0 窗", _progress_projection(waiting, first))
        self.assertIsNone(_project(self.host(ref, policy=policy).read(self.service), first))
        self.advance("first-real-projection", **{"circuit.early_sim": "AUTO"})
        now = self.service.show()
        self.assertIsNone(_progress_projection(waiting, now))
        self.assertIn("完成 1 窗", _progress_projection(read(self.service), now))
        view = self.host(ref, policy=policy).read(self.service)
        self.assertIsNone(_project(view, first))
        item, coverage, recommendation = _project(view, now)
        self.assertEqual(item.state, "PENDING")
        self.assertIn("当前只可处理最新窗口", coverage)
        self.assertIn(view.review.round_id, recommendation)
        self.assertEqual(ref.path.read_bytes(), original)
        self.ws.assert_no_runtime()


class A12PeriodicWorkbenchTests(tk_fixture.WorkbenchTkTests):
    def test_process_period_then_reopen_unrelated_and_reassess_related(self):
        sample = PeriodicFixture()
        sample.setUp()
        self.addCleanup(sample.doCleanups)
        ref, policy = sample.enroll(), sample.policy(threshold=1)

        read = _reader(sample, ref, policy)

        def opened(authorize=None):
            host = sample.host(ref, policy=policy, authorize=authorize)
            app = Workbench(self.window, ConfigurationService.open, periodic_processing=host,
                            periodic_reader=read if authorize is None else None)
            self.assertTrue(app.open_workspace(sample.ws.db, sample.ws.origin))
            app.tabs.select(app.decision_page)
            self.window.update()
            return app, app.decision_view.periodic_actions

        app, pane = opened()
        unmarked = ref.path.read_bytes()
        self.assertIn("未核", pane.label.get())
        self.assertIsNone(app.decision_view.milestone_actions)
        pane.read_button.invoke()
        self.assertIn("完成 0 窗", app.decision_view.detail.get("1.0", "end"))
        self.assertEqual(str(pane.record_button["state"]), "disabled")
        self.assertEqual(ref.path.read_bytes(), unmarked)
        sample.advance("a12-real-gui-period", **{"circuit.early_sim": "AUTO"})
        app.refresh()
        ready = sample.ws.snapshot()
        pane.read_button.invoke()
        self.assertIn("待提示", pane.label.get())
        self.assertIn("审查轮次", app.decision_view.detail.get("1.0", "end"))
        self.assertEqual(str(pane.record_button["state"]), "disabled")
        self.assertEqual(ref.path.read_bytes(), unmarked)
        ticket = pane.bound[-1].ticket
        pane.picker.current(tuple(pane.picker["values"]).index("记已处理"))
        pane.picker.event_generate("<<ComboboxSelected>>")
        self.window.update()
        self.assertEqual(str(pane.record_button["state"]), "normal")
        pane.record_button.invoke()
        self.assertIn("已处理（不等于已解决）", pane.label.get())
        self.assertEqual(sample.ws.snapshot(), ready)
        processed = ref.path.read_bytes()
        self.assertNotEqual(processed, unmarked)

        sample.advance("a12-real-gui-unrelated", **{"power.timing": "DISABLED"})
        app.tabs.destroy()
        reopened, follow = opened()
        self.assertIn("未核", follow.label.get())
        follow.read_button.invoke()
        self.assertIn("已处理", follow.label.get())
        fresh = follow.bound[-1].ticket
        self.assertEqual(ticket.item_sha, fresh.item_sha)
        self.assertNotEqual(ticket.round_id, fresh.round_id)
        self.assertEqual(ref.path.read_bytes(), processed)

        sample.lock_and_reconfirm("a12-real-gui-related", "MANUAL")
        reopened.refresh()
        follow.read_button.invoke()
        self.assertIn("待重评", follow.label.get())
        changed = follow.bound[-1].ticket
        self.assertEqual(ticket.item_sha, changed.item_sha)
        self.assertNotEqual(ticket.basis_sha, changed.basis_sha)
        self.assertEqual(ref.path.read_bytes(), processed)

        reopened.tabs.destroy()
        hidden, revoked = opened(authorize=lambda _store: None)
        revoked.read_button.invoke()
        self.assertIn("未核", revoked.label.get())
        self.assertIsNone(revoked.bound)
        self.assertNotIn(changed.round_id, hidden.decision_view.detail.get("1.0", "end"))
        self.assertEqual(ref.path.read_bytes(), processed)
        sample.ws.assert_no_runtime()
