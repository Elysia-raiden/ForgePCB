"""Explicit REQUESTED status with real registered originals and readonly account service."""

from dataclasses import replace
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from forgepcb import logical_requested as native, logical_requested_status as status
from forgepcb.configuration_service import ConfigurationService
from forgepcb.workbench_decisions import hosted_requested_direction_reader
from forgepcb.workbench_gui import Workbench
from forgepcb.workbench_requested_status import RequestedStatusControls, hosted_requested_status_reader
from test_a14_processing_presentation import _Sink
from test_a17_requested_status import _StatusScene
from test_workbench_decisions import _pane
from test_workbench_results import _UnmappedResults
import test_workbench_gui as tk_fixture


class _Button(_Sink):
    def grid_remove(self):
        return None


class _Shelf:
    """Widget state sinks only; never synthesize a host response."""
    def __init__(self, page):
        self.page, self.frame = page, object()
        self.selected = "requested"
        self.rows = {"requested": ("未核", ""), "periodic": ("已处理", ""), "milestone": ("已查看", "")}
        self.items = SimpleNamespace(selection=lambda: (self.selected,), item=self.item)

    def item(self, key, *, values):
        self.rows[key] = values

    def reset(self):
        self.selected = None


def _host(test):
    scene = _StatusScene(test)
    observed, looked_up = [], []
    direction = hosted_requested_direction_reader(observe=lambda store: scene.raw(store))

    def lookup(selection):
        looked_up.append(selection)
        return scene.permit if scene.permit is not None and scene.permit.selection == selection else None

    def observe(store):
        observed.append(store)
        return scene.observe(store)

    reader = hosted_requested_status_reader(lookup=lookup, observe=observe)
    return scene, direction, reader, looked_up, observed


def _surface(scene, direction, reader):
    app = _UnmappedResults(scene.requested.reopened())
    app.ttk = SimpleNamespace(Button=_Button)
    page = _pane(app)
    page.reason_shelf = _Shelf(page)
    page.current_request_reader = direction
    page.requested_status = RequestedStatusControls.connect(page, page.reason_shelf, reader)
    return app, page, page.requested_status


class A19RequestedStatusWorkbenchTests(TestCase):
    def test_account_only_failure_preserves_current_advice_and_request_revocation_clears_only_this_route(self):
        scene, direction, reader, lookups, observations = _host(self)
        scene.retain_test_book("empty-externally-retained.sqlite")
        permit = scene.permit
        saved = scene.snapshot()
        app, page, controls = _surface(scene, direction, reader)
        shelf = page.reason_shelf
        direction_reads = []

        def observe_direction(service):
            direction_reads.append(service)
            return direction(service)

        page.current_request_reader = observe_direction
        self.assertFalse(controls.verify())
        self.assertTrue(page.read_current_request())
        anchor = object()
        page.continuation_controls = SimpleNamespace(anchor=anchor,
            hide=lambda: self.fail("status read must not change a different lane's continuation anchor"))
        self.assertEqual((lookups, observations), ([], []))
        advice = page.detail.get()
        self.assertIn("新请求已核", advice)
        self.assertIn("主动请求处理：未核", advice)
        self.assertTrue(controls.verify())
        self.assertEqual((controls.state, lookups), ("PENDING", [scene.current]))
        self.assertEqual(direction_reads, [app.service])  # No post-delivery authority change.
        self.assertIn("主动请求处理：待处理", page.detail.get())
        self.assertEqual(scene.snapshot(), saved)

        count = len(observations)

        def withdraw_status_at_terminal(store):
            self.assertIsNotNone(scene.raw(store))
            terminal_calls.append(store)
            return None if len(terminal_calls) == count else scene.observe(store)

        terminal_calls = []
        controls.reader = hosted_requested_status_reader(lookup=lambda _: permit, observe=withdraw_status_at_terminal)
        self.assertFalse(controls.verify())
        self.assertEqual(len(terminal_calls), count)
        self.assertEqual(controls.state, "UNVERIFIED")
        self.assertEqual(page.detail.get(), advice)
        self.assertEqual(scene.snapshot(), saved)
        controls.reader = reader

        scene.permit = None
        self.assertFalse(controls.verify())
        self.assertEqual(page.detail.get(), advice)
        self.assertEqual(controls.button["state"], "normal")
        self.assertEqual(shelf.rows["requested"], ("已核只读建议；处理未核", ""))

        scene.permit = permit
        scene.requested.enabled = False
        self.assertFalse(controls.verify())
        self.assertIn("主动请求：未核", page.detail.get())
        self.assertNotIn("新请求已核", page.detail.get())
        self.assertEqual(shelf.rows["requested"], ("未核", ""))
        self.assertIs(page.continuation_controls.anchor, anchor)
        self.assertEqual((shelf.rows["periodic"], shelf.rows["milestone"]), (("已处理", ""), ("已查看", "")))
        self.assertEqual(controls.button["state"], "disabled")
        self.assertEqual(scene.snapshot(), saved)
        scene.requested.sample.ws.assert_no_runtime()

    def test_exact_handled_on_retained_book_missing_or_moved_head_and_new_workspace_cut(self):
        scene, direction, reader, lookups, observations = _host(self)
        ref = scene.retain_test_book("handled-retained.sqlite", handled=(scene.current,))
        original = scene.permit
        stable = scene.snapshot()
        app, page, controls = _surface(scene, direction, reader)
        self.assertTrue(page.read_current_request())
        self.assertEqual(lookups, [])
        self.assertTrue(controls.verify())
        self.assertIn("主动请求处理：已处理", page.detail.get())
        self.assertIn("不表示工程问题已解决", page.detail.get())
        self.assertEqual(scene.snapshot(), stable)

        # A stale externally retained head or absent reference is not an empty ledger.
        stale = replace(ref, head=replace(ref.head, sequence=0))
        missing = replace(ref, path=ref.path.with_name("never-initialized.sqlite"))
        for unavailable in (stale, missing):
            scene.permit = replace(original, ledger=unavailable)
            self.assertFalse(controls.verify())
            self.assertIn("新请求已核", page.detail.get())
            self.assertIn("主动请求处理：未核", page.detail.get())
            self.assertNotIn("主动请求处理：已处理", page.detail.get())
        self.assertFalse(missing.path.exists())
        self.assertEqual(scene.snapshot(), stable)

        scene.permit = original
        scene.requested.sample.confirmation("a19-new-pinned-configuration", **{"power.timing": "DISABLED"})
        past = len(lookups)
        self.assertFalse(controls.verify())
        self.assertEqual(len(lookups), past)
        self.assertIsNone(app.snapshot)
        self.assertEqual(controls.state, "UNVERIFIED")
        self.assertNotIn("主动请求处理：已处理", page.detail.get())
        scene.requested.sample.ws.assert_no_runtime()

    def test_other_same_cut_request_requires_separate_explicit_selection_and_ledger_read(self):
        scene, direction, reader, lookups, observations = _host(self)
        origin = scene.requested
        second = "a19-other-current-registered-request"
        intent = origin.original(second, reason_text="separate same-scope request")
        issued = origin.issue(second, intent)
        origin.permit(scene.slot, scene.intent, scene.issuance)
        origin.permit(second, intent, issued)
        first = status.selection_from(native.read_requested(origin.reopened(), observe=origin.observe(scene.slot)))
        other = status.selection_from(native.read_requested(origin.reopened(), observe=origin.observe(second)))
        self.assertEqual((first.cut, first.cut.scope_sha256), (other.cut, other.cut.scope_sha256))
        self.assertNotEqual(first.item_sha, other.item_sha)
        ref = scene.retain_test_book("only-one-retained-operation.sqlite", handled=(first,))
        scene.raw = origin.observe(scene.slot)
        scene.permit = status.RequestStatusPermission(scene.binding, ref, first)
        app, page, controls = _surface(scene, direction, reader)
        saved = scene.snapshot()
        self.assertTrue(page.read_current_request())
        self.assertTrue(controls.verify())
        self.assertEqual(controls.state, "HANDLED")

        scene.raw = origin.observe(second)
        scene.permit = status.RequestStatusPermission(scene.binding, ref, other)
        self.assertFalse(controls.verify())
        self.assertEqual(controls.state, "UNVERIFIED")
        self.assertNotIn("新请求已核", page.detail.get())
        self.assertEqual(controls.button["state"], "disabled")
        self.assertTrue(page.read_current_request())
        self.assertEqual(lookups, [first, first])
        self.assertTrue(controls.verify())
        self.assertEqual((controls.state, lookups[-1]), ("PENDING", other))
        self.assertEqual(scene.snapshot(), saved)


class A19RequestedStatusWorkbenchTkTests(TestCase):
    def setUp(self):
        tk_fixture.WorkbenchTkTests.setUp(self)

    def test_real_620_by_440_button_only_reads_after_explicit_action_and_does_not_cross_reopen(self):
        scene, direction, reader, lookups, observations = _host(self)
        scene.retain_test_book("initial-externally-retained-empty.sqlite")
        ws = scene.requested.sample.ws
        app = Workbench(self.window, ConfigurationService.open, current_request_reader=direction,
                        current_request_status_reader=reader)
        self.window.geometry("620x440")
        self.assertTrue(app.open_workspace(ws.db, ws.origin))
        app.tabs.select(app.decision_page)
        decision = app.decision_view
        shelf, controls = decision.reason_shelf, decision.requested_status
        self.assertIsNotNone(controls)
        shelf.items.selection_set("requested")
        self.window.update()
        self.assertEqual((self.window.winfo_width(), self.window.winfo_height()), (620, 440))
        self.assertEqual((lookups, observations), ([], []))
        self.assertTrue(controls.button.instate(("disabled",)))
        shelf.read_button.invoke()
        self.window.update()
        self.assertEqual((lookups, observations), ([], []))
        self.assertFalse(controls.button.instate(("disabled",)))
        self.assertTrue(controls.button.winfo_ismapped())
        self.assertEqual(shelf.read_button.tk_focusNext(), controls.button)
        saved = scene.snapshot()
        with patch.object(ConfigurationService, "confirm", side_effect=AssertionError("status is read-only")) as write:
            controls.button.invoke()
            self.window.update()
            self.assertEqual(lookups, [scene.current])
            self.assertEqual(controls.state, "PENDING")
            self.assertIn("主动请求处理：待处理", decision.detail.get("1.0", "end-1c"))
            shelf.items.selection_set("periodic")
            self.window.update()
            self.assertEqual(controls.state, "UNVERIFIED")
            self.assertTrue(controls.button.instate(("disabled",)))
            self.assertNotIn("主动请求处理：待处理", decision.detail.get("1.0", "end-1c"))
            self.assertTrue(app.open_workspace(ws.db, ws.origin))
            self.window.update()
            self.assertTrue(controls.button.instate(("disabled",)))
            self.assertEqual(lookups, [scene.current])
            write.assert_not_called()
        self.assertEqual(scene.snapshot(), saved)
        ws.assert_no_runtime()
