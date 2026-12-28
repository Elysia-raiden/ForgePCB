"""Exercise real REQUESTED observers and Workbench refresh without creating a Tk window."""
from types import SimpleNamespace
from unittest import TestCase

from forgepcb.workbench_reasons import ReasonShelf
from forgepcb.workbench_requested_status import RequestedStatusControls
from test_a09_workbench_draft import _Window
from test_a19_requested_status_workbench import _host, _Button
from test_workbench_decisions import _pane
from test_workbench_results import _Value


class Tree:
    def __init__(self):
        self.chosen = ("requested",)
        self.rows = {}

    def selection(self):
        return self.chosen

    def selection_remove(self, *_):
        self.chosen = ()

    def selection_set(self, key):
        self.chosen = (key,)

    def item(self, key, *, values):
        self.rows[key] = values


class RequestedRefreshTests(TestCase):
    def setup_view(self):
        scene, direction, status, lookups, observed = _host(self)
        app = _Window(scene.requested.reopened())
        app.ttk = SimpleNamespace(Button=_Button)
        page = _pane(app)
        shelf = ReasonShelf.__new__(ReasonShelf)
        shelf.page, shelf.frame, shelf.items = page, object(), Tree()
        shelf.selected = "requested"
        shelf.processing = {}
        shelf.readers = shelf.read_only = {"requested": page.read_current_request}
        shelf.read_button, shelf.help = _Value(), _Value()
        page.reason_shelf, page.current_request_reader = shelf, direction
        page.requested_status = RequestedStatusControls.connect(page, shelf, status)
        self.assertTrue(page.read_current_request(), page.detail.get())
        self.assertIsNotNone(page.requested_status._bound)
        return scene, app, page, shelf, lookups, observed

    def test_same_verified_request_keeps_only_selection_and_never_reads_status_during_refresh(self):
        scene, app, page, shelf, lookups, observed = self.setup_view()
        previous = page.detail.get()
        saved = scene.requested.snapshot()
        app.refresh()
        self.assertEqual(shelf.selected, "requested")
        self.assertEqual(shelf.items.selection(), ("requested",))
        self.assertNotEqual(page.detail.get(), previous)
        self.assertNotIn("宿主独立登记的新请求已核", page.detail.get())
        self.assertIsNone(page.requested_status._bound)
        self.assertEqual((lookups, observed), ([], []))
        self.assertEqual(scene.requested.snapshot(), saved)
        app.refresh()
        self.assertEqual(shelf.selected, "requested")
        self.assertEqual((lookups, observed), ([], []))
        self.assertTrue(shelf.read_only["requested"]())
        self.assertIsNotNone(page.requested_status._bound)
        self.assertEqual(scene.requested.snapshot(), saved)


    def test_different_same_caption_request_and_revocation_drop_selection(self):
        scene, app, page, shelf, lookups, observed = self.setup_view()
        other = "ordinary-status-request-distinct-same-caption"
        intent = scene.requested.original(other)
        issue = scene.requested.issue(other, intent)
        scene.requested.permit(other, intent, issue)
        scene.raw = scene.requested.observe(other)
        before = scene.requested.snapshot()
        app.refresh()
        self.assertIsNone(shelf.selected)
        self.assertEqual(shelf.items.selection(), ())
        self.assertNotIn("宿主独立登记的新请求已核", page.detail.get())
        self.assertEqual((lookups, observed), ([], []))
        self.assertEqual(scene.requested.snapshot(), before)

        shelf.items.selection_set("requested")
        shelf._selected()
        self.assertTrue(page.read_current_request())
        scene.requested.enabled = False
        app.refresh()
        self.assertIsNone(shelf.selected)
        self.assertIsNone(page.requested_status._bound)
        self.assertEqual((lookups, observed), ([], []))

    def original_fixture(self):
        from forgepcb.logical_object_facts import FragmentAccess, read_facts, registered_original_binding
        from forgepcb.original_index import OriginalGrant
        from forgepcb.workbench_decisions import hosted_requested_direction_reader
        from forgepcb.workbench_requested_original import (RequestedOriginalFence, RequestedOriginalSelection,
                                                          hosted_requested_original_reader)

        scene, app, page, shelf, lookups, observed = self.setup_view()
        ws = scene.requested.sample.ws
        source = ws.library
        target = "port/sensor"
        facts = read_facts(app.service, target, expected_pin=scene.current.cut.pin)
        rows = [row for row in facts.items if row.kind == "source" and
                (f := dict(row.fields))["reference"] == source.reference and
                f["revision"] == source.revision and f["sha256"] == source.sha256]
        self.assertTrue(rows)
        location = RequestedOriginalSelection(scene.current, target, rows[0].id, 2, 2)
        calls, requests, live = [], [], ["allow"]
        fence = RequestedOriginalFence()
        waiting = []

        def observe(workspace):
            if live[0] == "reverse-withdrawal" and waiting:
                waiting.clear()
                with fence.change_fragment():
                    live[0] = "revoked"
            return scene.raw(workspace)

        def lookup(request):
            requests.append(request)
            return location if request == location.request else None

        def authorize(workspace, cut, exact):
            calls.append(exact)
            if live[0] == "revoked" or (live[0] == "revoke" and len(calls) == 2):
                return None
            if live[0] == "reverse-withdrawal" and len(calls) == 2:
                waiting.append(True)
            if live[0] == "request-aba" and len(calls) == 2:
                with fence.change_request():
                    scene.requested.enabled = False
                with fence.change_request():
                    scene.requested.enabled = True
            if live[0] == "late":
                shelf.items.selection_set("periodic")
                shelf._selected()
            return FragmentAccess(workspace, cut, exact.target, exact.source_id,
                                  OriginalGrant(registered_original_binding(cut, source), 2, 2, 1, 512, True))

        page.current_request_reader = hosted_requested_direction_reader(observe=observe, original_fence=fence)
        page.requested_original_reader = hosted_requested_original_reader(lookup=lookup, authorize=authorize,
                                                                         fence=fence)
        page.requested_original_button = _Button()
        self.assertTrue(page.read_current_request())
        raw = (ws.public / "stm32g030f6p6.json").read_text(encoding="utf-8")
        self.assertGreater(len(raw.splitlines()), 2)
        expected = raw.splitlines(keepends=True)[1]
        return scene, app, page, shelf, lookups, observed, calls, requests, live, expected

    def test_independent_exact_original_never_read_during_refresh_and_late_revoke_clears(self):
        scene, app, page, shelf, lookups, observed, calls, requests, live, expected = self.original_fixture()
        saved = scene.requested.snapshot()
        self.assertFalse(calls or requests)
        self.assertTrue(page.read_requested_original(), page.detail.get())
        self.assertEqual(page.detail.get(), "主动请求 · 获准的原文行段\n\n" + expected)
        self.assertEqual(len(calls), 2)
        self.assertTrue(all(request == scene.current for request in requests))
        calls.clear()
        requests.clear()
        app.refresh()
        self.assertEqual(shelf.selected, "requested")
        self.assertNotIn("获准的原文行段", page.detail.get())
        self.assertFalse(page.read_requested_original())
        self.assertFalse(calls or requests or lookups or observed)
        self.assertTrue(page.read_current_request())
        live[0] = "revoke"
        self.assertFalse(page.read_requested_original())
        self.assertEqual(len(calls), 2)
        self.assertIn("原文：未核", page.detail.get())
        self.assertNotIn("获准的原文行段", page.detail.get())
        self.assertIsNone(page._request_original_binding)
        self.assertEqual((lookups, observed), ([], []))
        self.assertEqual(scene.requested.snapshot(), saved)

    def test_selection_change_during_real_source_callback_not_overwritten(self):
        scene, _, page, shelf, _, _, calls, _, live, _ = self.original_fixture()
        live[0] = "late"
        saved = scene.requested.snapshot()
        self.assertFalse(page.read_requested_original())
        self.assertEqual(len(calls), 1)
        self.assertEqual(shelf.selected, "periodic")
        self.assertIn("周期：请显式读取当前切点。", page.detail.get())
        self.assertNotIn("获准的原文行段", page.detail.get())
        self.assertEqual(scene.requested.snapshot(), saved)

    def test_fragment_retired_during_terminal_request_resample_is_not_delivered(self):
        scene, _, page, _, looked_up, observed, calls, _, live, _ = self.original_fixture()
        saved = scene.requested.snapshot()
        live[0] = "reverse-withdrawal"
        self.assertFalse(page.read_requested_original())
        self.assertEqual(len(calls), 2)
        self.assertEqual(live[0], "revoked")
        self.assertIn("原文：未核", page.detail.get())
        self.assertEqual((looked_up, observed), ([], []))
        self.assertEqual(scene.requested.snapshot(), saved)

    def test_request_aba_invalidates_the_inflight_sample(self):
        scene, _, page, _, _, _, calls, _, live, _ = self.original_fixture()
        live[0] = "request-aba"
        self.assertFalse(page.read_requested_original())
        self.assertEqual(len(calls), 2)
        self.assertIs(scene.requested.enabled, True)
        self.assertIn("原文：未核", page.detail.get())
        live[0] = "allow"
        self.assertTrue(page.read_current_request())
        self.assertTrue(page.read_requested_original())

    def test_sink_runs_under_the_fence_but_an_unpaired_owner_cannot_read(self):
        from dataclasses import replace
        from forgepcb.workbench_requested_original import RequestedOriginalFence

        _, app, page, _, _, _, calls, _, _, expected = self.original_fixture()
        good = page.requested_original_reader
        page.requested_original_reader = replace(good, fence=RequestedOriginalFence())
        self.assertFalse(page.read_requested_original())
        self.assertFalse(calls)
        page.requested_original_reader = good
        write = app._write
        checks = []

        def at_sink(widget, text):
            if text.endswith(expected):
                with self.assertRaisesRegex(ValueError, "正在交付"):
                    with good.fence.change_request():
                        self.fail("same thread could change granted request during sink handoff")
                checks.append(True)
            return write(widget, text)

        app._write = at_sink
        self.assertTrue(page.read_requested_original(), page.detail.get())
        self.assertEqual(checks, [True])
        self.assertEqual(len(calls), 2)
