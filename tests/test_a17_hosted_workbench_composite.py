"""Six pages on one actual synthetic Workspace, with no fabricated SI3 host."""
from collections import Counter
from contextlib import contextmanager
from dataclasses import asdict, replace
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from forgepcb.configuration_service import ConfigurationService
from forgepcb.logical_continuation import Access
from forgepcb.logical_continuation_view import DetailRequest
from forgepcb.logical_object_facts import read_facts
from forgepcb.workbench_continuation_controls import expected_cut
from forgepcb.workbench_continuation_entry import read_exact
from forgepcb.workbench_decisions import milestone_direction_reader
from forgepcb.workbench_gui import Workbench
from test_a10_logical_direction_followup import retained_fixture_authorize
from test_a13_same_cut_direction_reasons import REQUEST_ID, SameCutReasonFixture
import test_a16_hostless_user_journey as hostless_fixture


_FACT_TARGET = "case/synthetic/nominal"


class _Hosted:
    def __init__(self, test):
        self.f = f = SameCutReasonFixture(test)
        self.calls = Counter()
        self.request_allowed = True
        self.origin = f.service.workspace_origin
        self.material = json.loads(f.retained.read_bytes())
        self.direct_material = dict(self.material, causes=[self.material["milestone"]["cause"]])
        _, period, milestone = f.open_hosts()
        p, m = period.read(f.service), milestone.read(f.service)
        test.assertEqual(period.act(f.service, expected=p.item.ticket, action="HANDLE",
                                    operation_id="a17-composite-periodic-handled").state, "RECORDED")
        test.assertEqual(milestone.act(f.service, expected=m.ticket, action="DEFER",
                                       operation_id="a17-composite-milestone-deferred").state, "RECORDED")
        self.ledger_stamps = f.adjuncts()
        self.retained_bytes = f.retained.read_bytes()

    def _direct_grant(self, store):
        self.calls["direction"] += 1
        if store.origin != self.origin:
            return None
        raw = retained_fixture_authorize(store, self.direct_material)
        return replace(raw, continuation=replace(raw.continuation, targets=tuple(self.material["targets"])))

    def continuation(self, store):
        self.calls["continuation"] += 1
        if store.origin != self.origin:
            return None
        return Access(store, self.material["project_id"], self.material["pin"], ("configuration",),
                      tuple(self.material["targets"]), ("title",))

    def controls(self, *, direct=True):
        request, period, milestone = self.f.open_hosts(request_is_current=lambda: self.request_allowed)

        def cutoff_request(service):
            self.calls["requested"] += 1
            return request(service)

        return dict(current_request_reader=cutoff_request, periodic_processing=period, milestone_processing=milestone,
                    continuation_authorize=self.continuation,
                    direction_reader=milestone_direction_reader(authorize=self._direct_grant) if direct else None)

    @contextmanager
    def meters(self, controls):
        def trace(name, real):
            def observed(controller, service):
                self.calls[name] += 1
                return real(controller, service)
            return observed

        period, mile = type(controls["periodic_processing"]), type(controls["milestone_processing"])
        # Observe the actual public calls; neither reader or result is replaced.
        with (patch.object(period, "read", trace("periodic", period.read)),
              patch.object(mile, "read", trace("milestone", mile.read))):
            yield

    def unchanged(self, test):
        test.assertEqual(self.f.retained.read_bytes(), self.retained_bytes)
        test.assertEqual(self.f.adjuncts(), self.ledger_stamps)
        test.assertEqual(self.f.ws.snapshot(), self.f.baseline)
        self.f.ws.assert_no_runtime()


class A17HostedCompositeReadersTests(TestCase):
    def test_exact_shared_cut_supports_two_independent_pages_but_not_unregistered_si3(self):
        host = _Hosted(self)
        f = host.f
        expected = expected_cut(f.head)
        controls = host.controls()
        direct = controls["direction_reader"](f.service)
        req = controls["current_request_reader"](f.service)
        periodic = controls["periodic_processing"].read(f.service)
        milestone = controls["milestone_processing"].read(f.service)
        cut = req.review.cut
        self.assertEqual((req.state, req.consumption_state), ("CURRENT", "UNVERIFIED_NO_CONSUMER_LEDGER"))
        self.assertEqual((direct.state, direct.review.state, direct.review.cut), ("CURRENT", "RECONSIDER", cut))
        self.assertEqual((periodic.state, periodic.item.state, periodic.review.cut), ("CURRENT", "HANDLED", cut))
        self.assertEqual((milestone.state, milestone.review.cut), ("DEFERRED", cut))
        self.assertEqual(cut.scope_sha256, f.scope_sha256)

        facts = read_facts(f.service, _FACT_TARGET, expected_pin=expected.pin, limit=16)
        self.assertEqual((facts.status, facts.start, facts.cut.pin, len(facts.items)), ("PARTIAL", 0, expected.pin, 16))
        self.assertIsNotNone(facts.next_page)
        summary = read_exact(f.service, expected, authorize=host.continuation)
        self.assertEqual((summary.state, summary.anchor.cut), ("CURRENT", cut))
        first = read_exact(f.service, expected, authorize=host.continuation,
                           selection=DetailRequest(summary.anchor, "targets", 0))
        self.assertEqual((first.state, first.next_request.page, first.next_request.anchor), ("CURRENT", 1, summary.anchor))
        second = read_exact(f.service, expected, authorize=host.continuation, selection=first.next_request)
        self.assertIn("第 2 页", second.text)
        self.assertEqual((second.anchor, second.next_request.page), (summary.anchor, 2))
        facts2 = read_facts(f.service, _FACT_TARGET, expected_pin=expected.pin, limit=16, page=asdict(facts.next_page))
        self.assertEqual((facts2.cut, facts2.start), (facts.cut, 16))

        host.request_allowed = False
        self.assertEqual(controls["current_request_reader"](f.service).state, "HOLD")
        self.assertEqual(controls["direction_reader"](f.service), direct)
        self.assertEqual(controls["periodic_processing"].read(f.service), periodic)
        self.assertEqual(controls["milestone_processing"].read(f.service), milestone)
        self.assertEqual(read_exact(f.service, expected, authorize=host.continuation), summary)

        results = f.ws.cli("results", "--pin", expected.pin, code=1)
        self.assertEqual((results["status"], results["reason"], results["cut"], results["rows"]),
                         ("UNVERIFIED", "si3_authority_unavailable", None, []))
        anomaly = f.ws.cli("anomaly", "--pin", expected.pin, code=1)
        self.assertEqual((anomaly["status"], anomaly["reason"]), ("UNKNOWN", "anomaly_unverified"))
        self.assertNotIn("recurrence", anomaly)
        host.unchanged(self)


class A17HostedCompositeTkTests(TestCase):
    _tab_geometry = hostless_fixture.A16HostlessTkJourneyTests._tab_geometry
    _no_display = hostless_fixture.A16HostlessTkJourneyTests._no_display

    @contextmanager
    def _window(self, files, controls):
        try:
            import tkinter as tk
            root = tk.Tk()
        except (ImportError, RuntimeError) as error:
            self._no_display(error)
        except tk.TclError as error:
            self._no_display(error)
        try:
            app = Workbench(root, ConfigurationService.open, **controls)
            root.geometry("620x440")
            self.assertTrue(app.open_workspace(*files))
            root.update()
            self.assertEqual((root.winfo_width(), root.winfo_height()), (620, 440))
            yield app
        finally:
            root.update_idletasks()
            root.destroy()

    def _select_reason(self, app, shelf, key):
        shelf.items.selection_set(key)
        app.root.update()

    def test_hosted_six_pages_at_620x440_keep_separate_paging_and_reads_after_reopen(self):
        host = _Hosted(self)
        f = host.f
        files = f.db, f.origin
        controls = host.controls()
        calls = host.calls
        with TemporaryDirectory() as scratch, host.meters(controls), self._window(files, controls) as app:
            page, shelf = app.decision_view, app.decision_view.reason_shelf
            p04 = page.continuation_controls
            self.assertEqual(app.snapshot["pin"], f.head["pin"])
            self.assertEqual(len(app.tabs.tabs()), 6)
            self.assertEqual(calls, {})
            overview = app.overview.get("1.0", "end")
            self.assertIn("方向建议（直接读取）：已配置", overview)
            self.assertIn("异常复核：未接独立宿主", overview)
            self.assertIn("周期方向：已配置", overview)
            self._tab_geometry(app, app.tabs.nametowidget(app.tabs.tabs()[0]), app.overview)

            self._tab_geometry(app, app.edit_page, app.preview_button, app.details)
            app.preview_button.invoke()
            self.assertEqual(app.preview_result["status"], "READY")
            self.assertEqual(app.preview_result["verification"]["calls"], 0)
            self._tab_geometry(app, app.feature_page, app.check, app.feature_detail)
            app.check.set("circuit.early_sim")
            app.check.event_generate("<<ComboboxSelected>>")
            app.root.update()
            self.assertIn("circuit.early_sim", app.feature_detail.get("1.0", "end"))

            self._tab_geometry(app, app.result_page, app.result_summary_button, app.result_detail)
            self.assertIn("独立历史原件与正式送审资格：未核", app.result_detail.get("1.0", "end"))
            self.assertFalse(hasattr(app, "si3_read_button"))
            self.assertFalse(hasattr(app, "si3_navigation_button"))

            self._tab_geometry(app, app.data_page, app.query_target, app.fact_button)
            app.query_target_value.set(_FACT_TARGET)
            app.fact_button.invoke()
            start_data = app.query_result.get("1.0", "end")
            data_cursor = app.fact_cursor
            self.assertEqual(data_cursor[:2], (f.head["pin"], _FACT_TARGET))
            self.assertEqual(calls, {})

            self._tab_geometry(app, app.decision_page, page.buttons["continuation"], page.buttons["direction"],
                               shelf.items)
            page.buttons["continuation"].invoke()
            target = next(label for label, key in p04.sections.items() if key == "targets")
            p04.picker.set(target)
            p04.picker.event_generate("<<ComboboxSelected>>")
            app.root.update()
            p04.expand.invoke()
            app.root.update()
            self._tab_geometry(app, app.decision_page, p04.picker, p04.more)
            self.assertEqual(p04.follow.page, 1)
            p04.more.invoke()
            self.assertIn("第 2 页", page.detail.get("1.0", "end"))
            anchor, continuation_next = p04.anchor, p04.follow
            self.assertEqual((continuation_next.page, continuation_next.anchor), (2, anchor))
            self.assertEqual(app.fact_cursor, data_cursor)
            self.assertEqual(set(calls), {"continuation"})

            observed = calls.copy()
            self._tab_geometry(app, app.data_page, app.fact_next_button)
            app.fact_next_button.invoke()
            self.assertNotEqual(app.query_result.get("1.0", "end"), start_data)
            self.assertEqual((p04.anchor, p04.follow, calls), (anchor, continuation_next, observed))

            app.tabs.select(app.decision_page)
            page.buttons["direction"].invoke()
            self.assertIn("方向建议：建议重新比较", page.detail.get("1.0", "end"))
            self.assertGreater(calls["direction"], 0)
            self.assertEqual((calls["periodic"], calls["milestone"], calls["requested"]), (0, 0, 0))
            self.assertNotIn("anomaly", shelf.readers)
            observed = calls.copy()
            self._select_reason(app, shelf, "anomaly")
            self.assertEqual(shelf.items.item("anomaly", "values")[0], "未核")
            self.assertTrue(shelf.read_button.instate(("disabled",)))
            shelf.read_button.invoke()
            self.assertEqual(calls, observed)

            for key, expected in (("periodic", "已处理"), ("milestone", "已延期"), ("requested", "已核只读建议")):
                observed = calls.copy()
                self._select_reason(app, shelf, key)
                self.assertEqual(calls, observed)
                self._tab_geometry(app, app.decision_page, shelf.items, shelf.read_button)
                shelf.read_button.invoke()
                self.assertIn(expected, shelf.items.item(key, "values")[0])
                self.assertEqual(calls - observed, Counter({key: 1}))
            self.assertIn(REQUEST_ID, page.detail.get("1.0", "end"))

            host.request_allowed = False
            observed = calls.copy()
            shelf.read_button.invoke()
            self.assertEqual(calls - observed, Counter({"requested": 1}))
            self.assertEqual(shelf.items.item("requested", "values")[0], "未核")
            self.assertNotIn(REQUEST_ID, page.detail.get("1.0", "end"))
            self.assertIn("已处理", shelf.items.item("periodic", "values")[0])
            self.assertIn("已延期", shelf.items.item("milestone", "values")[0])

            other = hostless_fixture._Journey(self, Path(scratch) / "other")
            other_files_before = other.disk()
            observed = calls.copy()
            self.assertTrue(app.open_workspace(other.db, other.origin))
            app.root.update()
            self.assertNotEqual(app.service.workspace_origin, host.origin)
            self.assertEqual((calls, p04.anchor, app.fact_cursor), (observed, None, None))
            app.tabs.select(app.decision_page)
            page.buttons["direction"].invoke()
            self.assertIn("未核", page.detail.get("1.0", "end"))
            self.assertNotIn("建议重新比较", page.detail.get("1.0", "end"))
            self.assertEqual(other.disk(), other_files_before)
        host.unchanged(self)

        # A new application and freshly recovered actual controllers. Omitting
        # the independent direct callback must not be masked by periodic access.
        controls = host.controls(direct=False)
        observed = calls.copy()
        with host.meters(controls), self._window(files, controls) as app:
            self.assertEqual((calls, app.snapshot["pin"], app.fact_cursor), (observed, f.head["pin"], None))
            page, shelf = app.decision_view, app.decision_view.reason_shelf
            app.tabs.select(app.decision_page)
            app.root.update()
            self.assertTrue(page.buttons["direction"].instate(("disabled",)))
            self.assertIn("方向建议（直接读取）：未接独立宿主", app.overview.get("1.0", "end"))
            self._select_reason(app, shelf, "periodic")
            self.assertEqual(calls, observed)
            shelf.read_button.invoke()
            self.assertEqual(calls - observed, Counter({"periodic": 1}))
            self.assertIn("已处理", shelf.items.item("periodic", "values")[0])
        host.unchanged(self)
