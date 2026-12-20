"""P06 results projection, actual read service and separately enforceable Tk controls."""
from copy import deepcopy
from dataclasses import replace
from os import environ
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from forgepcb import context_ledger, verification_queue
from forgepcb.configuration_verification import PLAN_REFERENCE
from forgepcb.project import canonical, digest
from forgepcb.transactions import WorkspacePinMismatch
from forgepcb.workbench_gui import (Workbench, _Candidate, _Submission, _draft_from_configuration,
                                   _feature_text, _overview_text, _result_object_text, _results)

import test_configuration_rebinding as existing
import test_workbench_gui as first
from test_configuration_cli import ROOT


def _project(test):
    """Register a genuine optional no-match and a distinct applicable mandatory check."""
    project = existing.ConfigurationRebindingTests()
    test.addCleanup(project.doCleanups)
    project.setUp()
    policy = project.state["task"]
    plan = project.initial_original()
    plan["rules"][0]["selector"]["objects"] = ["case/test/not-in-workspace"]
    plan["catalog_sha256"] = digest([plan["rules"], []])
    basis = existing.original(PLAN_REFERENCE, "p06-result-catalog", canonical(plan))
    project.open_workspace(project.db.parent.parent / "results", replace(policy, sources=policy.sources + (basis,)))
    saved = project.confirm()
    return project, saved


def _files(project):
    return {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in project.db.parent.iterdir()}


class _Value:
    def __init__(self, value=""):
        self.value = value
        self.state = None

    def set(self, value):
        self.value = value

    def get(self):
        return self.value

    def configure(self, *, state=None, **_options):
        if state is not None:
            self.state = state


class _UnmappedResults(Workbench):
    """Drive production pane/refresh/guard callbacks; widgets are only test sinks."""

    def __init__(self, service):
        self.service, self.snapshot = service, service.show()
        self.entry_readers = (("SI3 检查结果", False), ("任务接续", False),
                              ("方向建议", False), ("当前主动请求", False))
        self.snapshot_unavailable = None
        self.rejected_pin = None
        self.draft = _draft_from_configuration(self.snapshot["configuration"])
        self.options = {port: tuple(row["instances"])
                        for port, row in (self.draft or {}).get("requirements", {}).get("ports", {}).items()}
        self.dirty_form = False
        self.pending = self.candidate = self.preview_result = None
        self.port, self.check, self.query_target_value = _Value("console"), _Value("timing"), _Value("configuration")
        self.query_target = self.query_target_value
        self.actor_text = _Value("synthetic reviewer")
        self.project_name, self.saved_lock = _Value(), _Value()
        for name in ("overview", "query_result", "details", "feature_detail"):
            setattr(self, name, _Value())
        for name in ("open_button", "refresh_button", "query_button", "query_port_button", "load_button",
                     "instances", "lock", "policy", "apply_button", "preview_button", "feature_preview_button",
                     "feature_review_button", "actor", "confirm_button"):
            setattr(self, name, _Value())
        self.labels, self.selection = [], ()
        self.result_list = SimpleNamespace(
            delete=lambda *_: self.labels.clear(), insert=lambda _, value: self.labels.append(value),
            selection_clear=lambda *_: setattr(self, "selection", ()), curselection=lambda: self.selection)
        self.result_detail = object()
        self.result_object_button = SimpleNamespace(configure=lambda *, state: setattr(self, "button", state))
        self._render_results()

    def _write(self, _widget, text):
        self.shown = text
        if isinstance(_widget, _Value):
            _widget.set(text)

    def _say(self, message):
        self.status_message = message

    def select(self, prefix):
        index = next(i for i, label in enumerate(self.labels) if label.startswith(prefix))
        self.selection = (index,)
        self.select_result()


class ResultEnvelopeTests(TestCase):
    def test_ready_empty_plan_and_unrecognized_release_claim_do_not_establish_authority(self):
        cut = dict(project_id="demo", generation=3, revision="r3", pin="3" * 64, event_checkpoint="c3")
        binding = {key: cut[key] for key in ("project_id", "generation", "revision")} | {"domain": "logical"}
        plan = dict(status="PLANNED", binding=binding, gate="READY", issues=[], coverage_gaps=[],
                    source=dict(reference="independent plan", revision="v1", sha256="d" * 64))
        text, rows = _results(cut | {"verification_plan": plan, "review_eligibility": {"state": "ELIGIBLE"}})
        self.assertEqual(rows, ())
        self.assertIn("当前逻辑计划门禁：当前输入门禁就绪", text)
        self.assertIn("不代表历史闭合", text)
        self.assertIn("正式送审资格：未核", text)
        self.assertNotIn("ELIGIBLE", text)
        for field, value in (("project_id", "other"), ("generation", 2), ("revision", "r2"), ("domain", "native")):
            with self.subTest(field=field):
                text, _ = _results(cut | {"verification_plan": plan | {"binding": binding | {field: value}}})
                self.assertIn("当前逻辑计划门禁：未核", text)
                self.assertNotIn("当前输入门禁就绪", text)
        for source in (None, {}, plan["source"] | {"sha256": "not-a-digest"}):
            with self.subTest(source=source):
                snapshot = cut | {"verification_plan": plan | {"source": source}}
                text, rows = _results(snapshot)
                self.assertEqual(rows, ())
                self.assertIn("计划来源或版次未核", text)
                for view in (text, _overview_text(snapshot), _feature_text(snapshot, None, "timing")):
                    self.assertNotIn("当前输入门禁就绪", view)

    def test_object_response_must_belong_to_exact_query_and_cut(self):
        snapshot = dict(project_id="demo", generation=3, revision="r3", pin="3" * 64, event_checkpoint="c3")
        target = "channel/link"
        reply = snapshot | dict(target=target, status="UNKNOWN", gaps=["target_not_in_current_projection"])
        self.assertIn("未提供此对象的已核本版记录", _result_object_text(reply, target, snapshot))
        for field, value in (("project_id", "other"), ("pin", "0" * 64), ("revision", "old"), ("generation", 2),
                             ("event_checkpoint", "other"), ("target", "channel/other")):
            with self.subTest(field=field), self.assertRaises(ValueError):
                _result_object_text(reply | {field: value}, target, snapshot)


class WorkbenchResultServiceTests(TestCase):
    def setUp(self):
        try:
            from forgepcb.configuration_service import ConfigurationService
        except ImportError as error:
            if environ.get("FORGEPCB_REQUIRE_PAGE_SERVICE") == "1":
                self.fail(f"此轨必须组合真实 P03 服务：{error}")
            self.skipTest(f"未组合真实 P03 服务：{error}")
        self.open = ConfigurationService.open

    def test_same_cut_plan_issues_coverage_present_and_no_read_side_effects(self):
        project, _ = _project(self)
        before = _files(project)
        with (patch.object(verification_queue.VerificationQueue, "request", side_effect=AssertionError("request")),
              patch.object(verification_queue.VerificationQueue, "claim", side_effect=AssertionError("claim")),
              patch.object(context_ledger.Ledger, "_reserve", side_effect=AssertionError("reserve"))):
            service = self.open(project.db, project.anchor)
            current = service.show()
            summary, rows = _results(current)
            self.assertIn("当前逻辑计划门禁：阻断", summary)
            self.assertIn("已确认配置的预检（不是运行结果）：阻断", summary)
            self.assertIn("正式送审资格：未核", summary)
            issue, = (row for row in rows if row.label.startswith("当前编译问题"))
            self.assertIn("no_match", issue.detail)
            self.assertIn("规则编译：提示（不是运行回执）", issue.detail)
            self.assertEqual(issue.target, "case/test/not-in-workspace")
            missing = service.query(issue.target, expected_pin=current["pin"])
            self.assertIn("未提供此对象的已核本版记录", _result_object_text(missing, issue.target, current))
            gap, = (row for row in rows if row.label.startswith("当前计划覆盖缺口"))
            self.assertIn("missing_receipt", gap.detail)
            self.assertIn("范围：", gap.detail)
            self.assertEqual(gap.target, "channel/link")
            link = service.query(gap.target, expected_pin=current["pin"])
            detail = _result_object_text(link, gap.target, current)
            self.assertIn("已读到本版记录", detail)
            self.assertIn("target_original_location_not_verified", detail)
            self.assertIn(current["pin"], detail)
            self.assertNotIn("可以送审", detail)
            stored, = (row for row in rows if row.label.startswith("已确认配置预检缺口"))
            self.assertEqual(stored.target, "check/timing")
            check = service.query(stored.target, expected_pin=current["pin"])
            self.assertIn("/checks/timing", _result_object_text(check, stored.target, current))
        self.assertEqual(_files(project), before)

    def test_real_new_revision_retains_only_historical_precheck_and_cold_reads_same_facts(self):
        project, saved = _project(self)
        service = self.open(project.db, project.anchor)
        old = service.show()
        changed = project.change_value()
        now = service.show(expected_pin=changed["pin"])
        self.assertEqual(now["configuration_status"], "HISTORICAL_CONFIRMATION")
        summary, rows = _results(now)
        self.assertIn("当前逻辑计划门禁：未核 · planning_scope_mismatch", summary)
        self.assertIn("上次确认的历史预检（不是当前结果）：阻断", summary)
        historical, = (row for row in rows if row.label.startswith("历史预检缺口"))
        self.assertIsNone(historical.target)
        self.assertIn(saved["event"]["event_id"], historical.detail)
        self.assertIn(saved["confirmation"]["pin"], historical.detail)
        with self.assertRaises(WorkspacePinMismatch):
            service.query("check/timing", expected_pin=old["pin"])
        before = _files(project)
        cold = """
import sys
from pathlib import Path
from forgepcb.configuration_service import ConfigurationService
from forgepcb.workbench_gui import _results
db, anchor, pin, historical_id = sys.argv[1:]
service = ConfigurationService.open(Path(db), Path(anchor), expected_pin=pin)
summary, rows = _results(service.show(expected_pin=pin))
assert '正式送审资格：未核' in summary and '当前逻辑计划门禁：未核' in summary
row, = [r for r in rows if r.label.startswith('历史预检缺口')]
assert row.target is None and historical_id in row.detail
"""
        child = subprocess.run([sys.executable, "-B", "-X", "utf8", "-c", cold, str(project.db), str(project.anchor),
                                now["pin"], saved["event"]["event_id"]], cwd=ROOT, capture_output=True,
                               encoding="utf-8", timeout=20)
        self.assertEqual((child.returncode, child.stdout, child.stderr), (0, "", ""))
        self.assertEqual(_files(project), before)

    def test_read_only_callbacks_discard_stale_source_and_do_not_query_old_precheck(self):
        project, saved = _project(self)
        board = _UnmappedResults(self.open(project.db, project.anchor))
        board.select("当前计划覆盖缺口")
        self.assertEqual(board.button, "normal")
        board.query_result_object()
        self.assertIn("已存对象查询：channel/link", board.shown)
        project.change_value()
        after = _files(project)
        board.query_result_object()
        self.assertIn("窗口尾针已失效", board.shown)
        self.assertNotIn("channel/link", board.shown)
        self.assertEqual(board.button, "disabled")
        self.assertEqual(board.labels, [])

        board.refresh()
        board.select("历史预检缺口")
        self.assertIn(saved["event"]["event_id"], board.shown)
        self.assertEqual(board.button, "disabled")
        with patch.object(type(board.service), "query", side_effect=AssertionError("must not query historic row")):
            board.query_result_object()
        self.assertEqual(_files(project), after)

    def test_real_material_query_or_preview_invalidate_all_panes_not_ordinary_input_error(self):
        for action in ("query", "preview"):
            with self.subTest(action=action):
                project, _ = _project(self)
                board = _UnmappedResults(self.open(project.db, project.anchor))
                board.overview.set(_overview_text(board.snapshot))
                board.feature_detail.set(_feature_text(board.snapshot, board.draft, "timing"))
                board.select("已确认配置预检缺口")
                board.query_result_object()
                self.assertIn("/checks/timing", board.shown)
                initial = board.snapshot
                board.query_target.set("")
                board.query()
                self.assertIs(board.snapshot, initial)  # Ordinary user error is not stale.
                self.assertIn("查询未完成", board.query_result.get())
                board.query_target.set("check/timing")
                board.draft["checks"]["spice"] = "DISABLED"
                board.dirty_form = action == "query"
                board.lock.set("unapplied-form-value")
                draft = deepcopy(board.draft)
                project.change_value()
                before = _files(project)

                getattr(board, action)()
                self.assertTrue(board.snapshot is None, "stale callback kept the old active snapshot")
                self.assertIsNone(board.result_snapshot)
                self.assertEqual(board.labels, [])
                self.assertIn("窗口尾针已失效", board.shown)
                for pane in (board.overview, board.feature_detail, board.query_result, board.details, board.saved_lock):
                    self.assertNotIn(initial["pin"], pane.get())
                    self.assertNotIn("/checks/timing", pane.get())
                self.assertEqual(board.button, "disabled")
                self.assertEqual(board.query_button.state, "disabled")
                self.assertEqual(board.preview_button.state, "disabled")
                self.assertEqual(board.confirm_button.state, "disabled")
                self.assertEqual(board.refresh_button.state, "normal")
                self.assertEqual(board.draft, draft)

                with patch.object(type(board.service), "show", return_value=initial):
                    board.refresh()  # Even an apparently successful response cannot revive a rejected pin.
                    self.assertIsNone(board.snapshot)
                board.refresh()
                self.assertNotEqual(board.snapshot["pin"], initial["pin"])
                self.assertIs(board.result_snapshot, board.snapshot)
                self.assertEqual(board.draft, draft)
                self.assertEqual(board.lock.get(), "unapplied-form-value")
                self.assertEqual(board.dirty_form, action == "query")
                self.assertIsNone(board.candidate)
                self.assertEqual(_files(project), before)

    def test_true_refresh_read_failure_clears_plan_but_not_uncertain_submission(self):
        project, _ = _project(self)
        board = _UnmappedResults(self.open(project.db, project.anchor))
        p0 = board.snapshot["pin"]
        board.draft["checks"]["timing"] = "DISABLED"
        trial = board.service.preview(board.draft, expected_pin=p0)
        self.assertTrue(trial["can_confirm"], trial["confirmation_blockers"])
        attempt = _Submission(_Candidate(deepcopy(board.draft), p0, trial["preview_digest"]), "synthetic", "held-op")
        board.pending = attempt
        board.select("已确认配置预检缺口")
        board.query_result_object()
        self.assertIn("/checks/timing", board.shown)
        saved = _files(project)
        project.ws._db.close()  # Only the synthetic writer; permits Windows rename as well.
        away = project.db.with_suffix(".temporarily-missing")
        project.db.rename(away)
        with patch.object(type(board.service), "confirm", side_effect=AssertionError("no automatic retry")):
            try:
                board.refresh()  # Existing production service encounters a genuinely missing DB.
                self.assertTrue(board.snapshot is None, "failed read-back kept the old active snapshot")
                self.assertIs(board.pending, attempt)
                self.assertIn("工作区读回失败", board.shown)
                self.assertNotIn("/checks/timing", board.shown)
                self.assertEqual(board.labels, [])
                self.assertEqual(board.open_button.state, "disabled")
                self.assertEqual(board.confirm_button.state, "normal")  # Only exact manual retry.
            finally:
                away.rename(project.db)
            board.refresh()
        self.assertEqual(board.snapshot["pin"], p0)
        self.assertIs(board.pending, attempt)
        self.assertIn("保留编号", board.status_message)
        self.assertEqual(_files(project), saved)

    def test_real_stale_confirm_reads_back_once_without_retry_or_discarding_draft(self):
        project, _ = _project(self)
        board = _UnmappedResults(self.open(project.db, project.anchor))
        board.draft["checks"]["timing"] = "DISABLED"
        draft = deepcopy(board.draft)
        board.preview()
        self.assertIsNotNone(board.candidate)
        changed = project.change_value()
        after = _files(project)
        service_type = type(board.service)
        show, confirm = service_type.show, service_type.confirm

        def observe_invalidated_read(service):
            self.assertIsNone(board.snapshot)
            self.assertIsNotNone(board.pending)
            self.assertEqual(board.labels, [])
            return show(service)

        with (patch.object(service_type, "show", autospec=True, side_effect=observe_invalidated_read) as readback,
              patch.object(service_type, "confirm", autospec=True, side_effect=confirm) as attempt):
            board.confirm()
        self.assertEqual((attempt.call_count, readback.call_count), (1, 1))
        self.assertEqual(board.snapshot["pin"], changed["pin"])
        self.assertIsNone(board.pending)
        self.assertEqual(board.draft, draft)
        self.assertIsNone(board.candidate)
        self.assertEqual(_files(project), after)


class WorkbenchResultTkTests(TestCase):
    def setUp(self):
        first.WorkbenchTkTests.setUp(self)

    def test_actual_result_controls_and_materials_invalidate_old_revision_across_tabs(self):
        project, saved = _project(self)
        app = Workbench(self.window, self.open)
        self.assertTrue(app.open_workspace(project.db, project.anchor))
        self.window.geometry("620x440")
        app.tabs.select(app.result_page)
        self.window.update()
        self.assertTrue(app.result_list.winfo_ismapped())
        self.assertIn("正式送审资格：未核", app.result_detail.get("1.0", "end"))
        before = _files(project)
        rows = app.result_list.get(0, "end")
        index = next(i for i, text in enumerate(rows) if text.startswith("当前计划覆盖缺口"))
        app.result_list.selection_set(index)
        app.result_list.event_generate("<<ListboxSelect>>")
        self.window.update()
        self.assertIn("missing_receipt", app.result_detail.get("1.0", "end"))
        app.result_object_button.invoke()
        self.window.update()
        self.assertIn("已存对象查询：channel/link", app.result_detail.get("1.0", "end"))
        self.assertEqual(_files(project), before)

        project.change_value()
        after = _files(project)
        app.tabs.select(app.data_page)
        app.query_target_value.set("check/timing")
        app.query_button.invoke()
        app.tabs.select(app.result_page)
        self.window.update()
        shown = app.result_detail.get("1.0", "end")
        self.assertIn("窗口尾针已失效", shown)
        self.assertNotIn("channel/link", shown)
        self.assertTrue(app.result_object_button.instate(("disabled",)))
        app.refresh_button.invoke()
        self.window.update()
        present = app.result_list.get(0, "end")
        index = next(i for i, text in enumerate(present) if text.startswith("历史预检缺口"))
        app.result_list.selection_set(index)
        app.result_list.event_generate("<<ListboxSelect>>")
        self.window.update()
        shown = app.result_detail.get("1.0", "end")
        self.assertIn(saved["event"]["event_id"], shown)
        self.assertIn("不是当前结果", shown)
        self.assertTrue(app.result_object_button.instate(("disabled",)))
        self.assertEqual(_files(project), after)
