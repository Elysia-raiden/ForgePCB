"""P06 second slice: same persistent site and service; Tk acceptance is separate."""
from os import environ
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import MethodType, SimpleNamespace
from unittest import TestCase

from forgepcb.workbench_gui import Workbench, _draft_from_configuration, _feature_text, _query_text, _strict_draft
import test_workbench_gui as first
from test_configuration_cli import ROOT


def _confirmed(folder, open_service):
    db, origin, pin, draft_file = first.new_synthetic(folder)
    draft = _strict_draft(draft_file) | {"locks": {"console": "USART2", "sensor": "I2C1"}}
    service = open_service(db, origin, expected_pin=pin)
    candidate = service.preview(draft, expected_pin=pin)
    assert candidate["can_confirm"], candidate
    result = service.confirm(draft, expected_pin=pin, preview_digest=candidate["preview_digest"],
                             actor="合成基线操作者", operation_id="p06-pages-baseline")
    assert result["state"] == "COMMITTED", result
    return db, origin, service


class WorkbenchPageFormattingTests(TestCase):
    def test_query_needs_exact_pin_revision_generation_target_and_never_invents_sources(self):
        snapshot = dict(pin="f" * 64, revision="logical-2", generation=2)
        empty = snapshot | dict(status="UNKNOWN", target="part/not-present", rows={}, sources=[],
                                gaps=["target_not_in_current_projection"])
        rendered = _query_text(empty, "part/not-present", snapshot)
        self.assertIn("未提供此对象的已核本版记录", rendered)
        self.assertIn("未返回已绑定来源", rendered)
        self.assertIn("没有提供手册原文、价格或在线查询", rendered)
        for field, value in (("pin", "0" * 64), ("revision", "wrong"), ("generation", 3), ("target", "other")):
            with self.subTest(field=field), self.assertRaises(ValueError):
                _query_text(empty | {field: value}, "part/not-present", snapshot)

    def test_historical_configuration_and_pending_feature_do_not_change_persisted_status(self):
        historical = dict(pin="f" * 64, revision="logical-3", generation=3,
            configuration_status="HISTORICAL_CONFIRMATION", verification_plan=dict(gate="BLOCKED"),
            configuration=dict(checks={"timing": dict(execution="AUTO", required=True, evidence_status="UNKNOWN")}))
        draft = {"checks": {"timing": "DISABLED"}}
        text = _feature_text(historical, draft, "timing")
        self.assertIn("历史保存策略（不是当前策略）：必需 · 自动", text)
        self.assertIn("窗口草稿选择（未提交）：关闭", text)
        self.assertIn("关闭不生成 PASS", text)
        self.assertNotIn("已存策略", text)
        self.assertEqual(historical["configuration"]["checks"]["timing"]["execution"], "AUTO")


class WorkbenchRealPageServiceTests(TestCase):
    def setUp(self):
        try:
            from forgepcb.configuration_service import ConfigurationService
        except ImportError as error:
            if environ.get("FORGEPCB_REQUIRE_PAGE_SERVICE") == "1":
                self.fail(f"此轨必须组合真实 P03 服务：{error}")
            self.skipTest(f"需组合共享 P03 服务；本轨未验：{error}")
        self.open = ConfigurationService.open

    def test_source_read_policy_preview_confirm_and_cold_read_share_the_same_real_workspace(self):
        with TemporaryDirectory() as directory:
            path = Path(directory)
            db, origin, service = _confirmed(path, self.open)
            before = service.show()
            data_before = {file: file.read_bytes() for file in (db, origin)}
            bound = service.query("port/console", expected_pin=before["pin"])
            facts = _query_text(bound, "port/console", before)
            self.assertIn("已绑定来源（只显示定位与摘要）", facts)
            self.assertIn("SHA-256", facts)
            self.assertIn("USART2", facts)
            self.assertIn("/locks/console", facts)

            missing = service.query("part/absent-from-synthetic-project", expected_pin=before["pin"])
            absent = _query_text(missing, missing["target"], before)
            self.assertIn("未返回已绑定来源", absent)
            self.assertIn("target_not_in_current_projection", absent)
            self.assertEqual({file: file.read_bytes() for file in data_before}, data_before)

            draft = _draft_from_configuration(before["configuration"])
            draft["checks"]["timing"] = "DISABLED"
            staged = service.preview(draft, expected_pin=before["pin"])
            self.assertTrue(staged["can_confirm"], staged)
            view = _feature_text(before, draft, "timing", staged)
            self.assertIn("已存策略：必需 · 手动", view)
            self.assertIn("窗口草稿选择（未提交）：关闭", view)
            self.assertIn("共享服务对草稿的预检：必需 · 关闭 · 证据 未知", view)
            self.assertIn("全工程草稿预检缺口 timing：必需验证缺证", view)
            self.assertEqual({file: file.read_bytes() for file in data_before}, data_before)

            committed = service.confirm(draft, expected_pin=before["pin"], preview_digest=staged["preview_digest"],
                                        actor="合成功能操作者", operation_id="p06-pages-disable-required")
            self.assertEqual(committed["state"], "COMMITTED")
            after = service.show()
            self.assertEqual(len(after["events"]), len(before["events"]) + 1)
            self.assertNotEqual(after["pin"], before["pin"])
            self.assertEqual(after["verification"]["gate"], "BLOCKED")
            self.assertEqual(after["configuration"]["resource_locks"], before["configuration"]["resource_locks"])
            self.assertEqual(after["configuration"]["checks"]["timing"]["execution"], "DISABLED")
            with self.assertRaises(ValueError):
                _query_text(bound, "port/console", after)
            with self.assertRaises(ValueError):
                service.query("port/console", expected_pin=before["pin"])
            cold = """
import sys
from pathlib import Path
from forgepcb.configuration_service import ConfigurationService
from forgepcb.workbench_gui import _feature_text, _query_text
db, origin, expected = sys.argv[1:]
s = ConfigurationService.open(Path(db), Path(origin), expected_pin=expected)
current = s.show(expected_pin=expected)
assert len(current['events']) == 2 and current['verification']['gate'] == 'BLOCKED'
assert '已存策略：必需 · 关闭 · 证据 未知' in _feature_text(current, None, 'timing')
bound = s.query('port/console', expected_pin=current['pin'])
assert 'SHA-256' in _query_text(bound, 'port/console', current)
check = s.query('check/timing', expected_pin=current['pin'])
assert check['rows']['check/timing']['policy']['execution'] == 'DISABLED'
assert check['rows']['check/timing']['obligation']['reason'] == 'required_evidence_missing'
"""
            persisted = db.read_bytes()
            check = subprocess.run([sys.executable, "-B", "-c", cold, str(db), str(origin), after["pin"]],
                                   cwd=ROOT, capture_output=True, encoding="utf-8", timeout=20)
            self.assertEqual((check.returncode, check.stdout, check.stderr), (0, "", ""))
            self.assertEqual(db.read_bytes(), persisted)


    def test_real_source_never_survives_target_edit_port_follow_or_pinned_stale_query(self):
        import tkinter as tk

        with TemporaryDirectory() as directory:
            _, _, service = _confirmed(Path(directory), self.open)
            snapshot = service.show()
            tcl = tk.Tcl()  # Actual Tcl variable traces, not mapped Tk widgets or UI acceptance.
            value = tk.StringVar(master=tcl, value="port/console")
            log = []

            class Entry:
                def get(self):
                    return value.get()

                def delete(self, *_):
                    value.set("")

                def insert(self, _index, text):
                    value.set(text)

            board = SimpleNamespace(service=service, snapshot=snapshot, query_target=Entry(),
                query_result=object(), query_target_value=value, port=SimpleNamespace(get=lambda: "sensor"),
                saved_lock=SimpleNamespace(set=lambda *_: None), port_query_target="port/console",
                draft=None, snapshot_unavailable=None,
                instances=SimpleNamespace(configure=lambda **_: None, delete=lambda *_: None),
                lock=SimpleNamespace(configure=lambda **_: None, set=lambda *_: None), _set_controls=lambda: None,
                _write=lambda _widget, text: log.append(text), _say=lambda _message: None)
            board._set_query_target = MethodType(Workbench._set_query_target, board)
            board._show_saved_lock = MethodType(Workbench._show_saved_lock, board)
            # This unmapped single-pane sink records invalidation; the results
            # tests drive the actual shared invalidation across all five panes.
            board._invalidate_snapshot = lambda message, **_: log.append(message)
            watcher = getattr(Workbench, "_query_target_changed", None)
            if watcher is not None:
                value.trace_add("write", MethodType(watcher, board))
            Workbench.query(board)  # Source and exact pin returned by the real P03 service.
            console = log[-1]
            self.assertIn("/locks/console", console)
            self.assertIn("SHA-256", console)

            value.set("port/sensor")  # User edits Entry; its StringVar write is synchronous.
            immediate = log[-1]
            Workbench.select_port(board)  # Next, choose sensor in 工程配置.
            linked = log[-1]
            for action, text in (("manual edit", immediate), ("later following the selected interface", linked)):
                with self.subTest(action=action):
                    self.assertIn("当前查询目标：port/sensor", text)
                    self.assertNotIn("/locks/console", text)
                    self.assertNotIn("SHA-256", text)

            Workbench.query(board)
            self.assertIn("/locks/sensor", log[-1])
            self.assertNotIn("/locks/console", log[-1])
            draft = _draft_from_configuration(snapshot["configuration"])
            draft["checks"]["spice"] = "AUTO"
            ready = service.preview(draft, expected_pin=snapshot["pin"])
            service.confirm(draft, expected_pin=snapshot["pin"], preview_digest=ready["preview_digest"],
                            actor="合成抢先操作者", operation_id="a08-page-select-stale")
            Workbench.query(board)
            self.assertIn("查询未完成", log[-1])
            self.assertNotIn("/locks/sensor", log[-1])
            self.assertNotIn("SHA-256", log[-1])

    def test_real_optional_selection_preserves_global_required_gap(self):
        with TemporaryDirectory() as directory:
            _, _, service = _confirmed(Path(directory), self.open)
            snapshot = service.show()
            text = _feature_text(snapshot, _draft_from_configuration(snapshot["configuration"]), "spice")
            self.assertIn("所选检查：spice", text)
            self.assertIn("全工程当前配置预检门禁（非执行）：阻断", text)
            self.assertIn("全工程当前配置预检待决 timing：必需手动验证缺证", text)
            self.assertIn("当前执行计划门禁", text)


class WorkbenchPageTkTests(TestCase):
    def setUp(self):
        first.WorkbenchTkTests.setUp(self)

    def test_live_page_controls_query_disable_confirm_and_reopen_in_another_tk_process(self):
        with TemporaryDirectory() as directory:
            db, origin, service = _confirmed(Path(directory), self.open)
            initial = service.show()
            app = Workbench(self.window, self.open)
            self.assertTrue(app.open_workspace(db, origin))
            app.tabs.select(app.edit_page)
            self.window.update()
            app.port.set("console")
            app.port.event_generate("<<ComboboxSelected>>")
            self.window.update()
            app.tabs.select(app.data_page)
            self.window.update()
            app.query_port_button.invoke()
            self.window.update()
            first_read = app.query_result.get("1.0", "end")
            self.assertIn("已绑定来源", first_read)
            self.assertIn(initial["pin"], first_read)
            self.assertIn("port/console", first_read)
            original = db.read_bytes()

            app.tabs.select(app.feature_page)
            self.window.update()
            app.check.set("timing")
            app.check.event_generate("<<ComboboxSelected>>")
            self.window.update()
            app.policy.set("关闭")
            app.policy.event_generate("<<ComboboxSelected>>")
            self.window.update()
            self.assertIn("已存策略：必需 · 手动", app.feature_detail.get("1.0", "end"))
            app.feature_preview_button.invoke()
            self.window.update()
            check_view = app.feature_detail.get("1.0", "end")
            self.assertIn("预检：必需 · 关闭 · 证据 未知", check_view)
            self.assertIn("全工程草稿预检缺口 timing：必需验证缺证", check_view)
            self.assertEqual(app.candidate.pin, initial["pin"])
            self.assertEqual(db.read_bytes(), original)

            app.feature_review_button.invoke()
            self.window.update()
            app.actor.insert(0, "合成功能操作者")
            app.confirm_button.invoke()
            self.window.update()
            self.assertEqual(len(app.snapshot["events"]), len(initial["events"]) + 1)
            self.assertNotEqual(app.snapshot["pin"], initial["pin"])
            self.assertEqual(app.port.get(), "console")  # No cross-page selection copy.
            self.assertEqual(app.check.get(), "timing")
            self.assertEqual(app.snapshot["verification"]["gate"], "BLOCKED")
            app.tabs.select(app.data_page)
            self.window.update()
            app.query_port_button.invoke()
            self.window.update()
            refreshed = app.query_result.get("1.0", "end")
            self.assertIn(app.snapshot["pin"], refreshed)
            self.assertNotIn(initial["pin"], refreshed)
            self.assertIn("port/console", refreshed)
            persisted = db.read_bytes()

            cold = """
import sys
import tkinter as tk
from pathlib import Path
from forgepcb.configuration_service import ConfigurationService
from forgepcb.workbench_gui import Workbench
db, origin, pin = sys.argv[1:]
root = tk.Tk()
app = Workbench(root, ConfigurationService.open)
assert app.open_workspace(Path(db), Path(origin))
app.tabs.select(app.feature_page)
root.update()
app.check.set('timing')
app.check.event_generate('<<ComboboxSelected>>')
root.update()
assert pin == app.snapshot['pin'] and len(app.snapshot['events']) == 2
assert '已存策略：必需 · 关闭 · 证据 未知' in app.feature_detail.get('1.0', 'end')
assert '全工程当前配置预检待决 timing：必需验证缺证' in app.feature_detail.get('1.0', 'end')
assert app.confirm_button.instate(('disabled',))
root.destroy()
"""
            child = subprocess.run([sys.executable, "-B", "-c", cold, str(db), str(origin), app.snapshot["pin"]],
                                   cwd=ROOT, capture_output=True, encoding="utf-8", timeout=20)
            self.assertEqual((child.returncode, child.stdout, child.stderr), (0, "", ""))
            self.assertEqual(db.read_bytes(), persisted)
