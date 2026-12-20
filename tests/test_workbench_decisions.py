"""P06 read-only decisions: real host/service lanes plus separately required actual Tk."""
from dataclasses import replace
import json
from os import environ
import subprocess
import sys
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from forgepcb.workbench_decisions import DecisionPage
from forgepcb.workbench_gui import Workbench
import test_workbench_gui as first
from test_workbench_results import _UnmappedResults, _Value


def _pane(app, *, continuation_reader=None, direction_reader=None):
    """Unmapped view sinks, using the production pane/controller methods."""
    page = DecisionPage.__new__(DecisionPage)
    page.app = app
    page.detail = _Value()
    page.readers = dict(continuation=continuation_reader, direction=direction_reader)
    page.buttons = {key: _Value() for key in page.readers}
    app.decision_view = page
    page.reset()
    return page


def _fixture(test, *, is_authorized=lambda _lane: True):
    from forgepcb import logical_continuation as p04, logical_direction_review as p05
    from test_a08_p05_logical_direction_review import A08P05DirectionTests

    fixture = A08P05DirectionTests()
    test.addCleanup(fixture.doCleanups)
    fixture.setUp()
    ws, service, cut, basis, causes = fixture.prepared(name="p06-decisions", port="sensor", option="I2C2")
    calls = []

    def scope(workspace, targets):
        return p04.Access(workspace, ws.inputs["project"], cut["pin"], ("configuration",), targets, ("title",))

    def continuation_reader(active):
        calls.append(("context", active))
        return active.continuation(authorize=lambda workspace: scope(workspace, ("port/console",))
                                   if is_authorized("continuation") else None)

    def direction_reader(active):
        calls.append(("direction", active))
        return active.direction_review(authorize=lambda workspace: p05.Access(
            scope(workspace, ("port/debug", "port/console", "port/sensor")), causes, basis)
            if is_authorized("direction") else None)

    return ws, service, cut, calls, continuation_reader, direction_reader


class DecisionDefaultsTests(TestCase):
    def test_unconnected_sources_do_not_even_try_to_read(self):
        app = SimpleNamespace(snapshot={"pin": "p"}, service=object(), snapshot_unavailable=None,
                              _write=lambda widget, text: widget.set(text))
        page = _pane(app)
        self.assertEqual([button.state for button in page.buttons.values()], ["disabled", "disabled"])
        page.read("continuation")
        page.read("direction")
        text = page.detail.get()
        self.assertIn("任务接续：未接独立来源 · 未核", text)
        self.assertIn("方向建议：未接独立来源 · 未核", text)
        self.assertIn("不授权采用、派发或送审", text)
        self.assertNotIn("待采用", text)


class DecisionServiceTests(TestCase):
    def setUp(self):
        try:
            from forgepcb.configuration_service import ConfigurationService
            from forgepcb.logical_continuation import Cut
            from forgepcb.logical_direction_review import Review
        except ImportError as error:
            if environ.get("FORGEPCB_REQUIRE_DECISION_SERVICE") == "1":
                self.fail(f"此轨须实跑独立 P04/P05 源：{error}")
            self.skipTest(f"未组合 P04/P05 同配置服务：{error}")
        self.assertTrue(hasattr(ConfigurationService, "continuation"))
        self.assertTrue(hasattr(ConfigurationService, "direction_review"))

    def test_two_real_host_sources_and_new_service_reopen_are_read_only(self):
        ws, service, cut, calls, context, direction = _fixture(self)
        original = ws.snapshot()
        app = _UnmappedResults(service)
        page = _pane(app, continuation_reader=context, direction_reader=direction)
        self.assertEqual(calls, [])
        self.assertIn("尚未读取", page.detail.get())

        page.read("continuation")
        self.assertEqual(calls, [("context", service)])
        first_read = page.detail.get()
        for token in ("已取得接续上下文", "目标 configuration", "接口锁 console", "受保护对象 title",
                      "/locks/console", cut["pin"]):
            self.assertIn(token, first_read)

        page.read("direction")
        suggestion = page.detail.get()
        for token in ("建议重新比较", "备选达到已登记的空闲焊盘目标",
                      "registered-alternative", "空闲目标焊盘：1、20", "触发依据", "审查轮次", cut["pin"]):
            self.assertIn(token, suggestion)
        self.assertIn("不授权采用、派发或送审", suggestion)
        self.assertNotIn("接口锁 console", suggestion)  # No mixed old panel content.

        restarted = type(service).open(ws.db, ws.origin, expected_pin=cut["pin"])
        self.assertIsNot(restarted, service)
        reopened = _pane(_UnmappedResults(restarted), continuation_reader=context, direction_reader=direction)
        self.assertEqual(len(calls), 2)
        reopened.read("continuation")
        self.assertEqual(reopened.detail.get(), first_read)
        reopened.read("direction")
        self.assertEqual(reopened.detail.get(), suggestion)
        self.assertIs(calls[-1][1], restarted)
        self.assertEqual(ws.snapshot(), original)
        ws.assert_no_runtime()

    def test_pin_and_authority_failure_remove_prior_content_for_both_actual_service_lanes(self):
        ws, service, _, _, context, direction = _fixture(self)
        original = ws.snapshot()
        app = _UnmappedResults(service)
        page = _pane(app, continuation_reader=context, direction_reader=direction)
        for kind, method, label in (("continuation", "continuation", "接口锁 console"),
                                    ("direction", "direction_review", "registered-alternative")):
            with self.subTest(kind=kind):
                reader = page.readers[kind]
                page.read(kind)
                self.assertIn(label, page.detail.get())
                typed = reader(service)
                for field, value in (("project_id", "other-project"), ("pin", "f" * 64), ("revision", "other-rev"),
                                     ("generation", typed.cut.generation + 1), ("event_checkpoint", "f" * 64)):
                    with self.subTest(field=field):
                        foreign = replace(typed, cut=replace(typed.cut, **{field: value}))
                        page.readers[kind] = lambda active: foreign
                        page.read(kind)
                        self.assertIn("切点不一致", page.detail.get())
                        self.assertNotIn(label, page.detail.get())
                page.readers[kind] = lambda active: getattr(active, method)(authorize=lambda _workspace: None)
                page.read(kind)  # True authority withdrawal on the exact project.
                self.assertIn("独立", page.detail.get())
                self.assertIn("未核", page.detail.get())
                self.assertNotIn(label, page.detail.get())
                page.readers[kind] = reader
        typed = direction(service)
        for flag in ("authorizes_adoption", "authorizes_dispatch", "authorizes_release"):
            with self.subTest(flag=flag):
                page.readers["direction"] = lambda _active: replace(typed, **{flag: True})
                page.read("direction")
                denied = page.detail.get()
                self.assertIn("未核", denied)
                self.assertNotIn("registered-alternative", denied)
        page.readers["direction"] = direction
        page.read("direction")

        # Change the real Workspace after the previously valid decision.
        from forgepcb.circuit_session import open_circuit_audit_workspace
        from forgepcb.transaction_inputs import encode
        with open_circuit_audit_workspace(ws.db, ws.origin) as store:
            old = store.recover(expected=typed.cut.pin)["task"]
        new = replace(old, generation=old.generation + 1)
        ws.cli("replace-task", "--task", ws.write("decision-new-head", encode(new)), "--pin", typed.cut.pin)
        advanced = ws.snapshot()
        self.assertNotEqual(original, advanced)
        declined = direction(service)
        self.assertEqual((declined.state, declined.cut, declined.options), ("REASSESS", None, ()))
        # Even the old genuine positive report delayed by the host is not
        # published after the separate same-pin read sees the new project head.
        page.readers["direction"] = lambda _active: typed
        page.read("direction")
        self.assertIsNone(app.snapshot)
        self.assertNotIn("registered-alternative", page.detail.get())
        self.assertIn("尾针已失效", page.detail.get())
        self.assertTrue(all(button.state == "disabled" for button in page.buttons.values()))
        self.assertEqual(ws.snapshot(), advanced)
        ws.assert_no_runtime()

    def test_provider_exception_discards_old_render_without_counting_as_commit_or_new_authority(self):
        ws, service, _, _, _, direction = _fixture(self)
        initial = ws.snapshot()
        app = _UnmappedResults(service)
        active = app.snapshot
        page = _pane(app, direction_reader=direction)
        page.read("direction")
        self.assertIn("registered-alternative", page.detail.get())

        def unavailable(_service):
            raise RuntimeError("host test")

        page.readers["direction"] = unavailable
        page.read("direction")
        self.assertIn("独立来源未返回可用结果", page.detail.get())
        self.assertNotIn("registered-alternative", page.detail.get())
        self.assertIs(app.snapshot, active)
        self.assertEqual(ws.snapshot(), initial)
        ws.assert_no_runtime()

    def test_same_pin_two_lanes_revoked_in_show_never_publish_previous_authority(self):
        granted = {"continuation": True, "direction": True}
        ws, service, cut, _, context, direction = _fixture(self, is_authorized=granted.__getitem__)
        before = ws.snapshot()
        app = _UnmappedResults(service)
        page = _pane(app, continuation_reader=context, direction_reader=direction)
        service_type = type(service)
        show = service_type.show

        for kind, material in (("continuation", "接口锁 console"), ("direction", "registered-alternative")):
            with self.subTest(kind=kind):
                page.read(kind)
                self.assertIn(material, page.detail.get())
                self.assertTrue(granted[kind])

                def revoke_after_real_pinned_read(active, *, expected_pin=None):
                    observed = show(active, expected_pin=expected_pin)
                    self.assertEqual((observed["pin"], expected_pin), (cut["pin"], cut["pin"]))
                    granted[kind] = False  # Independent host permission, not a Workspace change.
                    return observed

                with patch.object(service_type, "show", autospec=True, side_effect=revoke_after_real_pinned_read):
                    page.read(kind)
                self.assertTrue(material not in page.detail.get(),
                                "same-pin authority was revoked before old scoped material was rendered")
                self.assertIn("未核", page.detail.get())
                self.assertEqual(app.snapshot["pin"], cut["pin"])
        self.assertEqual(ws.snapshot(), before)
        ws.assert_no_runtime()

    def test_positive_reads_finalize_once_in_each_own_different_authorized_scope(self):
        ws, service, _, _, context, direction = _fixture(self)
        original = ws.snapshot()
        app = _UnmappedResults(service)
        observed, order = [], []
        service_type = type(service)
        show = service_type.show

        def record_show(active, *, expected_pin=None):
            order.append("show")
            return show(active, expected_pin=expected_pin)

        def record_reader(reader, label):
            def run(active):
                result = reader(active)
                observed.append(result.cut)
                order.append(label)
                return result
            return run

        page = _pane(app, continuation_reader=record_reader(context, "P04 authority checked"),
                     direction_reader=record_reader(direction, "P05 authority checked"))
        with patch.object(service_type, "show", autospec=True, side_effect=record_show):
            page.read("continuation")
            self.assertIn("接口锁 console", page.detail.get())
            self.assertNotIn("接口锁 debug", page.detail.get())
            page.read("direction")
            self.assertIn("registered-alternative", page.detail.get())
        self.assertEqual(order, ["show", "P04 authority checked", "show", "P05 authority checked"])
        self.assertEqual(observed[0].event_checkpoint, observed[1].event_checkpoint)
        self.assertNotEqual(observed[0].scope_sha256, observed[1].scope_sha256)
        self.assertEqual(ws.snapshot(), original)
        ws.assert_no_runtime()

    def test_failed_provider_diagnoses_a_real_later_pin_without_displaying_protected_material(self):
        ws, service, _, _, _, direction = _fixture(self)
        app = _UnmappedResults(service)
        page = _pane(app, direction_reader=direction)
        page.read("direction")
        self.assertIn("registered-alternative", page.detail.get())
        from forgepcb.circuit_session import open_circuit_audit_workspace
        from forgepcb.transaction_inputs import encode
        p0 = app.snapshot["pin"]
        with open_circuit_audit_workspace(ws.db, ws.origin) as store:
            old = store.recover(expected=p0)["task"]
        next_task = ws.write("decision-move-during-provider", encode(replace(old, generation=old.generation + 1)))
        observed = []

        def crosses_during_read(active):
            ws.cli("replace-task", "--task", next_task, "--pin", p0)
            denied = direction(active)
            observed.append((denied.state, denied.cut, denied.options))
            return denied

        page.readers["direction"] = crosses_during_read
        page.read("direction")
        self.assertEqual(observed, [("REASSESS", None, ())])
        self.assertIsNone(app.snapshot)
        self.assertNotIn("registered-alternative", page.detail.get())
        self.assertIn("尾针已失效", page.detail.get())
        ws.assert_no_runtime()

    def test_new_process_p04_reads_from_fresh_host_authority_not_window_cache(self):
        ws, _, cut, _, _, _ = _fixture(self)
        before = ws.snapshot()
        cold = """
import json, sys
from pathlib import Path
from forgepcb.configuration_service import ConfigurationService
from forgepcb.logical_continuation import Access
from test_workbench_decisions import _UnmappedResults, _pane
db, origin, host_data = sys.argv[1:]
project, expected_pin = json.loads(host_data)
service = ConfigurationService.open(Path(db), Path(origin), expected_pin=expected_pin)
def reader(active):
    return active.continuation(authorize=lambda store: Access(
        store, project, expected_pin, ('configuration',), ('port/console',), ('title',)))
page = _pane(_UnmappedResults(service), continuation_reader=reader)
assert '尚未读取' in page.detail.get()
page.read('continuation')
assert '目标 configuration' in page.detail.get() and expected_pin in page.detail.get()
assert '接口锁 console' in page.detail.get() and '接口锁 debug' not in page.detail.get()
"""
        from a08_si5l_fixture import ROOT
        child = subprocess.run([sys.executable, "-B", "-X", "utf8", "-c",
                                "import sys; sys.path.insert(0, 'tests')\n" + cold,
                                str(ws.db), str(ws.origin), json.dumps([ws.inputs["project"], cut["pin"]])],
                               cwd=ROOT, capture_output=True, encoding="utf-8", timeout=30)
        self.assertEqual((child.returncode, child.stdout, child.stderr), (0, "", ""))
        self.assertEqual(ws.snapshot(), before)
        ws.assert_no_runtime()


class DecisionTkTests(TestCase):
    def setUp(self):
        first.WorkbenchTkTests.setUp(self)
        DecisionServiceTests.setUp(self)

    def test_actual_two_buttons_render_facts_without_adoption_or_automatic_read(self):
        ws, _, _, calls, context, direction = _fixture(self)
        self.window.geometry("620x440")
        app = Workbench(self.window, self.open, continuation_reader=context, direction_reader=direction)
        self.assertTrue(app.open_workspace(ws.db, ws.origin))
        app.tabs.select(app.decision_page)
        self.window.update()
        before = ws.snapshot()
        page = app.decision_view
        self.assertEqual([app.tabs.tab(tab, "text") for tab in app.tabs.tabs()],
                         ["项目总览", "工程配置", "器件与资料", "功能设置", "检查结果", "设计决策"])
        self.assertTrue(page.detail.winfo_ismapped())
        self.assertEqual(calls, [])
        page.buttons["continuation"].invoke()
        self.window.update()
        self.assertIn("接口锁 console", page.detail.get("1.0", "end"))
        page.buttons["direction"].invoke()
        self.window.update()
        self.assertIn("registered-alternative", page.detail.get("1.0", "end"))
        self.assertIn("不授权采用、派发或送审", page.detail.get("1.0", "end"))
        self.assertEqual(len(calls), 2)
        app.refresh_button.invoke()
        self.window.update()
        self.assertNotIn("registered-alternative", page.detail.get("1.0", "end"))
        self.assertEqual(len(calls), 2)
        self.assertEqual(ws.snapshot(), before)
        ws.assert_no_runtime()
