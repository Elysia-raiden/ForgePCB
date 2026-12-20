"""Actual CLI-backed synthetic Workspace; pure P04 display remains read-only."""
from dataclasses import replace
import unittest

from forgepcb import logical_continuation_view as view
from forgepcb.circuit_session import open_circuit_audit_workspace
from forgepcb.transaction_inputs import encode
import test_a08_p04_logical_continuation as existing


def window(snapshot):
    return view.ViewCut(**{name: snapshot[name] for name in
                          ("project_id", "pin", "revision", "generation", "event_checkpoint")})


class A13ContinuationViewTests(unittest.TestCase):
    def setUp(self):
        self.fixture = existing.A08P04ContinuationTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.ws = self.fixture.ws

    def assert_bytes(self, projection):
        self.assertEqual(projection.metrics.utf8_bytes, len(projection.text.encode("utf-8")))

    def test_current_summary_and_exact_lock_detail_are_separate(self):
        before = self.ws.snapshot()
        expected = window(self.ws.cli("show"))
        fresh = self.fixture.context(self.fixture.current)
        first = view.summary(fresh, expected=expected)
        self.assertEqual(first.state, "CURRENT")
        self.assertIn("在独立来源与父版约束下配置接口", first.text)
        self.assertIn("保护 title：不得修改图签", first.text)
        self.assertIn("接口锁 console：USART2", first.text)
        self.assertIn("接口锁 debug：SWD", first.text)
        self.assertIn("人工", first.text)
        self.assertIn("下一步（不执行）", first.text)
        genuine_event = self.fixture.first["event"]["event_id"]
        self.assertNotIn(genuine_event, first.text)
        self.assertNotIn(self.ws.policy.sha256, first.text)
        self.assert_bytes(first)
        self.assertEqual((first.metrics.shown_rows, first.metrics.omitted_rows,
                          first.metrics.shown_objects, first.metrics.omitted_objects), (6, 22, 5, 1))

        selected = view.DetailRequest(first.anchor, "locks")
        page = view.detail(self.fixture.context(self.ws.cli("show")), expected=expected, request=selected)
        self.assertEqual(page.state, "CURRENT")
        self.assertIn(genuine_event, page.text)
        self.assertIn(self.ws.policy.sha256, page.text)
        self.assertIn("接口 sensor：本版未记录锁", page.text)
        self.assertNotIn("已解决", page.text)
        self.assertNotIn("未在本页显示", page.text)
        self.assertEqual((page.metrics.population, page.metrics.shown_rows, page.metrics.omitted_rows,
                          page.metrics.shown_objects, page.metrics.omitted_objects, page.next_request),
                         ("locks", 7, 0, 4, 0, None))
        self.assert_bytes(page)
        self.assertEqual(self.ws.snapshot(), before)
        self.ws.assert_no_runtime()

    def test_pages_explain_related_reassessment_and_refuse_stale_cut(self):
        old = self.fixture.context(self.fixture.current)
        old_window = window(self.ws.cli("show"))
        old_view = view.summary(old, expected=old_window)
        event, snapshot = self.fixture.supplement()
        now = window(self.ws.cli("show"))
        before = self.ws.snapshot()
        fresh = self.fixture.context(snapshot, old.cut)
        got = view.summary(fresh, expected=now)
        self.assertEqual(got.state, "REASSESS")
        self.assertIn("任务代次已推进", got.text)
        self.assertIn("已提交的相关变化", got.text)
        self.assertIn("重评，再给出建议", got.text)
        self.assertNotIn(event["event"]["event_id"], got.text)
        self.assert_bytes(got)
        pages = []
        pick = view.DetailRequest(got.anchor, "targets")
        while pick is not None:
            page = view.detail(self.fixture.context(snapshot, old.cut), expected=now, request=pick)
            self.assertEqual(page.state, "REASSESS")
            self.assert_bytes(page)
            section, = page.sections
            self.assertEqual(page.metrics.shown_rows + page.metrics.omitted_rows, section.rows)
            self.assertEqual(page.metrics.shown_objects + page.metrics.omitted_objects, section.objects)
            self.assertLessEqual(page.metrics.shown_rows, 8)
            pages.append(page)
            pick = page.next_request
        self.assertGreater(len(pages), 1)
        self.assertEqual(sum(page.metrics.shown_rows for page in pages), pages[0].sections[0].rows)
        full = "\n".join(page.text for page in pages)
        self.assertIn(event["event"]["event_id"], full)
        self.assertIn("port/sensor · 已核净变化", full)
        for stale in (view.summary(old, expected=now),
                      view.detail(fresh, expected=now, request=view.DetailRequest(old_view.anchor, "targets"))):
            self.assertEqual(stale.state, "STALE")
            self.assertIsNone(stale.anchor)
            self.assertIsNone(stale.metrics.omitted_rows)
            self.assertNotIn("USART2", stale.text)
            self.assertNotIn(event["event"]["event_id"], stale.text)
        self.assertEqual(self.ws.snapshot(), before)
        self.ws.assert_no_runtime()

    def test_same_cut_new_scope_or_comparison_boundary_has_no_old_detail(self):
        current = self.ws.cli("show")
        expected = window(current)
        ordinary = self.fixture.context(current)
        first = view.summary(ordinary, expected=expected)
        request = view.DetailRequest(first.anchor, "targets")
        same_cut_compared = self.fixture.context(current, ordinary.cut)
        self.assertEqual(same_cut_compared.cut, ordinary.cut)
        self.assertEqual(view.detail(same_cut_compared, expected=expected, request=request).state, "STALE")
        narrowed = self.fixture.context(current, targets=("port/console",), protected_objects=())
        denied = view.detail(narrowed, expected=expected, request=request)
        self.assertEqual(denied.state, "STALE")
        self.assertNotIn("port/sensor", denied.text)
        newer = view.summary(narrowed, expected=expected)
        selected = view.detail(narrowed, expected=expected,
                               request=view.DetailRequest(newer.anchor, "targets"))
        self.assertEqual(selected.state, "CURRENT")
        self.assertIn("port/console", selected.text)
        self.assertNotIn("port/sensor", selected.text)

        ungranted = self.fixture.service.continuation(authorize=lambda _: None)
        before = self.ws.snapshot()
        no = view.detail(ungranted, expected=expected, request=request)
        self.assertEqual((no.state, no.sections, no.anchor, no.metrics.shown_objects), ("UNVERIFIED", (), None, None))
        self.assert_bytes(no)
        self.assertEqual(self.ws.snapshot(), before)

    def test_first_screen_keeps_both_live_lock_classes_and_names_omitted_rows(self):
        # R2 ordinary Workspace fixture: retain the real title lock, add three
        # protected objects, then truly reconfirm so both interface locks are current.
        prior = self.ws.cli("show")
        protected = ("title", "drawing", "stackup", "channel/link")
        with open_circuit_audit_workspace(self.ws.db, self.ws.origin) as store:
            task = store.recover(expected=prior["pin"])["task"]
        updated = replace(task, generation=task.generation + 1, locks=task.locks + tuple(
            ("logical", key, "保留本版对象") for key in protected[1:]))
        self.ws.cli("replace-task", "--pin", prior["pin"], "--task",
                    self.ws.write("keep-four-protected-objects", encode(updated)))
        rebound = self.ws.cli("show")
        draft = self.ws.draft(pair=self.ws.inputs["primary_pair"],
                             locks={"console": self.ws.inputs["locked_console"]})
        draft["checks"][self.ws.inputs["optional"]] = "AUTO"
        preview = self.fixture.service.preview(draft, expected_pin=rebound["pin"])
        self.fixture.service.confirm(draft, expected_pin=rebound["pin"], preview_digest=preview["preview_digest"],
                                     actor=self.ws.inputs["actors"]["workbench"], operation_id="confirm-four-locks")
        current = self.ws.cli("show")
        expected = window(current)
        before = self.ws.snapshot()
        fresh = self.fixture.context(current, protected_objects=protected)
        self.assertEqual({lock.object_id for lock in fresh.object_locks}, set(protected))
        self.assertEqual({lock.port: lock.instance for lock in fresh.resource_locks if lock.state == "CURRENT"},
                         {"console": "USART2", "debug": "SWD"})

        projected = view.summary(fresh, expected=expected)
        lock_lines = [line for line in projected.text.splitlines() if line.startswith(("保护 ", "接口锁 "))]
        with self.subTest("both real types represented"):
            self.assertEqual(len(lock_lines), 3)
            self.assertTrue(any(line.startswith("保护 ") for line in lock_lines))
            self.assertTrue(any(line in ("接口锁 console：USART2", "接口锁 debug：SWD") for line in lock_lines),
                            lock_lines)
        with self.subTest("literal omission notice"):
            self.assertGreater(projected.metrics.omitted_rows, 0)
            self.assertIn(f"还有 {projected.metrics.omitted_rows} 条本范围内容未显示，可展开详情。", projected.text)
            self.assert_bytes(projected)

        next_pick = view.DetailRequest(projected.anchor, "locks")
        pages = []
        while next_pick is not None:
            page = view.detail(self.fixture.context(current, protected_objects=protected),
                               expected=expected, request=next_pick)
            self.assert_bytes(page)
            self.assertIn(f"还有 {page.metrics.omitted_rows} 条本节内容未在本页显示，可查看本节其他页。", page.text)
            pages.append(page.text)
            next_pick = page.next_request
        self.assertEqual(len(pages), 2)
        together = "\n".join(pages)
        for marker in ("console：USART2", "debug：SWD", *(f"保护 {key}：" for key in protected)):
            self.assertIn(marker, together)
        self.assertEqual(self.ws.snapshot(), before)
        self.ws.assert_no_runtime()

    def test_multibyte_preview_reports_exact_clipped_content_until_expanded(self):
        saved = self.ws.cli("show")
        with open_circuit_audit_workspace(self.ws.db, self.ws.origin) as store:
            task = store.recover(expected=saved["pin"])["task"]
        long_goal = "实际目标范围" * 26
        amended = replace(task, generation=task.generation + 1, requirements=(("configuration", long_goal),))
        self.ws.cli("replace-task", "--pin", saved["pin"], "--task", self.ws.write("long-scoped-goal", encode(amended)))
        current = self.ws.cli("show")
        expected = window(current)
        before = self.ws.snapshot()
        fresh = self.fixture.context(current)
        first = view.summary(fresh, expected=expected)
        complete = "目标 configuration：" + long_goal
        shortened = next(line for line in first.text.splitlines() if line.startswith("目标 configuration"))
        self.assertTrue(shortened.endswith("…"))
        self.assertTrue(complete.startswith(shortened[:-1]))
        self.assertEqual(first.metrics.clipped_utf8_bytes, len(complete[len(shortened) - 1:].encode("utf-8")))
        self.assert_bytes(first)
        expanded = view.detail(self.fixture.context(current), expected=expected,
                               request=view.DetailRequest(first.anchor, "goals"))
        self.assertIn(complete, expanded.text)
        self.assertEqual((expanded.metrics.clipped_utf8_bytes, expanded.metrics.shown_objects,
                          expanded.metrics.omitted_objects), (0, 1, 0))
        self.assert_bytes(expanded)
        self.assertEqual(self.ws.snapshot(), before)

    def test_user_choice_only_for_unresolved_goal_and_unknown_is_not_zero(self):
        current = self.ws.cli("show")
        expected = window(current)
        scoped = self.fixture.context(current, requirement_ids=("configuration", "currently-unavailable"))
        report = view.summary(scoped, expected=expected)
        self.assertIn("需用户决定：确认要继续的任务目标", report.text)
        self.assertIn("本次目标未在当前授权与工程中同时核实", report.text)
        self.assertIn("在独立来源与父版约束下配置接口", report.text)
        page = view.detail(scoped, expected=expected, request=view.DetailRequest(report.anchor, "goals", page=1))
        self.assertEqual(page.reason, "continuation_detail_page_unavailable")
        self.assertIsNone(page.metrics.shown_objects)
        self.assertIsNone(page.metrics.omitted_rows)
        self.assertEqual(view.summary(scoped, expected=replace(expected, generation=True)).state, "UNVERIFIED")
        self.assert_bytes(report)
        self.ws.assert_no_runtime()
