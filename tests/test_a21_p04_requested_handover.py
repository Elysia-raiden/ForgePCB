"""Cold P04 continuation and explicit REQUESTED status on one synthetic project."""

from dataclasses import replace
from unittest import TestCase

from forgepcb.circuit_session import open_circuit_audit_workspace
from forgepcb.configuration_service import ConfigurationService
from forgepcb.logical_continuation_view import DetailRequest
from forgepcb.logical_requested_status import RequestStatusPermission, selection_from
from forgepcb.transaction_inputs import encode
from forgepcb.workbench_continuation_controls import expected_cut
from forgepcb.workbench_continuation_entry import read_exact
from forgepcb.workbench_gui import Workbench
from test_a19_requested_status_workbench import _host
import test_workbench_gui as tk_fixture


_GOAL = "仅按新目标整理可继续的逻辑配置"
_LOCK = "交接后图签仍由独立审批保护"
_ACTOR = "A21 独立补配操作者"
_OPERATION = "a21-offline-handover-confirmation"


class _Handover:
    def __init__(self, test):
        self.test = test
        self.scene, self.direction, self.status, self.lookups, self.observations = _host(test)
        self.request = self.scene.requested
        self.sample = self.request.sample
        self.ws = self.sample.ws
        self.origin = self.request.reopened().workspace_origin
        self.old = self.scene.current
        self.book = self.scene.retain_test_book("externally-retained-handover.sqlite", handled=(self.old,))
        self.book_file = self.ws._file_identity(self.book.path)
        self.p04_reads = []

    def readings(self):
        return (len(self.request.observations), len(self.lookups), len(self.observations), len(self.p04_reads))

    def p04_host(self, store):
        self.p04_reads.append(store)
        return self.sample.grant(store).continuation if store.origin == self.origin else None

    def p04(self, service, *, selection=None, prior=None):
        return read_exact(service, expected_cut(self.sample.current), authorize=self.p04_host,
                          selection=selection, prior=prior)

    def physical_move(self):
        parent = self.sample.current
        with open_circuit_audit_workspace(self.ws.db, self.ws.origin) as store:
            task = store.recover(expected=parent["pin"])["task"]
        new = replace(task, generation=task.generation + 1, requirements=(("configuration", _GOAL),),
                      locks=tuple((domain, obj, _LOCK) if (domain, obj) == ("logical", "title")
                                  else (domain, obj, reason) for domain, obj, reason in task.locks))
        self.test.assertNotEqual(new.locks, task.locks)
        self.test.assertEqual(self.ws.cli("replace-task", "--pin", parent["pin"], "--task",
                              self.ws.write("new-task-for-offline-handover", encode(new))), {"state": "REBOUND"})
        self.sample.rebase()
        self.intermediate = self.request.issue(self.scene.slot, self.scene.intent, self.scene.issuance)
        draft = self.ws.draft(pair=("USART2", "I2C1"))
        draft["checks"] = {key: row["execution"] for key, row in parent["configuration"]["checks"].items()
                           if row["setting_source"] == "draft"}
        draft["checks"]["power.timing"] = "DISABLED"
        local = self.ws.write("independent-offline-confirmation", draft)
        preview = self.ws.cli("preview", "--draft", local, "--pin", self.sample.current["pin"])
        self.test.assertTrue(preview["can_confirm"])
        receipt = self.ws.confirm(local, preview, _ACTOR, _OPERATION)
        self.test.assertEqual((receipt["state"], receipt["confirmation"]["actor"],
                               receipt["confirmation"]["operation_id"]), ("COMMITTED", _ACTOR, _OPERATION))
        self.test.assertNotEqual(parent["last_confirmation"]["confirmation"]["actor"], _ACTOR)
        self.sample.rebase()

    def renew(self):
        issued = self.request.issue(self.scene.slot, self.scene.intent, self.intermediate)
        self.request.permit(self.scene.slot, self.scene.intent, issued)
        service = self.request.reopened()
        advice = self.direction(service)
        current = selection_from(advice)
        self.test.assertIsNotNone(current)
        self.scene.permit = RequestStatusPermission(self.scene.binding, self.book, current)
        return advice, current


class A21P04RequestedHandoverReaders(TestCase):
    def test_same_store_current_p04_cannot_make_old_requested_status_current(self):
        f = _Handover(self)
        original = f.request.reopened()
        saved = f.scene.snapshot()
        summary = f.p04(original)
        first_page = f.p04(original, selection=DetailRequest(summary.anchor, "targets"))
        self.assertIsNotNone(first_page.next_request)
        self.assertEqual(summary.anchor.cut, f.old.cut)
        self.assertEqual((f.lookups, f.observations), ([], []))
        started = len(f.p04_reads)
        status = f.status(original, expected=f.old)
        self.assertEqual((status.state, status.item_state), ("CURRENT", "HANDLED"))
        self.assertEqual(len(f.p04_reads), started)
        self.assertEqual(f.scene.snapshot(), saved)

        f.physical_move()
        before = f.readings()
        cold = f.request.reopened()
        self.assertIsNot(cold, original)
        self.assertEqual(cold.workspace_origin, original.workspace_origin)
        self.assertEqual(cold.database_path, original.database_path)
        self.assertEqual(f.readings(), before)

        moved = f.scene.snapshot()
        page = f.p04(cold, selection=first_page.next_request)
        self.assertEqual((page.state, page.reason, page.anchor, page.next_request),
                         ("STALE", "continuation_detail_selection_changed", None, None))
        report = cold.continuation(authorize=f.p04_host, prior=f.old.cut)
        self.assertTrue({"task_goal_changed", "task_locks_changed"} <= set(report.reasons))
        self.assertEqual([(item.requirement_id, item.text) for item in report.goals], [("configuration", _GOAL)])
        self.assertEqual([(item.object_id, item.reason) for item in report.object_locks], [("title", _LOCK)])
        self.assertEqual((len(f.lookups), len(f.observations)), before[1:3])
        old = f.status(cold, expected=f.old)
        self.assertEqual((old.state, old.item_state), ("UNVERIFIED", None))
        self.assertEqual(f.scene.snapshot(), moved)

        advice, exact = f.renew()
        saved = f.scene.snapshot()
        self.assertEqual((advice.subject.state, advice.subject.issued_generations), ("CONTINUED", 3))
        self.assertEqual((exact.item_sha, exact.cut), (f.old.item_sha, report.cut))
        self.assertNotEqual((exact.cut, exact.basis_sha), (f.old.cut, f.old.basis_sha))
        current = f.status(cold, expected=exact)
        self.assertEqual((current.state, current.item_state), ("UNVERIFIED", None))
        self.assertEqual(f.direction(cold), advice)
        f.request.enabled = False
        self.assertIsNone(f.direction(cold).subject)
        self.assertEqual(cold.continuation(authorize=f.p04_host, prior=f.old.cut), report)
        self.assertEqual(f.scene.snapshot(), saved)
        self.assertEqual(f.ws._file_identity(f.book.path), f.book_file)
        f.ws.assert_no_runtime()


class A21P04RequestedHandoverTk(TestCase):
    setUp = tk_fixture.WorkbenchTkTests.setUp

    def test_cold_reopen_clears_p04_paging_and_status_requires_a_new_explicit_read(self):
        f = _Handover(self)
        app = Workbench(self.window, ConfigurationService.open, continuation_authorize=f.p04_host,
                        current_request_reader=f.direction, current_request_status_reader=f.status)
        self.window.geometry("620x440")
        files = f.ws.db, f.ws.origin
        page, shelf = app.decision_view, app.decision_view.reason_shelf
        p04, status = page.continuation_controls, page.requested_status

        def shown():
            return page.detail.get("1.0", "end-1c")

        def open_cold():
            previous = f.readings()
            self.assertTrue(app.open_workspace(*files))
            app.tabs.select(app.decision_page)
            self.window.update()
            self.assertEqual((self.window.winfo_width(), self.window.winfo_height()), (620, 440))
            self.assertEqual(f.readings(), previous)
            self.assertEqual((p04.anchor, p04.follow, status.state), (None, None, "UNVERIFIED"))
            self.assertTrue(status.button.instate(("disabled",)))

        def read_request():
            previous = f.readings()
            shelf.items.selection_set("requested")
            self.window.update()
            self.assertEqual(f.readings(), previous)
            shelf.read_button.invoke()
            self.window.update()
            self.assertEqual(f.readings()[1:], previous[1:])

        open_cold()
        read_request()
        self.assertFalse(status.button.instate(("disabled",)))
        status.button.invoke()
        self.window.update()
        self.assertEqual(status.state, "HANDLED")
        self.assertIn("主动请求处理：已处理", shown())
        previous = f.readings()
        page.buttons["continuation"].invoke()
        name = next(title for title, section in p04.sections.items() if section == "targets")
        p04.picker.set(name)
        p04.picker.event_generate("<<ComboboxSelected>>")
        self.window.update()
        p04.expand.invoke()
        self.window.update()
        self.assertEqual(p04.follow.page, 1)
        self.assertEqual(f.readings()[:3], previous[:3])
        prior = p04.anchor

        f.physical_move()
        _, exact = f.renew()
        saved = f.scene.snapshot()
        open_cold()
        self.assertNotEqual(app.snapshot["pin"], prior.cut.pin)
        self.assertTrue(p04.more.instate(("disabled",)))
        self.assertNotIn("主动请求处理：已处理", shown())

        before = f.readings()
        page.buttons["continuation"].invoke()
        self.window.update()
        self.assertIn(_GOAL, shown())
        self.assertIn(_LOCK, shown())
        self.assertEqual(p04.anchor.cut, exact.cut)
        self.assertEqual(f.readings()[:3], before[:3])
        read_request()
        self.assertIn("宿主独立续签已核", shown())
        self.assertFalse(status.button.instate(("disabled",)))
        self.assertEqual(f.lookups, [f.old])
        started = len(f.p04_reads)
        status.button.invoke()
        self.window.update()
        self.assertEqual(f.lookups, [f.old, exact])
        self.assertEqual((status.state, len(f.p04_reads)), ("UNVERIFIED", started))
        self.assertIn("宿主独立续签已核", shown())
        self.assertNotIn("主动请求处理：已处理", shown())
        self.assertEqual(f.scene.snapshot(), saved)
        self.assertEqual(f.ws._file_identity(f.book.path), f.book_file)
        f.ws.assert_no_runtime()
        self.window.update_idletasks()
