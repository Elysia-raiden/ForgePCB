"""A09: true CLI mothers/commits, workbench controller, and separately mandatory Tk."""
from copy import deepcopy
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from a08_si5l_fixture import Si5lWorkspace
from forgepcb.configuration_service import ConfigurationService
from forgepcb.workbench_gui import Workbench, _Submission, _draft_from_configuration, _receipt_event_id
import test_workbench_gui as first
from test_workbench_results import _UnmappedResults, _Value


class _Widget(_Value):
    def __init__(self, value=""):
        super().__init__(value)
        self.items, self.selected = [], set()

    def get(self, index=None):
        return super().get() if index is None else self.items[index]

    def delete(self, *_):
        self.items.clear()
        self.selected.clear()

    def insert(self, _index, value):
        self.items.append(value)

    def selection_clear(self, *_):
        self.selected.clear()

    def selection_set(self, index):
        self.selected.add(index)

    def curselection(self):
        return tuple(sorted(self.selected))


class _Window(_UnmappedResults):
    """Real controller with unmapped widgets as sinks. Not graphical acceptance."""
    def __init__(self, service):
        super().__init__(service)
        self.port, self.lock, self.instances = _Widget("console"), _Widget(), _Widget()
        self.check, self.policy = _Widget(), _Widget()
        self.port_query_target = ""
        self.tabs = SimpleNamespace(select=lambda *_: None)
        self.open_service = ConfigurationService.open
        self._display_snapshot(self.snapshot, self.draft)


class _Project:
    def __init__(self, test, parent):
        self.workspace = w = Si5lWorkspace(test, parent)
        self.check = w.inputs["optional"]
        old = w.draft(pair=("USART2", "I2C1"), locks={"console": "USART2", "sensor": "I2C1"})
        old["requirements"]["ports"]["console"]["instances"] = ["USART1", "USART2"]
        source = w.write("a09-initial-input", old)
        w.confirm(source, w.preview(source), "baseline", "a09-baseline")
        self.service = ConfigurationService.open(w.db, w.origin)
        self.before = self.service.show()
        self.authored = w.authored
        self.window = _Window(self.service)
        assert self.window.draft["checks"][self.check] == "DISABLED"

    def advance(self, *fields, operation="a09-cli-other"):
        current = self.service.show()
        draft = _draft_from_configuration(current["configuration"])
        for field in fields:
            if field == "policy":
                draft["checks"][self.check] = "AUTO"
            elif field == "port":
                draft["requirements"]["ports"]["console"]["instances"] = ["USART2"]
            elif field == "timing":
                draft["checks"][self.workspace.inputs["manual"]] = "DISABLED"
            else:
                raise AssertionError(field)
        document = self.workspace.write(operation, draft)
        self.workspace.confirm(document, self.workspace.preview(document), "competing CLI operator", operation)
        return self.service.show()


class A09DraftControllerTests(TestCase):
    def project(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        return _Project(self, Path(scratch.name))

    def test_clean_refresh_after_direct_read_stale_query_or_same_workspace_reopen_follows_truth(self):
        for field in ("policy", "port"):
            for action in ("direct", "stale", "reopen"):
                with self.subTest(field=field, action=action):
                    p = self.project()
                    board = p.window
                    board.preview()
                    self.assertIsNone(board.candidate)
                    now = p.advance(field)
                    files = p.workspace.snapshot()
                    if action == "stale":
                        board.query_target.set("port/console")
                        board.query()
                        self.assertIsNone(board.snapshot)
                    if action == "reopen":
                        self.assertTrue(board.open_workspace(p.workspace.db, p.workspace.origin))
                    else:
                        board.refresh()
                    self.assertEqual(board.snapshot["pin"], now["pin"])
                    self.assertEqual(board.draft, _draft_from_configuration(now["configuration"]))
                    board.preview()
                    self.assertIsNone(board.candidate)
                    self.assertIn("configuration_unchanged", board.preview_result["confirmation_blockers"])
                    self.assertEqual(len(p.service.show()["events"]), 2)
                    self.assertEqual(p.workspace.snapshot(), files)
                    p.workspace.assert_no_runtime()

    def test_keep_port_only_edits_follows_external_auto_and_does_not_silently_rebind(self):
        p = self.project()
        board = p.window
        console = board.draft["requirements"]["ports"]["console"]
        board.port.set("console")
        board.select_port()
        board.instances.selection_clear(0, "end")
        board.instances.selection_set(board.options["console"].index("USART2"))
        board.form_changed()
        board.apply_port()
        self.assertEqual(console["instances"], ["USART2"])
        board.preview()
        self.assertIsNotNone(board.candidate)
        new = p.advance("policy")
        before = p.workspace.snapshot()
        board.refresh()
        self.assertIsNone(board.candidate)
        self.assertEqual(board.draft["checks"][p.check], "DISABLED")  # still the old unapproved buffer
        self.assertIn("他人已存变化 checks/", board.details.get())
        self.assertIn("本地保留差异 requirements/ports/console/instances", board.details.get())
        self.assertEqual(board.preview_button.state, "disabled")
        board.preview()
        board.confirm()
        self.assertIsNone(board.preview_result)
        self.assertEqual(p.workspace.snapshot(), before)

        board.keep_draft_intent()
        self.assertEqual(board.draft["checks"][p.check], "AUTO")  # not a deliberate policy edit
        self.assertEqual(board.draft["requirements"]["ports"]["console"]["instances"], ["USART2"])
        self.assertIsNone(board.candidate)
        board.preview()
        self.assertEqual(board.candidate.pin, new["pin"])
        self.assertEqual(board.candidate.draft["checks"][p.check], "AUTO")
        self.assertEqual(len(p.service.show()["events"]), 2)
        self.assertEqual(p.workspace.snapshot(), before)

    def test_same_policy_field_collision_displays_both_values_before_explicit_keep(self):
        p = self.project()
        board = p.window
        board.check.set(p.check)
        board.policy.set("手动")
        board.apply_policy()
        new = p.advance("policy")
        before = p.workspace.snapshot()
        board.refresh()
        self.assertIn(f"同字段并发变化，复核后才保留 checks/{p.check}", board.details.get())
        self.assertIn('"AUTO" → "MANUAL"', board.details.get())
        board.preview()
        self.assertIsNone(board.preview_result)
        board.keep_draft_intent()
        self.assertIsNone(board.candidate)
        board.preview()
        self.assertEqual(board.candidate.pin, new["pin"])
        self.assertEqual(board.candidate.draft["checks"][p.check], "MANUAL")
        self.assertEqual(p.service.show()["configuration"]["checks"][p.check]["execution"], "AUTO")
        self.assertEqual(p.workspace.snapshot(), before)

    def test_unapplied_lock_only_form_preserves_fields_and_new_instances_then_service_rejects_lock_override(self):
        p = self.project()
        board = p.window
        board.port.set("console")
        board.select_port()
        board.lock.set("USART1")  # intent to override the persisted USART2 lock; not yet applied
        board.form_changed()
        new = p.advance("port", "policy")
        before = p.workspace.snapshot()
        board.query()
        self.assertIsNone(board.snapshot)
        board.refresh()
        self.assertEqual(board.lock.get(), "USART1")
        self.assertTrue(board.dirty_form)
        self.assertIn("未应用 console · 草稿锁", board.details.get())
        board.keep_draft_intent()
        self.assertTrue(board.dirty_form)
        self.assertEqual(board.lock.get(), "USART1")
        self.assertEqual(board.draft["checks"][p.check], "AUTO")
        self.assertEqual([board.instances.get(i) for i in board.instances.curselection()], ["USART2"])
        board.preview()
        self.assertIsNone(board.preview_result)
        board.apply_port()
        board.preview()
        self.assertIsNone(board.candidate)
        self.assertFalse(board.preview_result["can_confirm"])
        self.assertTrue(board.preview_result["conflicts"])
        self.assertEqual(p.service.show()["configuration"], new["configuration"])
        self.assertEqual(p.workspace.snapshot(), before)

    def test_explicit_loaded_full_input_lists_conflicts_and_can_adopt_current_without_writes(self):
        p = self.project()
        board = p.window
        loaded = deepcopy(board.draft)  # Same bytes as before, but explicit load is intentional.
        source = p.workspace.write("explicit-full-draft", loaded)
        board.dialog = SimpleNamespace(askopenfilename=lambda **_: str(source))
        board.root = object()
        board.load_draft()
        new = p.advance("policy")
        before = p.workspace.snapshot()
        board.refresh()
        self.assertEqual(board.draft, loaded)
        self.assertIn("显式载入", board.details.get())
        self.assertIn("同字段并发变化", board.details.get())
        board.adopt_current_draft()
        self.assertEqual(board.draft, _draft_from_configuration(new["configuration"]))
        board.preview()
        self.assertIsNone(board.candidate)
        self.assertEqual(p.workspace.snapshot(), before)

    def test_keep_explicit_loaded_input_requires_new_preview_and_cannot_apply_using_old_pin(self):
        p = self.project()
        board = p.window
        loaded = deepcopy(board.draft)
        source = p.workspace.write("explicit-full", loaded)
        board.dialog = SimpleNamespace(askopenfilename=lambda **_: str(source))
        board.root = object()
        board.load_draft()
        p.advance("policy")
        board.refresh()
        p.advance("port", operation="a09-second-cli")
        files = p.workspace.snapshot()
        board.keep_draft_intent()  # parent moved again during user's review
        self.assertIsNone(board.snapshot)
        self.assertIsNone(board.candidate)
        self.assertEqual(board.draft, loaded)
        board.refresh()
        board.keep_draft_intent()
        self.assertEqual(board.draft, loaded)
        self.assertIsNone(board.candidate)  # no reuse of the old preview
        board.preview()
        self.assertTrue(board.preview_result["can_confirm"])
        self.assertEqual(board.candidate.pin, p.service.show()["pin"])
        self.assertEqual(p.workspace.snapshot(), files)

    def test_pending_collision_stays_exact_but_cannot_be_resent_once_parent_moved(self):
        p = self.project()
        board = p.window
        timing = p.workspace.inputs["manual"]
        board.check.set(timing)
        board.policy.set("关闭")
        board.apply_policy()
        board.preview()
        own = _Submission(board.candidate, "unacknowledged UI author", "same-id-other")
        board.pending = own
        new = p.advance("policy", operation=own.operation_id)
        before = p.workspace.snapshot()
        board.refresh()
        self.assertIs(board.pending, own)
        self.assertEqual(board.snapshot["pin"], new["pin"])
        self.assertNotEqual(own.candidate.pin, new["pin"])
        self.assertEqual(board.confirm_button.state, "disabled")
        with patch.object(ConfigurationService, "confirm", side_effect=AssertionError("must not resend")):
            board.confirm()
        self.assertIs(board.pending, own)
        self.assertEqual(p.workspace.snapshot(), before)

        # Losing the newer snapshot must not forget the known advancement.
        db = p.workspace.db
        away = db.with_suffix(".temporarily-missing")
        db.rename(away)
        try:
            board.refresh()
            self.assertIsNone(board.snapshot)
            self.assertIs(board.pending, own)
            self.assertEqual(board.confirm_button.state, "disabled")
            with patch.object(ConfigurationService, "confirm", side_effect=AssertionError("must not resend")):
                board.confirm()
        finally:
            away.rename(db)
        self.assertEqual(p.workspace.snapshot(), before)

    def test_pending_without_parent_movement_retries_exact_original_once(self):
        p = self.project()
        board = p.window
        board.check.set(p.workspace.inputs["manual"])
        board.policy.set("关闭")
        board.apply_policy()
        board.preview()
        attempt = _Submission(board.candidate, "same-parent UI author", "p06-exact-pending")
        board.pending = attempt
        board.refresh()
        self.assertIs(board.pending, attempt)
        self.assertEqual(board.confirm_button.state, "normal")
        board.confirm()
        board.confirm()
        current = p.service.show()
        confirmation = current["last_confirmation"]["confirmation"]
        self.assertEqual((confirmation["pin"], confirmation["preview_digest"], confirmation["actor"],
                          confirmation["operation_id"]),
                         (attempt.candidate.pin, attempt.candidate.digest, attempt.actor, attempt.operation_id))
        self.assertIsNone(board.pending)
        self.assertEqual(len(current["events"]), 2)

    def test_real_original_confirmation_is_recovered_read_only_without_retry(self):
        for later in (False, True):
            with self.subTest(later=later):
                p = self.project()
                board = p.window
                board.check.set(p.workspace.inputs["manual"])
                board.policy.set("关闭")
                board.apply_policy()
                board.preview()
                attempt = _Submission(board.candidate, "UI original", "p06-accepted-original")
                board.pending = attempt
                original_receipt = attempt.perform(p.service)
                self.assertEqual(original_receipt["state"], "COMMITTED")
                if later:
                    locator = _receipt_event_id(original_receipt, attempt)
                    self.assertIsNotNone(locator)
                    board.pending = replace(attempt, receipt_event_id=locator)
                    p.advance("policy")  # last_confirmation now belongs to a different real attempt
                before = p.workspace.snapshot()
                with patch.object(ConfigurationService, "confirm", side_effect=AssertionError("no resend")):
                    board.refresh()
                self.assertIsNone(board.pending)
                self.assertIn("本次确认已在工程原件中核实", board.status_message)
                self.assertIn(attempt.operation_id, board.status_message)
                self.assertEqual(len(board.snapshot["events"]), 3 if later else 2)
                self.assertEqual(p.workspace.snapshot(), before)

    def test_pending_absent_on_new_parent_releases_request_but_preserves_intent_for_review(self):
        p = self.project()
        board = p.window
        timing = p.workspace.inputs["manual"]
        board.check.set(timing)
        board.policy.set("关闭")
        board.apply_policy()
        board.preview()
        board.pending = _Submission(board.candidate, "unacknowledged UI author", "not-in-history")
        new = p.advance("policy")
        before = p.workspace.snapshot()
        board.refresh()
        self.assertIsNone(board.pending)
        self.assertIsNone(board.candidate)
        self.assertIn("先核对", board.status_message)
        board.confirm()
        self.assertEqual(p.workspace.snapshot(), before)
        board.keep_draft_intent()
        self.assertEqual(board.draft["checks"][p.check], "AUTO")
        self.assertEqual(board.draft["checks"][timing], "DISABLED")
        board.preview()
        self.assertEqual(board.candidate.pin, new["pin"])
        self.assertEqual(p.workspace.snapshot(), before)


class A09DraftTkTests(TestCase):
    def setUp(self):
        first.WorkbenchTkTests.setUp(self)

    def test_real_controls_clean_refresh_and_deliberate_port_intent(self):
        with TemporaryDirectory() as directory:
            p = _Project(self, Path(directory))
            window = Workbench(self.window, self.open)
            self.assertTrue(window.open_workspace(p.workspace.db, p.workspace.origin))
            window.tabs.select(window.edit_page)
            self.window.update()
            automatic = p.advance("policy")
            clean = p.workspace.snapshot()
            window.refresh_button.invoke()
            self.window.update()
            window.preview_button.invoke()
            self.window.update()
            self.assertEqual(window.draft["checks"][p.check], "AUTO")
            self.assertEqual(window.snapshot["pin"], automatic["pin"])
            self.assertIsNone(window.candidate)
            self.assertEqual(p.workspace.snapshot(), clean)
            window.port.set("console")
            window.port.event_generate("<<ComboboxSelected>>")
            self.window.update()
            window.instances.selection_clear(0, "end")
            window.instances.selection_set(window.options["console"].index("USART2"))
            window.instances.event_generate("<<ListboxSelect>>")
            self.window.update()
            window.apply_button.invoke()

            new = p.advance("timing", operation="a09-tk-competing-timing")
            saved = p.workspace.snapshot()
            window.refresh_button.invoke()
            self.window.update()
            self.assertTrue(window.keep_draft_button.winfo_ismapped())
            self.assertTrue(window.preview_button.instate(("disabled",)))
            self.assertIn("本地保留差异", window.details.get("1.0", "end"))
            window.keep_draft_button.invoke()
            window.preview_button.invoke()
            self.window.update()
            self.assertEqual(window.candidate.pin, new["pin"])
            self.assertEqual(window.candidate.draft["checks"][p.check], "AUTO")
            self.assertEqual(window.candidate.draft["checks"][p.workspace.inputs["manual"]], "DISABLED")
            self.assertTrue(window.confirm_button.instate(("disabled",)))  # no actor entered
            self.assertEqual(p.workspace.snapshot(), saved)
