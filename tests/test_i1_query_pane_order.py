"""Real Tk callbacks share one display order between ordinary detail and facts."""
from unittest import TestCase
from unittest.mock import patch

from forgepcb import logical_object_facts as facts
from forgepcb.configuration_service import ConfigurationService
from forgepcb.workbench_gui import Workbench
import test_p02c_fragment_pages as fragment_fixture


class QueryPaneOrderTests(TestCase):
    def setUp(self):
        try:
            import tkinter as tk
        except ImportError as error:
            self.skipTest("Tk unavailable: " + str(error))
        try:
            self.window = tk.Tk()
        except (RuntimeError, tk.TclError) as error:
            self.skipTest("Tk display unavailable: " + str(error))
        self.addCleanup(self.window.destroy)
        self.window.withdraw()
        self.case = fragment_fixture.FragmentPageTests()
        self.case.setUp()
        self.addCleanup(self.case.doCleanups)
        self.app = Workbench(self.window, ConfigurationService.open)
        self.assertTrue(self.app.open_workspace(self.case.db, self.case.origin))
        self.app.tabs.select(self.app.data_page)
        self.app.query_target_value.set(self.case.targets[1])
        self.window.update()
        self.assertTrue(self.app.query_button.instate(("!disabled",)))
        self.assertTrue(self.app.fact_button.instate(("!disabled",)))

    def text(self):
        return self.app.query_result.get("1.0", "end-1c")

    def files(self):
        return {p.name: (p.stat().st_mtime_ns, p.read_bytes())
                for p in self.case.db.parent.iterdir() if p.is_file()}

    def event(self, button):
        seen = []

        def invoke():
            button.invoke()  # Tcl executes the actual command of the real Tk Button.
            seen.append((self.text(), self.app.fact_cursor, self.app.fact_next_button.instate(("!disabled",))))

        self.window.after(0, invoke)
        self.window.update()
        self.assertEqual(len(seen), 1)
        return seen[0]

    def test_older_ordinary_query_cannot_overwrite_new_fact_first_screen(self):
        original = ConfigurationService.query
        snapshot = self.app.snapshot
        seen = []
        fixed = self.files()

        def gap(service, target, **params):
            value = original(service, target, **params)
            if not seen:
                seen.append(self.event(self.app.fact_button))
            return value

        with patch.object(ConfigurationService, "query", gap):
            self.event(self.app.query_button)
        self.assertEqual(len(seen), 1)
        text, cursor, enabled = seen[0]
        self.assertIn("最小证据链", text)
        self.assertEqual(cursor[2].offset, 16)
        self.assertTrue(enabled)
        self.assertIs(self.app.snapshot, snapshot)
        self.assertEqual(self.text(), text, "迟到普通详情覆盖了更新的事实首页")
        self.assertEqual(self.app.fact_cursor, cursor)
        self.assertTrue(self.app.fact_next_button.instate(("!disabled",)))

        after, advanced, newly_enabled = self.event(self.app.fact_next_button)
        self.assertIn("最小证据链", after)
        self.assertNotEqual(after, text)
        self.assertEqual(advanced[2].offset, 32)
        self.assertTrue(newly_enabled)
        self.assertEqual(self.files(), fixed)

    def test_older_facts_cannot_overwrite_new_same_target_ordinary_query(self):
        original = facts.read_facts
        seen = []
        fixed = self.files()

        def gap(*a, **kw):
            value = original(*a, **kw)
            if not seen:
                seen.append(self.event(self.app.query_button))
            return value

        with patch.object(facts, "read_facts", gap):
            self.event(self.app.fact_button)
        text, cursor, enabled = seen[0]
        self.assertNotIn("最小证据链 ·", text)
        self.assertIsNone(cursor)
        self.assertFalse(enabled)
        self.assertEqual(self.text(), text)
        self.assertIsNone(self.app.fact_cursor)
        self.assertTrue(self.app.fact_next_button.instate(("disabled",)))
        self.assertEqual(self.files(), fixed)

    def test_late_next_page_leaves_a_new_explicit_first_screen_and_cursor_alone(self):
        initial, cursor, enabled = self.event(self.app.fact_button)
        self.assertTrue(enabled)
        self.assertEqual(cursor[2].offset, 16)
        original = facts.read_facts
        seen = []
        fixed = self.files()

        def gap(*a, **kw):
            value = original(*a, **kw)
            if kw["page"] is not None:
                seen.append(self.event(self.app.fact_button))
            return value

        with patch.object(facts, "read_facts", gap):
            self.event(self.app.fact_next_button)
        self.assertEqual(len(seen), 1)
        self.assertEqual(seen[0], (initial, cursor, enabled))
        self.assertEqual(self.text(), initial)
        self.assertEqual(self.app.fact_cursor, cursor)
        self.assertTrue(self.app.fact_next_button.instate(("!disabled",)))
        self.assertEqual(self.files(), fixed)

    def test_stale_error_from_ordinary_query_does_not_invalidate_new_fact_view(self):
        from forgepcb.transactions import WorkspacePinMismatch

        original = ConfigurationService.query
        snapshot = self.app.snapshot
        seen = []
        fixed = self.files()

        def gap(service, target, **params):
            original(service, target, **params)
            if not seen:
                seen.append(self.event(self.app.fact_button))
            raise WorkspacePinMismatch("synthetic delivery failure after actual read")

        with patch.object(ConfigurationService, "query", gap):
            self.event(self.app.query_button)
        text, cursor, enabled = seen[0]
        self.assertTrue(enabled)
        self.assertIs(self.app.snapshot, snapshot)
        self.assertEqual(self.text(), text)
        self.assertEqual(self.app.fact_cursor, cursor)
        self.assertEqual(self.files(), fixed)


    def advance(self, snapshot):
        from dataclasses import replace
        with self.app.service._workspace(write=True) as writer:
            task = writer.recover(expected=snapshot["pin"])["task"]
            writer.replace_task(replace(task, generation=task.generation + 1), expected=snapshot["pin"])
        return self.app.service.show()

    def test_real_refresh_to_next_generation_keeps_new_fact_view(self):
        original = ConfigurationService.query
        old = self.app.snapshot
        seen = []
        written = []

        def gap(service, target, **params):
            payload = original(service, target, **params)
            if not seen:
                written.append(self.advance(old))
                self.event(self.app.refresh_button)
                seen.append(self.event(self.app.fact_button))
            return payload

        with patch.object(ConfigurationService, "query", gap):
            self.event(self.app.query_button)
        text, cursor, enabled = seen[0]
        self.assertTrue(enabled)
        self.assertEqual(cursor[0], written[0]["pin"])
        self.assertNotEqual(cursor[0], old["pin"])
        self.assertEqual(self.app.snapshot["generation"], old["generation"] + 1)
        self.assertEqual(self.text(), text)
        self.assertEqual(self.app.fact_cursor, cursor)

    def test_actual_cut_change_without_newer_intent_still_retires_the_view(self):
        original = ConfigurationService.query
        old = self.app.snapshot
        _, cursor, enabled = self.event(self.app.fact_button)
        self.assertTrue(enabled)
        self.assertEqual(cursor[0], old["pin"])
        moved = []

        def gap(service, target, **params):
            payload = original(service, target, **params)
            if not moved:
                moved.append(self.advance(old))
            return payload

        with patch.object(ConfigurationService, "query", gap):
            self.event(self.app.query_button)
        self.assertIsNone(self.app.snapshot)
        self.assertIsNone(self.app.fact_cursor)
        self.assertTrue(self.app.fact_next_button.instate(("disabled",)))
        self.event(self.app.refresh_button)
        current, fresh_cursor, fresh_enabled = self.event(self.app.fact_button)
        self.assertIn("最小证据链", current)
        self.assertTrue(fresh_enabled)
        self.assertEqual(fresh_cursor[0], moved[0]["pin"])
