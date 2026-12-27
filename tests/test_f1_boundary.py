"""Product config facts and Workbench controller, using one real SQLite service."""
from dataclasses import asdict
import json
from unittest import TestCase
from unittest.mock import patch

import forgepcb.logical_object_facts as facts
from forgepcb.workbench_gui import Workbench
import test_a10_workbench_facts_entry as facts_entry


class _Value:
    def __init__(self, value):
        self.value = value

    def get(self):
        return self.value


class _Button:
    def configure(self, *, state):
        self.state = state


class _Controller:
    # Use the real controller methods and SQLite reader, detach only Tk widgets.
    query_facts = Workbench.query_facts
    query_facts_next = Workbench.query_facts_next
    _display_facts = Workbench._display_facts
    _clear_fact_cursor = Workbench._clear_fact_cursor
    _query_target_changed = Workbench._query_target_changed

    def __init__(self, service, pin, target):
        self.service = service
        self.snapshot = service.show(expected_pin=pin)
        self.snapshot_unavailable = None
        self.fact_next_button = _Button()
        self.query_target = self.query_target_value = _Value(target)
        self.query_result = object()
        self._query_target_changed()

    def _write(self, widget, value):
        self.text = value

    def _invalidate_snapshot(self, message, *, rejected_pin=None):
        self.snapshot = None
        self._clear_fact_cursor()
        self.text = message


class FactsBoundaryTests(TestCase):
    setUp = facts_entry.FactsEntryTests.setUp
    _confirm = facts_entry.FactsEntryTests._confirm
    _call = facts_entry.FactsEntryTests._call
    target = "case/test/dc"
    other = "part/other/load"

    def test_cli_formats_reject_other_target_old_pin_wrong_cursor_and_unknown(self):
        old_pin = self.pin
        for mode in ("topology", "text"):
            args = ("--format", mode, "--limit", "1")
            first = self._call("facts", "--target", self.target, *args)
            cursor = json.dumps(first["next_page"])
            self.assertEqual(self._call("facts", "--target", self.target, *args, "--page", cursor)["start"], 1)
            for target, bad in ((self.other, cursor),
                                (self.target, json.dumps(first["next_page"] | {"offset": 9}))):
                hold = self._call("facts", "--target", target, *args, "--page", bad, code=1)
                self.assertEqual((hold["status"], hold["cut"], hold["total"], hold["next_page"]),
                                 ("HOLD", None, 0, None))
                if mode == "topology":
                    self.assertEqual(hold["items"], [])
                else:
                    self.assertIn("page 0+0/0", hold["text"])
            unknown = self._call("facts", "--target", "case/not-found/dc", *args, code=1)
            self.assertEqual(unknown["status"], "UNKNOWN")
        before = self._call("facts", "--target", self.target, "--limit", "1")
        self._confirm()
        for mode in ("topology", "text"):
            args = ("--format", mode, "--limit", "1")
            old_cursor = json.dumps(before["next_page"])
            hold = self._call("facts", "--target", self.target, *args, "--page", old_cursor, code=1)
            self.assertEqual((hold["status"], hold["cut"], hold["next_page"]), ("HOLD", None, None))
            restarted = self._call("facts", "--target", self.target, *args)
            self.assertEqual((restarted["start"], restarted["cut"]["pin"]), (0, self.pin))
        self.assertNotEqual(old_pin, self.pin)

    def test_controller_late_next_after_selection_does_not_overwrite(self):
        ui = _Controller(self.service, self.pin, self.target)
        ui.query_facts()
        self.assertIsNotNone(ui.fact_cursor)
        read = facts.read_facts

        def move_selection(*args, **kwargs):
            page = read(*args, **kwargs)
            self.assertEqual(page.start, 16)
            ui.query_target.value = self.other
            ui._query_target_changed()
            return page

        with patch.object(facts, "read_facts", side_effect=move_selection):
            ui.query_facts_next()
        self.assertNotIn(self.target, ui.text)
        self.assertIsNone(ui.fact_cursor)
        self.assertEqual(ui.fact_next_button.state, "disabled")
        ui.query_facts()
        self.assertIn('target="' + self.other + '"', ui.text)
        self.assertIn("page 0+", ui.text)

    def test_controller_late_next_after_select_away_then_back_does_not_overwrite_new_first(self):
        ui = _Controller(self.service, self.pin, self.target)
        ui.query_facts()
        read = facts.read_facts

        def move_selection(*args, **kwargs):
            page = read(*args, **kwargs)
            if kwargs["page"] is not None:
                self.assertEqual(page.start, 16)
                for target in (self.other, self.target):
                    ui.query_target.value = target
                    ui._query_target_changed()
                ui.query_facts()
            return page

        with patch.object(facts, "read_facts", side_effect=move_selection):
            ui.query_facts_next()
        self.assertIn("page 0+", ui.text)
        self.assertEqual(ui.fact_cursor[2].offset, 16)

    def test_controller_late_next_after_independent_commit_requires_explicit_restart(self):
        ui = _Controller(self.service, self.pin, self.target)
        ui.query_facts()
        self.assertIsNotNone(ui.fact_cursor)
        read = facts.read_facts

        def advance_workspace(*args, **kwargs):
            page = read(*args, **kwargs)
            self.assertEqual(page.start, 16)
            self._confirm()
            return page

        with patch.object(facts, "read_facts", side_effect=advance_workspace):
            ui.query_facts_next()
        self.assertNotIn("page 16+", ui.text)
        self.assertIsNone(ui.snapshot)
        self.assertIsNone(ui.fact_cursor)
        ui.snapshot = self.service.show(expected_pin=self.pin)
        ui._query_target_changed()
        ui.query_facts_next()
        self.assertIsNone(ui.fact_cursor)
        ui.query_facts()
        self.assertIn("page 0+", ui.text)
        self.assertIn(self.pin, ui.text)
