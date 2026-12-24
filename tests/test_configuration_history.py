"""Read-only history against real registered and legacy Workspace replay."""
from contextlib import closing
from dataclasses import replace
import json
import sqlite3
from unittest import TestCase
from unittest.mock import patch

from forgepcb import configuration_history as history
from forgepcb.configuration_service import ConfigurationService
from forgepcb.project import canonical
from forgepcb.transactions import Workspace
import test_checked_init
import test_configuration_query


class HistoryTests(TestCase):
    def fixture(self, kind):
        f = kind()
        f.setUp()
        self.addCleanup(f.doCleanups)
        return f

    @staticmethod
    def advance(f, pin):
        with closing(sqlite3.connect(f.db)) as db:
            w = Workspace(db, f.origin.read_text(encoding="ascii").strip())
            task = w.recover(expected=pin)["task"]
            w.replace_task(replace(task, generation=task.generation + 1), expected=pin)

    def test_checked_history_keeps_first_separate_from_task_epoch(self):
        f = self.fixture(test_checked_init.CheckedInitTests)
        first = f.create()
        pin = first["pin"]
        root = f.cli("config", "history", "--pin", pin)["history"]
        self.assertEqual(root["registration"]["state"], "BOUND")
        self.assertIsNone(root["first_confirmation"])
        self.assertFalse(root["latest_is_current"])
        f.draft.write_text(canonical(f.settings), encoding="utf8")
        args = ("--draft", f.draft, "--pin", pin)
        preview = f.cli("config", "preview", *args)
        op = ("config", "confirm", *args, "--actor", "test", "--operation-id", "first",
              "--preview-digest", preview["preview_digest"])
        saved = f.cli(*op)
        self.assertEqual(saved, f.cli(*op))
        confirmed = f.cli("config", "show")
        before = f.unchanged()
        body = f.cli("config", "history", "--pin", confirmed["pin"])
        self.assertFalse(any(v for k, v in body.items() if k.startswith("authorizes_")))
        current = body["history"]
        self.assertEqual(current["registration"]["state"], "APPLIED")
        self.assertTrue(current["latest_is_current"])
        self.assertEqual(current["first_confirmation"], current["latest_confirmation"])
        self.assertEqual(current["first_confirmation"]["event_id"], saved["event"]["event_id"])
        self.assertEqual(current["confirmation_count"], 1)
        self.assertEqual(f.unchanged(), before)
        self.advance(f, confirmed["pin"])
        latest = f.cli("config", "show")
        self.assertEqual(confirmed["revision"], latest["revision"])
        before = f.unchanged()
        past = f.cli("config", "history", "--pin", latest["pin"])["history"]
        self.assertFalse(past["latest_is_current"])
        self.assertEqual(past["registration"], current["registration"] | {"state": "HISTORICAL"})
        self.assertEqual(past["first_confirmation"], current["first_confirmation"])
        self.assertEqual(latest["first_check_binding"],
                         dict(from_generation=1, to_generation=2, state="HISTORICAL"))
        old = f.cli("config", "history", "--pin", confirmed["pin"], refused=True)
        self.assertIsNone(old["history"])
        self.assertEqual(f.unchanged(), before)

    def test_legacy_first_later_lock_and_latest_are_three_different_events(self):
        f = self.fixture(test_configuration_query.ConfigurationQueryTests)
        first, head = f._confirm(f.initial, "plain")
        self.advance(f, head["pin"])
        task_only = f._call("show")
        draft = json.loads(f.draft.read_bytes())
        draft["checks"]["spice"] = "AUTO"
        draft["locks"] = {"console": "USART2", "sensor": "I2C1"}
        f.draft.write_text(canonical(draft), encoding="utf8")
        second, locked = f._confirm(task_only, "lock")
        del draft["locks"]
        draft["checks"]["spice"] = "MANUAL"
        f.draft.write_text(canonical(draft), encoding="utf8")
        last, final = f._confirm(locked, "retain")
        before = f._files()
        args = ("history", "--pin", final["pin"])
        summary = f._call(*args)["history"]
        self.assertIsNone(summary["explicit_lock"])
        detail = f._call(*args, "--lock-port", "console")["history"]
        self.assertEqual(detail["registration"], {"state": "UNREGISTERED"})
        self.assertEqual(detail["confirmation_count"], 3)
        self.assertEqual(detail["first_confirmation"]["event_id"], first["event"]["event_id"])
        self.assertEqual(detail["latest_confirmation"]["event_id"], last["event"]["event_id"])
        self.assertEqual(detail["latest_confirmation"]["generation"], 5)
        self.assertTrue(detail["latest_is_current"])
        self.assertEqual(detail["explicit_lock"], dict(port="console", instance="USART2",
                         state="CONFIRMED_ORIGIN", generation=4, event_id=second["event"]["event_id"]))
        for forbidden in ("sensor", "draft", "actor", "requirements", "assignments"):
            self.assertNotIn(forbidden, canonical(detail))
        for port in ("Console", "", "console/other"):
            self.assertIsNone(f._call(*args, "--lock-port", port, code=1)["history"])
        self.assertEqual(before, f._files())

    def test_absent_or_duplicate_evidence_never_supplies_a_lock(self):
        f = self.fixture(test_configuration_query.ConfigurationQueryTests)
        draft = json.loads(f.draft.read_bytes())
        draft["locks"] = {"console": "USART2"}
        f.draft.write_text(canonical(draft), encoding="utf8")
        _, head = f._confirm(f.initial, "intent")
        api = ConfigurationService.open(f.db, f.origin)
        pin = head["pin"]
        self.assertEqual(history.read(api, expected_pin=pin, lock_port="console")["status"], "OK")
        for kind in ("missing", "duplicate", "wrong_draft"):
            recovered = api._recover(pin)
            evidence = recovered["evidence"]
            if kind == "missing":
                evidence.pop()
            elif kind == "duplicate":
                evidence.append(evidence[-1])
            else:
                evidence[-1]["payload"]["draft"]["locks"]["console"] = "OTHER"
            with self.subTest(kind=kind), patch.object(Workspace, "recover", return_value=recovered):
                self.assertIsNone(history.read(api, expected_pin=pin, lock_port="console")["history"])

    def test_task_advance_before_final_anchor_read_is_not_a_current_confirmation(self):
        f = self.fixture(test_checked_init.CheckedInitTests)
        pin = f.create()["pin"]
        f.draft.write_text(canonical(f.settings), encoding="utf8")
        args = ("--draft", f.draft, "--pin", pin)
        preview = f.cli("config", "preview", *args)
        f.cli("config", "confirm", *args, "--actor", "test", "--operation-id", "first",
              "--preview-digest", preview["preview_digest"])
        before = f.cli("config", "show")
        api = ConfigurationService.open(f.db, f.origin)
        anchor = history.facts._anchor

        def advance_then_read(path):
            self.advance(f, before["pin"])
            return anchor(path)

        with patch.object(history.facts, "_anchor", side_effect=advance_then_read) as checked:
            result = history.read(api, expected_pin=before["pin"])
            checked.assert_called_once()
        after = f.cli("config", "show")
        self.assertNotEqual(before["pin"], after["pin"])
        self.assertEqual(before["revision"], after["revision"])
        self.assertEqual(before["event_checkpoint"], after["event_checkpoint"])
        self.assertEqual(result["status"], "UNKNOWN")
        self.assertIsNone(result["history"])
        fresh = history.read(api, expected_pin=after["pin"])
        self.assertEqual(fresh["history"]["registration"]["state"], "HISTORICAL")

    def test_change_while_projecting_retires_the_response(self):
        for action in ("advance", "remove_anchor"):
            f = self.fixture(test_checked_init.CheckedInitTests)
            pin = f.create()["pin"]
            f.draft.write_text(canonical(f.settings), encoding="utf8")
            args = ("--draft", f.draft, "--pin", pin)
            preview = f.cli("config", "preview", *args)
            f.cli("config", "confirm", *args, "--actor", "test", "--operation-id", "first",
                  "--preview-digest", preview["preview_digest"])
            pin = f.cli("config", "show")["pin"]
            api = ConfigurationService.open(f.db, f.origin)
            project = history._project

            def moved(state, port):
                result = project(state, port)
                if action == "advance":
                    self.advance(f, pin)
                else:
                    f.origin.rename(f.origin.with_suffix(".retired"))
                return result

            with self.subTest(action=action), patch.object(history, "_project", side_effect=moved) as projected:
                answer = history.read(api, expected_pin=pin)
                projected.assert_called_once()
                self.assertEqual(answer["status"], "UNKNOWN")
                self.assertIsNone(answer["history"])
