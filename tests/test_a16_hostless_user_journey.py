"""Published entries on real seeded synthetic Workspaces, with no host injection."""
from contextlib import contextmanager
from copy import deepcopy
import json
from os import environ
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from forgepcb.configuration_service import ConfigurationService
from forgepcb.workbench_gui import Workbench
from test_a10_configuration_seed import prepare_seed_fixture
from test_configuration_cli import ROOT


_OPERATOR_A = "A16 合成人工"
_OPERATOR_B = "A16 合成补配者"
_TARGET = "case/test/dc"


class _Journey:
    def __init__(self, test, area, *, seeded=True):
        self.test = test
        area.mkdir()
        self.folder = area / "workspace"
        self.folder.mkdir()
        self.db, self.origin = self.folder / "project.sqlite", self.folder / "origin.txt"
        self.inputs = area / "independent-inputs"
        bundle, _, _, _ = prepare_seed_fixture(self.inputs, case="valid" if seeded else "missing", console="USART2")
        # Fixture authoring is not a public user UI feature. The user journey
        # starts after the independently prepared bundle is registered once.
        self.initial = self.call("init", "--bundle", bundle)

    def command(self, name, *args):
        return subprocess.run(
            [sys.executable, "-X", "utf8", "-B", "-m", "forgepcb", "config", name,
             "--db", str(self.db), "--origin", str(self.origin), *map(str, args)],
            cwd=ROOT, capture_output=True, encoding="utf-8", timeout=30,
        )

    def call(self, name, *args, code=0):
        result = self.command(name, *args)
        self.test.assertEqual((result.returncode, result.stderr), (code, ""), result.stdout)
        return json.loads(result.stdout)

    def disk(self):
        return {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in self.folder.iterdir()}


def _actor_evidence(test, head, *, actor, sensor, count):
    config = head["configuration"]
    assignment = config["assignment"]["assignments"]
    test.assertEqual(len(head["events"]), count)
    test.assertEqual(head["last_confirmation"]["confirmation"]["actor"], actor)
    test.assertEqual({name: row["instance"] for name, row in assignment.items()},
                     {"console": "USART2", "debug": "SWD", "sensor": sensor})
    test.assertEqual(config["resource_locks"]["debug"]["instance"], "SWD")
    test.assertEqual(config["resource_locks"]["debug"]["source"]["locator"], "/locks/debug")
    test.assertEqual((config["checks"]["timing"]["execution"], config["checks"]["spice"]["execution"]),
                     ("MANUAL", "DISABLED"))


class A16HostlessCliJourneyTests(TestCase):
    def test_seed_handoff_and_public_two_actor_cold_path_show_where_a_host_is_needed(self):
        with TemporaryDirectory() as tmp:
            base = Path(tmp)
            old = _Journey(self, base / "legacy", seeded=False)
            untouched = old.disk()
            self.assertEqual(old.call("show")["events"], [])
            unavailable = old.call("seed", "--pin", old.initial["pin"], code=1)
            self.assertEqual((unavailable["state"], unavailable["reason"], unavailable["draft"]),
                             ("UNAVAILABLE", "seed_source_missing", None))
            self.assertEqual(old.disk(), untouched)

            f = _Journey(self, base / "seeded")
            probe = f.disk()
            seed = f.call("seed", "--pin", f.initial["pin"])
            self.assertEqual((seed["state"], seed["pin"]), ("AVAILABLE", f.initial["pin"]))
            self.assertEqual({row["role"] for row in seed["sources"]},
                             {"configuration_seed", "configuration_policy", "pinmux_library"})
            projected = f.inputs / "seed-response-not-a-draft.json"
            projected.write_text(json.dumps(seed), encoding="utf-8")
            rejected = f.call("preview", "--draft", projected, "--pin", seed["pin"], code=1)
            self.assertEqual([row["code"] for row in rejected["conflicts"]], ["invalid_draft"])
            self.assertFalse(rejected["can_confirm"])
            self.assertEqual(f.disk(), probe)

            # This is the explicit CLI file handoff. The GUI can instead
            # start from the registered requirements without this extraction.
            draft = deepcopy(seed["draft"])
            draft["locks"] = {"debug": "SWD"}
            draft["checks"] = {"spice": "DISABLED"}
            for n, (actor, sensor) in enumerate(((_OPERATOR_A, "I2C1"), (_OPERATOR_B, "I2C2")), 1):
                draft["requirements"]["ports"]["sensor"]["instances"] = [sensor]
                path = f.inputs / ("actor-" + str(n) + ".json")
                path.write_text(json.dumps(draft, ensure_ascii=False), encoding="utf-8")
                before = f.disk()
                preview = f.call("preview", "--draft", path)
                self.assertTrue(preview["can_confirm"])
                self.assertEqual(f.disk(), before)
                result = f.call("confirm", "--draft", path, "--pin", preview["pin"], "--preview-digest",
                                preview["preview_digest"], "--operation-id", "a16-operator-" + str(n), "--actor", actor)
                self.assertEqual(result["state"], "COMMITTED")
                head = f.call("show")
                _actor_evidence(self, head, actor=actor, sensor=sensor, count=n)
                if n == 1:
                    original_lock = head["configuration"]["resource_locks"]["debug"]
                draft.pop("locks", None)
            self.assertEqual(head["configuration"]["resource_locks"]["debug"], original_lock)
            pin = head["pin"]
            stable = f.disk()
            first = f.call("facts", "--target", _TARGET, "--pin", pin, "--limit", "16")
            self.assertEqual((first["cut"]["pin"], first["target"], first["start"], len(first["items"])),
                             (pin, _TARGET, 0, 16))
            self.assertIsNotNone(first["next_page"])
            second = f.call("facts", "--target", _TARGET, "--pin", pin, "--limit", "16",
                            "--page", json.dumps(first["next_page"]))
            self.assertEqual((second["cut"], second["target"], second["start"]), (first["cut"], _TARGET, 16))
            self.assertTrue(second["items"])
            self.assertIsNone(second["next_page"])

            result = f.call("results", "--pin", pin, code=1)
            self.assertEqual((result["status"], result["reason"], result["cut"], result["rows"]),
                             ("UNVERIFIED", "si3_authority_unavailable", None, []))
            anomaly = f.call("anomaly", "--pin", pin, code=1)
            self.assertEqual((anomaly["status"], anomaly["reason"]), ("UNKNOWN", "anomaly_unverified"))
            self.assertNotIn("recurrence", anomaly)
            continuation = f.call("continuation", "--pin", pin, code=1)
            self.assertEqual((continuation["status"], continuation["reason"], continuation["metrics"]["population"]),
                             ("UNVERIFIED", "current_continuation_unverified", None))
            self.assertNotIn("view_anchor", continuation)
            self.assertEqual(f.disk(), stable)


class A16HostlessTkJourneyTests(TestCase):
    @contextmanager
    def _existing_window(self, f):
        try:
            import tkinter as tk
            root = tk.Tk()
        except (ImportError, RuntimeError) as error:
            self._no_display(error)
        except tk.TclError as error:
            self._no_display(error)
        try:
            app = Workbench(root, ConfigurationService.open)
            root.geometry("620x440")
            root.update()
            # Select two independently prepared paths through the actual
            # Workbench button. Only the OS filename chooser is replaced.
            with patch.object(app.dialog, "askopenfilename", side_effect=(str(f.db), str(f.origin))) as chooser:
                app.open_button.invoke()
            self.assertEqual(chooser.call_count, 2)
            self.assertEqual(app.service.database_path, f.db.resolve())
            self.assertEqual(app.service.origin_path, f.origin.resolve())
            self.assertEqual((root.winfo_width(), root.winfo_height()), (620, 440))
            yield app
        finally:
            root.update_idletasks()
            root.destroy()

    def _no_display(self, error):
        if environ.get("FORGEPCB_REQUIRE_GUI_TESTS") == "1":
            self.fail(f"required 620×440 Tk user journey unavailable: {error}")
        self.skipTest(f"native Tk user journey unavailable: {error}")

    def _tab_geometry(self, app, pane, *controls):
        app.tabs.select(pane)
        app.root.update()
        x, y = pane.winfo_rootx(), pane.winfo_rooty()
        right, bottom = x + pane.winfo_width(), y + pane.winfo_height()
        order = set()
        first = app.open_button
        widget = first
        while str(widget) not in order:
            order.add(str(widget))
            widget = widget.tk_focusNext()
            self.assertLess(len(order), 150)
        for control in controls:
            self.assertTrue(control.winfo_viewable(), str(control))
            x0, y0 = control.winfo_rootx(), control.winfo_rooty()
            self.assertGreaterEqual(x0, x, str(control))
            self.assertGreaterEqual(y0, y, str(control))
            self.assertLessEqual(x0 + control.winfo_width(), right, str(control))
            self.assertLessEqual(y0 + control.winfo_height(), bottom, str(control))
            self.assertIn(str(control), order, f"not reachable by Tk focus traversal: {control}")

    def _port(self, app, name, wanted, *, lock=""):
        app.port.set(name)
        app.port.event_generate("<<ComboboxSelected>>")
        app.root.update()
        app.instances.selection_clear(0, "end")
        options = tuple(app.instances.get(0, "end"))
        self.assertIn(wanted, options)
        app.instances.selection_set(options.index(wanted))
        app.instances.event_generate("<<ListboxSelect>>")
        app.lock.set(lock)
        app.lock.event_generate("<<ComboboxSelected>>")
        app.root.update()
        self.assertFalse(app.apply_button.instate(("disabled",)))
        app.apply_button.invoke()
        app.root.update()

    def _confirm(self, f, app, actor, expected_count):
        stable = f.disk()
        app.preview_button.invoke()
        app.root.update()
        self.assertIsNotNone(app.candidate)
        self.assertEqual(f.disk(), stable)
        app.actor.insert(0, actor)
        self._tab_geometry(app, app.edit_page, app.port, app.instances, app.actor, app.preview_button, app.confirm_button)
        self.assertFalse(app.confirm_button.instate(("disabled",)))
        app.confirm_button.invoke()
        app.root.update()
        self.assertIsNone(app.pending)
        self.assertTrue(app.confirm_button.instate(("disabled",)))
        head = f.call("show")
        self.assertEqual((head["pin"], len(head["events"])), (app.snapshot["pin"], expected_count))
        return head

    def test_real_hostless_workbench_two_actors_close_reopen_focus_and_page(self):
        with TemporaryDirectory() as tmp:
            f = _Journey(self, Path(tmp) / "seeded")
            initial = f.disk()
            with self._existing_window(f) as app:
                self._tab_geometry(app, app.edit_page, app.seed_button, app.load_button)
                self.assertIsNone(app.draft)
                app.seed_button.invoke()
                app.root.update()
                self.assertIsNotNone(app.draft)
                self.assertEqual(f.disk(), initial)
                self._port(app, "debug", "SWD", lock="SWD")
                self._port(app, "sensor", "I2C1")
                self._tab_geometry(app, app.feature_page, app.check, app.policy, app.feature_preview_button,
                                   app.feature_review_button)
                app.check.set("spice")
                app.check.event_generate("<<ComboboxSelected>>")
                app.root.update()
                app.policy.set("关闭")
                app.policy.event_generate("<<ComboboxSelected>>")
                app.root.update()
                app.feature_review_button.invoke()
                first = self._confirm(f, app, _OPERATOR_A, 1)
                _actor_evidence(self, first, actor=_OPERATOR_A, sensor="I2C1", count=1)

            with self._existing_window(f) as app:
                self.assertEqual(app.snapshot["pin"], first["pin"])
                self.assertIsNotNone(app.draft)
                self._tab_geometry(app, app.edit_page, app.port, app.actor)
                self._port(app, "sensor", "I2C2")
                second = self._confirm(f, app, _OPERATOR_B, 2)
                _actor_evidence(self, second, actor=_OPERATOR_B, sensor="I2C2", count=2)
                self.assertEqual(second["configuration"]["resource_locks"]["debug"],
                                 first["configuration"]["resource_locks"]["debug"])

            stable = f.disk()
            with self._existing_window(f) as app:
                self.assertEqual(app.snapshot["pin"], second["pin"])
                self.assertEqual(len(app.snapshot["events"]), 2)
                self._tab_geometry(app, app.tabs.nametowidget(app.tabs.tabs()[0]), app.overview)
                self._tab_geometry(app, app.data_page, app.query_target, app.query_button, app.fact_button)
                app.query_target_value.set(_TARGET)
                app.fact_button.invoke()
                app.root.update()
                first_page = app.query_result.get("1.0", "end")
                pin, target, _ = app.fact_cursor
                self.assertEqual((pin, target), (second["pin"], _TARGET))
                self._tab_geometry(app, app.data_page, app.fact_next_button, app.query_result)
                app.fact_next_button.invoke()
                app.root.update()
                self.assertNotEqual(app.query_result.get("1.0", "end"), first_page)
                self.assertIsNone(app.fact_cursor)
                self.assertTrue(app.fact_next_button.instate(("disabled",)))

                app.fact_button.invoke()
                app.root.update()
                self.assertIsNotNone(app.fact_cursor)
                app.query_target_value.set("title")
                self.assertIsNone(app.fact_cursor)
                self.assertTrue(app.fact_next_button.instate(("disabled",)))
                self.assertNotIn(_TARGET, app.query_result.get("1.0", "end"))

                self._tab_geometry(app, app.result_page, app.result_list, app.result_summary_button)
                current = app.result_detail.get("1.0", "end")
                self.assertIn("独立历史", current)
                self.assertIn("未核", current)
                self.assertFalse(hasattr(app, "si3_read_button"))
                self.assertFalse(hasattr(app, "si3_navigation_button"))
                row = next(index for index, item in enumerate(app.result_rows)
                           if item.fact_target == "check/timing" and item.label.startswith("已确认配置预检缺口"))
                app.result_list.selection_set(row)
                app.result_list.event_generate("<<ListboxSelect>>")
                app.root.update()
                saved_preview = app.result_detail.get("1.0", "end")
                self.assertIn("不是运行结果", saved_preview)
                self.assertIn(second["events"][-1]["event_id"], saved_preview)
                self._tab_geometry(app, app.result_page, app.result_facts_button)
                app.result_facts_button.invoke()
                app.root.update()
                self.assertEqual((app.tabs.select(), app.query_target_value.get()), (str(app.data_page), "check/timing"))
                self.assertIn("check/timing", app.query_result.get("1.0", "end"))
                self._tab_geometry(app, app.decision_page, app.decision_view.detail)
                self.assertTrue(app.decision_view.buttons["continuation"].instate(("disabled",)))
                self.assertTrue(app.decision_view.buttons["direction"].instate(("disabled",)))
                self.assertIsNone(app.decision_view.continuation_controls)
                self.assertIn("未核", app.decision_view.detail.get("1.0", "end"))
            self.assertEqual(f.disk(), stable)

    def test_without_a_registered_seed_normal_gui_leaves_the_json_handoff_visible(self):
        with TemporaryDirectory() as tmp:
            f = _Journey(self, Path(tmp) / "unseeded", seeded=False)
            before = f.disk()
            with self._existing_window(f) as app:
                self._tab_geometry(app, app.edit_page, app.load_button)
                self.assertIsNone(app.draft)
                self.assertTrue(app.seed_button.instate(("disabled",)))
                self.assertTrue(app.preview_button.instate(("disabled",)))
                self.assertIn("本任务未登记配置需求原件", app.details.get("1.0", "end"))
                self.assertIn("载入草稿 JSON", app.details.get("1.0", "end"))
            self.assertEqual(f.disk(), before)
