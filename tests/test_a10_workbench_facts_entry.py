"""Actual shared config dispatch and optionally mapped Workbench facts controls."""
from dataclasses import asdict
import json
import os
import subprocess
import sys
from unittest import TestCase

from forgepcb.configuration_service import ConfigurationService
from forgepcb.logical_object_facts import issue_target, present, read_facts
from forgepcb.workbench_gui import Workbench, _results
import test_a10_logical_object_facts as facts_fixture
from test_configuration_cli import ROOT


class FactsEntryTests(TestCase):
    setUp = facts_fixture.FactsWorkspaceTests.setUp
    _files = facts_fixture.FactsWorkspaceTests._files
    _confirm = facts_fixture.FactsWorkspaceTests._confirm

    def _call(self, action, *rest, code=0):
        p = subprocess.run(
            [sys.executable, "-B", "-m", "forgepcb", "config", action,
             "--db", str(self.db), "--origin", str(self.origin), "--pin", self.pin, *rest],
            cwd=ROOT, capture_output=True, encoding="utf-8", timeout=45,
        )
        self.assertEqual(p.returncode, code, (p.stdout, p.stderr))
        return json.loads(p.stdout)

    def test_real_cli_topology_text_cursor_and_bad_cursor(self):
        self._confirm()
        before = self._files()
        target = "case/test/dc"
        first = read_facts(self.service, target, expected_pin=self.pin, limit=1)
        self.assertIsNotNone(first.next_page)
        self.assertEqual(self._call("facts", "--target", target, "--limit", "1"),
                         json.loads(json.dumps(present(first, format="topology"))))
        self.assertEqual(self._call("facts", "--target", target, "--limit", "1",
                                    "--format", "text")["text"], present(first, format="text"))
        cursor = json.dumps(asdict(first.next_page))
        self.assertEqual(self._call("facts", "--target", target, "--limit", "1",
                                    "--page", cursor)["start"], 1)
        bad = self._call("facts", "--target", target, "--page", '{"offset":1}', code=1)
        self.assertEqual((bad["status"], bad["cut"], bad["items"]), ("HOLD", None, []))
        self.assertEqual(self._call("query", "--target", target)["status"], "OK")
        self.assertEqual(self._files(), before)

    def test_current_result_check_uses_obligation_scope_not_generic_object(self):
        self._confirm()
        snapshot = self.service.show(expected_pin=self.pin)
        _, rows = _results(snapshot)
        obligation = next(row for row in rows if row.label.startswith("当前计划义务 · timing")
                          and row.target == "channel/link")
        self.assertEqual(obligation.fact_target, "check/timing")
        reply = self._call("facts", "--target", obligation.fact_target)
        self.assertTrue(any(row["kind"] == "coverage" for row in reply["items"]))
        self.assertEqual(reply["cut"]["pin"], snapshot["pin"])
        self.assertEqual(self._call("query", "--target", obligation.target)["status"], "OK")

    def test_real_tk_material_paging_and_result_uses_exact_issue_identity(self):
        try:
            import tkinter as tk
            root = tk.Tk()
        except (ImportError, RuntimeError) as e:
            return self._no_display(e)
        except tk.TclError as e:
            return self._no_display(e)
        self.addCleanup(root.destroy)
        root.geometry("620x440")
        self._confirm()
        before = self._files()
        window = Workbench(root, ConfigurationService.open)
        self.assertTrue(window.open_workspace(self.db, self.origin))
        window.tabs.select(window.data_page)
        window.query_target_value.set("case/test/dc")
        root.update()
        window.fact_button.invoke()
        first = window.query_result.get("1.0", "end")
        self.assertIn(present(read_facts(self.service, "case/test/dc", expected_pin=self.pin, limit=16),
                              format="text"), first)
        self.assertNotIn("DO-NOT-RETURN", first)
        self.assertNotIn("WITHHELD-SECRET", first)
        self.assertEqual(str(window.fact_next_button["state"]), "normal")
        window.fact_next_button.invoke()
        self.assertNotEqual(window.query_result.get("1.0", "end"), first)
        window.query_target_value.set("title")
        self.assertEqual(str(window.fact_next_button["state"]), "disabled")
        self.assertNotIn("case/test/dc", window.query_result.get("1.0", "end"))
        plan = self.service.show(expected_pin=self.pin)["verification_plan"]
        issue = issue_target(plan["issues"][0])
        row_index = next(i for i, row in enumerate(window.result_rows) if row.fact_target == issue)
        window.tabs.select(window.result_page)
        window.result_list.selection_set(row_index)
        window.select_result()
        window.result_facts_button.invoke()
        root.update()
        self.assertEqual(window.query_target_value.get(), issue)
        self.assertIn(present(read_facts(self.service, issue, expected_pin=self.pin, limit=16),
                              format="text"), window.query_result.get("1.0", "end"))

        obligation = next(i for i, row in enumerate(window.result_rows)
                          if row.fact_target == "check/timing" and row.target == "channel/link")
        window.tabs.select(window.result_page)
        window.result_list.selection_clear(0, "end")
        window.result_list.selection_set(obligation)
        window.select_result()
        window.result_facts_button.invoke()
        root.update()
        self.assertEqual(window.query_target_value.get(), "check/timing")
        self.assertIn(present(read_facts(self.service, "check/timing", expected_pin=self.pin, limit=16),
                              format="text"), window.query_result.get("1.0", "end"))
        self.assertEqual(self._files(), before)
        root.update_idletasks()

    def _no_display(self, error):
        if os.environ.get("FORGEPCB_REQUIRE_GUI_TESTS") == "1":
            self.fail(f"required native Tk display unavailable: {error}")
        self.skipTest(f"native Tk display unavailable: {error}")
