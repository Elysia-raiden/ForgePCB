"""Actual recovered query from a prior cut must not be rendered after a real task rebind."""
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from forgepcb import configuration_query
from forgepcb.configuration_service import ConfigurationService
from forgepcb.workbench_gui import Workbench, _results
from test_workbench_pages import _confirmed


class Pane:
    query = Workbench.query
    query_result_object = Workbench.query_result_object
    select_result = Workbench.select_result
    _selected_result = Workbench._selected_result
    _clear_fact_cursor = Workbench._clear_fact_cursor
    _query_target_changed = Workbench._query_target_changed

    def __init__(self, service, snapshot, result_row):
        self.service, self.snapshot = service, snapshot
        self.result_snapshot = snapshot
        value = SimpleNamespace(get=lambda: "port/console")
        self.query_target = self.query_target_value = value
        self.query_result = "facts pane"
        self.result_detail = "result pane"
        self.result_list = SimpleNamespace(curselection=lambda: (0,))
        self.result_rows = (result_row,)
        self.result_summary = "current results"
        self.result_object_button = SimpleNamespace(configure=lambda **_: None)
        self.fact_next_button = SimpleNamespace(configure=lambda **_: None)
        self.snapshot_unavailable = None
        self.writes, self.notices, self.rejections = [], [], []

    def _say(self, message):
        self.notices.append(message)

    def _write(self, widget, text):
        self.writes.append((widget, text))

    def _invalidate_snapshot(self, message, rejected_pin=None):
        # Sink for the existing shared invalidation; no persisted data or mock
        # service replies. The test observes whether the old reply was written.
        self.rejections.append((message, rejected_pin))


class ViewRetirementTests(TestCase):
    def open_case(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        db, origin, service = _confirmed(Path(tmp.name), ConfigurationService.open)
        snapshot = service.show()
        summary, rows = _results(snapshot)
        row, = (r for r in rows if r.target == "check/timing")
        pane = Pane(service,snapshot,row)
        pane.result_summary = summary
        return pane, service, db, origin

    def assert_retires(self, route, target):
        pane, service, db, origin = self.open_case()
        pin = pane.snapshot["pin"]
        original = configuration_query.query
        scope = []

        def captured_then_rebind(state, **opts):
            asked = opts["target"]
            result = original(state, **opts)
            if asked == target:
                self.assertEqual((result["pin"], result["status"]), (pin, "OK"))
                self.assertTrue(result["rows"])
                self.assertFalse(scope)
                # Only schedule an existing writer at the read boundary; the
                # actual service, recovered query and reply are not substituted.
                with service._workspace(write=True) as writer:
                    current = writer.recover(expected=pin)["task"]
                    writer.replace_task(replace(current,generation=current.generation+1),expected=pin)
                scope.append((asked, result["pin"]))
            return result

        with patch.object(configuration_query,"query",side_effect=captured_then_rebind):
            route(pane)
        live = service.show()
        self.assertEqual(scope,[(target,pin)])
        self.assertNotEqual(live["pin"],pin)
        self.assertEqual(live["configuration_status"],"HISTORICAL_CONFIRMATION")
        self.assertEqual(len(live["events"]),len(pane.snapshot["events"]))
        self.assertEqual(len(pane.rejections),1)
        self.assertEqual(pane.rejections[0][1],pin)
        self.assertFalse(any("已绑定来源" in text for _,text in pane.writes))

    def test_query_retires_prior_cut_before_display(self):
        self.assert_retires(Workbench.query,"port/console")

    def test_result_object_retires_prior_cut_before_display(self):
        self.assert_retires(Workbench.query_result_object,"check/timing")


    def test_missing_anchor_retires_query_snapshot(self):
        pane, _, db, origin = self.open_case()
        original = (db.read_bytes(), origin.read_bytes())
        pin = pane.snapshot["pin"]
        detached = origin.with_name("detached-anchor")
        origin.rename(detached)
        try:
            Workbench.query(pane)
            self.assertEqual(len(pane.rejections), 1)
            self.assertFalse(any("已绑定来源" in text for _, text in pane.writes))
        finally:
            detached.rename(origin)
        self.assertEqual((db.read_bytes(), origin.read_bytes()), original)
        self.assertEqual(pane.snapshot["pin"], pin)  # Only the invalidation sink is mocked.

    def test_local_bad_target_does_not_retire_current_cut(self):
        pane, service, db, origin = self.open_case()
        pin = pane.snapshot["pin"]
        before = db.read_bytes(), origin.read_bytes()
        pane.query_target = SimpleNamespace(get=lambda: "port/not-a-valid-key")
        Workbench.query(pane)
        self.assertEqual(pane.rejections, [])
        self.assertIn("target_not_in_current_projection", pane.writes[-1][1])
        self.assertEqual(service.show(expected_pin=pin)["pin"], pin)
        self.assertEqual((db.read_bytes(), origin.read_bytes()), before)
