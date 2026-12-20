"""Read-only trusted-model entry and ordinary workbench display on one current cut."""
from contextlib import redirect_stdout
from io import StringIO
import json
import os
from unittest import TestCase, skipUnless

from forgepcb.__main__ import main
from forgepcb.configuration_service import ConfigurationService
from forgepcb.workbench_anomaly import AnomalyPresentation
from forgepcb.logical_continuation import Cut
from forgepcb.logical_direction_review import Review
from forgepcb.workbench_anomaly_entry import project, render
from forgepcb.workbench_gui import Workbench

import test_a13_workbench_anomaly as anomaly_fixture
from test_workbench_gui import WorkbenchTkTests, new_synthetic


class AnomalyCliTests(TestCase):
    def test_incomplete_normal_host_response_never_claims_verified(self):
        snap = {"project_id": "project", "pin": "a" * 64, "generation": 2, "revision": "b" * 64,
                "event_checkpoint": "c" * 64}
        cut = Cut(**snap, scope_sha256="d" * 64)
        partial = AnomalyPresentation("VERIFIED", "missing_host_material", "read_again", cut,
                                      advice=Review("RECONSIDER", "no_verified_improvement", cut=cut))
        result = project(partial, snap)
        self.assertEqual(result.state, "UNKNOWN")
        self.assertIn("未核", render(result))
        self.assertNotIn("0 次", render(result))

    @skipUnless(os.environ.get("FORGEPCB_NGSPICE"), "independently pinned native ngspice not supplied")
    def test_same_project_explicit_registered_model_entry_then_ordinary_no_host(self):
        fixture = anomaly_fixture.A13WorkbenchAnomalyTests()
        fixture.setup_project()
        self.addCleanup(fixture.doCleanups)
        before = fixture.host.snapshot()
        common = ["config", "anomaly", "--db", str(fixture.host.service.database_path),
                  "--origin", str(fixture.host.service.origin_path), "--pin", fixture.host.current["pin"]]

        def result(**kwargs):
            out = StringIO()
            with redirect_stdout(out):
                code = main(common, **kwargs)
            return code, json.loads(out.getvalue())

        code, active = result(anomaly_authorize=fixture.authorize)
        self.assertEqual((code, active["status"], active["recurrence"]["verified_occurrences"]), (0, "VERIFIED", 2))
        self.assertIn("单独核对本版当前结果", active["text"])
        self.assertEqual(active["current_resolution"], "UNVERIFIED")
        self.assertEqual(active["processing_state"], "UNVERIFIED")
        for options in ({}, {"anomaly_authorize": lambda _store: None}):
            code, hidden = result(**options)
            self.assertEqual((code, hidden["status"]), (1, "UNKNOWN"))
            self.assertIn("未核", hidden["text"])
            self.assertNotIn("0 次", hidden["text"])
            self.assertNotIn("recurrence", hidden)
            self.assertNotIn("subject", hidden)
        self.assertEqual(fixture.host.snapshot(), before)


class AnomalyTkEntryTests(TestCase):
    def setUp(self):
        WorkbenchTkTests.setUp(self)

    def test_unavailable_advisory_never_shows_a_count_or_creates_processing(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory

        with TemporaryDirectory() as tmp:
            db, origin, pin, _ = new_synthetic(Path(tmp))
            calls = []

            def no_current_grant(service, *, expected_pin):
                calls.append((service.database_path, expected_pin))
                return AnomalyPresentation("UNKNOWN", "anomaly_unverified", "read_again_with_authorized_current_sources")

            app = Workbench(self.window, ConfigurationService.open, anomaly_reader=no_current_grant)
            self.assertTrue(app.open_workspace(db, origin))
            app.tabs.select(app.decision_page)
            self.window.update()
            detail, shelf = app.decision_view.detail, app.decision_view.reason_shelf
            shelf.items.selection_set("anomaly")
            self.window.update()
            self.assertEqual(calls, [])
            shelf.read_button.invoke()
            self.assertEqual(calls, [(db.resolve(), pin)])
            text = detail.get("1.0", "end")
            self.assertIn("异常复核：未核", text)
            self.assertNotIn("0 次", text)
            self.assertEqual(shelf.items.item("anomaly", "values"), ("未核", ""))
            self.assertIsNone(app.decision_view.milestone_actions)
            self.assertIsNone(app.decision_view.periodic_actions)
