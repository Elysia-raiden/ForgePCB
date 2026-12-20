"""Explain a legitimate conservative periodic reassessment without claiming causality."""
from dataclasses import replace
from unittest import TestCase

from forgepcb.circuit_session import open_circuit_audit_workspace
from forgepcb.configuration_service import ConfigurationService
from forgepcb.workbench_gui import Workbench
from forgepcb.workbench_periodic import _project

import test_a13_periodic_source_relevance as authored
from test_workbench_gui import WorkbenchTkTests


def _registered_second_revision(test):
    fixture = authored.A13PeriodicSourceRelevance()
    fixture.setUp()
    test.addCleanup(fixture.doCleanups)
    host, _, before = fixture.handled()
    objective = fixture.f.basis.objective_source
    with open_circuit_audit_workspace(fixture.ws.db, fixture.ws.origin) as store:
        task = store.recover(expected=fixture.f.current["pin"])["task"]
    text = dict(task.sources)[objective]
    second = replace(objective, revision="ordinary-second-display-reference")
    fixture.register("source-display-second-version", add=((second, text),))
    fixture.advance("same-window-reconfirm", **{"power.timing": "DISABLED"})
    return fixture, host, before


class PeriodicSourceDisplayTests(TestCase):
    def test_true_conservative_result_explains_ambiguity_without_inventing_a_changed_fact(self):
        fixture, host, before = _registered_second_revision(self)
        settled = fixture.path.read_bytes()
        observed = host.read(fixture.service)
        item, summary, advice = _project(observed, fixture.service.show())
        self.assertEqual(item.state, "REASSESS")
        self.assertEqual(item.ticket.item_sha, before.item_sha)
        self.assertIn("同一引用存在多个版本", summary)
        self.assertIn("需要复核其是否参与比较", summary)
        self.assertNotIn("已证明某条资料变化", summary + advice)
        self.assertEqual(fixture.path.read_bytes(), settled)
        fixture.ws.assert_no_runtime()


class PeriodicSourceReasonTkTests(TestCase):
    def setUp(self):
        WorkbenchTkTests.setUp(self)

    def test_explicit_read_shows_the_real_conservative_reason_without_writing(self):
        fixture, host, _ = _registered_second_revision(self)
        settled = fixture.path.read_bytes()
        app = Workbench(self.window, ConfigurationService.open, periodic_processing=host)
        self.assertTrue(app.open_workspace(fixture.ws.db, fixture.ws.origin))
        app.tabs.select(app.decision_page)
        self.window.update()
        section = app.decision_view.periodic_actions
        self.assertIn("未核", section.label.get())
        section.read_button.invoke()
        self.assertIn("待重评", section.label.get())
        self.assertIn("需要复核其是否参与比较", app.decision_view.detail.get("1.0", "end"))
        self.assertEqual(str(section.record_button["state"]), "disabled")
        self.assertEqual(fixture.path.read_bytes(), settled)
