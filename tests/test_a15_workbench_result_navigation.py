"""Normal explicit result navigation, with only real current result inputs."""

from dataclasses import replace
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase, skipUnless

from a08_si5l_fixture import Si5lWorkspace
from forgepcb import workbench_result_navigation as navigation, workbench_si3
from forgepcb.configuration_service import ConfigurationService
import test_a11_logical_si3_results as history_assertions
import test_a11_si3_workbench_entry as history_fixture


class A15ResultNavigationTests(TestCase):
    def assert_unavailable(self, report):
        self.assertEqual((report.state, report.result_locator, report.cut, report.advice, report.recurrence,
                          report.subject, report.historical_recheck), ("UNKNOWN", None, None, None, None, None, None))
        self.assertEqual((report.current_resolution, report.processing_state), ("UNVERIFIED", "UNVERIFIED"))
        self.assertTrue(report.read_only)

    def test_real_unhosted_result_view_does_not_offer_navigation(self):
        with TemporaryDirectory() as directory:
            f = Si5lWorkspace(self, Path(directory))
            service = ConfigurationService.open(f.db, f.origin)
            current = service.show()
            before = f.snapshot()
            view = workbench_si3.read_exact(service, current, authorize=None)
            self.assertEqual(view.state, "UNVERIFIED")
            self.assertEqual(navigation.choices_for_navigation(view), ())
            self.assert_unavailable(navigation.read_navigation(service, current, None))
            self.assertEqual(f.snapshot(), before)
            f.assert_no_runtime()

    @skipUnless(os.environ.get("FORGEPCB_NGSPICE") and os.environ.get("FORGEPCB_NGSPICE_SHA256"),
                "independently pinned ngspice needed to author original synthetic history")
    def test_real_choice_is_job_scoped_and_does_not_substitute_for_paired_host(self):
        f, current, provider, service, _ = history_fixture.VerifiedEntryTests._archive(self)
        before = history_assertions.A11RealSI3ResultsTests._stable(self, f)
        view = workbench_si3.read_exact(service, current, authorize=provider)
        choices = navigation.choices_for_navigation(view)
        self.assertEqual(len(choices), 2)
        chosen, other = choices
        self.assertNotEqual(chosen.target, other.target)
        authorized = []

        def pairing(store, locator):
            authorized.append((store.origin, locator))
            return None  # No live result+direction pair was authorized for the selected original.

        def other_scope(store):
            return replace(provider(store), scopes=(other.target,), show_overall=False)

        self.assert_unavailable(navigation.read_navigation(
            service, current, chosen, results_authorize=other_scope, navigation_authorize=pairing))
        self.assertEqual(authorized, [])
        self.assert_unavailable(navigation.read_navigation(
            service, current, chosen, results_authorize=None, navigation_authorize=pairing))
        self.assertEqual(authorized, [])
        self.assert_unavailable(navigation.read_navigation(
            service, current, chosen, results_authorize=provider, navigation_authorize=pairing))
        self.assertEqual(authorized, [(view.cut.origin, chosen.locator)])
        label = navigation.label_for_navigation(chosen)
        for name in (chosen.target.scope, chosen.row.object_id, chosen.row.source_job_id[:16]):
            self.assertIn(name, label)
        self.assertNotIn(other.row.source_job_id[:16], label)
        self.assertEqual(history_assertions.A11RealSI3ResultsTests._stable(self, f), before)
