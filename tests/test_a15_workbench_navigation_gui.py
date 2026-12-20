"""Real Tk bindings over test models returned by the result and advice readers.

The navigation seam tests presentation, not result provenance, authority,
eligibility, or issuance. The separate P04 example uses its actual reader.
"""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from forgepcb import workbench_anomaly_entry, workbench_si3
from forgepcb.configuration_service import ConfigurationService
from forgepcb.logical_continuation import Access as ContinuationAccess, Cut as DirectionCut
from forgepcb.logical_direction_anomaly import VerifiedRecurrence
from forgepcb.logical_direction_review import Reason, Review
from forgepcb.logical_si3_results import CheckScope, Cut, HistoricalFinding, Panel, ResultsView
from forgepcb.workbench_anomaly import AnomalyPresentation, ResultLocator, Subject
from forgepcb.workbench_gui import Workbench
from test_configuration_cli import prepare_fixture
import test_workbench_gui as tk_fixture


def _workspace(area, project):
    area.mkdir()
    prepare_fixture(area / "inputs")
    bundle = json.loads((area / "inputs" / "bundle.json").read_bytes())
    bundle["task"]["project_id"] = project
    bundle["logical"]["project_id"] = project
    bundle["logical"]["stackup"]["scope"]["project_id"] = project
    db, origin = area / "synthetic.sqlite", area / "origin.txt"
    ConfigurationService.initialize(db, origin, bundle)
    return db, origin


def _reports(service, snapshot):
    # Read-only projection models for Tk only. Same displayed object,
    # finding and check scope, but different original job selectors.
    cut = Cut(service.workspace_origin, snapshot["project_id"], snapshot["pin"], snapshot["revision"],
              snapshot["generation"], "run", snapshot["event_checkpoint"])
    target = CheckScope("circuit.early_sim", "identical-display-scope", "run")
    rows = tuple(HistoricalFinding(target, "identical-display-object", "f" * 64, cut.pin, cut.generation,
                                   job * 64, "ordinary-synthetic-finding", "ERROR", None)
                 for job in ("a", "b"))
    return ResultsView("CURRENT_VIEW", cut=cut, history=Panel("COMPLETE_WITH_FAILURES"), historical_failures=rows)


def _presentation(cut, row, *, direct=False):
    direction_cut = DirectionCut(cut.project_id, cut.pin, cut.generation, cut.revision, cut.event_checkpoint, "d" * 64)
    target = row.target
    subject = Subject(target.check_id, target.scope, target.mode, row.object_id, row.finding_id)
    locator = None if direct else ResultLocator(target.check_id, target.scope, target.mode,
                                                row.object_id, row.finding_id, row.source_job_id)
    advice = Review("RECONSIDER", "alternative_meets_registered_pad_objective", direction_cut, "e" * 64,
                    (Reason("synthetic-display-observation", "c" * 64, ("ANOMALY",)),))
    return AnomalyPresentation("VERIFIED", "verified_accepted_recurrence", "inspect_current_result_separately",
                               direction_cut, subject, VerifiedRecurrence(7 if direct else 4, 2),
                               advice, result_locator=locator)


def _no_result_grant(*_args, **_kwargs):
    raise AssertionError("the results facade is substituted in this control test")


def _no_navigation_grant(*_args, **_kwargs):
    raise AssertionError("the separate navigation facade is substituted in this control test")


def _no_direct_grant(*_args, **_kwargs):
    raise AssertionError("the separate direct read facade is substituted in this control test")


class A15HistoricalNavigationTkTests(TestCase):
    setUp = tk_fixture.WorkbenchTkTests.setUp

    def _area(self):
        area = TemporaryDirectory()
        self.addCleanup(area.cleanup)
        return Path(area.name)

    def _open(self, files, *, continuation_authorize=None):
        app = Workbench(self.window, ConfigurationService.open, si3_authorize=_no_result_grant,
                        si3_navigation_authorize=_no_navigation_grant, anomaly_reader=_no_direct_grant,
                        continuation_authorize=continuation_authorize)
        self.assertTrue(app.open_workspace(*files))
        app.tabs.select(app.result_page)
        self.window.geometry("820x660")
        self.window.update()
        self.assertEqual(app.si3_navigation_choice.winfo_name(), "si3_navigation_choice")
        self.assertEqual(app.si3_navigation_button.winfo_name(), "si3_navigation_button")
        return app

    def _choose(self, app, index):
        app.si3_navigation_choice.current(index)
        app.si3_navigation_choice.event_generate("<<ComboboxSelected>>")
        self.window.update()
        self.assertFalse(app.si3_navigation_button.instate(("disabled",)))

    def _empty(self, app, *, loaded=False):
        self.assertEqual(app.si3_navigation_choice.current(), -1)
        self.assertEqual(app.si3_navigation_choice.get(), "")
        self.assertTrue(app.si3_navigation_button.instate(("disabled",)))
        self.assertEqual(tuple(app.si3_navigation_choice["values"]) != (), loaded)

    def test_selection_routes_only_verified_response_and_keeps_direct_read_separate(self):
        from forgepcb import workbench_result_navigation as routing

        files = _workspace(self._area() / "first", "a15-navigation-first")
        before = tuple(path.read_bytes() for path in files)
        app = self._open(files)
        result = _reports(app.service, app.snapshot)
        rows = result.historical_failures
        choices = tuple(routing.NavigationChoice(result.cut, row) for row in rows)
        rejected = AnomalyPresentation("UNKNOWN", "anomaly_unverified", "read_again_with_authorized_current_sources")
        with (patch.object(workbench_si3, "read_exact", return_value=result) as results,
              patch.object(routing, "choices_for_navigation", return_value=choices) as projected,
              patch.object(routing, "read_navigation", side_effect=(_presentation(result.cut, rows[1]), rejected)) as nav,
              patch.object(workbench_anomaly_entry, "direct",
                           return_value=_presentation(result.cut, rows[0], direct=True)) as direct):
            self._empty(app)
            app.si3_navigation_button.invoke()
            self.assertEqual((results.call_count, projected.call_count, nav.call_count, direct.call_count), (0, 0, 0, 0))

            app.si3_read_button.invoke()
            self._empty(app, loaded=True)
            results.assert_called_once_with(app.service, app.snapshot, authorize=_no_result_grant, target=None)
            projected.assert_called_once_with(result)
            labels = tuple(app.si3_navigation_choice["values"])
            self.assertEqual(len(labels), 2)
            for text, row in zip(labels, rows, strict=True):
                self.assertIn(row.source_job_id[:8], text)
            self._choose(app, 1)
            self.assertEqual((results.call_count, projected.call_count, nav.call_count, direct.call_count), (1, 1, 0, 0))
            self.assertEqual(tuple(path.read_bytes() for path in files), before)

            app.si3_navigation_button.invoke()
            self.window.update()
            nav.assert_called_once_with(app.service, app.snapshot, choices[1],
                                        results_authorize=_no_result_grant, navigation_authorize=_no_navigation_grant)
            self.assertIs(nav.call_args.args[2], choices[1])
            self.assertEqual(app.tabs.select(), str(app.decision_page))
            self.assertIn("历史核验 4 次", app.decision_view.detail.get("1.0", "end"))
            self._empty(app)
            direct.assert_not_called()

            app.tabs.select(app.result_page)
            app.si3_read_button.invoke()
            self._empty(app, loaded=True)
            app.si3_choice.event_generate("<<ComboboxSelected>>")
            self.window.update()
            self._empty(app)  # An ordinary scope/detail selection is not an original job.
            self.assertEqual((results.call_count, nav.call_count), (2, 1))

            app.si3_read_button.invoke()
            self._empty(app, loaded=True)
            self._choose(app, 0)
            self.assertEqual(nav.call_count, 1)
            app.si3_navigation_button.invoke()
            self.window.update()
            self.assertEqual(nav.call_count, 2)
            nav.assert_called_with(app.service, app.snapshot, choices[0],
                                   results_authorize=_no_result_grant, navigation_authorize=_no_navigation_grant)
            self.assertIs(nav.call_args.args[2], choices[0])
            self.assertEqual(app.tabs.select(), str(app.result_page))
            self.assertIn("未核", app.result_detail.get("1.0", "end"))
            self.assertNotIn("历史核验 4 次", app.decision_view.detail.get("1.0", "end"))
            self._empty(app)

            app.tabs.select(app.decision_page)
            shelf = app.decision_view.reason_shelf
            shelf.items.selection_set("anomaly")
            self.window.update()
            direct.assert_not_called()
            shelf.read_button.invoke()
            direct.assert_called_once_with(app.service, app.snapshot, reader=_no_direct_grant)
            self.assertIn("历史核验 7 次", app.decision_view.detail.get("1.0", "end"))
            self.assertEqual(nav.call_count, 2)
        self.assertEqual(tuple(path.read_bytes() for path in files), before)

    def test_reloading_results_preserves_genuine_continuation_detail_and_anchor(self):
        from forgepcb import workbench_result_navigation as routing

        files = _workspace(self._area() / "same", "a15-continuation-preserved")
        before = tuple(path.read_bytes() for path in files)
        independent = ConfigurationService.open(*files).show()
        p04_calls = []

        def continuation(store):
            p04_calls.append(store.origin)
            return ContinuationAccess(store, independent["project_id"], independent["pin"],
                                      ("configuration",), ("title",), ("title",))

        app = self._open(files, continuation_authorize=continuation)
        result = _reports(app.service, app.snapshot)
        row = result.historical_failures[0]
        choice = routing.NavigationChoice(result.cut, row)
        with (patch.object(workbench_si3, "read_exact", return_value=result) as results,
              patch.object(routing, "choices_for_navigation", return_value=(choice,)),
              patch.object(routing, "read_navigation", return_value=_presentation(result.cut, row)) as nav):
            app.si3_read_button.invoke()
            self._choose(app, 0)
            app.si3_navigation_button.invoke()
            self.assertEqual(app.tabs.select(), str(app.decision_page))
            page = app.decision_view
            self.assertIn("历史核验 4 次", page.detail.get("1.0", "end"))
            self.assertEqual(p04_calls, [])

            page.buttons["continuation"].invoke()
            controls = page.continuation_controls
            self.assertIsNotNone(controls.anchor)
            target = next(label for label, key in controls.sections.items() if key == "targets")
            controls.picker.set(target)
            controls.picker.event_generate("<<ComboboxSelected>>")
            self.window.update()
            controls.expand.invoke()
            detail = page.detail.get("1.0", "end")
            anchor, metrics, calls = controls.anchor, controls.metrics.get(), p04_calls.copy()
            self.assertIn("对象 title", detail)
            self.assertTrue(calls)
            self.assertNotIn("历史核验 4 次", detail)

            app.tabs.select(app.result_page)
            app.si3_read_button.invoke()
            self._empty(app, loaded=True)
            self.assertEqual((controls.anchor, controls.metrics.get(), p04_calls), (anchor, metrics, calls))
            self.assertEqual(page.detail.get("1.0", "end"), detail)
            self.assertEqual(results.call_count, 2)
            nav.assert_called_once()
        self.assertEqual(tuple(path.read_bytes() for path in files), before)

    def test_refresh_and_distinct_project_revoke_selection_without_implicit_read(self):
        from forgepcb import workbench_result_navigation as routing

        area = self._area()
        files = _workspace(area / "first", "a15-navigation-first")
        other = _workspace(area / "second", "a15-navigation-second")
        before = tuple(path.read_bytes() for path in (*files, *other))
        app = self._open(files)
        result = _reports(app.service, app.snapshot)
        with (patch.object(workbench_si3, "read_exact", return_value=result) as results,
              patch.object(routing, "choices_for_navigation",
                           return_value=(routing.NavigationChoice(result.cut, result.historical_failures[0]),)),
              patch.object(routing, "read_navigation") as nav):
            app.si3_read_button.invoke()
            self._choose(app, 0)
            app.refresh()
            self.window.update()
            self._empty(app)
            app.si3_navigation_button.invoke()
            self.assertEqual(results.call_count, 1)
            nav.assert_not_called()

            app.si3_read_button.invoke()
            self._choose(app, 0)
            old_origin = app.service.workspace_origin
            self.assertTrue(app.open_workspace(*other))
            self.assertNotEqual(app.service.workspace_origin, old_origin)
            self.assertEqual(app.snapshot["project_id"], "a15-navigation-second")
            self._empty(app)
            app.si3_navigation_button.invoke()
            self.assertEqual(results.call_count, 2)
            nav.assert_not_called()
        self.assertEqual(tuple(path.read_bytes() for path in (*files, *other)), before)

    def test_an_existing_result_reader_does_not_implicitly_enable_navigation(self):
        app = Workbench(self.window, ConfigurationService.open, si3_authorize=_no_result_grant)
        self.window.update_idletasks()
        self.assertTrue(hasattr(app, "si3_read_button"))
        self.assertFalse(hasattr(app, "si3_navigation_choice"))
        self.assertFalse(hasattr(app, "si3_navigation_button"))
