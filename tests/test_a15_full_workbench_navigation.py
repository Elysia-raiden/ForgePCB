"""Real Tk to the genuine sealed and paired source, where both runtimes are installed."""
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase, skipUnless

from forgepcb.configuration_service import ConfigurationService
from forgepcb.workbench_gui import Workbench
from test_a15_same_project_result_navigation import prepare_navigation_scene
import test_workbench_gui as gui_fixture


@skipUnless(os.environ.get("FORGEPCB_NGSPICE") and os.environ.get("FORGEPCB_NGSPICE_SHA256"),
            "independently pinned native solver required for original historical failures")
class A15PairedNavigationTkTests(TestCase):
    def test_real_result_two_original_jobs_navigate_to_independent_read_only_advice(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        gui_fixture.WorkbenchTkTests.setUp(self)
        scene = prepare_navigation_scene(self, Path(directory.name))
        app = Workbench(self.window, ConfigurationService.open, si3_authorize=scene.results_authorize,
                        si3_navigation_authorize=scene.navigation_authorize)
        self.assertTrue(app.open_workspace(scene.fixture.db, scene.fixture.origin_file))
        self.assertEqual(app.snapshot["pin"], scene.current["pin"])
        self.window.geometry("620x440")
        clean = scene.snapshot()
        locators = tuple(sorted(scene.locators, key=lambda item: item.source_job_id))
        self.assertEqual(len(locators), 2)
        self.assertNotEqual(locators[0].source_job_id, locators[1].source_job_id)

        for wanted in locators:
            app.tabs.select(app.result_page)
            self.window.update()
            observed = len(scene.navigation_reads)
            app.si3_read_button.invoke()
            self.window.update()
            self.assertIn("HOLD", app.result_detail.get("1.0", "end-1c"))
            self.assertEqual(app.si3_navigation_choice.current(), -1)
            self.assertEqual(str(app.si3_navigation_button["state"]), "disabled")
            offered = tuple(row.locator for row in app.si3_navigation_choices)
            self.assertEqual(set(offered), set(locators))
            app.si3_navigation_choice.current(offered.index(wanted))
            app.si3_navigation_choice.event_generate("<<ComboboxSelected>>")
            self.window.update()
            self.assertEqual(len(scene.navigation_reads), observed)
            self.assertEqual(str(app.si3_navigation_button["state"]), "normal")
            app.si3_navigation_button.invoke()
            self.window.update()
            self.assertEqual(app.tabs.select(), str(app.decision_page))
            self.assertIn("从所选原作业定位的只读建议", app.decision_view.detail.get("1.0", "end-1c"))
            self.assertGreater(len(scene.navigation_reads), observed)
            self.assertTrue(all(item == wanted for item in scene.navigation_reads[observed:]))
            self.assertEqual(scene.snapshot(), clean)
