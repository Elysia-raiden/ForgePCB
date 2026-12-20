"""Real registered result entry, with optional independent hosted A07 archive and real Tk."""
from contextlib import redirect_stdout
from dataclasses import replace
from io import StringIO
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase, skipUnless

from forgepcb.__main__ import main
from forgepcb.configuration_service import ConfigurationService
from forgepcb.workbench_gui import Workbench
import a07_product_replay_fixture as replay
import test_a11_logical_si3_results as fixture
from test_configuration_cli import ROOT


def _arguments(service, pin, *extra):
    return ["config", "results", "--db", str(service.database_path), "--origin",
            str(service.origin_path), "--pin", pin, *extra]


def _hosted(service, pin, authority, *extra, status=0):
    output = StringIO()
    with redirect_stdout(output):
        code = main(_arguments(service, pin, *extra), si3_authorize=authority)
    if code != status:
        raise AssertionError((code, status, output.getvalue()))
    return json.loads(output.getvalue())


class LimitsTests(TestCase):
    def test_actual_ordinary_cli_cannot_claim_host_permission(self):
        from test_configuration_cli import prepare_fixture

        with TemporaryDirectory() as tmp:
            area = Path(tmp)
            prepare_fixture(area / "inputs")
            bundle = json.loads((area / "inputs" / "bundle.json").read_bytes())
            db, origin = area / "store.sqlite", area / "origin"
            head = ConfigurationService.initialize(db, origin, bundle)
            before = (db.read_bytes(), origin.read_bytes())
            opened = ConfigurationService.open(db, origin)
            p = subprocess.run([sys.executable, "-B", "-m", "forgepcb", *_arguments(opened, head["pin"])],
                               cwd=ROOT, capture_output=True, encoding="utf-8", timeout=30)
            self.assertEqual(p.returncode, 1, p.stderr)
            output = json.loads(p.stdout)
            self.assertEqual((output["state"], output["reason"], output["cut"], output["rows"], output["review"]),
                             ("UNVERIFIED", "si3_authority_unavailable", None, [], None))
            denied = _hosted(opened, head["pin"], lambda _: {"review": {"state": "ELIGIBLE"}}, status=1)
            self.assertEqual(denied, output)
            self.assertEqual((db.read_bytes(), origin.read_bytes()), before)


@skipUnless(os.environ.get("FORGEPCB_NGSPICE") and os.environ.get("FORGEPCB_NGSPICE_SHA256"),
            "independently pinned existing ngspice needed to author synthetic A07 evidence before browsing")
class VerifiedEntryTests(TestCase):
    def _archive(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        f = replay.A07Replay(self, Path(scratch.name))
        parent = f.boot()
        fail, *repairs = f.original["complete_phases"]
        old, files = f.approve(parent, fail)
        f.open(old)
        f.issue_timing(old, files, "PASS")
        for case in f.cases:
            f.run(old, case, "FAIL")
        issues = {row["scope"]: row for row in f.publish(old)["open_findings"]}
        f.seal(old)
        for case, repair in zip(f.cases, repairs, strict=True):
            head, files = f.approve(old, repair)
            f.open(head)
            f.issue_timing(head, files, "PASS")
            jobs = {key: f.run(head, key, "PASS") for key in f.cases}
            f.publish(head)
            f.link(head, issues[replay.scope(case)], jobs[case], case, "a11-result-entry-" + case)
            current = f.publish(head)
            seal = f.seal(head)
            old = head
        observed_tick = f.rc_tick  # Compare the same independently fixed as-of tick.
        cli_before = f.full(head, seal, files, jobs, cut=current["trusted_cut"])
        provider = fixture.A11RealSI3ResultsTests._authority(self, f, head, observed_tick, seal, files)
        service = ConfigurationService.open(f.db, f.origin_file, expected_pin=head["pin"])
        return f, head, provider, service, cli_before

    def test_registered_hosted_cli_and_read_only_current_target(self):
        f, head, provider, service, legacy = self._archive()
        before = fixture.A11RealSI3ResultsTests._stable(self, f)
        result = _hosted(service, head["pin"], provider)
        self.assertEqual((result["history"]["state"], result["review"]["state"]),
                         ("HOLD", legacy["review_eligibility"]["state"]))
        one = _hosted(service, head["pin"], provider, "--check-id", replay.RC,
                      "--scope", replay.scope(f.cases[0]), "--mode", "run")
        self.assertEqual([row["target"]["scope"] for row in one["rows"]], [replay.scope(f.cases[0])])
        self.assertEqual(one["review"]["state"], "WITHHELD")
        other = _hosted(service, head["pin"], provider, "--check-id", replay.RC,
                        "--scope", replay.scope(f.cases[0]), "--mode", "foreign-mode", status=1)
        self.assertEqual((other["cut"], other["rows"]), (None, []))
        self.assertEqual(fixture.A11RealSI3ResultsTests._stable(self, f), before)

    def test_actual_tk_same_archive_revoke_clears_old_history_and_selector(self):
        try:
            import tkinter as tk
            root = tk.Tk()
        except (ImportError, RuntimeError) as ex:
            return self._display_failure(ex)
        except tk.TclError as ex:
            return self._display_failure(ex)
        self.addCleanup(root.destroy)
        f, head, provider, service, _ = self._archive()
        before = fixture.A11RealSI3ResultsTests._stable(self, f)
        grant_mode = ["all"]

        def authority(store):
            if grant_mode[0] == "none":
                return None
            resolved = provider(store)
            if grant_mode[0] == "selected only":
                return replace(resolved, scopes=tuple(x for x in resolved.scopes
                                                      if x.scope == replay.scope(f.cases[0])))
            return resolved

        workbench = Workbench(root, ConfigurationService.open, si3_authorize=authority)
        self.assertTrue(workbench.open_workspace(f.db, f.origin_file))
        root.geometry("620x440")
        root.update()
        workbench.tabs.select(workbench.result_page)
        workbench.si3_read_button.invoke()
        shown = workbench.result_detail.get("1.0", "end")
        self.assertIn("COMPLETE_WITH_FAILURES", shown)
        self.assertIn("ELIGIBLE", shown)
        self.assertIn("READY", shown)
        at = next(i for i, item in enumerate(workbench.si3_targets)
                  if item.scope == replay.scope(f.cases[0]))
        workbench.si3_choice.current(at)
        workbench.si3_choice.event_generate("<<ComboboxSelected>>")
        root.update()
        self.assertNotIn("ELIGIBLE", workbench.result_detail.get("1.0", "end"))
        grant_mode[0] = "selected only"
        workbench.si3_detail_button.invoke()
        detail = workbench.result_detail.get("1.0", "end")
        self.assertIn(replay.scope(f.cases[0]), detail)
        self.assertNotIn(replay.scope(f.cases[1]), detail)
        self.assertEqual(workbench.si3_targets, ())
        self.assertNotIn(replay.scope(f.cases[1]), str(workbench.si3_choice["values"]))
        grant_mode[0] = "none"
        workbench.si3_read_button.invoke()
        denied = workbench.result_detail.get("1.0", "end")
        self.assertIn("未核", denied)
        self.assertNotIn("ELIGIBLE", denied)
        self.assertEqual(workbench.si3_targets, ())
        self.assertEqual(fixture.A11RealSI3ResultsTests._stable(self, f), before)
        root.update_idletasks()

    def _display_failure(self, error):
        if os.environ.get("FORGEPCB_REQUIRE_GUI_TESTS") == "1":
            self.fail(f"required mapped Tk unavailable: {error}")
        self.skipTest(str(error))
