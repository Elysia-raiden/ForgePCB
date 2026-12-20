"""A stable closing window is shared by current-only native and retained inputs."""

from collections import Counter
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from unittest import TestCase
from unittest.mock import patch

from forgepcb import native_files
from forgepcb.__main__ import main

import test_a27_saved_copper_path_cli as accepted


DOMAINS = ("saved-copper-path", "saved-clearance", "embedded-pads", "board-frame", "assembly")


class A29CurrentCaptureCloseTests(TestCase):
    def setUp(self):
        self.scene = accepted.A27SavedCopperPathCliTests()
        self.scene.setUp()
        self.addCleanup(self.scene.doCleanups)

    def cli(self, domains=DOMAINS, *, saved_input=None, trigger=None):
        pad, scene = self.scene.pad, self.scene
        args = ("native-files", "inspect", "--entry", pad.entry, "--page", pad.page,
                "--pcb", pad.pcb, "--identity", pad.identity, "--evidence", pad.evidence,
                "--board-outline", pad.outline, "--clearance-rules", scene.scene.rule,
                "--copper-terminals", scene.terminal,
                *(part for domain in domains for part in ("--require", domain)))
        capture = native_files._selected_bytes
        reads, changed_at = Counter(), []
        changed_from = saved_input.read_bytes() if saved_input is not None else None

        def completed_read(root, name, stamp, *, limit):
            actual = capture(root, name, stamp, limit=limit)
            path = root / name
            reads[path] += 1
            if path == trigger and reads[path] == 2:
                self.assertEqual(reads[saved_input], 2, "the selected peer already completed its closing byte read")
                saved_input.write_bytes(changed_from + b" ")
                changed_at.append(path)
            return actual

        stdout, stderr = StringIO(), StringIO()
        with (patch.object(native_files, "_selected_bytes", side_effect=completed_read),
              patch.object(native_files, "_aux_source", wraps=native_files._aux_source) as probes,
              redirect_stdout(stdout), redirect_stderr(stderr)):
            code = main(list(map(str, args)))

        self.assertEqual(stderr.getvalue(), "")
        if saved_input is not None:
            self.assertEqual((changed_at, saved_input.read_bytes()), ([trigger], changed_from + b" "))
        body = json.loads(stdout.getvalue())
        return code, body, reads, tuple(call.args[0] for call in probes.call_args_list)

    def check_hold(self, result, *, reason, role):
        code, report, _, _ = result
        strict = report["strict"]
        first = strict["summary"]["first"]
        self.assertEqual((code, report["state"], strict["state"], first["reason"], first["input"]),
                         (1, "HOLD", "UNVERIFIED", reason, role))
        self.assertIsNone(report["observed_fingerprint"])
        self.assertEqual(report["files"], [])
        self.assertTrue(all(row["state"] == "UNVERIFIED" for row in strict["domains"]))
        path, clearance = strict["domains"][:2]
        self.assertEqual(path["copper_path"], {"state": "UNKNOWN", "evaluated": False})
        self.assertFalse(clearance["clearance_check"]["evaluated"])
        return result

    def test_already_reread_rule_or_terminals_resaved_during_native_close_withdraw_every_proof(self):
        pad = self.scene.pad
        cases = (("clearance_rules", lambda: self.scene.scene.rule),
                 ("copper_terminals", lambda: self.scene.terminal))
        for role, source in cases:
            with self.subTest(role=role):
                self.scene.fixture()
                path = source()
                _, _, reads, _ = self.check_hold(self.cli(saved_input=path, trigger=pad.pcb),
                                                reason="consumer_input_drifted", role=role)
                self.assertEqual((reads[pad.pcb], reads[path]), (2, 2))

    def test_native_resave_during_its_closing_read_still_withdraws_every_proof(self):
        path = self.scene.pad.pcb
        self.check_hold(self.cli(saved_input=path, trigger=path), reason="file_set_drifted", role="native_files")

    def test_native_resave_after_its_own_final_read_during_identity_close(self):
        pad = self.scene.pad
        self.check_hold(self.cli(saved_input=pad.pcb, trigger=pad.identity),
                        reason="consumer_input_drifted", role="current_native_files")

    def test_stable_report_and_unselected_originals_keep_existing_content_read_budget(self):
        pad, scene = self.scene.pad, self.scene
        code, report, reads, probes = self.cli()
        domains = {row["domain"]: row["state"] for row in report["strict"]["domains"]}
        self.assertEqual((code, report["state"], report["strict"]["state"]), (1, "OBSERVED", "MISMATCH"))
        self.assertEqual(domains, dict(zip(DOMAINS, ("MATCH", "MISMATCH", "MATCH", "MATCH", "UNVERIFIED"),
                                          strict=True)))
        self.assertEqual({reads[path] for path in (pad.entry, pad.page, pad.pcb, pad.identity, pad.evidence,
                                                  pad.outline, scene.scene.rule, scene.terminal)}, {2})
        self.assertEqual((probes.count(scene.scene.rule), probes.count(scene.terminal)), (1, 1))
        scene.scene.rule.unlink()
        code, report, reads, probes = self.cli(("saved-copper-path",))
        self.assertEqual((code, report["state"], report["strict"]["state"]), (0, "OBSERVED", "MATCH"))
        self.assertEqual((reads[scene.scene.rule], reads[pad.outline], reads[scene.terminal]), (0, 0, 2))
        self.assertFalse({scene.scene.rule, pad.outline} & set(probes))
