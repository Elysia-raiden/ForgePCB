"""Ordinary same-entry capture/fence contracts for optional saved-clearance rules."""

from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from unittest import TestCase
from unittest.mock import patch

from forgepcb import native_file_strict, native_files
import test_a22_native_files_combined as common
import test_a25_geometry_stack_cli as existing


class A26SharedClearanceRuleSourcesTests(TestCase):
    def setUp(self):
        self.fixture = existing.A25GeometryAndCrossCliTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.pad = self.fixture.pad
        self.files = native_files.NativeFileSet(self.pad.entry, (self.pad.page,), self.pad.pcb)
        self.rule = self.pad.outline.with_name("independent-clearance-rules.json")
        self._rules()

    def _rules(self, *, older=False):
        self.fixture.set_outline()
        evidence = json.loads(self.pad.evidence.read_bytes())
        source = {"source_id": "held-test-rules", "project_id": evidence["project_id"],
                  "revision": "fixture-earlier-revision" if older else evidence["revision"],
                  "native_fingerprint": evidence["native_fingerprint"]}
        self.rule.write_bytes(common._json(dict(format="forgepcb.native-files-clearance-rules/1", **source,
                                               unit="mil", native_layers={"T": 1, "B": 2},
                                               edge=10, clearance=5, diameter=24, drill=12)))
        evidence["clearance_rules"] = dict(source_id=source["source_id"], sha256=sha256(self.rule.read_bytes()).hexdigest())
        self.pad.evidence.write_bytes(common._json(evidence))

    def _cold(self, *args):
        fixed = self.rule.read_bytes(), self.rule.stat().st_mtime_ns
        finished = self.pad.run_cli("--evidence", self.pad.evidence, "--board-outline", self.pad.outline, *args)
        self.assertEqual((self.rule.read_bytes(), self.rule.stat().st_mtime_ns), fixed)
        return finished

    def _service(self, required, **options):
        return native_file_strict.inspect(self.files, required=required, identity_path=self.pad.identity,
                                          evidence_path=self.pad.evidence, board_outline_path=self.pad.outline, **options)

    @staticmethod
    def _domains(body):
        return {item["domain"]: item for item in body["strict"]["domains"]}

    def _scoped_issue(self, domain, reason):
        issue = next(row for row in domain["issues"] if row["reason"] == reason)
        self.assertEqual((domain["state"], issue["state"], issue["input"]), ("UNVERIFIED", "UNVERIFIED", "clearance_rules"))
        return issue

    def test_unselected_rule_is_not_opened_or_fenced_in_observation_or_legacy_scope(self):
        missing_path = self.rule.with_name("only-the-option-names-this-nonexistent-file.json")
        code, body = self._cold("--clearance-rules", missing_path)
        self.assertEqual((code, body["state"], body["identity_state"]), (0, "OBSERVED", "MATCH"))
        self.assertNotIn("strict", body)
        with patch.object(native_files, "_aux_source", wraps=native_files._aux_source) as opened:
            strict = self._service(("clearance-inputs", "embedded-pads"), clearance_rules_path=self.rule)
        self.assertNotIn(self.rule, tuple(call.args[0] for call in opened.call_args_list))
        domains = self._domains(strict)
        self.assertEqual((strict["strict"]["state"], domains["clearance-inputs"]["state"],
                          domains["clearance-inputs"]["clearance_check"]["evaluated"],
                          domains["embedded-pads"]["association_count"]), ("MATCH", "MATCH", False, 8))
        old_code, old_cold = self._cold("--require", "clearance-inputs", "--clearance-rules", missing_path)
        reference = json.loads(json.dumps(domains["clearance-inputs"]))
        self.assertEqual((old_code, self._domains(old_cold)["clearance-inputs"]), (0, reference))

    def test_duplicate_rule_option_fails_in_real_entry_before_opening_a_source(self):
        # Both explicit filenames are unavailable: this must be a duplicate
        # argument error, not a later missing-file or measurement report.
        args = ("native-files", "inspect", "--entry", self.pad.entry, "--page", self.pad.page,
                "--pcb", self.pad.pcb, "--identity", self.pad.identity, "--evidence", self.pad.evidence,
                "--require", "saved-clearance", "--clearance-rules", self.rule.with_name("first-missing.json"),
                "--clearance-rules", self.rule.with_name("second-missing.json"))
        run = subprocess.run((sys.executable, "-B", "-X", "utf8", "-m", "forgepcb", *map(str, args)),
                             cwd=Path(__file__).resolve().parents[1], capture_output=True,
                             encoding="utf-8", check=False, timeout=40)
        self.assertEqual((run.returncode, run.stdout), (2, ""))
        self.assertIn("至多显式指定一次", run.stderr)

    def test_no_rule_path_and_old_rule_do_not_promote_saved_check_or_suppress_local_facts(self):
        flags = ("--require", "saved-clearance", "--require", "board-frame", "--require", "embedded-pads")
        for args, reason in (((), "INDEPENDENT_CLEARANCE_RULES_MISSING"),
                             (("--clearance-rules", self.rule), "CLEARANCE_RULE_SCOPE_UNVERIFIED")):
            with self.subTest(rule=reason):
                if args:
                    self._rules(older=True)
                code, body = self._cold(*flags, *args)
                domains = self._domains(body)
                self.assertEqual((code, body["state"], body["identity_state"], domains["board-frame"]["state"],
                                  domains["embedded-pads"]["state"], domains["embedded-pads"]["association_count"]),
                                 (1, "OBSERVED", "MATCH", "MATCH", "MATCH", 8))
                self._scoped_issue(domains["saved-clearance"], reason)

    def test_misassigned_rule_source_is_local_and_native_board_still_verified(self):
        # Original PCB is not a rule either. The existing file-type gate
        # may reject this before the optional alias classifier can run.
        for path in (self.pad.outline, self.pad.evidence, self.pad.pcb):
            with self.subTest(source=path.name):
                code, body = self._cold("--require", "saved-clearance", "--require", "embedded-pads",
                                        "--clearance-rules", path)
                domains = self._domains(body)
                self.assertEqual((code, body["state"], body["identity_state"], domains["embedded-pads"]["state"]),
                                 (1, "OBSERVED", "MATCH", "MATCH"))
                scope = domains["saved-clearance"]
                if path == self.pad.pcb:
                    self.assertEqual((scope["state"], scope["rule_evidence"]["state"],
                                      scope["clearance_check"]["evaluated"]), ("UNVERIFIED", "UNVERIFIED", False))
                    self.assertTrue(any(row["input"] == "clearance_rules" for row in scope["issues"]))
                else:
                    self._scoped_issue(scope, "optional_consumer_source_alias")

    def test_rule_and_requested_report_cannot_share_original_but_unused_report_does_not_interfere(self):
        paths = ("--clearance-rules", self.rule, "--verification-report", self.rule)
        order = ("--require", "saved-clearance", "--require", "embedded-pads")
        base_code, base = self._cold(*order, "--clearance-rules", self.rule)
        bound = self._domains(base)["saved-clearance"]["rule_evidence"]
        self.assertEqual((bound["state"], bound["source"]["source_id"], bound["source"]["sha256"]),
                         ("BOUND", "held-test-rules", sha256(self.rule.read_bytes()).hexdigest()))
        unused_code, unused = self._cold(*order, *paths)
        self.assertEqual((base_code, self._domains(base)), (unused_code, self._domains(unused)))
        code, used = self._cold(*order, "--require", "assembly-tables", *paths)
        domains = self._domains(used)
        self.assertEqual((code, used["state"], domains["embedded-pads"]["state"]), (1, "OBSERVED", "MATCH"))
        self._scoped_issue(domains["saved-clearance"], "optional_consumer_source_alias")
        self.assertEqual(domains["assembly-tables"]["state"], "UNVERIFIED")

    def test_different_paths_still_require_independent_rule_and_report_origin(self):
        report = self.rule.with_name("not-a-verification-report.json")
        manifest = json.loads(self.pad.evidence.read_bytes())
        flags = ("--require", "saved-clearance", "--require", "assembly-tables",
                 "--require", "embedded-pads", "--clearance-rules", self.rule, "--verification-report", report)
        rule = manifest["clearance_rules"]
        # These are purposively unsupported report originals, not asserted
        # genuine reports. Whether the report can verify is a separate lane.
        report.write_bytes(common._json({"ordinary_fixture_note": "not a verification report"}))
        self.assertNotEqual(report.read_bytes(), self.rule.read_bytes())
        manifest["verification_report"] = common.A22NativeFilesCombinedTests._ref(report, "distinct-fixture-note")
        self.pad.evidence.write_bytes(common._json(manifest))
        _, separate = self._cold(*flags)
        domains = self._domains(separate)
        self.assertEqual((domains["saved-clearance"]["rule_evidence"]["state"],
                          domains["assembly-tables"]["state"]), ("BOUND", "UNVERIFIED"))

        for common_id, common_digest in ((True, False), (False, True)):
            with self.subTest(same_source=common_id, same_digest=common_digest):
                if common_digest:
                    report.write_bytes(self.rule.read_bytes())
                manifest["verification_report"] = common.A22NativeFilesCombinedTests._ref(
                    report, rule["source_id"] if common_id else "distinct-fixture-note")
                self.pad.evidence.write_bytes(common._json(manifest))
                self.assertNotEqual(report, self.rule)
                code, held = self._cold(*flags)
                domains = self._domains(held)
                self.assertEqual((code, held["state"], domains["embedded-pads"]["state"],
                                  domains["assembly-tables"]["state"]),
                                 (1, "OBSERVED", "MATCH", "UNVERIFIED"))
                self._scoped_issue(domains["saved-clearance"], "clearance_rules_source_not_independent")

    def test_selected_rule_replaced_after_capture_retires_the_report(self):
        selected = native_files._selected_bytes
        seen = []

        def capture_then_replace(root, name, stamp, *, limit):
            data = selected(root, name, stamp, limit=limit)
            if root / name == self.rule:
                seen.append(data)
                if len(seen) == 1:
                    # A real editor save between the two ordinary reads, not
                    # altered checker output or a fabricated return state.
                    replacement = self.rule.with_name("independent-clearance-replacement.json")
                    replacement.write_bytes(data + b"\n")
                    replacement.replace(self.rule)
            return data

        with patch.object(native_files, "_selected_bytes", side_effect=capture_then_replace):
            result = self._service(("saved-clearance", "embedded-pads"), clearance_rules_path=self.rule)
        self.assertTrue(seen)
        self.assertEqual((result["state"], result["strict"]["state"]), ("HOLD", "UNVERIFIED"))
        self._scoped_issue(self._domains(result)["saved-clearance"], "consumer_input_drifted")
