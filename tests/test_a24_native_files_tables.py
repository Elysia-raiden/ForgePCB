"""A24 public synthetic cold negatives: no table proof from a current file read."""

import json
from unittest import TestCase
from unittest.mock import patch

from forgepcb import native_file_strict, native_files
import test_a22_native_files_combined as previous
import test_a23_assembly_cli as existing


class A24NativeFilesTablesTests(TestCase):
    def setUp(self):
        self.assembly = existing.A23AssemblyCliTests()
        self.addCleanup(self.assembly.doCleanups)
        self.assembly.setUp()
        self.scene = self.assembly.fixture
        self.report = self.scene.witness / "verification.json"
        self.table = self.scene.witness / "supplied positions.tsv"
        self.table.write_bytes("existing non-evidence fixture\r\n".encode("utf-16"))

    def cold(self, *args, domains=("assembly-tables",)):
        before = self.scene._freeze()
        required = [value for domain in domains for value in ("--require", domain)]
        code, body = self.scene._cold(*self.scene._arguments(), *args, *required)
        self.assertEqual(before, self.scene._freeze())
        return code, body, {r["domain"]: r for r in body.get("strict", {}).get("domains", ())}

    def add_report_reference(self, *, change_scope=False):
        evidence = json.loads(self.scene.evidence.read_bytes())
        evidence["verification_report"] = self.scene._ref(self.report, "synthetic-negative-only")
        if change_scope:
            evidence["revision"] = "different-cut"
        self.scene.evidence.write_bytes(previous._json(evidence))

    def test_absent_report_leaves_tables_unverified_but_preserves_known_assembly(self):
        for requested in (("assembly", "assembly-tables"), ("assembly-tables", "assembly")):
            code, body, domains = self.cold("--verification-report", self.report, "--positions", self.table,
                                            domains=requested)
            self.assertEqual((code, body["identity_state"], domains["assembly"]["state"],
                              domains["assembly-tables"]["state"]), (1, "MATCH", "MATCH", "UNVERIFIED"))
            issue = domains["assembly-tables"]["issues"][0]
            self.assertEqual(issue["input"], "verification_report")
            self.assertIn("report", issue["reason"])
            self.assertIn("physical_assembly", domains["assembly-tables"]["outside_scope"])

    def test_declared_conflict_is_not_hidden_by_missing_report_or_position_proof(self):
        self.assembly.declaration["parts"][0]["footprint"]["name"] = "PKG-DECLARATION-WRONG"
        self.assembly._store()
        code, body, domains = self.cold(domains=("saved-position-tables", "assembly-tables", "assembly"))
        self.assertEqual((code, body["strict"]["state"], body["strict"]["summary"]["first"]["domain"]),
                         (1, "MISMATCH", "assembly"))
        self.assertEqual({key: item["state"] for key, item in domains.items()},
                         {"saved-position-tables": "UNVERIFIED", "assembly-tables": "UNVERIFIED",
                          "assembly": "MISMATCH"})
        position_issues = domains["saved-position-tables"]["issues"]
        self.assertEqual({item["input"] for item in position_issues}, {"verification_report", "observations"})

    def test_presence_is_not_independent_binding_or_supported_report(self):
        self.report.write_bytes(self.scene.netlists[0].read_bytes())  # deliberately the wrong kind of original
        code, _, domains = self.cold("--verification-report", self.report, "--positions", self.table)
        issue = domains["assembly-tables"]["issues"][0]
        self.assertEqual((code, issue["state"], issue["reason"]), (1, "UNVERIFIED", "missing_report_binding"))
        self.add_report_reference()
        code, _, domains = self.cold("--verification-report", self.report)
        issue = domains["assembly-tables"]["issues"][0]
        self.assertEqual((code, issue["state"], issue["reason"]),
                         (1, "UNVERIFIED", "unverified_fabrication_report"))

    def test_wrong_current_evidence_cut_points_to_common_record(self):
        self.report.write_bytes(self.scene.netlists[0].read_bytes())
        self.add_report_reference(change_scope=True)
        code, _, domains = self.cold("--verification-report", self.report)
        issue = domains["assembly-tables"]["issues"][0]
        self.assertEqual((code, issue["input"], issue["reason"]),
                         (1, "evidence", "consumer_evidence_scope_unverified"))

    def test_optional_report_cannot_alias_and_revoke_valid_assembly_intent(self):
        code, _, domains = self.cold("--verification-report", self.scene.intent,
                                     domains=("assembly-tables", "assembly"))
        self.assertEqual((code, domains["assembly"]["state"], domains["assembly-tables"]["state"]),
                         (1, "MATCH", "UNVERIFIED"))
        issue, = domains["assembly-tables"]["issues"]
        self.assertEqual((issue["input"], issue["reason"]),
                         ("verification_report", "optional_consumer_source_alias"))

    def test_optional_outline_alias_does_not_revoke_valid_shared_evidence(self):
        code, _, domains = self.cold("--board-outline", self.scene.evidence,
                                     domains=("assembly", "embedded-pads"))
        self.assertEqual(code, 1)  # This existing fixture has no complete embedded pad scope.
        self.assertEqual(domains["assembly"]["state"], "MATCH")
        pad = domains["embedded-pads"]
        self.assertEqual(pad["separate_checks"]["board_frame"], "UNVERIFIED")
        self.assertIn("optional_consumer_source_alias", {issue["code"] for issue in pad["other_gaps"]})

    def test_wrong_domains_do_not_open_table_or_report_and_default_is_unchanged(self):
        self.report.write_bytes(self.scene.netlists[0].read_bytes())
        self.add_report_reference()
        self.assertEqual(self.cold(domains=())[:2],
                         self.cold("--verification-report", self.report, "--positions", self.table, domains=())[:2])
        entry, pcb, first, second = self.scene.entries
        files = native_files.NativeFileSet(entry, (second, first), pcb)
        with patch.object(native_files, "_aux_source", wraps=native_files._aux_source) as watched:
            actual = native_file_strict.inspect(files, required=("assembly",), identity_path=self.scene.identity,
                evidence_path=self.scene.evidence, pin_inventory_path=self.scene.pins,
                assembly_intent_path=self.scene.intent, verification_report_path=self.report,
                positions_path=self.table)
            self.assertEqual(actual["strict"]["state"], "MATCH")
            visited = {call.args[0] for call in watched.call_args_list}
            self.assertNotIn(self.report, visited)
            self.assertNotIn(self.table, visited)
        with patch.object(native_files, "_aux_source", wraps=native_files._aux_source) as watched:
            actual = native_file_strict.inspect(files, required=("assembly-tables",), identity_path=self.scene.identity,
                evidence_path=self.scene.evidence, assembly_intent_path=self.scene.intent,
                verification_report_path=self.report, positions_path=self.table)
            self.assertEqual(actual["strict"]["state"], "UNVERIFIED")
            self.assertIn(self.report, {call.args[0] for call in watched.call_args_list})
            self.assertNotIn(self.table, {call.args[0] for call in watched.call_args_list})

    def test_report_changes_inside_read_fence_withholds_result(self):
        self.report.write_bytes(self.scene.netlists[0].read_bytes())
        self.add_report_reference()
        entry, pcb, first, second = self.scene.entries
        files = native_files.NativeFileSet(entry, (first, second), pcb)
        original = native_files._still_current

        def changed(stored):
            if stored[1] == self.report.name:
                self.report.write_bytes(self.scene.netlists[1].read_bytes())
            return original(stored)

        with patch.object(native_files, "_still_current", side_effect=changed):
            result = native_file_strict.inspect(files, required=("assembly-tables",), identity_path=self.scene.identity,
                 evidence_path=self.scene.evidence, assembly_intent_path=self.scene.intent,
                 verification_report_path=self.report)
        issue = result["strict"]["summary"]["first"]
        self.assertEqual((result["state"], issue["state"], issue["reason"], issue["input"]),
                         ("HOLD", "UNVERIFIED", "consumer_input_drifted", "verification_report"))


class A24ExistingTableFixtureNegatives(TestCase):
    """Existing offline exporter double only, never a joint or CAM positive."""
    def setUp(self):
        from dataclasses import asdict
        import test_a24_native_assembly_reconcile as prior
        self.held = prior.NativeAssemblyReconcileTests()
        self.addCleanup(self.held.doCleanups)
        self.held.setUp()
        cut = self.held.snapshot
        identity = cut.matched_identity
        self.id_path = self.held.root / "custody-identity.json"
        self.ev_path = self.held.root / "custody-evidence.json"
        self.id_path.write_bytes(previous._json({"format": "forgepcb.native-files-identity/1", **asdict(identity)}))
        self.output = self.held.root / "out"
        self.design = self.held.root / "candidate" / "design.json"
        self.witness = self.output / "verification.json"
        self.scope = dict(format="forgepcb.native-files-consumer-evidence/1",
                          project_id=identity.project_id, revision=identity.revision,
                          native_fingerprint=cut.observed_fingerprint, editor="4.1.128",
                          frame=None, pin_inventory=None, netlists=None,
                          assembly_intent=previous.A22NativeFilesCombinedTests._ref(self.design, "held-design"))
        self.arguments = ("--entry", self.held.root / "candidate/project/folder.eprj3",
                          "--page", self.held.root / "candidate/project/sheet.esch2",
                          "--pcb", self.held.root / "candidate/project/saved.epcb2",
                          "--identity", self.id_path, "--evidence", self.ev_path,
                          "--assembly-intent", self.design)
        self.table_flags = ("--bom", "--positions", "--assembly-bom", "--assembly-positions")
        self.table_roles = ("bom.tsv", "positions.tsv", "assembly-bom.tsv", "assembly-positions.tsv")

    def run_cli(self, report, assets):
        import subprocess
        import sys
        from pathlib import Path
        self.scope["verification_report"] = previous.A22NativeFilesCombinedTests._ref(report, "held-fixture-report")
        self.ev_path.write_bytes(previous._json(self.scope))
        before = self.held.bytes_and_mtimes()
        run = subprocess.run((sys.executable, "-B", "-X", "utf8", "-m", "forgepcb", "native-files", "inspect",
            *map(str, self.arguments), "--verification-report", str(report), *map(str, assets),
            "--require", "assembly-tables"), cwd=Path(__file__).resolve().parents[1], capture_output=True,
            text=True, encoding="utf-8", check=False, timeout=40)
        self.assertEqual(run.stderr, "")
        self.assertEqual(before, self.held.bytes_and_mtimes())
        [result] = json.loads(run.stdout)["strict"]["domains"]
        return run.returncode, result

    def test_genuine_older_fixture_report_is_rejected_with_current_table_paths(self):
        _, _, _, _, older = self.held.original.evidence("fixed-other-synthetic-version", bottom_x=85)
        assets = [arg for key, role in zip(self.table_flags, self.table_roles) for arg in (key, self.output / role)]
        code, result = self.run_cli(older / "verification.json", assets)
        issue, = result["issues"]
        self.assertEqual((code, result["state"], issue["reason"], issue["input"], result["tables"]),
                         (1, "MISMATCH", "candidate_version_mismatch", "verification_report", []))

    def test_missing_one_original_is_not_matching_other_bound_rows(self):
        assets = [arg for key, role in zip(self.table_flags[:3], self.table_roles[:3])
                  for arg in (key, self.output / role)]
        code, result = self.run_cli(self.witness, assets)
        issue, = result["issues"]
        self.assertEqual((code, result["state"], issue["reason"], issue["input"]),
                         (1, "UNVERIFIED", "missing_table", "assembly-positions.tsv"))
        self.assertEqual([row["binding"] for row in result["tables"]],
                         ["MATCH", "MATCH", "MATCH", "UNVERIFIED"])

    def test_same_file_given_two_roles_withholds_both_without_masking_other_rows(self):
        assets = ("--bom", self.output / "bom.tsv", "--assembly-bom", self.output / "bom.tsv",
                  "--positions", self.output / "positions.tsv",
                  "--assembly-positions", self.output / "assembly-positions.tsv")
        code, result = self.run_cli(self.witness, assets)
        self.assertEqual((code, result["state"]), (1, "UNVERIFIED"))
        self.assertEqual({(row["input"], row["reason"]) for row in result["issues"]},
                         {("bom.tsv", "assembly_table_role_or_source_unverified"),
                          ("assembly-bom.tsv", "assembly_table_role_or_source_unverified")})
        self.assertEqual([row["binding"] for row in result["tables"]],
                         ["UNVERIFIED", "MATCH", "UNVERIFIED", "MATCH"])

    def test_table_resave_inside_shared_capture_withholds_transient_comparison(self):
        self.scope["verification_report"] = previous.A22NativeFilesCombinedTests._ref(
            self.witness, "held-fixture-report")
        self.ev_path.write_bytes(previous._json(self.scope))
        root = self.held.root / "candidate/project"
        files = native_files.NativeFileSet(root / "folder.eprj3", (root / "sheet.esch2",),
                                           root / "saved.epcb2")
        positions = self.output / "positions.tsv"
        read = native_files._selected_bytes
        changed = False

        def resave(selected_root, name, stamp, *, limit):
            nonlocal changed
            data = read(selected_root, name, stamp, limit=limit)
            if name == positions.name and not changed:
                positions.write_bytes(data + b"\r\x00\n\x00")
                changed = True
            return data

        with patch.object(native_files, "_selected_bytes", side_effect=resave):
            result = native_file_strict.inspect(files, required=("assembly-tables",),
                identity_path=self.id_path, evidence_path=self.ev_path, assembly_intent_path=self.design,
                verification_report_path=self.witness, positions_path=positions,
                bom_path=self.output / "bom.tsv", assembly_bom_path=self.output / "assembly-bom.tsv",
                assembly_positions_path=self.output / "assembly-positions.tsv")
        self.assertTrue(changed)
        issue = result["strict"]["summary"]["first"]
        self.assertEqual((result["state"], result["strict"]["state"], issue["reason"], issue["input"]),
                         ("HOLD", "UNVERIFIED", "consumer_input_drifted", "positions.tsv"))
        self.assertNotIn("tables", result["strict"]["domains"][0])
