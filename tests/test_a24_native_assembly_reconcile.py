"""Domain only: existing plane fixtures, not a joined native or CAM acceptance."""

from dataclasses import replace
from hashlib import sha256
import unittest
from unittest.mock import patch

from forgepcb import assembly_reconcile, native_files
from forgepcb.native_file_assembly_reconcile import (
    CapturedAssemblyTable, PinnedVerificationReport, TABLE_ROLES,
    bound_table_roles, read_reconciliation, report_is_usable,
)
from forgepcb.native_file_endpoints import PinnedAssemblyIntent
import test_assembly_reconcile as fixture


class NativeAssemblyReconcileTests(unittest.TestCase):
    def setUp(self):
        original = fixture.AssemblyReconcileTests()
        original.setUp()
        self.addCleanup(original.doCleanups)
        self.original = original
        design, tables, report, fixed, out = original.evidence()
        # This existing producer uses a CAM response double. Independent test
        # custody holds its output bytes, not new reports for another fixture.
        root = out.parent/"candidate"/"project"
        selected = native_files.NativeFileSet(root/"folder.eprj3", (root/"sheet.esch2",), root/"saved.epcb2")
        files = tuple(native_files.ExpectedNativeFile(path.name, role, uid, sha256(path.read_bytes()).hexdigest())
                      for path, role, uid in ((selected.entry, "ENTRY", None),
                                              (selected.pages[0], "SCHEMATIC", "sheet"),
                                              (selected.pcb, "PCB", "pcb")))
        identity = native_files.NativeFileIdentity("synthetic", "retained-first", "synthetic", files)
        found, self.snapshot = native_files._inspect(selected, expected=identity)
        self.assertEqual(found.identity_state, "MATCH")
        self.assertEqual(self.snapshot.observed_fingerprint, fixed["expected_fingerprint"])
        raw = (out.parent/"candidate"/"design.json").read_bytes()
        self.intent = PinnedAssemblyIntent("design-custody", "intent/design.json", raw,
                                           sha256(raw).hexdigest(), identity.revision,
                                           self.snapshot.observed_fingerprint)
        self.report = PinnedVerificationReport("report-custody", "report/verification.json", report,
                                               fixed["expected_report_sha256"], identity.project_id,
                                               identity.revision, self.snapshot.observed_fingerprint)
        self.tables = tuple(CapturedAssemblyTable(role, "tables/"+role, tables[role]) for role in TABLE_ROLES)
        self.design, self.fixed = design, fixed
        self.root = out.parent

    def read(self, **overrides):
        wanted = dict(assembly_intent=self.intent, verification_report=self.report, tables=self.tables)
        return read_reconciliation(self.snapshot, **(wanted | overrides))

    def test_existing_legacy_report_reuses_exact_originals_and_only_reconciles_tables(self):
        before = self.bytes_and_mtimes()
        self.assertTrue(report_is_usable(self.snapshot, self.report))
        self.assertEqual(bound_table_roles(self.snapshot, self.report), TABLE_ROLES)
        with patch.object(assembly_reconcile, "reconcile", wraps=assembly_reconcile.reconcile) as consumer:
            got = self.read()
        consumer.assert_called_once_with(
            self.design, {item.role: item.data for item in self.tables}, report=self.report.data, **self.fixed)
        self.assertEqual((got["status"], got["state"], got["scope"]),
                         ("MATCH", "MATCH", "caller_retained_assembly_tables_only"))
        self.assertFalse(got["authorizes_manufacturing"])
        self.assertEqual([r["rows"] for r in got["tables"]], [5, 5, 2, 2])
        self.assertEqual({r["designator"] for r in got["exclusions"]}, {"R9", "C2", "TP3"})
        self.assertEqual(self.bytes_and_mtimes(), before)

    def test_missing_report_external_binding_and_external_cut_never_parse_a_table(self):
        # A real existing fixture's board summary is not a verification
        # report even if it was itself independently retained.
        summary = (self.root/"candidate"/"board.json").read_bytes()
        cases = ((None, "UNVERIFIED", "independent_verification_report_missing"),
                 (replace(self.report, expected_sha256=None), "UNVERIFIED",
                  "independent_verification_report_binding_missing"),
                 (replace(self.report, revision="some-other-retained-cut"), "UNVERIFIED",
                  "verification_report_source_or_cut_unverified"),
                 (replace(self.report, data=self.report.data+b"\n"), "MISMATCH", "report_digest_mismatch"),
                 (replace(self.report, data=summary, expected_sha256=sha256(summary).hexdigest()), "UNVERIFIED",
                  "unverified_fabrication_report"))
        for supplied, state, reason in cases:
            with self.subTest(reason=reason), patch.object(assembly_reconcile, "_read_table") as parse:
                self.assertFalse(report_is_usable(self.snapshot, supplied))
                self.assertEqual(bound_table_roles(self.snapshot, supplied), ())
                got = self.read(verification_report=supplied)
                self.assertEqual(got["state"], state)
                self.assertEqual(got["issues"][0]["reason"], reason)
                self.assertEqual(got["issues"][0]["input"], "verification_report")
                self.assertEqual(got["tables"], ())
                parse.assert_not_called()

    def test_genuine_other_version_cannot_borrow_current_captured_fingerprint(self):
        another, _, old_report, fixed, out = self.original.evidence("other-save", reorder=True)
        self.assertNotEqual(another["revision"], self.snapshot.observed_fingerprint)
        stale = replace(self.report, data=old_report, expected_sha256=fixed["expected_report_sha256"])
        with patch.object(assembly_reconcile, "_read_table") as parse:
            self.assertFalse(report_is_usable(self.snapshot, stale))
            result = self.read(verification_report=stale)
            self.assertEqual(result["state"], "MISMATCH")
            self.assertEqual(result["issues"][0]["reason"], "candidate_version_mismatch")
            self.assertEqual(result["issues"][0]["file"], stale.location)
            self.assertEqual(result["tables"], ())
            parse.assert_not_called()

        raw = (out.parent/"candidate"/"design.json").read_bytes()
        with patch.object(assembly_reconcile, "_read_table") as parse:
            result = self.read(assembly_intent=replace(self.intent, data=raw, expected_sha256=sha256(raw).hexdigest()))
            self.assertEqual(result["state"], "MISMATCH")
            self.assertEqual((result["issues"][0]["input"], result["issues"][0]["file"]),
                             ("assembly_intent", self.intent.location))
            parse.assert_not_called()

    def test_missing_table_is_unknown_and_does_not_hide_a_distinct_mismatch(self):
        incomplete = tuple(item for item in self.tables if item.role != "bom.tsv")
        got = self.read(tables=incomplete)
        self.assertEqual(got["state"], "UNVERIFIED")
        missing, = got["issues"]
        self.assertEqual((missing["input"], missing["file"], missing["reason"]), ("bom.tsv", None, "missing_table"))
        changed = tuple(
            replace(item, data=item.data.decode("utf-16").replace("\tB\t270\t", "\tB\t90\t").encode("utf-16"))
            if item.role == "assembly-positions.tsv" else item for item in incomplete)
        got = self.read(tables=changed)
        self.assertEqual(got["state"], "MISMATCH")
        issues = {item["reason"]: item for item in got["issues"]}
        self.assertEqual(issues["missing_table"]["state"], "UNVERIFIED")
        change = issues["rotation_mismatch"]
        self.assertEqual((change["state"], change["input"], change["file"], change["object_ref"], change["object_id"]),
                         ("MISMATCH", "assembly-positions.tsv", "tables/assembly-positions.tsv", "J1", "native:1"))
        self.assertGreater(change["line"], 1)
        self.assertEqual(next(row["binding"] for row in got["tables"] if row["table"] == "assembly-positions.tsv"),
                         "MISMATCH")

    def test_ambiguous_slots_do_not_hide_unrelated_position_disagreement_in_either_order(self):
        full_bom, positions, machine_bom, machine_positions = self.tables
        changed_positions = replace(
            machine_positions,
            data=machine_positions.data.decode("utf-16").replace("\tB\t270\t", "\tB\t90\t").encode("utf-16"))
        duplicate = replace(full_bom, location="tables/another-bom.tsv")
        aliased = replace(machine_bom, location=full_bom.location)
        for rows, quarantine, read in (
            ((full_bom, duplicate, positions, machine_bom, changed_positions),
             {"bom.tsv"}, {positions.data, machine_bom.data, changed_positions.data}),
            ((full_bom, positions, aliased, changed_positions),
             {"bom.tsv", "assembly-bom.tsv"}, {positions.data, changed_positions.data}),
        ):
            prior = None
            for ordering in (rows, rows[::-1]):
                with self.subTest(quarantine=quarantine, reversed=ordering is not rows), patch.object(
                    assembly_reconcile, "_read_table", wraps=assembly_reconcile._read_table) as parser:
                    got = self.read(tables=ordering)
                    self.assertEqual((got["state"], got["status"]), ("MISMATCH", "MISMATCH"))
                    self.assertEqual({call.args[0] for call in parser.call_args_list}, read)
                    self.assertEqual(len(parser.call_args_list), len(read))
                    self.assertEqual({row["input"] for row in got["issues"] if
                                      row["reason"] == "assembly_table_role_or_source_unverified"}, quarantine)
                    self.assertTrue(all(row["binding"] == "UNVERIFIED" for row in got["tables"]
                                        if row["table"] in quarantine))
                    location, = [row for row in got["issues"] if row["reason"] == "rotation_mismatch"]
                    self.assertEqual((location["input"], location["state"], location["object_id"]),
                                     ("assembly-positions.tsv", "MISMATCH", "native:1"))
                    if prior is not None:
                        self.assertEqual(got, prior)
                    prior = got

    def bytes_and_mtimes(self):
        return {row.relative_to(self.root).as_posix(): (row.read_bytes(), row.stat().st_mtime_ns)
                for row in self.root.rglob("*") if row.is_file()}
