"""真实 fabrication 输出边界；只用预有合成工程及外部 CAM 替身。"""
from copy import deepcopy
import csv
from hashlib import sha256
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from forgepcb import assembly_reconcile as audit, fabrication
import test_assembly_export as fixture


_NAMES = ("bom.tsv", "positions.tsv", "assembly-bom.tsv", "assembly-positions.tsv")


def text_rows(raw):
    reader = csv.DictReader(io.StringIO(raw.decode("utf-16"), newline=""), delimiter="\t", strict=True)
    return list(reader.fieldnames), list(reader)


def table(fields, rows):
    stream = io.StringIO(newline="")
    writer = csv.DictWriter(stream, fieldnames=fields, delimiter="\t")
    writer.writeheader()
    writer.writerows(rows)
    return stream.getvalue().encode("utf-16")


class AssemblyReconcileTests(TestCase):
    export = fixture.AssemblyExportTests.export

    def setUp(self):
        sandbox = TemporaryDirectory()
        self.addCleanup(sandbox.cleanup)
        self.root = Path(sandbox.name)

    def evidence(self, label="base", rows=fixture.MIXED, **changes):
        case = self.root / label
        out, actual_report = self.export(case, rows, bottom=True, **changes)
        design = json.loads((case / "candidate/design.json").read_bytes())
        report = (out / "verification.json").read_bytes()
        tables = {filename: (out / filename).read_bytes() for filename in _NAMES}
        self.assertEqual({name: sha256(raw).hexdigest() for name, raw in tables.items()},
                         {name: actual_report["files"][name] for name in _NAMES})
        return design, tables, report, dict(expected_fingerprint=design["revision"],
                                            expected_report_sha256=sha256(report).hexdigest()), out

    def test_actual_bom_cpl_and_policy_match_without_presuming_manufacturing(self):
        design, tables, report, fixed, out = self.evidence()
        before = deepcopy(design)
        checked = audit.reconcile(design, tables, report=report, **fixed)
        self.assertEqual(checked["status"], "MATCH")
        self.assertFalse(checked["authorizes_manufacturing"])
        self.assertEqual(checked["issues"], ())
        self.assertEqual({r["table"]: (r["binding"], r["rows"]) for r in checked["tables"]},
                         {"bom.tsv": ("MATCH", 5), "positions.tsv": ("MATCH", 5),
                          "assembly-bom.tsv": ("MATCH", 2), "assembly-positions.tsv": ("MATCH", 2)})
        self.assertEqual({(r["designator"], r["state"], r["installation"]) for r in checked["exclusions"]},
                         {("R9", "FIT", "hand"), ("C2", "DNP", None), ("TP3", "PAD", None)})
        self.assertEqual({p.name: p.read_bytes() for p in out.iterdir() if p.name in tables}, tables)
        self.assertEqual((out / "verification.json").read_bytes(), report)
        self.assertEqual(design, before)

    def test_actual_producer_reordered_rows_and_columns_and_equivalent_bottom_units_pass(self):
        base_fragment = fixture.fragment

        def reordered(*args, **options):
            design, files = base_fragment(*args, **options)
            for filename, data in files.items():
                fields, rows = text_rows(data)
                if filename == "positions.tsv":
                    bottom = next(r for r in rows if r["Layer"] == "B")
                    bottom.update({"Rotation": "-90", "Mid X": "100mil", "Mid Y": "1270000nm"})
                # 旧表可不带 UID 列；本次仍由真实同版保存证据与报告绑定身份。
                fields.remove("Unique ID")
                for row in rows:
                    del row["Unique ID"]
                files[filename] = table(fields[::-1], rows[::-1])
            return design, files

        with patch.object(fixture, "fragment", side_effect=reordered), \
                patch.object(fabrication, "assembly_plan", wraps=fabrication.assembly_plan) as plan:
            design, tables, report, fixed, _ = self.evidence("reordered")
            plan.resolve.assert_called_once()
        _, machine_positions = text_rows(tables["assembly-positions.tsv"])
        self.assertEqual([r["Designator"] for r in machine_positions], ["J1", "L4"])
        self.assertEqual(machine_positions[0]["Rotation"], "-90")
        self.assertNotIn("Unique ID", machine_positions[0])
        self.assertEqual(audit.reconcile(design, tables, report=report, **fixed)["status"], "MATCH")

    def test_missing_duplicates_unintended_fit_pad_dnp_and_bottom_mirror_are_all_located(self):
        design, tables, report, fixed, _ = self.evidence()
        bom_fields, bom = text_rows(tables["bom.tsv"])
        cpl_fields, positions = text_rows(tables["assembly-positions.tsv"])
        fixture_rows = {r["Designator"]: r for r in bom}
        j1 = fixture_rows["J1"]
        changed = tables | {
            "assembly-bom.tsv": table(bom_fields, (j1, j1, fixture_rows["R9"],
                                                   fixture_rows["C2"], fixture_rows["TP3"])),
            "assembly-positions.tsv": table(cpl_fields, [
                r | ({"Rotation": "90", "Mid X": "-100mil"} if r["Designator"] == "J1" else {"Layer": "B"})
                for r in positions]),
        }
        result = audit.reconcile(design, changed, report=report, **fixed)
        self.assertEqual(result["status"], "MISMATCH")  # Diagnostics on changed bytes are not attested.
        self.assertFalse(result["authorizes_manufacturing"])
        issues = {(i["table"], i["reason"], i.get("designator")) for i in result["issues"]}
        self.assertTrue({
            ("assembly-bom.tsv", "table_digest_mismatch", None),
            ("assembly-bom.tsv", "missing_part", "L4"),
            ("assembly-bom.tsv", "duplicate_designator", "J1"),
            ("assembly-bom.tsv", "duplicate_identity", "J1"),
            ("assembly-bom.tsv", "unexpected_hand", "R9"),
            ("assembly-bom.tsv", "unexpected_dnp", "C2"),
            ("assembly-bom.tsv", "unexpected_pad", "TP3"),
            ("assembly-positions.tsv", "rotation_mismatch", "J1"),
            ("assembly-positions.tsv", "position_mismatch", "J1"),
            ("assembly-positions.tsv", "layer_mismatch", "L4"),
        }.issubset(issues), issues)
        self.assertEqual({row["table"] for row in result["tables"] if row["binding"] == "MISMATCH"},
                         {"assembly-bom.tsv", "assembly-positions.tsv"})
        self.assertFalse(any(i["table"] in ("bom.tsv", "positions.tsv") for i in result["issues"]))

    def test_identical_table_rows_do_not_authenticate_a_different_candidate(self):
        design, tables, report, fixed, _ = self.evidence()
        another, same_tables, old_report, old_fixed, _ = self.evidence("different-save", reorder=True)
        self.assertNotEqual(another["revision"], design["revision"])
        self.assertEqual(tables, same_tables)
        with patch.object(audit, "_read_table") as reader:
            result = audit.reconcile(design, same_tables, report=old_report,
                                     **(fixed | {"expected_report_sha256": old_fixed["expected_report_sha256"]}))
            self.assertEqual(result["issues"], (dict(reason="candidate_version_mismatch"),))
            reader.assert_not_called()
        wrong = deepcopy(design)
        wrong["variant"] = wrong["assembly"]["variant"] = "different-variant"
        self.assertEqual(audit.reconcile(wrong, tables, report=report, **fixed)["issues"],
                         (dict(reason="manifest_assembly_intent_mismatch"),))

    def test_swapped_file_from_other_valid_candidate_has_digest_and_geometry_errors(self):
        design, tables, report, fixed, _ = self.evidence()
        _, other_tables, _, _, _ = self.evidence("translated", bottom_x=85)
        self.assertNotEqual(tables["assembly-positions.tsv"], other_tables["assembly-positions.tsv"])
        altered = tables | {"assembly-positions.tsv": other_tables["assembly-positions.tsv"]}
        result = audit.reconcile(design, altered, report=report, **fixed)
        self.assertEqual(result["status"], "MISMATCH")
        self.assertEqual({(i["table"], i["reason"]) for i in result["issues"]},
                         {("assembly-positions.tsv", "table_digest_mismatch"),
                          ("assembly-positions.tsv", "position_mismatch"),
                          ("assembly-positions.tsv", "native_row_mismatch")})

    def test_legitimate_empty_machine_tables_are_different_from_missing_tables(self):
        design, tables, report, fixed, _ = self.evidence(rows=fixture.MIXED[1:4], label="only-excluded")
        same = audit.reconcile(design, tables, report=report, **fixed)
        self.assertEqual(same["status"], "MATCH")
        self.assertEqual({r["table"]: r["rows"] for r in same["tables"] if r["table"].startswith("assembly-")},
                         {"assembly-bom.tsv": 0, "assembly-positions.tsv": 0})
        absent = {k: v for k, v in tables.items() if k != "assembly-bom.tsv"}
        missing = audit.reconcile(design, absent, report=report, **fixed)
        self.assertEqual(missing["status"], "UNKNOWN")
        self.assertEqual(missing["issues"], (dict(table="assembly-bom.tsv", reason="missing_table"),))

    def test_annotation_and_reorder_after_binding_cannot_become_a_matching_report(self):
        design, tables, report, fixed, _ = self.evidence()
        fields, rows = text_rows(tables["assembly-bom.tsv"])
        tampered = tables | {"assembly-bom.tsv": table(fields, rows[::-1])}
        check = audit.reconcile(design, tampered, report=report, **fixed)
        self.assertEqual(check["issues"], (dict(table="assembly-bom.tsv", reason="table_digest_mismatch"),))
        self.assertEqual(check["status"], "MISMATCH")
        with patch.object(audit, "_read_table") as reader:
            wrong = audit.reconcile(design, tables, report=report + b" ", **fixed)
            unknown = audit.reconcile(design, tables, report=None, **fixed)
            self.assertEqual(wrong["issues"], (dict(reason="report_digest_mismatch"),))
            self.assertEqual(unknown["issues"], (dict(reason="missing_report_binding"),))
            reader.assert_not_called()

    def test_stable_identity_quantity_and_malformed_rows_are_not_hidden_by_totals(self):
        design, tables, report, fixed, _ = self.evidence()
        fields, rows = text_rows(tables["assembly-bom.tsv"])
        rows[0]["Unique ID"], rows[1]["Unique ID"] = rows[1]["Unique ID"], rows[0]["Unique ID"]
        rows[0]["Quantity"] = "2"
        fields_cpl, cpl = text_rows(tables["positions.tsv"])
        rows_changed = tables | {"assembly-bom.tsv": table(fields, rows),
                                 "positions.tsv": table(fields_cpl + ["Layer"], cpl)}
        outcome = audit.reconcile(design, rows_changed, report=report, **fixed)
        self.assertEqual(outcome["status"], "MISMATCH")
        self.assertEqual(len([r for r in outcome["issues"] if r["reason"] == "identity_mismatch"]), 2)
        self.assertTrue(any(r["reason"] == "quantity_mismatch" for r in outcome["issues"]))
        self.assertIn(dict(table="positions.tsv", reason="invalid_table"), outcome["issues"])
        self.assertIsNone(next(x["rows"] for x in outcome["tables"] if x["table"] == "positions.tsv"))
