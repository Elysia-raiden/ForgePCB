"""End-to-end coverage of the public read-only assembly-table consumer."""

import json
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from forgepcb import assembly_plan, assembly_reconcile, fabrication, project
from test_assembly_export import fragment
from test_assembly_reconcile import table, text_rows


REFS = ("R102", "R101")
SYNTHETIC_SKU = "FIXTURE-ONLY-42"
TABLES = ("bom.tsv", "positions.tsv", "assembly-bom.tsv", "assembly-positions.tsv")


def payload(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True).encode("utf-8")


def build_case(directory, values, *, supplier=(SYNTHETIC_SKU,SYNTHETIC_SKU),
               reverse=False, fingerprint=None, refs=REFS, identities=None):
    """Bind authored synthetic table bytes to an exact synthetic report; no CAM."""
    directory.mkdir()
    intended = dict(zip(refs, ({"pins":{"1":"a","2":"b"}, "value":value, "package":"DEMO-0805"}
                                for value in values), strict=True))
    design, native = fragment([(ref, "FIT", "machine") for ref in refs], circuit=intended)
    if identities is not None:
        for part, item in zip(design["parts"], reversed(design["assembly"]["items"]), strict=True):
            part["object_id"] = item["object_id"] = identities[part["id"]]
    ver = fingerprint or project.digest([refs, values, supplier, design])
    design.update(revision=ver)
    design["assembly"]["revision"] = ver
    for name, raw in native.items():
        fields, rows = text_rows(raw)
        if identities is not None:
            for row in rows:
                row["Unique ID"] = identities[row["Designator"]]
        if name == "bom.tsv" and supplier is not None:
            fields += ["Supplier Part"]
            numbers = dict(zip(refs, supplier, strict=True))
            for row in rows:
                row["Supplier Part"] = numbers[row["Designator"]]
        if reverse:
            fields, rows = fields[::-1], rows[::-1]
        (directory/name).write_bytes(table(fields, rows))
    tables = {name: (directory/name).read_bytes() for name in native}
    tables.update(fabrication.assembly(directory, design))
    report = payload(dict(scope="timer_export_checks", status="PASS", release="REVIEW",
                          fingerprint=ver, assembly=assembly_plan.resolve(design, fingerprint=ver),
                          assembly_parts=len(refs),
                          files={name: sha256(tables[name]).hexdigest() for name in TABLES}))
    return design, tables, report


class CatalogueIntegrationTests(TestCase):
    def run_public(self, bundle, *, report=None):
        design, tables, bound = bundle
        supplied = bound if report is None else report
        frozen = payload(design), dict(tables), supplied
        found = assembly_reconcile.reconcile(
            design, tables, expected_fingerprint=design["revision"], report=supplied,
            expected_report_sha256=sha256(supplied).hexdigest())
        self.assertEqual((payload(design),tables,supplied), frozen)
        self.assertFalse(found["authorizes_manufacturing"])
        return found

    def test_same_supplier_part_different_values_is_advisory_and_order_independent(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixed = build_case(root/"before",("2.2kΩ","2.2kΩ"))
            changed = build_case(root/"changed",("2.7kΩ","2.2kΩ"))
            reversed_tables = build_case(root/"reordered",("2.7kΩ","2.2kΩ"),reverse=True)
            self.assertEqual(changed[0]["revision"],reversed_tables[0]["revision"])
            self.assertNotEqual(changed[1]["bom.tsv"],reversed_tables[1]["bom.tsv"])
            prior = self.run_public(fixed)
            after = self.run_public(changed)
            reordered = self.run_public(reversed_tables)
            self.assertEqual(self.run_public(fixed), prior)  # same restored cut
            self.assertEqual(self.run_public(changed), after)  # no sticky decision
            self.assertEqual(reordered, after)
            for found in (prior,after):
                self.assertEqual((found["status"],found["issues"]),("MATCH",()))
                self.assertTrue(all(row["binding"]=="MATCH" and row["rows"]==2 for row in found["tables"]))
            self.assertNotIn("procurement_reviews",prior)
            self.assertEqual(after.get("procurement_reviews"), (dict(
                reason="shared_supplier_part_different_values",table="bom.tsv",
                designators=("R101","R102")),))

    def test_no_evidence_and_wrong_cut_do_not_produce_procurement_review(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            controls = (("no_column",("2.7kΩ","2.2kΩ"),None),
                        ("different_numbers",("2.7kΩ","2.2kΩ"),("FIXTURE-ONLY-1","FIXTURE-ONLY-2")),
                        ("equal_spelling",("2.2kΩ","2.2kΩ"),(SYNTHETIC_SKU,SYNTHETIC_SKU)),
                        ("equal_units",("2.2kΩ","2200Ω"),(SYNTHETIC_SKU,SYNTHETIC_SKU)),
                        ("equal_decimal",("2.20 kΩ","2200Ω"),(SYNTHETIC_SKU,SYNTHETIC_SKU)))
            for label, values, numbers in controls:
                with self.subTest(label=label):
                    bound = build_case(root/label,values,supplier=numbers)
                    checked = self.run_public(bound)
                    self.assertEqual((checked["status"],checked["issues"]),("MATCH",()))
                    self.assertNotIn("procurement_reviews",checked)
            altered = build_case(root/"current",("2.7kΩ","2.2kΩ"))
            older = build_case(root/"older",("2.2kΩ","2.2kΩ"))
            wrong = self.run_public(altered, report=older[2])
            self.assertEqual((wrong["status"],wrong["issues"],wrong["tables"]),
                             ("MISMATCH",({"reason":"candidate_version_mismatch"},),()))
            self.assertNotIn("procurement_reviews",wrong)
