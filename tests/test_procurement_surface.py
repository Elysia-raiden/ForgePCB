"""Same-cut assembly-tables advisories through the real cold native-files CLI."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase

from test_assembly_export import fragment
from test_assembly_reconcile import table, text_rows


_TABLES = ("bom.tsv", "positions.tsv", "assembly-bom.tsv", "assembly-positions.tsv")
_FLAGS = ("--bom", "--positions", "--assembly-bom", "--assembly-positions")
_SOURCE = Path(__file__).resolve().parents[1]


def _json(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True, ensure_ascii=False).encode("utf-8")


def _digest(raw):
    return sha256(raw).hexdigest()


def _record(kind, body, key=None):
    head = {"type": kind} if key is None else {"type": kind, "id": key, "ticket": 1}
    return _json(head) + b"||" + _json(body) + b"|\n"


class ProcurementSurfaceTests(TestCase):
    def setUp(self):
        self.directory = Path(self.enterContext(TemporaryDirectory(prefix="procurement-surface-")))

    def _originals(self, name, rows):
        folder = self.directory / name
        native = folder / "saved"
        native.mkdir(parents=True)
        inputs = {
            "entry.eprj3": _json({"name": "synthetic", "format": "folder",
                                  "profile": {"pcbs": {"pcb": {}}, "sheets": {"sheet": {}}}}),
            "source.esch2": _record("DOCHEAD", {"docType": "SCH_PAGE", "uuid": "sheet", "client": "fixture"}),
            "board.epcb2": _record("DOCHEAD", {"docType": "PCB", "uuid": "pcb", "client": "fixture"}),
        }
        for i, (ref, _, _) in enumerate(rows, 1):
            inputs["board.epcb2"] += _record("COMPONENT",
                    {"x": i, "y": 0, "angle": 0, "layerId": 1, "locked": False,
                     "attrs": {"Designator": ref, "Unique ID": f"native:{i}"}}, f"anchor-{i}")
        for filename, raw in inputs.items():
            (native / filename).write_bytes(raw)
        hashes = {filename: _digest(raw) for filename, raw in inputs.items()}
        fingerprint = _digest(_json(hashes))
        ids = {"entry.eprj3": ("ENTRY", None), "source.esch2": ("SCHEMATIC", "sheet"),
               "board.epcb2": ("PCB", "pcb")}
        project_id, revision = "procurement-illustration", "fixed-synthetic-cut"
        identity = dict(format="forgepcb.native-files-identity/1", project_id=project_id,
                        project_name="synthetic", revision=revision, files=[
                            dict(relative_path=key, role=role, document_id=doc, sha256=hashes[key])
                            for key, (role, doc) in ids.items()])
        (folder / "identity.json").write_bytes(_json(identity))

        # Reuse the public, wholly synthetic format fixture; do not run its
        # export/CAM path. Independently label supplier and source byte pins.
        design, raw = fragment([(ref, "FIT", "machine") for ref, _, _ in rows],
                               circuit={ref: {"pins": {"1": "a"}, "value": value, "package": "P"}
                                        for ref, value, _ in rows})
        design["revision"] = design["assembly"]["revision"] = fingerprint
        authored = _json(design)
        (folder / "intent.json").write_bytes(authored)
        supplier = {ref: number for ref, _, number in rows}
        columns, entries = text_rows(raw["bom.tsv"])
        bom = table([*columns, "Supplier Part"], [item | {"Supplier Part": supplier[item["Designator"]]}
                                                    for item in entries])
        by_role = dict(zip(_TABLES, (bom, raw["positions.tsv"], bom, raw["positions.tsv"]), strict=True))
        for role, value in by_role.items():
            (folder / role).write_bytes(value)
        # State the expected author geometry directly (top, i mil) rather
        # than deriving expectations from the product under test.
        items = {f"native:{i}": dict(object_id=f"native:{i}", designator=ref, state="FIT", installation="machine",
                                   included=True, pose=dict(layer="T", x_nm=i * 25_400, y_nm=0, rotation_mdeg=0))
                 for i, (ref, _, _) in enumerate(rows, 1)}
        assembly = dict(source="explicit", revision=fingerprint, variant=design["variant"],
                        coordinates={"frame": "native_top", "length_unit": "mil", "angle_unit": "deg"},
                        items=[items[key] for key in sorted(items)])
        fixed = dict(format="forgepcb.native-files-consumer-evidence/1", project_id=project_id, revision=revision,
                     native_fingerprint=fingerprint, editor="4.1.128", frame=None, pin_inventory=None, netlists=None,
                     assembly_intent={"source_id": "held-intent", "sha256": _digest(authored)})
        report = dict(status="PASS", scope="timer_export_checks", release="REVIEW", fingerprint=fingerprint,
                      assembly=assembly, assembly_parts=len(rows),
                      files={key: _digest(data) for key, data in by_role.items()})
        self._held_report(folder, fixed, report, "same")
        self._held_report(folder, fixed, report | {"fingerprint": "f" * 64}, "older")
        (folder / "unbound.json").write_bytes(_json(fixed))
        return folder

    @staticmethod
    def _held_report(folder, fixed, report, tag):
        raw = _json(report)
        (folder / (tag + "-report.json")).write_bytes(raw)
        witness = fixed | {"verification_report": {"source_id": "held-report", "sha256": _digest(raw)}}
        (folder / (tag + "-evidence.json")).write_bytes(_json(witness))

    def _cold(self, folder, *, required=("assembly-tables",), missing=None, tag="same",
              retain_report=True, independent=True, pretend_missing=False):
        native = folder / "saved"
        flags = ("--entry", native / "entry.eprj3", "--page", native / "source.esch2",
                 "--pcb", native / "board.epcb2", "--identity", folder / "identity.json",
                 "--assembly-intent", folder / "intent.json",
                 "--evidence", folder / (tag + "-evidence.json" if independent else "unbound.json"))
        if retain_report:
            flags += ("--verification-report", folder / (tag + "-report.json"))
        for kw, role in zip(_FLAGS, _TABLES, strict=True):
            if role != missing:
                flags += (kw, folder / (("unselected-" if pretend_missing else "") + role))
        flags += tuple(value for domain in required for value in ("--require", domain))

        def exact():
            return {p.relative_to(folder).as_posix(): (p.read_bytes(), p.stat().st_mtime_ns)
                    for p in folder.rglob("*") if p.is_file()}
        old = exact()
        result = subprocess.run([sys.executable, "-X", "utf8", "-B", "-m", "forgepcb", "native-files", "inspect",
                                 *map(str, flags)], cwd=_SOURCE, capture_output=True, encoding="utf-8", timeout=30)
        self.assertEqual(result.stderr, "")
        self.assertEqual(old, exact())
        return result.returncode, json.loads(result.stdout)

    @staticmethod
    def _domain(report, domain="assembly-tables"):
        return next(r for r in report["strict"]["domains"] if r["domain"] == domain)

    def test_bounded_same_cut_hint_does_not_change_verdict_or_expose_supplier(self):
        source = self._originals("bounded", [(f"R{g}{i}", "4.7kΩ" if i % 2 else "5.1kΩ", f"C-HIDDEN-{g}")
                                            for g in range(1, 7) for i in range(1, 7)])
        code, report = self._cold(source)
        slot = self._domain(report)
        self.assertEqual((code, report["strict"]["state"], slot["state"]), (0, "MATCH", "MATCH"))
        self.assertEqual((slot["issues"], slot["total"], report["strict"]["summary"]["first"]), ([], 0, None))
        _, original_rows = text_rows((source / "bom.tsv").read_bytes())
        lines = {row["Designator"]: n for n, row in enumerate(original_rows, 2)}
        self.assertEqual(slot["procurement_reviews"], {
            "total": 6, "omitted": 2,
            "items": [{"reason": "shared_supplier_part_different_values", "table": "bom.tsv",
                       "designators": [f"R{g}{i}" for i in range(1, 5)],
                       "designators_total": 6, "designators_omitted": 2,
                       "locations": [{"designator": f"R{g}{i}", "line": lines[f"R{g}{i}"]}
                                     for i in range(1, 5)],
                       "locations_omitted": 2} for g in range(1, 5)]})
        self.assertNotIn("C-HIDDEN-", json.dumps(report, ensure_ascii=False))
        self.assertNotIn("5.1kΩ", json.dumps(report, ensure_ascii=False))

    def _rewrite_boms(self, source, transform, *, rebind=True):
        for role in ("bom.tsv", "assembly-bom.tsv"):
            path = source / role
            fields, rows = text_rows(path.read_bytes())
            path.write_bytes(table(fields, transform(rows)))
            if not rebind:
                break
        if rebind:
            report = json.loads((source / "same-report.json").read_bytes())
            fixed = json.loads((source / "same-evidence.json").read_bytes())
            fixed.pop("verification_report")
            for role in ("bom.tsv", "assembly-bom.tsv"):
                report["files"][role] = _digest((source / role).read_bytes())
            self._held_report(source, fixed, report, "same")

    def test_original_row_order_and_strict_ambiguity_remain_distinct(self):
        rows = [("R1", "4.7kΩ", "C-HIDDEN-X"), ("R2", "5.1kΩ", "C-HIDDEN-X")]
        source = self._originals("reordered", rows)
        self._rewrite_boms(source, lambda entries: list(reversed(entries)))
        code, report = self._cold(source)
        slot = self._domain(report)
        self.assertEqual((code, slot["state"], slot["issues"]), (0, "MATCH", []))
        self.assertEqual(slot["procurement_reviews"]["items"][0]["locations"],
                         [{"designator": "R1", "line": 3}, {"designator": "R2", "line": 2}])
        self.assertEqual(slot["procurement_reviews"]["items"][0]["locations_omitted"], 0)
        self.assertNotIn("C-HIDDEN-X", json.dumps(report, ensure_ascii=False))
        duplicate = self._originals("duplicate", rows)
        self._rewrite_boms(duplicate, lambda entries: entries + [dict(entries[0])])
        code, report = self._cold(duplicate)
        self.assertEqual((code, self._domain(report)["state"],
                          self._domain(report)["issues"][0]["reason"]),
                         (1, "MISMATCH", "duplicate_designator"))
        self.assertNotIn("procurement_reviews", json.dumps(report))

    def test_unbound_digest_cannot_yield_a_location(self):
        source = self._originals("bad-digest",
                                 [("R1", "4.7kΩ", "C-HIDDEN-X"), ("R2", "5.1kΩ", "C-HIDDEN-X")])
        self._rewrite_boms(source, lambda entries: [entries[0] | {"Supplier Part": "C-ALTERED"},
                                                    *entries[1:]], rebind=False)
        code, report = self._cold(source)
        slot = self._domain(report)
        self.assertEqual((code, slot["state"]), (1, "MISMATCH"))
        self.assertEqual([item["reason"] for item in slot["issues"]],
                         ["native_row_mismatch", "table_digest_mismatch"])
        self.assertNotIn("procurement_reviews", json.dumps(report))

    def test_missing_or_opposite_cut_evidence_does_not_emit_hint(self):
        source = self._originals("missing", [("R1", "4.7kΩ", "C123"), ("R2", "5.1kΩ", "C123")])
        for opts, want, reason in [
            ({"missing": "assembly-positions.tsv"}, "UNVERIFIED", "missing_table"),
            ({"independent": False}, "UNVERIFIED", "missing_report_binding"),
            ({"tag": "older"}, "MISMATCH", "candidate_version_mismatch"),
        ]:
            with self.subTest(reason=reason):
                code, report = self._cold(source, **opts)
                slot = self._domain(report)
                self.assertEqual((code, slot["state"], slot["issues"][0]["reason"]), (1, want, reason))
                self.assertNotIn("procurement_reviews", json.dumps(report))

    def test_unselected_and_ordinary_responses_do_not_gain_advisories(self):
        source = self._originals("unselected", [("R1", "4.7kΩ", "C123"), ("R2", "5.1kΩ", "C123")])
        for required in ((), ("assembly",), ("saved-position-tables",)):
            with self.subTest(required=required):
                _, report = self._cold(source, required=required)
                self.assertNotIn("procurement_reviews", json.dumps(report))
        self.assertEqual(self._cold(source, required=("assembly",)),
                         self._cold(source, required=("assembly",), pretend_missing=True))

    def test_equal_bom_does_not_add_an_empty_advisory_slot(self):
        source = self._originals("equal", [("R1", "4.7kΩ", "C123"), ("R2", "4700Ω", "C123")])
        code, report = self._cold(source)
        slot = self._domain(report)
        self.assertEqual((code, slot["state"], slot["issues"]), (0, "MATCH", []))
        self.assertEqual(set(slot), {"domain", "scope", "outside_scope", "tables", "state",
                                     "total", "omitted", "by_state", "issues"})
        self.assertNotIn("procurement_reviews", json.dumps(report))
