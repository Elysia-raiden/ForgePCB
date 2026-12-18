"""Real fabrication fixtures and native/table readers; editor/CAM is synthetic."""
from dataclasses import dataclass, replace
from fractions import Fraction
from hashlib import sha256
import json
from pathlib import Path
from shutil import copytree
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from forgepcb import assembly_plan, assembly_pose_audit as audit, assembly_reconcile, fabrication
from forgepcb import native_poses, nets, placement, project
from test_assembly_reconcile import table, text_rows
import test_assembly_export as fixture


_TABLES = ("bom.tsv", "positions.tsv", "assembly-bom.tsv", "assembly-positions.tsv")


@dataclass(frozen=True)
class Capture:
    root: Path
    design: bytes
    observations: bytes
    report: bytes
    tables: dict
    fingerprint: str

    def independent_anchor(self):
        # Derived at the test's acquisition boundary, not inside the verifier
        # and not from the already self-declared export/report fingerprint.
        return audit.Anchor(self.fingerprint, sha256(self.design).hexdigest(),
                            sha256(self.observations).hexdigest(), sha256(self.report).hexdigest())


def encode(doc):
    return json.dumps(doc, ensure_ascii=False).encode()


class AssemblyPoseAuditTests(TestCase):
    export = fixture.AssemblyExportTests.export

    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def capture(self, name, *, rows=fixture.MIXED, **opts):
        folder = self.root/name
        out, _ = self.export(folder, rows, bottom=True, **opts)
        candidate = folder/"candidate"
        root = candidate/"project"
        return Capture(root, (candidate/"design.json").read_bytes(), (candidate/"nets.json").read_bytes(),
                       (out/"verification.json").read_bytes(), {k: (out/k).read_bytes() for k in _TABLES},
                       project.digest(project.snapshot(root)))

    def check(self, capture, **kwargs):
        saved = {p: p.read_bytes() for p in self.root.rglob("*") if p.is_file()}
        originals = capture.tables.copy()
        bindings = dict(report=capture.report, observations=capture.observations, anchor=capture.independent_anchor())
        with (patch.object(native_poses, "read_poses", wraps=native_poses.read_poses) as read,
              patch.object(assembly_reconcile, "reconcile", wraps=assembly_reconcile.reconcile) as reconcile,
              patch.object(fabrication, "run", side_effect=AssertionError("audit must not use CAM"))):
            result = audit.audit(capture.root, capture.design, capture.tables, **(bindings | kwargs))
        self.assertEqual({p: p.read_bytes() for p in self.root.rglob("*") if p.is_file()}, saved)
        self.assertEqual(capture.tables, originals)
        self.assertFalse(result["authorizes_manufacturing"])
        self.assertFalse(result["write_authorized"])
        if result["items"] or result["native_status"] == "MISMATCH":
            read.assert_called_once()
            self.assertEqual(read.call_args.kwargs["fingerprint"], capture.fingerprint)
            reconcile.assert_called_once()
        return result

    def saved_variant(self, captured, name, saved_changes, *, observed_changes=None, replace_uid=None):
        # This branch is deliberately not a successful CAM call. Mutate one
        # saved layer/coordinate axis at a time and build the independently
        # supplied counterfactual claims as separate inputs.
        dest = self.root/name
        copytree(captured.root, dest)
        pcb = dest/"saved.epcb2"
        before = pcb.read_text(encoding="utf-8")
        altered, count = [], 0
        for line in before.splitlines():
            hdr, delim, body = line.partition("||")
            if json.loads(hdr)["type"] == "COMPONENT":
                native = json.loads(body.removesuffix("|"))
                if native["attrs"]["Designator"] == "J1":
                    native.update(saved_changes)
                    if replace_uid:
                        native["attrs"]["Unique ID"] = replace_uid
                    body = json.dumps(native) + "|"
                    if "_x_literal" in saved_changes:
                        # Match a legal decimal spelling not expressible by float.
                        native.pop("_x_literal")
                        native["x"] = "EXACT-DECIMAL"
                        body = json.dumps(native).replace('"EXACT-DECIMAL"', saved_changes["_x_literal"]) + "|"
                    count += 1
            altered.append(hdr+delim+body)
        self.assertEqual(count, 1)
        pcb.write_text("\n".join(altered)+"\n", encoding="utf-8")
        fingerprint = project.digest(project.snapshot(dest))
        self.assertNotEqual(fingerprint, captured.fingerprint)
        design, export, report = (json.loads(d) for d in (captured.design, captured.observations, captured.report))
        J1 = next(p for p in export["value"]["poses"] if p["ref"] == "J1")
        J1.update(observed_changes or {})
        if replace_uid:
            J1["object_id"] = replace_uid
            for domain in ("sch", "pcb"):
                export["value"][domain]["components"]["J1"]["props"]["Unique ID"] = replace_uid
        export["forgepcb"] = nets.seal(export, fingerprint, "independent synthetic readback")
        design["revision"] = design["assembly"]["revision"] = fingerprint
        report["fingerprint"] = report["assembly"]["revision"] = fingerprint
        return Capture(dest, encode(design), encode(export), encode(report), captured.tables.copy(), fingerprint)

    def report_table_variant(self, captured, *, change, files=("positions.tsv", "assembly-positions.tsv"),
                             ref="J1", change_plan=None):
        tables = captured.tables.copy()
        report = json.loads(captured.report)
        design = json.loads(captured.design)
        for name in files:
            fields, rows = text_rows(tables[name])
            row, = (r for r in rows if r["Designator"] == ref)
            row.update(change)
            tables[name] = table(fields, rows)
            report["files"][name] = sha256(tables[name]).hexdigest()
        if change_plan is not None:
            design["pcb"]["place"][ref] = change_plan
            report["assembly"] = assembly_plan.resolve(design, fingerprint=captured.fingerprint)
        return replace(captured, tables=tables, report=encode(report), design=encode(design))

    def find(self, result, uid="native:1"):
        return next(row for row in result["items"] if row["object_id"] == uid)

    def test_real_fixture_checks_same_xy_opposite_faces_and_exclusion_roles(self):
        captured = self.capture("same-xy", same_xy=True, reorder=True)
        result = self.check(captured)
        self.assertEqual((result["status"], result["native_status"], result["reconciliation"]["status"]),
                         ("MATCH", "BOUND", "MATCH"))
        self.assertEqual(len(result["items"]), 5)
        bottom = self.find(result)
        hand = self.find(result, "native:2")
        self.assertEqual(bottom["actual"], dict(x_nm="2540000", y_nm="1270000",
                                                  rotation_mdeg=270000, layer="B", locked=False))
        self.assertEqual((hand["actual"]["x_nm"], hand["actual"]["y_nm"], hand["actual"]["layer"]),
                         ("2540000", "1270000", "T"))
        self.assertEqual({x["status"] for x in bottom["tables"].values()}, {"MATCH"})
        for uid, status, installation in (("native:2", "FIT", "hand"), ("native:3", "DNP", None),
                                          ("native:4", "PAD", None)):
            row = self.find(result, uid)
            self.assertEqual((row["state"], row["installation"], row["tables"]["positions.tsv"]["status"],
                              row["tables"]["assembly-positions.tsv"]["status"]),
                             (status, installation, "MATCH", "NOT_APPLICABLE"))

    def test_equivalent_bottom_top_view_rotation_units_and_legacy_uid_header(self):
        initial = fixture.fragment

        def changed(*args, **kwargs):
            design, inputs = initial(*args, **kwargs)
            for name, raw in inputs.items():
                fields, rows = text_rows(raw)
                fields.remove("Unique ID")
                for row in rows:
                    del row["Unique ID"]
                    if name == "positions.tsv" and row["Layer"] == "B":
                        row.update({"Mid X": "100mil", "Mid Y": "1270000nm", "Rotation": "-90"})
                inputs[name] = table(fields[::-1], rows[::-1])
            return design, inputs

        with patch.object(fixture, "fragment", side_effect=changed):
            captured = self.capture("alternate-units")
        outcome = self.check(captured)
        self.assertEqual(outcome["status"], "MATCH")
        self.assertEqual(self.find(outcome)["actual"]["rotation_mdeg"], 270000)
        none = self.capture("no-machine", rows=fixture.MIXED[1:4])
        result = self.check(none)
        self.assertEqual(result["status"], "MATCH")
        self.assertTrue(all(r["tables"]["assembly-positions.tsv"]["status"] == "NOT_APPLICABLE"
                            for r in result["items"]))

    def test_bottom_view_is_not_a_board_coordinate_and_wrong_shared_tables_can_pass_old_reconcile(self):
        captured = self.capture("bottom-not-centred", bottom_x=70)
        x, y = placement.BoardFrame(0, 120 * 25400, 200 * 25400).view(70 * 25400, 50 * 25400, bottom=True)
        self.assertEqual((x, y), (130 * 25400, 70 * 25400))
        changed = self.report_table_variant(captured, change={"Mid X": f"{x}nm", "Mid Y": f"{y}nm",
                                                                "Rotation": "90"},
                                            change_plan=[130, 70, 90])
        result = self.check(changed)
        self.assertEqual(result["reconciliation"]["status"], "MATCH")
        self.assertEqual(result["status"], "MISMATCH")
        row = self.find(result)
        self.assertEqual(row["actual"]["x_nm"], "1778000")
        for found in (row["plan"], *row["tables"].values()):
            self.assertEqual((found["status"], found["fields"]),
                             ("MISMATCH", ("x_nm", "y_nm", "rotation_mdeg")))

    def test_same_saved_pose_offset_angle_and_physical_side_are_independent_counterexamples(self):
        captured = self.capture("separate-mutations")
        for n, (saved, export, field) in enumerate((
                ({"x": 100.02}, {"x": 100.02}, "x_nm"),
                ({"y": 49.97}, {"y": 49.97}, "y_nm"),
                ({"angle": 270.001}, {"angle": 270.001}, "rotation_mdeg"),
                ({"layerId": 1}, {"layer": 1}, "layer"))):
            with self.subTest(field=field):
                changed = self.saved_variant(captured, "single-" + str(n), saved, observed_changes=export)
                report = self.check(changed)
                self.assertEqual((report["status"], report["reconciliation"]["status"]), ("MISMATCH", "MATCH"))
                for checked in self.find(report)["tables"].values():
                    self.assertEqual((checked["status"], checked["fields"]), ("MISMATCH", (field,)))
                self.assertEqual(self.find(report, "native:2")["tables"]["positions.tsv"]["status"], "MATCH")

    def test_original_and_machine_positions_each_against_actual_at_exact_tolerance(self):
        captured = self.capture("boundary")
        at = self.report_table_variant(captured, change={"Mid X": "2540500nm", "Mid Y": "1269.5um"})
        exact = self.check(at)
        self.assertEqual(exact["status"], "MATCH")
        just_out = self.saved_variant(at, "sub-nm-real-output", {"_x_literal": "99.99999999999999999999"})
        report = self.check(just_out)
        self.assertEqual((report["status"], report["reconciliation"]["status"]), ("MISMATCH", "MATCH"))
        j1 = self.find(report)
        self.assertEqual(j1["plan"]["status"], "MATCH")
        self.assertEqual(Fraction(j1["actual"]["x_nm"]), 2_540_000 - Fraction(25_400, 10**20))
        self.assertEqual({c["fields"] for c in j1["tables"].values()}, {("x_nm",)})
        one_side = self.report_table_variant(captured, files=("assembly-positions.tsv",),
                                             change={"Mid X": "2540501nm"})
        two = self.find(self.check(one_side))
        self.assertEqual(two["tables"]["positions.tsv"]["status"], "MATCH")
        self.assertEqual(two["tables"]["assembly-positions.tsv"]["fields"], ("x_nm",))

    def test_same_designator_readback_is_not_same_stable_instance(self):
        captured = self.capture("identity")
        changed = self.saved_variant(captured, "same-display-new-object", {}, replace_uid="native:replacement")
        result = self.check(changed)
        self.assertEqual((result["status"], result["native_status"], result["items"]),
                         ("MISMATCH", "MISMATCH", ()))
        self.assertEqual(result["reconciliation"]["status"], "MATCH")
        self.assertEqual(result["issues"], ({"reason": "native_instance_identity_or_coverage_mismatch"},))
        other = self.report_table_variant(captured, change={"Unique ID": "native:2"})
        self.assertEqual(self.find(self.check(other))["tables"]["positions.tsv"]["reason"],
                         "position_identity_mismatch")

    def test_missing_or_incomplete_native_pose_does_not_become_design_pose(self):
        no_poses = self.capture("legacy-no-export-poses", include_poses=False)
        result = self.check(no_poses)
        self.assertEqual((result["status"], result["native_status"], result["items"]), ("UNKNOWN", "UNKNOWN", ()))
        self.assertEqual(result["reconciliation"]["status"], "MATCH")

        base = self.capture("coverage")
        raw = json.loads(base.observations)
        raw["value"]["poses"].pop()
        raw["forgepcb"] = nets.seal(raw, base.fingerprint, "synthetic incomplete capture")
        self.assertEqual(self.check(replace(base, observations=encode(raw)))["status"], "UNKNOWN")
        bad = self.saved_variant(base, "export-old-face", {"layerId": 1})
        self.assertEqual(self.check(bad)["status"], "UNKNOWN")
        without_report = self.check(base, report=None)
        self.assertEqual(without_report["issues"], ({"reason": "missing_verification_report"},))
        unbound = replace(base, tables={k: v for k, v in base.tables.items() if k != "assembly-positions.tsv"})
        result = self.check(unbound)
        self.assertEqual(result["status"], "UNKNOWN")
        self.assertEqual(self.find(result)["tables"]["positions.tsv"]["status"], "MATCH")
        self.assertEqual(self.find(result)["tables"]["assembly-positions.tsv"]["status"], "UNKNOWN")

    def test_drift_after_real_native_gate_is_not_read_as_independent_pose(self):
        captured = self.capture("drift")
        pcb = captured.root/"saved.epcb2"
        before, actual_read = pcb.read_bytes(), native_poses.read_poses
        original_tables = captured.tables.copy()

        def drift(*args, **kwargs):
            rows = actual_read(*args, **kwargs)
            pcb.write_bytes(before+b"\n")  # external save of same placements but different bytes
            return rows

        try:
            with patch.object(native_poses, "read_poses", side_effect=drift) as real:
                result = audit.audit(captured.root, captured.design, captured.tables, report=captured.report,
                                    observations=captured.observations, anchor=captured.independent_anchor())
            real.assert_called_once()
            self.assertEqual(result["reconciliation"]["status"], "MATCH")
            self.assertEqual((result["status"], result["native_status"], result["items"]),
                             ("UNKNOWN", "UNKNOWN", ()))
            self.assertEqual(pcb.read_bytes(), before+b"\n")
            self.assertEqual(captured.tables, original_tables)
        finally:
            pcb.write_bytes(before)

    def test_same_schema_from_other_version_and_modified_report_or_table_bytes_not_admitted(self):
        base = self.capture("pinned")
        later = self.capture("later", reorder=True)
        self.assertNotEqual(base.fingerprint, later.fingerprint)
        original = base.independent_anchor()
        with patch.object(native_poses, "read_poses", wraps=native_poses.read_poses) as read:
            wrong = self.check(base, observations=later.observations, anchor=original)
            self.assertEqual(wrong["issues"], ({"reason": "observations_digest_mismatch"},))
            self.assertEqual(self.check(base, report=base.report + b" ")["issues"],
                             ({"reason": "verification_report_digest_mismatch"},))
            read.assert_not_called()
        mixed = replace(base, observations=later.observations)
        self.assertEqual(self.check(mixed)["status"], "UNKNOWN")
        tampered = base.tables | {"positions.tsv": base.tables["positions.tsv"] + "\n".encode("utf-16-le")}
        report = self.check(replace(base, tables=tampered))
        self.assertEqual(report["status"], "MISMATCH")
        self.assertEqual(self.find(report)["tables"]["positions.tsv"]["status"], "UNKNOWN")
