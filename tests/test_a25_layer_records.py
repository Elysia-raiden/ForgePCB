"""Same-cut physical layer record coverage; never a manufactured stack claim."""
from dataclasses import asdict, replace
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from forgepcb import native_file_geometry as geometry, native_files as native, native_poses, project
import test_jlc_composite as original


ROOT = Path(__file__).resolve().parents[1]
SUPPORTED = "4.1.128"


def edit(text, kind, layer, update):
    """Edit one ordinary public synthetic row; return its original line."""
    records = text.splitlines()
    for i, row in enumerate(records):
        header, _, payload = row.partition("||")
        data = json.loads(header)
        if data["type"] != kind or json.loads(data["id"]) != [kind, layer]:
            continue
        old = json.loads(payload.removesuffix("|"))
        changed = update(old)
        if changed is None:
            del records[i]
        else:
            records[i] = original.row(kind, [kind, layer], changed, data["ticket"]).strip()
        return "\n".join(records) + "\n", i + 1
    raise AssertionError((kind, layer))


def where(raw, kind, layer, *, ticket=None):
    for i, row in enumerate(raw.splitlines(), 1):
        hdr = json.loads(row.partition("||")[0])
        if (hdr["type"] == kind and json.loads(hdr["id"]) == [kind, layer]
                and (ticket is None or ticket == hdr["ticket"])):
            return i
    raise AssertionError((kind, layer, ticket))


class A25LayerRecordTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)

    def capture(self, raw=None, *, encoding="utf-8", revision="known-save"):
        root = self.root / f"原件 {len(tuple(self.root.iterdir()))}"
        root.mkdir()
        source = original.items(original.device() + original.board() if raw is None else raw, encoding=encoding)
        entry, pcb, page = (root / row.location for row in source)
        data = json.loads(source[0].text()) | {"name": "固定原件"}
        before = {entry: project.canonical(data).encode(), pcb: source[1].raw, page: source[2].raw}
        for file, content in before.items():
            file.write_bytes(content)
        retained = native.NativeFileIdentity("synthetic-stack-project", revision, "固定原件", tuple(
            native.ExpectedNativeFile(path.name, role, doc, sha256(before[path]).hexdigest())
            for path, role, doc in ((entry, "ENTRY", None), (pcb, "PCB", original.PCB),
                                    (page, "SCHEMATIC", original.SHEET))))
        files = native.NativeFileSet(entry, (page,), pcb)
        receipt, snapshot = native._inspect(files, expected=retained)
        self.assertEqual(receipt.identity_state, "MATCH", receipt)
        return files, retained, snapshot

    def results(self, raw, *, editor=SUPPORTED):
        files, _, snap = self.capture(raw)
        return geometry.read_stackup(snap, editor=editor), files.pcb.name

    def rows(self, view):
        for item in view["record_coverage"]["items"]:
            self.assertIsNone(item["native_thickness_unit"])
            self.assertIsNone(item["thickness_nm"])
        return {row["native_layer"]: row for row in view["record_coverage"]["items"]}

    def test_distinct_literals_do_not_establish_the_unit(self):
        raw = original.board()
        for layer, value in ((1, 1.379), (2, 1.378)):
            raw, _ = edit(raw, "LAYER_PHYS", layer, lambda body: body | {"thickness": value})
        view, _ = self.results(raw)
        self.assertEqual(view["record_coverage"]["state"], "OBSERVED")
        self.assertEqual(view["thickness_basis"]["state"], "UNVERIFIED")
        rows = self.rows(view)
        self.assertEqual([rows[k]["native_thickness_value"] for k in ("1", "2")], ["1.379", "1.378"])

    def test_current_saved_coverage_and_same_named_layers_are_distinct(self):
        first = original.device() + original.board()
        for ident in (1, 2):
            first, _ = edit(first, "LAYER", ident, lambda old: old | {"name": "同一名称"})
        files, _, snapshot = self.capture(first, encoding="utf-16")
        originals = (files.entry, files.pcb, *files.pages)
        before = {f: f.read_bytes() for f in originals}
        with patch.object(Path, "open", side_effect=AssertionError("captured scope reopened")):
            view = geometry.read_stackup(snapshot, editor=SUPPORTED)
        self.assertEqual(view["record_coverage"]["state"], "OBSERVED", view)
        self.assertEqual(view["independent_constraints"], {
            "state": "UNVERIFIED", "reason": "independent_same_version_stackup_specification_missing"})
        self.assertEqual(view["issues"], [])
        items = view["record_coverage"]["items"]
        self.assertEqual([(r["native_layer"], r["name"], r["role"], r["physical_index"], r["z_index"])
                          for r in items], [("1", "同一名称", "TOP", 0, 0), ("2", "同一名称", "BOTTOM", 1, 4)])
        self.assertEqual([(r["native_thickness_value"], r["native_thickness_unit"], r["thickness_nm"])
                          for r in items], [("0.35", None, None)] * 2)
        for row in items:
            native_id = int(row["native_layer"])
            self.assertEqual(row["physical_locator"], f"{files.pcb.name}:{where(first, 'LAYER_PHYS', native_id)}")
            self.assertEqual(row["layer_locator"], f"{files.pcb.name}:{where(first, 'LAYER', native_id)}")
        self.assertEqual({f: f.read_bytes() for f in originals}, before)

    def test_later_saved_thickness_uses_actual_later_ticket_not_file_order_or_total(self):
        old = original.board()
        extra = original.row("LAYER_PHYS", ["LAYER_PHYS", 2], {"zIndex": 4, "thickness": 0.72}, 91)
        total = original.row("META", "board-total", {"totalThickness": 1.6}, 60)
        base, _ = self.results(old)
        self.assertEqual(self.rows(base)["2"]["native_thickness_value"], "0.35")
        prefix, tail = old.split("\r\n", 1)
        for text in (old + extra + total, prefix + "\r\n" + extra + tail + total):
            with self.subTest(early=text.startswith(prefix + "\r\n" + extra)):
                result, path = self.results(text)
                self.assertEqual(result["record_coverage"]["state"], "OBSERVED", result)
                top, bottom = self.rows(result)["1"], self.rows(result)["2"]
                self.assertEqual((top["native_thickness_value"], bottom["native_thickness_value"]), ("0.35", "0.72"))
                self.assertEqual(bottom["physical_locator"], f"{path}:{where(text, 'LAYER_PHYS', 2, ticket=91)}")
        missing, line = edit(old + total, "LAYER_PHYS", 2, lambda _: {"zIndex": 4})
        held, path = self.results(missing)
        self.assertEqual(held["record_coverage"]["state"], "UNVERIFIED")
        self.assertEqual(self.rows(held)["1"]["native_thickness_value"], "0.35")
        self.assertIsNone(self.rows(held)["2"]["thickness_nm"])
        self.assertIn(dict(code="missing_layer_thickness", native_layer="2", locator=f"{path}:{line}", field="thickness"),
                      held["issues"])

    def test_missing_layer_or_physical_row_preserves_other_actual_source(self):
        for removed, code, surviving in (
            ("LAYER", "missing_layer_declaration", "LAYER_PHYS"),
            ("LAYER_PHYS", "missing_physical_layer_record", "LAYER"),
        ):
            with self.subTest(removed=removed):
                raw, _ = edit(original.board(), removed, 2, lambda _: None)
                got, path = self.results(raw)
                self.assertEqual(got["record_coverage"]["state"], "UNVERIFIED")
                self.assertEqual(self.rows(got)["1"]["native_thickness_value"], "0.35")
                row = self.rows(got)["2"]
                self.assertEqual(row["state"], "UNVERIFIED")
                self.assertIsNone(row["thickness_nm"])
                self.assertIn(dict(code=code, native_layer="2", locator=f"{path}:{where(raw, surviving, 2)}",
                                   field=removed), got["issues"])

    def test_duplicate_ticket_and_order_and_unsupported_layers_are_located(self):
        old = original.board()
        repeat = original.row("LAYER_PHYS", ["LAYER_PHYS", 2], dict(zIndex=4, thickness=0.35), 8)
        got, path = self.results(old + repeat)
        with self.assertRaisesRegex(ValueError, "同一原生对象和票据重复或冲突"):
            native_poses._read_saved((old + repeat).encode(), original.PCB)
        self.assertEqual(got["record_coverage"]["state"], "UNVERIFIED")
        rows = self.rows(got)
        self.assertEqual((rows["1"]["native_thickness_value"], rows["1"]["state"], rows["1"]["physical_index"]),
                         ("0.35", "OBSERVED", None))
        self.assertEqual(rows["1"]["physical_locator"], f"{path}:{where(old, 'LAYER_PHYS', 1)}")
        self.assertEqual((rows["2"]["state"], rows["2"]["thickness_nm"], rows["2"]["physical_locator"]),
                         ("UNVERIFIED", None, None))
        self.assertEqual(got["issues"], [dict(code="duplicate_layer_ticket", native_layer="2",
            locator=f"{path}:{len(old.splitlines())+1}", field="LAYER_PHYS",
            related=[f"{path}:{where(old, 'LAYER_PHYS', 2)}"])])

        shared, line = edit(old, "LAYER_PHYS", 2, lambda body: body | {"zIndex": 0})
        got, path = self.results(shared)
        self.assertEqual({(row["code"], row["native_layer"], row["locator"]) for row in got["issues"]}, {
            ("duplicate_physical_layer_order", "2", f"{path}:{line}"),
            ("duplicate_physical_layer_order", "1", f"{path}:{where(shared, 'LAYER_PHYS', 1)}")})

        extra = old + original.row("LAYER", ["LAYER", 49], dict(use=True, layerType="SIGNAL"), 70)
        extra += original.row("LAYER_PHYS", ["LAYER_PHYS", 49], dict(zIndex=2, thickness=0.35), 71)
        got, path = self.results(extra)
        self.assertEqual(got["record_coverage"]["state"], "UNVERIFIED")
        self.assertIsNone(self.rows(got)["49"]["thickness_nm"])
        self.assertIn(dict(code="unsupported_native_layer_or_role", native_layer="49",
                           locator=f"{path}:{where(extra, 'LAYER', 49)}", field="layerType"), got["issues"])

    def test_newer_ticket_never_picks_a_winner_for_the_ambiguous_native_layer(self):
        old = original.board()
        duplicate = original.row("LAYER_PHYS", ["LAYER_PHYS", 2], dict(zIndex=4, thickness=0.61), 8)
        later = original.row("LAYER_PHYS", ["LAYER_PHYS", 2], dict(zIndex=4, thickness=0.72), 91)
        for raw in (old + duplicate + later, old + later + duplicate):
            with self.subTest(duplicate_before_later=raw.endswith(later)):
                got, path = self.results(raw)
                rows = self.rows(got)
                self.assertEqual(got["record_coverage"]["state"], "UNVERIFIED")
                self.assertEqual((rows["1"]["native_thickness_value"], rows["1"]["physical_index"]), ("0.35", None))
                self.assertEqual((rows["2"]["thickness_nm"], rows["2"]["physical_locator"]), (None, None))
                gap, = got["issues"]
                self.assertEqual((gap["native_layer"], gap["code"]), ("2", "duplicate_layer_ticket"))
                self.assertEqual(gap["locator"], f"{path}:{len(old.splitlines()) + (1 if raw.endswith(later) else 2)}")

    def test_unrelated_replay_conflict_does_not_get_a_local_layer_exception(self):
        old = original.board()
        duplicate = original.row("LAYER_PHYS", ["LAYER_PHYS", 2], dict(zIndex=4, thickness=0.35), 8)
        canvas = original.row("CANVAS", "CANVAS", dict(originX=7, originY=-11, unit="mm"), 1)
        got, path = self.results(old + duplicate + canvas)
        self.assertEqual(got["record_coverage"]["items"], [])
        self.assertEqual(got["issues"][0]["code"], "saved_stackup_scope_unverified")
        self.assertEqual(got["issues"][0]["locator"], f"{path}:{len(old.splitlines())+2}")

    def test_invalid_values_unknown_unit_and_layer_identity_never_pass(self):
        for change, code, field in (
            (dict(thickness=-0.35), "invalid_layer_thickness_value", "thickness"),
            (dict(thickness=True), "invalid_layer_thickness_value", "thickness"),
            (dict(thickness=0.000001), "invalid_layer_thickness_value", "thickness"),
            (dict(thicknessUnit="mil"), "unsupported_layer_thickness_unit", "thicknessUnit"),
            (dict(layerId=1), "layer_id_mismatch", "layerId"),
        ):
            with self.subTest(change=change):
                raw, line = edit(original.board(), "LAYER_PHYS", 2, lambda body: body | change)
                got, path = self.results(raw)
                self.assertEqual(got["record_coverage"]["state"], "UNVERIFIED")
                self.assertEqual(self.rows(got)["1"]["native_thickness_value"], "0.35")
                self.assertIsNone(self.rows(got)["2"]["thickness_nm"])
                self.assertIn(dict(code=code, native_layer="2", locator=f"{path}:{line}", field=field), got["issues"])

    def test_no_inferred_editor_or_cut_and_existing_public_cli_carries_stackup(self):
        files, identity, snapshot = self.capture()
        for source, editor, reason in (
            (snapshot, None, "saved_stackup_editor_unverified"),
            (snapshot, "4.2.0", "saved_stackup_editor_unverified"),
            (replace(snapshot, matched_identity=None), SUPPORTED, "independent_native_file_identity_unverified"),
            (replace(snapshot, observed_fingerprint="0" * 64), SUPPORTED, "saved_stackup_file_cut_unverified"),
        ):
            with self.subTest(reason=reason):
                held = geometry.read_stackup(source, editor=editor)
                self.assertEqual((held["record_coverage"]["state"], held["record_coverage"]["items"]), ("UNVERIFIED", []))
                self.assertEqual(held["issues"][0]["code"], reason)

        retained, evidence = self.root / "版本.json", self.root / "证据.json"
        retained.write_text(project.canonical(asdict(identity) | {"format": native.IDENTITY_FORMAT}), encoding="utf-8")
        evidence.write_text(project.canonical({
            "format": "forgepcb.native-files-consumer-evidence/1",
            "project_id": identity.project_id, "revision": identity.revision,
            "native_fingerprint": snapshot.observed_fingerprint, "editor": SUPPORTED,
            "frame": asdict(original.FRAME), "pin_inventory": None, "netlists": None, "assembly_intent": None}),
            encoding="utf-8")
        completed = subprocess.run([sys.executable, "-X", "utf8", "-B", "-m", "forgepcb",
            "native-files", "inspect", "--entry", str(files.entry), "--page", str(files.pages[0]), "--pcb",
            str(files.pcb), "--identity", str(retained), "--evidence", str(evidence)],
            cwd=ROOT, capture_output=True, encoding="utf-8", timeout=20)
        self.assertEqual((completed.returncode, completed.stderr), (0, ""), completed.stdout)
        got = json.loads(completed.stdout)["consumers"]["geometry"]["stackup"]
        self.assertEqual(got, geometry.read_stackup(snapshot, editor=SUPPORTED))
        self.assertEqual(got["independent_constraints"]["state"], "UNVERIFIED")


if __name__ == "__main__":
    unittest.main()
