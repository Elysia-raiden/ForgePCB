"""仅合成小片段。替代原生检查与 CAM 工具，不产生整板或制造结论。"""
from argparse import Namespace
from base64 import b64encode
from contextlib import nullcontext
import csv
from hashlib import sha256
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from forgepcb import assembly_reconcile, fabrication, nets, project, timer
from forgepcb.__main__ import execute


def fragment(rows, *, bottom=False, circuit=None):
    parts, place, items = [], {}, []
    bom = ["Designator\tQuantity\tValue\tFootprint\tUnique ID"]
    positions = ["Designator\tMid X\tMid Y\tLayer\tRotation\tPins\tValue\tFootprint\tUnique ID"]
    for i, (ref, state, method) in enumerate(rows, 1):
        uid = f"native:{i}"
        declared = {"pins": {"1": "a"}, "value": "X", "package": "P"} if circuit is None else circuit[ref]
        pins, value, package = (declared[key] for key in ("pins", "value", "package"))
        parts.append(dict(id=ref, object_id=uid, pins=pins, value=value, footprint={"name": package}))
        place[ref] = [i, 0, 0]
        items.append(dict(object_id=uid, state=state, installation=method, layer="T"))
        bom.append(f"{ref}\t1\t{value}\t{package}\t{uid}")
        if bottom and i == 1:
            place[ref] = [100, 50, 270]
            items[-1]["layer"] = "B"
            positions.insert(1, f"{ref}\t2.54mm\t1270um\tB\t270\t{len(pins)}\t{value}\t{package}\t{uid}")
        else:
            positions.insert(1, f"{ref}\t{i}mil\t0mil\tT\t0\t{len(pins)}\t{value}\t{package}\t{uid}")
    design = dict(parts=parts, pcb=dict(place=place, vias=[]), revision="rev", variant="demo",
                  assembly=dict(revision="rev", variant="demo", coordinates=dict(
                      frame="native_top", length_unit="mil", angle_unit="deg"), items=items[::-1]))
    raw = {name: "\n".join(lines).encode("utf-16") for name, lines in
           (("bom.tsv", bom), ("positions.tsv", positions))}
    return design, raw


_MISSING_GROUND_COUNT = object()
TIMER_REFS = ("U1", "J1", "R1", "R2", "C1", "C2", "C3", "C4")


MIXED = [("J1", "FIT", "machine"), ("R9", "FIT", "hand"), ("C2", "DNP", None),
         ("TP3", "PAD", None), ("L4", "FIT", "machine")]


def refs(data):
    rows = csv.DictReader(io.StringIO(data.decode("utf-16")), delimiter="\t")
    return [r["Designator"] for r in rows]


class AssemblyExportTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.design, self.raw = fragment(MIXED)
        for name, data in self.raw.items():
            (self.root/name).write_bytes(data)

    def test_selection_follows_identity_not_display_and_preserves_inputs(self):
        for rows in (MIXED, [("R9", "FIT", "machine"), ("J1", "FIT", "hand"), *MIXED[2:]]):
            design, raw = fragment(rows)
            before = project.digest(design)
            for name, content in raw.items():
                (self.root/name).write_bytes(content)
            outputs = fabrication.assembly(self.root, design)
            for name, content in raw.items():
                self.assertEqual((self.root/name).read_bytes(), content)
                self.assertCountEqual(refs(outputs["assembly-"+name]), [rows[0][0], "L4"])
            self.assertEqual(project.digest(design), before)

    def test_original_two_part_input_requires_declaration(self):
        bom = "Designator\tQuantity\tValue\tFootprint\n"
        positions = "Designator\tMid X\tMid Y\tLayer\tRotation\tPins\tValue\tFootprint\n"
        parts = []
        for i, ref in enumerate(["R1", "J1"], 1):
            positions += f"{ref}\t{i*2.54}mm\t1.27mm\tT\t0\t2\tX\tP\n"
            bom += f"{ref}\t1\tX\tP\n"
            parts.append(dict(id=ref, pins={"1": "a", "2": "b"}, value="X", footprint={"name": "P"}))
        design = {"parts": parts, "pcb": {"place": {"R1": [100,50,0], "J1": [200,50,0]}}}
        (self.root/"bom.tsv").write_text(bom, encoding="utf-16")
        (self.root/"positions.tsv").write_text(positions, encoding="utf-16")
        with self.assertRaisesRegex(ValueError, "缺少显式装配声明"):
            fabrication.assembly(self.root, design)

    def test_explicit_roles_can_flip_without_changing_ref_or_identity(self):
        design = self.design
        decisions = {d["object_id"]: d for d in design["assembly"]["items"]}
        decisions["native:1"]["installation"] = "hand"
        decisions["native:2"]["installation"] = "machine"
        for content in fabrication.assembly(self.root, design).values():
            self.assertCountEqual(refs(content), ["R9", "L4"])

    def test_bottom_270_uses_independent_native_pose(self):
        design, raw = fragment(MIXED, bottom=True)
        for name, content in raw.items():
            (self.root/name).write_bytes(content)
        outputs = fabrication.assembly(self.root, design)
        position_str = outputs["assembly-positions.tsv"].decode("utf-16")
        self.assertIn("J1\t2.54mm\t1270um\tB\t270\t", position_str)
        self.assertCountEqual(refs(outputs["assembly-bom.tsv"]), ["J1", "L4"])
        self.assertEqual((self.root/"positions.tsv").read_bytes(), raw["positions.tsv"])
        # 等价单位和 -90° 在固定的原生顶视约定下须接纳。
        observed = raw["positions.tsv"].decode("utf-16").replace("2.54mm\t1270um\tB\t270",
                                                                 "100mil\t1270000nm\tB\t-90")
        (self.root/"positions.tsv").write_text(observed, encoding="utf-16")
        self.assertCountEqual(refs(fabrication.assembly(self.root, design)["assembly-positions.tsv"]),
                              ["J1", "L4"])

    def test_bottom_270_rejects_wrong_observed_side_angle_frame_or_units(self):
        design, raw = fragment(MIXED, bottom=True)
        (self.root/"bom.tsv").write_bytes(raw["bom.tsv"])
        original = raw["positions.tsv"].decode("utf-16")
        cases = [("\tB\t270", "\tT\t270"), ("\tB\t270", "\tB\t90"),
                 ("2.54mm", "7.46mm"), ("1270um", "-1270um"), ("2.54mm", "2.54mil"),
                 ("2.54mm", "2.54"), ("1270um", "1270px"),
                 ("\tB\t270", "\tB\t270\x00")]
        for old, wrong in cases:
            with self.subTest(wrong=wrong):
                (self.root/"positions.tsv").write_text(original.replace(old, wrong), encoding="utf-16")
                with self.assertRaises(ValueError):
                    fabrication.assembly(self.root, design)

    def test_empty_inventory_is_not_an_attested_zero_placement(self):
        design, raw = fragment([])
        for name, content in raw.items():
            self.assertEqual(refs(content), [])
            (self.root/name).write_bytes(content)
        with self.assertRaisesRegex(ValueError, "无法证明齐套"):
            fabrication.assembly(self.root, design)
        self.assertEqual({p.name: p.read_bytes() for p in self.root.iterdir()}, raw)

    def test_rejects_missing_ambiguous_or_stale_policy(self):
        for action in (
            lambda d: d.pop("assembly"),
            lambda d: d.update(assembly=None),
            lambda d: d["parts"][0].pop("object_id"),
            lambda d: d["parts"][0].update(installation="hand"),
            lambda d: d["parts"][0].update(object_id="native:2"),
            lambda d: d["parts"].append(d["parts"][0]),
            lambda d: d["assembly"].update(revision="old"),
            lambda d: d["assembly"].update(variant="other"),
            lambda d: d["assembly"].pop("coordinates"),
            lambda d: d["assembly"]["coordinates"].update(frame="bottom_mirrored"),
            lambda d: d["assembly"]["coordinates"].update(length_unit="mm"),
            lambda d: d["assembly"]["coordinates"].update(angle_unit="rad"),
            lambda d: d["assembly"]["items"][0].pop("layer"),
            lambda d: d["assembly"]["items"][0].update(layer="front"),
            lambda d: d["pcb"]["place"].update(J1=[False, 0, 0]),
            lambda d: d["pcb"]["place"].update(J1=[1, 0, 0.0005]),
            lambda d: d["assembly"]["items"].pop(),
            lambda d: d["assembly"]["items"].append(dict(object_id="native:1", state="DNP", installation=None, layer="T")),
            lambda d: d["assembly"]["items"][0].update(object_id="J1"),
            lambda d: d["assembly"]["items"][0].update(installation=None),
            lambda d: d["assembly"]["items"][0].update(state="DNP"),
            lambda d: d["assembly"]["items"][0].update(state="HOLD", installation=None),
            lambda d: d["assembly"]["items"][0].update(state="UNKNOWN"),
        ):
            design, _ = fragment(MIXED)
            action(design)
            with self.subTest(action=action), self.assertRaises(ValueError):
                fabrication.assembly(self.root, design)

    def test_exclusions_do_not_mask_invalid_source_rows(self):
        for name, old, new in (("bom.tsv", "native:2", "native:1"),
                               ("positions.tsv", "native:3", "unknown"),
                               ("bom.tsv", "R9\t1", "R9\t2"),
                               ("positions.tsv", "3mil", "6mil")):
            path = self.root/name
            path.write_text(self.raw[name].decode("utf-16").replace(old, new), encoding="utf-16")
            with self.subTest(name=name, old=old), self.assertRaises(ValueError):
                fabrication.assembly(self.root, self.design)
            path.write_bytes(self.raw[name])

    def test_incomplete_or_altered_output_is_not_verifiable(self):
        tables = fabrication.assembly(self.root, self.design)
        plan = fabrication.assembly_plan.resolve(self.design)
        for name, data in tables.items():
            (self.root/name).write_bytes(data)
        with self.assertRaises(ValueError):
            fabrication._verify_outputs(self.root, {"assembly-bom.tsv": tables["assembly-bom.tsv"]}, plan)
        (self.root/"assembly-positions.tsv").write_bytes(self.raw["positions.tsv"])
        with self.assertRaises(ValueError):
            fabrication._verify_outputs(self.root, tables, plan)

    def export(self, folder, rows, *, stale=False, swap=False, missing=False, bottom=False, replacement=None,
               timer_candidate=False, saved_changes=None, include_poses=True, preserve_output=False,
               saved_pose_changes=None, observed_poses=None, prior_export=False, same_xy=False,
               reorder=False, cam_position_change=None, bottom_x=100, ground_count=1,
               board_fields=None, board_encoding="utf-8", board_text=None,
               intent_values=None, saved_value_attrs=(), cam_value_change=None):
        circuit = timer.design(timer.Spec(5, 1, [40, 30], 15))["parts"] if timer_candidate else None
        if intent_values is not None:
            # Independent stated material values, never taken from the saved PCB.
            circuit = {ref: part | {"value": intent_values.get(ref, part["value"])}
                       for ref, part in circuit.items()}
        design, raw = fragment(rows, bottom=bottom, circuit=circuit)
        saved_changes = saved_changes or {}
        saved_pose_changes = saved_pose_changes or {}
        if bottom_x != 100:
            design["pcb"]["place"][rows[0][0]][0] = bottom_x
            raw["positions.tsv"] = raw["positions.tsv"].decode("utf-16").replace(
                "2.54mm\t1270um\tB", f"{bottom_x}mil\t1270um\tB").encode("utf-16")
        if same_xy:
            # Keep the second device on top, directly over the first bottom device.
            ref = rows[1][0]
            design["pcb"]["place"][ref] = [100, 50, 0]
            raw["positions.tsv"] = raw["positions.tsv"].decode("utf-16").replace(
                f"{ref}\t2mil\t0mil\tT", f"{ref}\t100mil\t50mil\tT").encode("utf-16")
        source, out = folder/"candidate", folder/"out"
        root = source/"project"
        root.mkdir(parents=True)
        if preserve_output:
            out.mkdir()
            (out/"original.txt").write_bytes(b"keep")
        design["board"] = dict(width=200, height=120, layers=2)
        widths = {"CTRL": 10, "DIS": 10, "TIME": 10, "OUT": 10, "VCC": 12, "GND": 12}
        design["pcb"]["tracks"] = [
            dict(net=n, layer=1, width=w, points=[[20, y], [40, y]])
            for y, (n, w) in enumerate(widths.items(), 20)
        ]
        (root/"folder.eprj3").write_text(json.dumps(dict(
            name="synthetic", format="folder", profile=dict(pcbs={"pcb": {}}, sheets={"sheet": {}}))))
        def record(kind, body, key=None, ticket=0):
            header = {"type": kind} if key is None else dict(type=kind, id=key, ticket=ticket)
            return f"{json.dumps(header)}||{json.dumps(body) if body is not None else ''}|\n"

        (root/"sheet.esch2").write_text(record("DOCHEAD", dict(docType="SCH_PAGE", uuid="sheet", client="fixture")))
        saved = [record("DOCHEAD", dict(docType="PCB", uuid="pcb", client="fixture"))]
        for layer, role in ((1, "TOP"), (2, "BOTTOM"), (11, "BOARD_OUTLINE")):
            saved.append(record("LAYER", dict(layerId=layer, layerType=role, use=True),
                                json.dumps(["LAYER", layer])))
            if layer != 11:
                saved.append(record("LAYER_PHYS", dict(zIndex=layer), json.dumps(["LAYER_PHYS", layer])))
        saved.append(record("POLY", dict(layerId=11, polyType="BOARD_OUTLINE", path=["R", 0, 120, 200, 120, 0, 0]),
                            "frame"))
        for i, tr in enumerate(design["pcb"]["tracks"]):
            (x0, y0), (x1, y1) = tr["points"]
            saved.append(record("LINE", dict(layerId=tr["layer"], width=tr["width"], netName=tr["net"],
                                              startX=x0, startY=y0, endX=x1, endY=y1), f"line-{i}"))
        poses = []
        component_start = len(saved)
        for i, part in enumerate(design["parts"], 1):
            key, ref, uid = f"local-{i}", part["id"], part["object_id"]
            x, y, angle = design["pcb"]["place"][ref]
            layer = 2 if bottom and i == 1 else 1
            native_pose = dict(x=x, y=y, angle=angle, locked=False)
            attrs = {"Designator": ref, "Unique ID": uid}
            body = native_pose | dict(layerId=layer, attrs=attrs)
            if replacement is not None and i == 1:
                old = body | dict(attrs=attrs | {"Unique ID": "native:departed"})
                saved.append(record("COMPONENT", old, key, 2))
                if replacement != "continuous":
                    saved.append(record("COMPONENT", None, key, 10))
                if replacement in {"continuous", "unproven-attr"}:
                    body = body | dict(attrs={"Designator": ref})
                    saved.append(record("ATTR", dict(parentId=key, key="Unique ID", value=uid),
                                        key+":external-uid", 900))
                if replacement == "unproven-pad":
                    saved.append(record("PAD_NET", dict(padNet="GND"),
                                        json.dumps(["PAD_NET", key, "1", "e5"]), 901))
            # Edit only the saved producer. Neither independent export nor design receives it.
            current = saved_changes.get(ref, body["attrs"])
            if current is not None:
                saved.append(record("COMPONENT", body | dict(attrs=current) | saved_pose_changes.get(ref, {}),
                                    key, 20))
            poses.append(native_pose | dict(ref=ref, object_id=uid, layer=layer))
        for i, (parent, value) in enumerate(saved_value_attrs, 1):
            saved.append(record("ATTR", dict(parentId=parent, key="Value", value=value),
                                f"external-value-{i}", 100 + i))
        if reorder:
            saved[component_start:] = reversed(saved[component_start:])
        pcb_path = root/"saved.epcb2"
        before_export = "".join(saved).encode()
        pcb_path.write_bytes(before_export)
        export_fingerprint = project.digest(project.snapshot(root))
        if prior_export:
            # A benign later save: same placements, different native bytes, no re-sealing.
            pcb_path.write_bytes(before_export+b"\n")
        fingerprint = project.digest(project.snapshot(root))
        design["revision"] = design["assembly"]["revision"] = "old" if stale else fingerprint
        parts = design["parts"]
        native = dict(projectId="synthetic", version="2.0.0", components={
            p["id"]: dict(props={"Unique ID": p["object_id"], "Designator": p["id"],
                                 "Value": p["value"], "Footprint": p["footprint"]["name"],
                                 "Device": "library:"+p["footprint"]["name"]},
                          pinInfoMap={k: dict(number=k, net=v) for k, v in p["pins"].items()})
            for p in parts})
        evidence = dict(ok=True, value=dict(sch=native, pcb=native, drc={
            "schematic": {"pass": True, "issues": []},
            "layout": {"pass": True, "issues": []},
            "ratlines": {"items": [], "hasMore": False, "total": 0},
        }))
        if ground_count is not _MISSING_GROUND_COUNT:
            evidence["value"]["groundFills"] = ground_count
        if include_poses:
            evidence["value"]["poses"] = observed_poses(poses) if observed_poses else poses
        evidence["forgepcb"] = nets.seal(evidence, export_fingerprint, "synthetic")
        if swap:
            parts[0]["object_id"], parts[1]["object_id"] = parts[1]["object_id"], parts[0]["object_id"]
        if missing:
            del design["assembly"]
        documents = {"design": design, "circuit": {"parts": {p["id"]: p for p in parts}}, "nets": evidence}
        board = dict(scope="timer_candidate", status="PASS", fingerprint=fingerprint) | (board_fields or {})
        text = json.dumps(board)
        (source/"board.json").write_bytes((board_text(text) if board_text else text).encode(board_encoding))
        for key, doc in documents.items():
            (source/(key+".json")).write_text(json.dumps(doc), encoding="utf-8")
        before = {p: p.read_bytes() for p in source.rglob("*") if p.is_file()}
        if cam_position_change:
            old, new = cam_position_change
            before_cam = raw["positions.tsv"].decode("utf-16")
            self.assertIn(old, before_cam)
            raw["positions.tsv"] = before_cam.replace(old, new).encode("utf-16")
        if cam_value_change is not None:
            old, new = cam_value_change
            text = raw["bom.tsv"].decode("utf-16")
            self.assertIn(old, text)
            raw["bom.tsv"] = text.replace(old, new, 1).encode("utf-16")
        raw.update({"gerber.zip": b"paste-stub", "board.ipc": b"ipc-stub"})
        payload = {k: dict(size=len(raw[v]), data=b64encode(raw[v]).decode())
                   for k, v in fabrication.FILES.items()}
        verify_parts = nullcontext() if timer_candidate else patch.object(fabrication.timer_board, "verify_parts")
        try:
            with (verify_parts,
                  patch.object(fabrication, "run", return_value=json.dumps(dict(ok=True, value=payload))) as exporter,
                  patch.object(fabrication.plots, "board_pads", return_value={}),
                  patch.object(fabrication.plots, "ipc_check", return_value=0),
                  patch.object(fabrication.plots, "parse_zip", return_value=dict(GTO="", GTS="")),
                  patch.object(fabrication.plots, "verify", return_value={}),
                  patch.object(fabrication.silk, "check", return_value=dict(violations=0, openings=0))):
                try:
                    result = execute(Namespace(command="fabrication", source=source, out=out, node="", scripts=self.root))
                except (ValueError, FileExistsError):
                    if cam_position_change or cam_value_change:
                        exporter.assert_called_once()
                    else:
                        exporter.assert_not_called()
                    raise
                exporter.assert_called_once()
        finally:
            self.assertEqual(before, {p: p.read_bytes() for p in source.rglob("*") if p.is_file()})
        for name, content in raw.items():
            self.assertEqual((out/name).read_bytes(), content)
        report = json.loads((out/"verification.json").read_bytes())
        for name, digest in report["files"].items():
            self.assertEqual(sha256((out/name).read_bytes()).hexdigest(), digest)
        self.assertEqual(report["assembly"], result["assembly"])
        self.assertEqual(report["assembly_parts"], result["assembly_parts"])
        self.assertEqual(report["release"], "REVIEW")
        self.assertEqual(report.get("saved_pcb_values"), result.get("saved_pcb_values"))
        self.assertEqual(result["release"], "REVIEW")
        return out, report

    def test_export_verified_counts_and_report(self):
        cases = [(MIXED, ["J1", "L4"]), (MIXED[1:4], []), (MIXED[::4], ["J1", "L4"]),
                 (MIXED[:1], ["J1"]), ([("R8", "FIT", "hand"), ("C7", "FIT", "hand")], [])]
        for i, (rows, expected) in enumerate(cases):
            with self.subTest(rows=rows):
                out, report = self.export(self.root/str(i), rows)
                self.assertEqual(report["assembly_parts"], len(expected))
                items = report["assembly"]["items"]
                self.assertEqual([(p["designator"], p["state"], p["installation"]) for p in items], rows)
                self.assertCountEqual([p["designator"] for p in items if p["included"]], expected)
                for name in ("assembly-bom.tsv", "assembly-positions.tsv"):
                    self.assertCountEqual(refs((out/name).read_bytes()), expected)
                if not expected:
                    self.assertIn("手焊", report["review"][0])
                    if any(state == "DNP" for _, state, _ in rows):
                        self.assertIn("DNP", report["review"][0])

    def test_build_reads_bottom_normalized_pose_and_reports_actual_count(self):
        out, report = self.export(self.root, MIXED, bottom=True)
        j1 = next(row for row in report["assembly"]["items"] if row["designator"] == "J1")
        self.assertEqual(j1["pose"], dict(layer="B", x_nm=2540000, y_nm=1270000, rotation_mdeg=270000))
        self.assertEqual(report["assembly_parts"], 2)
        self.assertIn("J1\t2.54mm\t1270um\tB\t270", (out/"assembly-positions.tsv").read_text(encoding="utf-16"))

    def test_export_rechecks_saved_identity_after_component_deletion(self):
        for mode in ("proven", "continuous"):
            self.export(self.root/mode, MIXED, bottom=True, replacement=mode)
        for kind in ("ATTR", "PAD_NET"):
            mode = "unproven-"+("attr" if kind == "ATTR" else "pad")
            target = self.root/mode
            with self.subTest(kind=kind), self.assertRaisesRegex(ValueError, f"外置 {kind} 没有当前代归属证据"):
                self.export(target, MIXED, bottom=True, replacement=mode)
            self.assertFalse((target/"out").exists())

    def test_timer_current_saved_uid_ref_and_complete_identity_required_without_any_deletion(self):
        rows = [(ref, "FIT", "machine") for ref in TIMER_REFS]
        for mode in (None, "continuous"):
            _, report = self.export(self.root/(mode or "complete"), rows, bottom=True, timer_candidate=True,
                                    replacement=mode, include_poses=False)
            self.assertEqual(report["assembly_parts"], 8)
        for name, change in (
            ("wrong-uid", {"U1": {"Designator": "U1", "Unique ID": "native:replacement"}}),
            ("wrong-ref", {"U1": {"Designator": "U2", "Unique ID": "native:1"}}),
            ("missing-uid", {"U1": {"Designator": "U1"}}),
            ("missing-ref", {"U1": {"Unique ID": "native:1"}}),
            ("missing-component", {"U1": None}),
            ("swapped-uids", {"U1": {"Designator": "U1", "Unique ID": "native:2"},
                              "J1": {"Designator": "J1", "Unique ID": "native:1"}}),
        ):
            case = self.root/name
            expected_error = {"missing-ref": "保存的 Designator 缺失或冲突",
                              "missing-uid": "保存的 Unique ID 缺失或冲突"}.get(
                                  name, "保存 PCB 的位号、Unique ID 或器件覆盖与设计不符")
            with self.subTest(name=name):
                with self.assertRaisesRegex(ValueError, expected_error):
                    self.export(case, rows, bottom=True, timer_candidate=True, saved_changes=change)
                self.assertFalse((case/"out").exists())

    def test_rejected_saved_identity_does_not_overwrite_preexisting_output(self):
        rows = [(ref, "FIT", "machine") for ref in TIMER_REFS]
        case = self.root/"prior-output"
        with self.assertRaisesRegex(ValueError, "保存 PCB 的位号、Unique ID"):
            self.export(case, rows, timer_candidate=True, preserve_output=True,
                        saved_changes={"U1": {"Designator":"U1", "Unique ID":"native:wrong"}})
        out = case/"out"
        self.assertEqual([p.name for p in out.iterdir()], ["original.txt"])
        self.assertEqual((out/"original.txt").read_bytes(), b"keep")

    def test_verified_saved_copy_that_changes_before_cam_cannot_be_exported(self):
        case = self.root/"late-copy-change"
        verify = fabrication.builder.verify_board

        def changed(path, design, widths):
            result = verify(path, design, widths)
            path.with_suffix(".ecfg").write_bytes(b"copy changed during gate")
            return result

        with patch.object(fabrication.builder, "verify_board", side_effect=changed):
            with self.assertRaisesRegex(ValueError, "进入 CAM 前"):
                self.export(case, MIXED)
        self.assertFalse((case/"out").exists())

    def test_timer_actual_saved_pose_mismatch_never_reaches_cam_with_old_expected_positions(self):
        rows = [(ref, "FIT", "machine") for ref in TIMER_REFS]
        for name, field, saved_value, observed_field, diagnostic in (
            ("x", "x", 101, "x", "X"),
            ("y-mirror", "y", -50, "y", "Y"),
            ("rotation", "angle", 90, "angle", "旋转"),
            ("side", "layerId", 1, "layer", "面别"),
        ):
            for modern in (False, True):
                case = self.root/f"saved-{name}-{modern}"

                def observe_same_wrong_pose(poses):
                    return [p | {observed_field: saved_value} if p["ref"] == "U1" else p for p in poses]

                with self.subTest(case=case), self.assertRaisesRegex(
                        ValueError, f"U1 保存 PCB 的装配位姿与方案不符：{diagnostic}"):
                    self.export(case, rows, bottom=True, timer_candidate=True, include_poses=modern,
                                saved_pose_changes={"U1": {field: saved_value}},
                                observed_poses=observe_same_wrong_pose)
                self.assertFalse((case/"out").exists())

    def test_same_xy_opposite_faces_and_equivalent_angles_survive_reordering(self):
        def equivalent(poses):
            result = []
            for pose in reversed(poses):
                pose = dict(pose)
                if pose["ref"] == "J1":
                    pose["angle"] = 630
                    del pose["object_id"]  # independently bound by the saved record and PCB netlist
                result.append(pose)
            return result

        for modern in (False, True):
            out, report = self.export(self.root/str(modern), MIXED, bottom=True, same_xy=True,
                                      reorder=True, replacement="continuous", include_poses=modern,
                                      saved_pose_changes={"J1": {"angle": -90}}, observed_poses=equivalent)
            poses = {item["designator"]: item["pose"] for item in report["assembly"]["items"]}
            self.assertEqual(poses["J1"], dict(x_nm=2540000, y_nm=1270000, layer="B", rotation_mdeg=270000))
            self.assertEqual(poses["R9"], dict(x_nm=2540000, y_nm=1270000, layer="T", rotation_mdeg=0))
            self.assertCountEqual(refs((out/"assembly-positions.tsv").read_bytes()), ["J1", "L4"])
        case = self.root/"opposite-face-is-not-the-same-pose"
        with self.assertRaisesRegex(ValueError, "R9 保存 PCB 的装配位姿与方案不符：面别"):
            self.export(case, MIXED, bottom=True, same_xy=True, include_poses=False,
                        saved_pose_changes={"R9": {"layerId": 2}})
        self.assertFalse((case/"out").exists())
        case = self.root/"unsupported-native-layer"
        with self.assertRaisesRegex(ValueError, "原生层或锁状态无效"):
            self.export(case, MIXED, bottom=True, include_poses=False, saved_pose_changes={"J1": {"layerId": 3}})
        self.assertFalse((case/"out").exists())

    def test_exact_saved_position_tolerance_does_not_round_an_outside_value_in(self):
        self.export(self.root/"inside", MIXED, bottom=True, include_poses=False,
                    saved_pose_changes={"J1": {"x": 100.01968}})  # 499.872 nm
        case = self.root/"outside"
        with self.assertRaisesRegex(ValueError, "J1 保存 PCB 的装配位姿与方案不符：X"):
            self.export(case, MIXED, bottom=True, include_poses=False, preserve_output=True,
                        saved_pose_changes={"J1": {"x": 100.01969}})  # 500.126 nm
        self.assertEqual({p.name: p.read_bytes() for p in (case/"out").iterdir()}, {"original.txt": b"keep"})

    def test_excluded_assembly_parts_still_need_saved_pose_before_cam(self):
        for ref, wrong, diagnostic in (("R9", {"x": 8}, "X"), ("C2", {"angle": 180}, "旋转"),
                                        ("TP3", {"layerId": 2}, "面别")):
            case = self.root/ref
            with self.subTest(ref=ref), self.assertRaisesRegex(ValueError, f"{ref} 保存 PCB 的装配位姿.*{diagnostic}"):
                self.export(case, MIXED, include_poses=False, saved_pose_changes={ref: wrong})
            self.assertFalse((case/"out").exists())

    def test_current_without_poses_uses_only_proven_saved_generation(self):
        self.export(self.root/"current-complete", MIXED, bottom=True, replacement="proven", include_poses=False)
        for how, record in (("unproven-attr", "ATTR"), ("unproven-pad", "PAD_NET")):
            case = self.root/how
            with self.subTest(how=how), self.assertRaisesRegex(ValueError, f"外置 {record} 没有当前代归属证据"):
                self.export(case, MIXED, bottom=True, replacement=how, include_poses=False)
            self.assertFalse((case/"out").exists())
        case = self.root/"incomplete-saved"
        with self.assertRaisesRegex(ValueError, "位姿需要明确的有限数值"):
            self.export(case, MIXED, bottom=True, include_poses=False, saved_pose_changes={"J1": {"x": None}})
        self.assertFalse((case/"out").exists())

    def test_same_version_when_present_exported_poses_need_complete_matching_fields(self):
        cases = (
            ("null", lambda poses: None, "缺少原生导出位姿行"),
            ("short", lambda poses: poses[1:], "导出位姿未完整覆盖"),
            ("duplicate", lambda poses: poses+[poses[0]], "导出位号重复"),
            ("uid", lambda poses: [poses[0] | {"object_id": "native:previous"}, *poses[1:]], "导出位姿身份"),
        )
        for name, edit in (("x", {"x": 100.002}), ("angle", {"angle": 90}), ("side", {"layer": 1}),
                           ("lock", {"locked": True})):
            # X is still well inside the scheme tolerance; export-vs-saved has its own tighter limit.
            cases += ((name, lambda poses, edit=edit: [poses[0] | edit, *poses[1:]], "导出位姿、原生层或锁状态"),)
        for name, observed, diagnostic in cases:
            case = self.root/name
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, diagnostic):
                self.export(case, MIXED, bottom=True, observed_poses=observed)
            self.assertFalse((case/"out").exists())

    def test_old_sealed_pose_export_cannot_attest_unchanged_pose_on_new_save(self):
        case = self.root/"old-export"
        with self.assertRaisesRegex(ValueError, "装配声明格式、候选版本或变体不符"):
            self.export(case, MIXED, bottom=True, prior_export=True)
        self.assertFalse((case/"out").exists())

    def test_independent_post_cam_check_rejects_old_positions_after_valid_current_save(self):
        previous_out, previous_report = self.export(self.root/"before", MIXED, bottom=True, bottom_x=100)
        previous_raw = (previous_out/"positions.tsv").read_bytes()
        case = self.root/"after"
        with self.assertRaisesRegex(ValueError, "J1 贴装坐标、面或旋转不符"):
            self.export(case, MIXED, bottom=True, bottom_x=101,
                        cam_position_change=("101mil\t1270um\tB", "2.54mm\t1270um\tB"))
        self.assertEqual((case/"out"/"positions.tsv").read_bytes(), previous_raw)
        self.assertEqual(set(p.name for p in (case/"out").iterdir()), set(fabrication.FILES.values()))
        self.assertNotEqual(project.digest(project.snapshot(case/"candidate"/"project")),
                            previous_report["fingerprint"])

    def test_legacy_sealed_positive_ground_counts_allow_current_proven_saved_poses(self):
        rows = [(ref, "FIT", "machine") for ref in TIMER_REFS]
        for count in (1, 3):
            case = self.root/f"positive-{count}"
            with self.subTest(count=count):
                out, report = self.export(case, rows, bottom=True, timer_candidate=True,
                                          include_poses=False, ground_count=count)
                raw = (case/"candidate"/"nets.json").read_bytes()
                _, _, receipt = nets.decode(raw)
                value = json.loads(raw)["value"]
                self.assertEqual(receipt["fingerprint"], report["fingerprint"])
                self.assertIs(type(value["groundFills"]), int)
                self.assertEqual(value["groundFills"], count)
                self.assertNotIn("poses", value)
                self.assertNotIn("groundGeometry", value)
                self.assertEqual(report["assembly_parts"], 8)
                self.assertCountEqual(refs((out/"assembly-positions.tsv").read_bytes()), TIMER_REFS)

    def test_legacy_sealed_invalid_ground_counts_block_before_cam_and_leave_no_outputs(self):
        rows = [(ref, "FIT", "machine") for ref in TIMER_REFS]
        baseline = self.root/"control"
        _, report = self.export(baseline, rows, bottom=True, timer_candidate=True, include_poses=False)
        control = json.loads((baseline/"candidate"/"nets.json").read_bytes())["value"]
        del control["groundFills"]
        cases = (("missing", _MISSING_GROUND_COUNT), ("null", None), ("zero", 0), ("negative", -1),
                 ("true", True), ("false", False), ("integer-float", 1.0), ("fraction", 1.5),
                 ("numeric-text", "1"), ("text", "fills"), ("empty-list", []), ("list", [1]),
                 ("empty-object", {}), ("object", {"count": 1}))
        for label, count in cases:
            for preserve in (False, True):
                case = self.root/f"{label}-{preserve}"
                with self.subTest(count=label, preexisting=preserve):
                    with self.assertRaisesRegex(ValueError, r"导出覆盖 UNKNOWN：value\.groundFills 必须是正整数"):
                        self.export(case, rows, bottom=True, timer_candidate=True, include_poses=False,
                                    ground_count=count, preserve_output=preserve)
                    raw = (case/"candidate"/"nets.json").read_bytes()
                    _, _, receipt = nets.decode(raw)  # The invalid value is in a valid original seal.
                    self.assertEqual(receipt["fingerprint"], report["fingerprint"])
                    self.assertEqual(project.digest(project.snapshot(case/"candidate"/"project")),
                                     report["fingerprint"])
                    value = json.loads(raw)["value"]
                    actual = value.pop("groundFills", _MISSING_GROUND_COUNT)
                    self.assertIs(type(actual), type(count))
                    self.assertEqual(actual, count)
                    self.assertEqual(value, control)
                    out = case/"out"
                    if preserve:
                        self.assertEqual({p.name: p.read_bytes() for p in out.iterdir()}, {"original.txt": b"keep"})
                    else:
                        self.assertFalse(out.exists())

    def test_persisted_report_legacy_and_declared_claims_accept_with_or_without_poses(self):
        rows = [(ref, "FIT", "machine") for ref in TIMER_REFS]
        declared = dict(ground_fills=1, editor="synthetic", generated_ground_fills=7,
                        native=dict(schematic=True, layout=True, zero_ratlines=True, status="PASS"),
                        netlist=dict(parts=8, pins=23, unnamed=0, nets=6))
        for modern in (False, True):
            for kind, fields, encoding in (
                ("legacy", {}, "utf-8"), ("generated-only", {"generated_ground_fills": 7}, "utf-8-sig"),
                ("declared", declared, "utf-8-sig"),
                ("partial", {"editor": "synthetic", "native": {"zero_ratlines": True},
                             "netlist": {"parts": 8}}, "utf-8"),
            ):
                case = self.root/f"{modern}-{kind}"
                with self.subTest(poses=modern, kind=kind):
                    out, report = self.export(case, rows, bottom=True, timer_candidate=True, include_poses=modern,
                                              board_fields=fields, board_encoding=encoding)
                    self.assertEqual(report["assembly_parts"], 8)
                    self.assertCountEqual(refs((out/"assembly-positions.tsv").read_bytes()), TIMER_REFS)
                    board = (case/"candidate"/"board.json").read_bytes()
                    self.assertEqual(board.startswith(b"\xef\xbb\xbf"), encoding == "utf-8-sig")
                    self.assertEqual(json.loads(board), dict(scope="timer_candidate", status="PASS",
                                                             fingerprint=report["fingerprint"]) | fields)
                    export = json.loads((case/"candidate"/"nets.json").read_bytes())["value"]
                    self.assertEqual("poses" in export, modern)
                    self.assertEqual(export["groundFills"], 1)

    def test_persisted_report_conflicts_never_reach_cam_with_same_valid_sealed_raw(self):
        rows = [(ref, "FIT", "machine") for ref in TIMER_REFS]
        invalid = [("count-"+str(i), {"ground_fills": v}, "ground_fills 必须是正整数")
                   for i, v in enumerate((True, False, 1.0, 1.5, 0, -1, None, "1", [], [1], {}, {"count": 1}))]
        invalid += [
            ("wrong-count", {"ground_fills": 7, "generated_ground_fills": 7}, "计数不一致"),
            ("wrong-editor", {"editor": "another-editor"}, "editor 与同版"),
            ("null-editor", {"editor": None}, "editor 与同版"),
            ("null-native", {"native": None}, "native 需要 DRC/飞线报告对象"),
            ("non-object-native", {"native": []}, "native 需要 DRC/飞线报告对象"),
            ("drc-schematic", {"native": {"schematic": False}}, r"native\.schematic"),
            ("drc-layout", {"native": {"layout": False}}, r"native\.layout"),
            ("ratlines", {"native": {"zero_ratlines": False}}, r"native\.zero_ratlines"),
            ("native-status", {"native": {"status": "FAIL"}}, r"native\.status"),
            ("typed-drc", {"native": {"layout": 1}}, r"native\.layout"),
            ("null-netlist", {"netlist": None}, "netlist 需要 双网表统计报告对象"),
            ("list-netlist", {"netlist": []}, "netlist 需要 双网表统计报告对象"),
            ("wrong-parts", {"netlist": {"parts": 7}}, r"netlist\.parts"),
            ("float-parts", {"netlist": {"parts": 8.0}}, r"netlist\.parts"),
            ("wrong-pins", {"netlist": {"pins": 24}}, r"netlist\.pins"),
            ("bool-unnamed", {"netlist": {"unnamed": False}}, r"netlist\.unnamed"),
            ("wrong-nets", {"netlist": {"nets": 5}}, r"netlist\.nets"),
        ]
        for modern in (False, True):
            control = self.root/f"control-{modern}"
            self.export(control, rows, bottom=True, timer_candidate=True, include_poses=modern)
            original = (control/"candidate"/"nets.json").read_bytes()
            for label, fields, error in invalid:
                case = self.root/f"{modern}-{label}"
                with self.subTest(poses=modern, label=label), self.assertRaisesRegex(ValueError, error):
                    self.export(case, rows, bottom=True, timer_candidate=True, include_poses=modern,
                                board_fields=fields, preserve_output=modern)
                self.assertEqual((case/"candidate"/"nets.json").read_bytes(), original)
                out = case/"out"
                if modern:
                    self.assertEqual({p.name: p.read_bytes() for p in out.iterdir()}, {"original.txt": b"keep"})
                else:
                    self.assertFalse(out.exists())

    def test_report_duplicate_keys_reject_before_cam_including_with_bom(self):
        rows = [(ref, "FIT", "machine") for ref in TIMER_REFS]
        patterns = (
            ("count", {"ground_fills": 1}, lambda s: '{"ground_fills":7,'+s[1:], "ground_fills"),
            ("native", {"native": {"layout": True}},
             lambda s: s.replace('"layout": true', '"layout":false,"layout":true'), "layout"),
            ("netlist", {"netlist": {"parts": 8}},
             lambda s: s.replace('"parts": 8', '"parts":9,"parts":8'), "parts"),
        )
        for label, fields, alter, key in patterns:
            case = self.root/label
            with self.subTest(label=label), self.assertRaisesRegex(ValueError, f"board.json.*JSON 键重复：{key}"):
                self.export(case, rows, bottom=True, timer_candidate=True, board_fields=fields,
                            board_encoding="utf-8-sig", board_text=alter)
            raw = (case/"candidate"/"board.json").read_bytes()
            self.assertTrue(raw.startswith(b"\xef\xbb\xbf"))
            self.assertEqual(raw.count(f'"{key}"'.encode()), 2)
            self.assertFalse((case/"out").exists())

    def test_generation_count_cannot_substitute_for_missing_reopened_count(self):
        rows = [(ref, "FIT", "machine") for ref in TIMER_REFS]
        case = self.root/"missing-reopened"
        with self.assertRaisesRegex(ValueError, r"value\.groundFills"):
            self.export(case, rows, bottom=True, timer_candidate=True, include_poses=False,
                        ground_count=_MISSING_GROUND_COUNT, board_fields={"generated_ground_fills": 7})
        self.assertFalse((case/"out").exists())

    def test_valid_persisted_report_does_not_overwrite_occupied_output_or_run_cam(self):
        case = self.root/"prior-output"
        with self.assertRaises(FileExistsError):
            self.export(case, MIXED, bottom=True, preserve_output=True,
                        board_fields={"ground_fills": 1, "editor": "synthetic", "native": {"status": "PASS"}})
        self.assertEqual({p.name:p.read_bytes() for p in (case/"out").iterdir()}, {"original.txt": b"keep"})

    def test_missing_declaration_or_wrong_native_identity_or_version_block_before_export(self):
        for kwargs in (dict(stale=True), dict(swap=True), dict(missing=True)):
            case = self.root/next(iter(kwargs))
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                self.export(case, MIXED, **kwargs)
            self.assertFalse((case/"out").exists())


class SavedAssemblyValueTests(unittest.TestCase):
    """Real fabrication/reconcile boundaries with only synthetic EDA/CAM bytes."""
    export = AssemblyExportTests.export
    # Intentionally independent of XML/JSON producers, declared intent and TSV builders.
    VALUES = ("TLC555CD", "5V/OUT/GND", "62000R", "300000R",
              "2200nF", "10nF", "100nF", "1000nF")
    ROWS = [(ref, *{"J1": ("FIT", "hand"), "C2": ("DNP", None)}.get(ref, ("FIT", "machine")))
            for ref in TIMER_REFS]

    def setUp(self):
        sandbox = tempfile.TemporaryDirectory()
        self.addCleanup(sandbox.cleanup)
        self.root = Path(sandbox.name)
        self.saved = {ref: {"Designator": ref, "Unique ID": f"native:{i}", "Value": value}
                      for i, (ref, value) in enumerate(zip(TIMER_REFS, self.VALUES, strict=True), 1)}

    def run_case(self, label, changes=None, **kwargs):
        return self.export(self.root/label, self.ROWS, timer_candidate=True, bottom=True,
                           saved_changes=self.saved | (changes or {}), **kwargs)

    def assert_no_output(self, label):
        self.assertFalse((self.root/label/"out").exists())

    def test_real_consumer_saved_value_intent_and_independent_bom(self):
        out, report = self.run_case("good", same_xy=True)
        self.assertEqual(report["saved_pcb_values"], {"status": "MATCH", "missing": []})
        self.assertEqual(report["release"], "REVIEW")
        case = self.root/"good"/"candidate"
        design = json.loads((case/"design.json").read_bytes())
        publication = (out/"verification.json").read_bytes()
        tables = {name: (out/name).read_bytes() for name in
                  ("bom.tsv", "positions.tsv", "assembly-bom.tsv", "assembly-positions.tsv")}
        decision = assembly_reconcile.reconcile(design, tables, report=publication,
                    expected_report_sha256=sha256(publication).hexdigest(),
                    expected_fingerprint=design["revision"])
        self.assertEqual(decision["status"], "MATCH")
        self.assertFalse(decision["authorizes_manufacturing"])
        self.assertEqual({(r["designator"], r["state"], r["installation"]) for r in decision["exclusions"]},
                         {("C2", "DNP", None), ("J1", "FIT", "hand")})
        self.assertIn("C2", refs(tables["bom.tsv"]))
        self.assertNotIn("C2", refs(tables["assembly-bom.tsv"]))
        self.assertNotIn("J1", refs(tables["assembly-bom.tsv"]))
        # Correct saved PCB cannot excuse an independently wrong issued table.
        with self.assertRaisesRegex(ValueError, "C2 的 bom 与设计不符"):
            self.run_case("wrong-table", same_xy=True,
                          cam_value_change=("C2\t1\t10nF\t", "C2\t1\t22nF\t"))
        self.assertFalse((self.root/"wrong-table/out/verification.json").exists())
        self.assertFalse((self.root/"wrong-table/out/assembly-bom.tsv").exists())

    def test_only_saved_value_conflicts_before_output_even_when_dnp_or_hand(self):
        self.run_case("baseline", same_xy=True)
        for label, ref, value in (("cleared", "C2", ""), ("other_value", "C2", "22nF"),
                                  ("spaces", "C2", " "), ("prefix_space", "C2", " 10nF"),
                                  ("hand_conflict", "J1", "other")):
            with self.subTest(label=label), self.assertRaisesRegex(
                    ValueError, f"{ref} 保存 PCB 的 Value 与装配意向不符"):
                self.run_case(label, {ref: self.saved[ref] | {"Value": value}}, same_xy=True)
            self.assert_no_output(label)
            base, changed = (self.root / k / "candidate" for k in ("baseline", label))
            base_root, change_root = base/"project", changed/"project"
            self.assertNotEqual(project.digest(project.snapshot(base_root)),
                                project.digest(project.snapshot(change_root)))
            a, b = ((folder/"saved.epcb2").read_bytes().splitlines()
                    for folder in (base_root, change_root))
            (old, new), = [(x, y) for x, y in zip(a, b, strict=True) if x != y]
            h1, v1 = old.split(b"||")
            h2, v2 = new.split(b"||")
            self.assertEqual(h1, h2)
            body = json.loads(v1[:-1])
            self.assertEqual(json.loads(v2[:-1]), body | {"attrs": body["attrs"] | {"Value": value}})
            self.assertEqual(json.loads((base/"nets.json").read_bytes())["value"],
                             json.loads((changed/"nets.json").read_bytes())["value"])

    def test_absence_is_unproved_even_if_intent_explicitly_empty(self):
        absent = {k: v for k, v in self.saved["C2"].items() if k != "Value"}
        for label, intent in (("legacy_nonempty", "10nF"), ("legacy_empty", "")):
            with self.subTest(label=label):
                _, report = self.run_case(label, {"C2": absent}, intent_values={"C2": intent})
                self.assertEqual(report["saved_pcb_values"], {"status": "UNKNOWN",
                                 "missing": [{"designator": "C2", "object_id": "native:6"}]})
                self.assertEqual(report["release"], "REVIEW")
        _, report = self.run_case("explicit_empty", {"C2": self.saved["C2"] | {"Value": ""}},
                                  intent_values={"C2": ""})
        self.assertEqual(report["saved_pcb_values"], {"status": "MATCH", "missing": []})
        with self.assertRaisesRegex(ValueError, "C2 保存 PCB 的 Value 与装配意向不符"):
            self.run_case("spaces_not_empty", {"C2": self.saved["C2"] | {"Value": " "}},
                          intent_values={"C2": ""})
        self.assert_no_output("spaces_not_empty")

    def test_native_external_and_embedded_declarations_are_bound_to_same_active_owner(self):
        absent = {k: v for k, v in self.saved["C2"].items() if k != "Value"}
        for label, changes in (("external_same", None), ("external_only", {"C2": absent})):
            with self.subTest(label=label):
                _, report = self.run_case(label, changes, saved_value_attrs=(("local-6", "10nF"),),
                                          reorder=True)
                self.assertEqual(report["saved_pcb_values"], {"status": "MATCH", "missing": []})
        for label, value, diagnostic in (("both_nonempty", "22nF", "声明冲突"),
                                         ("embedded_clear", "", "声明冲突"),
                                         ("explicit_null", None, "声明无效"),
                                         ("not_string", 100, "声明无效")):
            with self.subTest(label=label), self.assertRaisesRegex(ValueError, diagnostic):
                self.run_case(label, saved_value_attrs=(("local-6", value),))
            self.assert_no_output(label)
        with self.assertRaisesRegex(ValueError, "没有当前代归属证据"):
            self.run_case("tombstoned_external", replacement="current",
                          saved_value_attrs=(("local-1", self.VALUES[0]),))
        self.assert_no_output("tombstoned_external")

    def test_same_ref_with_new_uid_or_changed_save_cannot_carry_old_value_proof(self):
        # Same ref and saved Value are not sufficient to accept a different stable UID.
        with self.assertRaisesRegex(ValueError, "位号、Unique ID"):
            self.run_case("replacement", {"C2": self.saved["C2"] | {"Unique ID": "other-uid"}})
        self.assert_no_output("replacement")
        with self.assertRaisesRegex(ValueError, "装配声明格式、候选版本或变体不符"):
            self.run_case("prior_save", prior_export=True)
        self.assert_no_output("prior_save")
