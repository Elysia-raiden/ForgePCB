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

from forgepcb import fabrication, nets, project, timer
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
               timer_candidate=False, saved_changes=None, include_poses=True, preserve_output=False):
        circuit = timer.design(timer.Spec(5, 1, [40, 30], 15))["parts"] if timer_candidate else None
        design, raw = fragment(rows, bottom=bottom, circuit=circuit)
        saved_changes = saved_changes or {}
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
                saved.append(record("COMPONENT", body | dict(attrs=current), key, 20))
            poses.append(native_pose | dict(ref=ref, object_id=uid, layer=layer))
        (root/"saved.epcb2").write_bytes("".join(saved).encode())
        fingerprint = project.digest(project.snapshot(root))
        design["revision"] = design["assembly"]["revision"] = "old" if stale else fingerprint
        parts = design["parts"]
        native = dict(projectId="synthetic", version="2.0.0", components={
            p["id"]: dict(props={"Unique ID": p["object_id"], "Designator": p["id"],
                                 "Value": p["value"], "Footprint": p["footprint"]["name"],
                                 "Device": "library:"+p["footprint"]["name"]},
                          pinInfoMap={k: dict(number=k, net=v) for k, v in p["pins"].items()})
            for p in parts})
        evidence = dict(ok=True, value=dict(sch=native, pcb=native, groundFills=True, drc={
            "schematic": {"pass": True, "issues": []},
            "layout": {"pass": True, "issues": []},
            "ratlines": {"items": [], "hasMore": False, "total": 0},
        }))
        if include_poses:
            evidence["value"]["poses"] = poses
        evidence["forgepcb"] = nets.seal(evidence, fingerprint, "synthetic")
        if swap:
            parts[0]["object_id"], parts[1]["object_id"] = parts[1]["object_id"], parts[0]["object_id"]
        if missing:
            del design["assembly"]
        documents = {"design": design, "circuit": {"parts": {p["id"]: p for p in parts}},
                     "board": dict(scope="timer_candidate", status="PASS", fingerprint=fingerprint),
                     "nets": evidence}
        for key, doc in documents.items():
            (source/(key+".json")).write_text(json.dumps(doc), encoding="utf-8")
        before = {p: p.read_bytes() for p in source.rglob("*") if p.is_file()}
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
                except ValueError:
                    exporter.assert_not_called()
                    raise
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
        refs_in_order = ("U1", "J1", "R1", "R2", "C1", "C2", "C3", "C4")
        rows = [(ref, "FIT", "machine") for ref in refs_in_order]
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
        rows = [(ref, "FIT", "machine") for ref in ("U1", "J1", "R1", "R2", "C1", "C2", "C3", "C4")]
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

    def test_missing_declaration_or_wrong_native_identity_or_version_block_before_export(self):
        for kwargs in (dict(stale=True), dict(swap=True), dict(missing=True)):
            case = self.root/next(iter(kwargs))
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                self.export(case, MIXED, **kwargs)
            self.assertFalse((case/"out").exists())
