"""A44-F predeclared synthetic saved-cut checks; no EDA or manufacturing evidence."""

from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase

from forgepcb import nets, project
from test_jlc_adapter import attr, doc, row


PROJECT = "A44-F"
EDITOR = "4.1.128"
COORDINATES = dict(frame="native_top", length_unit="mil", angle_unit="deg")
FRAME = dict(origin_nm=[0, 0], x_basis=[1, 0], y_basis=[0, 1], observed_face="front")
FILES = (("A44-F.eprj3", "ENTRY", None), ("board.epcb2", "PCB", "a44-board"),
         ("first.esch2", "SCHEMATIC", "a44-first"), ("second.esch2", "SCHEMATIC", "a44-second"))
ROLES = dict(pin_inventory=("pin-inventory", "pin-owner"),
             schematic_netlist=("sch-table", "schematic-table-owner"), pcb_netlist=("pcb-table", "pcb-table-owner"),
             pose_observation=("pose-observation", "pose-observation-owner"),
             pose_reference=("pose-lock", "independent-design-lock-owner"), assembly_intent=("assembly", "assembly-owner"))
DOMAINS = ("saved-poses", "saved-endpoints", "assembly")
ROOT = Path(__file__).resolve().parents[1]


def wire(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def digest(data):
    return sha256(data).hexdigest()


def saved_files(variant):
    """New source group, authored using the public row grammar, not an older capture."""
    entry = wire(dict(format="folder", name=PROJECT, profile=dict(
        pcbs={"a44-board": {}}, sheets={"a44-first": {}, "a44-second": {}})))
    first = (doc("SCH_PAGE", "a44-first") + row("META", "META", dict(title="A44 First")) +
             row("COMPONENT", "sch-a", dict(x=20, y=30, rotation=0), 2) +
             attr("sch-a", "Unique ID", "A44-F-U1", 3) + attr("sch-a", "Designator", "U1", 4) +
             attr("sch-a", "Footprint", "PKG-A", 5))
    second = (doc("SCH_PAGE", "a44-second") + row("META", "META", dict(title="A44 Second")) +
              row("COMPONENT", "sch-b", dict(x=60, y=80, rotation=0), 2) +
              attr("sch-b", "Unique ID", "A44-F-U2", 3) + attr("sch-b", "Designator", "U2", 4) +
              attr("sch-b", "Footprint", "PKG-B", 5))
    board = doc("PCB", "a44-board") + row("CANVAS", "CANVAS", dict(originX=0, originY=0, unit="mil"), 20)
    board += row("LAYER", ["LAYER", 1], dict(layerType="TOP", use=True, layerId=1), 1)
    board += row("LAYER", ["LAYER", 2], dict(layerType="BOTTOM", use=True, layerId=2), 2)
    board += row("LAYER", ["LAYER", 11], dict(layerType="OUTLINE", use=True, layerId=11), 3)
    board += row("COMPONENT", "pcb-a", dict(x=100, y=120, angle=0, layerId=1, locked=True,
                 attrs={"Unique ID": "A44-F-U1", "Channel ID": "$1A"}), 4)
    board += row("COMPONENT", "pcb-b", dict(x=(320 if variant == "MOVE_X" else 300), y=220, angle=90,
                 layerId=(1 if variant == "FLIP_U2" else 2), locked=True,
                 attrs={"Unique ID": "A44-F-U2", "Channel ID": "$2B"}), 5)
    board += (attr("pcb-a", "Footprint", "PKG-A", 6) + attr("pcb-a", "Designator", "U1", 7) +
              attr("pcb-b", "Footprint", "PKG-B", 8) + attr("pcb-b", "Designator", "U2", 9))
    for i, name in enumerate(("N11", "N12", "N21", "N22"), 10):
        board += row("NET", ["NET", name], dict(retLine=True), i)
    board += row("PAD_NET", ["PAD_NET", "pcb-a", "01", "e1"], dict(padNet="N11"), 14)
    board += row("PAD_NET", ["PAD_NET", "pcb-a", "1", "e2"], dict(padNet="N12"), 15)
    board += row("PAD_NET", ["PAD_NET", "pcb-b", "01", "e1"],
                 dict(padNet=("N22" if variant == "SWAP_PINS" else "N21")), 16)
    board += row("PAD_NET", ["PAD_NET", "pcb-b", "1", "e2"],
                 dict(padNet=("N21" if variant == "SWAP_PINS" else "N22")), 17)
    board += row("LAYER_PHYS", ["LAYER_PHYS", 1], dict(zIndex=0, thickness=0.35), 18)
    board += row("LAYER_PHYS", ["LAYER_PHYS", 2], dict(zIndex=1, thickness=0.35), 19)
    # The endpoint reader requires a saved schematic net-name witness per PCB name.
    # These labels do not model a physical conductor or prove its connectivity.
    def labels(one, two):
        return (row("WIRE", "line-a", dict(zIndex=10), 6) + attr("line-a", "NET", one, 7) +
                row("WIRE", "line-b", dict(zIndex=11), 8) + attr("line-b", "NET", two, 9))
    return entry, board.encode(), (first + labels("N11", "N12")).encode(), (second + labels("N21", "N22")).encode()


def independent_tables(*, both_wrong=False):
    def part(ref, uid, pkg, lead, tail):
        return dict(props={"Designator": ref, "Unique ID": uid, "Footprint": pkg},
                    pinInfoMap={"01": dict(number="01", net=lead), "1": dict(number="1", net=tail)})
    # Fixed role-specific records and keys; never inspect native rows or product output.
    sch = dict(projectId=PROJECT, version="2.0.0", components={
        "s-alpha": part("U1", "A44-F-U1", "PKG-A", "N11", "N12"),
        "s-beta": part("U2", "A44-F-U2", "PKG-B", "N22" if both_wrong else "N21", "N22")})
    pcb = dict(projectId=PROJECT, version="2.0.0", components={
        "p-omega": part("U2", "A44-F-U2", "PKG-B", "N22" if both_wrong else "N21", "N22"),
        "p-gamma": part("U1", "A44-F-U1", "PKG-A", "N11", "N12")})
    return sch, pcb


def independent_poses(variant, fp):
    # Separately prescribed observation rows; never parse or compute from a saved board.
    u2 = {
        "BASE": (300, 220, 90, 2), "MOVE_X": (320, 220, 90, 2),
        "FLIP_U2": (300, 220, 90, 1), "SWAP_PINS": (300, 220, 90, 2),
    }[variant]
    a = dict(ref="U1", object_id="A44-F-U1", x=100, y=120, angle=0, layer=1, locked=True)
    b = dict(ref="U2", object_id="A44-F-U2", x=u2[0], y=u2[1], angle=u2[2], layer=u2[3], locked=True)
    sch, pcb = independent_tables()
    original = dict(ok=True, value=dict(sch=sch, pcb=pcb, poses=[a, b]))
    original["forgepcb"] = nets.seal(original, fp, EDITOR)
    return original


def independent_declarations(fp, revision):
    locked = dict(format="forgepcb.native-files-pose-reference/1", source_id="independent-design-lock-owner",
                  project_id=PROJECT, revision=revision, native_fingerprint=fp, editor=EDITOR,
                  coordinates=COORDINATES, native_layers={"T": 1, "B": 2}, items=[
                      dict(ref="U1", object_id="A44-F-U1", layer="T", locked=True,
                           position_mil_deg=[100, 120, 0], lock_mm_deg=[2.54, 3.048, 0]),
                      dict(ref="U2", object_id="A44-F-U2", layer="B", locked=True,
                           position_mil_deg=[300, 220, 90], lock_mm_deg=[7.62, 5.588, 90])])
    assembly = dict(revision=fp, variant="BASE", parts=[
        dict(id="U1", object_id="A44-F-U1", footprint={"name": "PKG-A"}, pins={"01": "N11", "1": "N12"}),
        dict(id="U2", object_id="A44-F-U2", footprint={"name": "PKG-B"}, pins={"01": "N21", "1": "N22"})],
        pcb=dict(place={"U1": [100, 120, 0], "U2": [300, 220, 90]}),
        assembly=dict(revision=fp, variant="BASE", coordinates=COORDINATES, items=[
            dict(object_id="A44-F-U1", state="FIT", installation="machine", layer="T"),
            dict(object_id="A44-F-U2", state="DNP", installation=None, layer="B")]))
    return locked, assembly


def inputs(variant, *, both_wrong=False):
    revision = {"BASE": "F0-v0", "MOVE_X": "F2-x", "FLIP_U2": "F2-face", "SWAP_PINS": "F2-pin"}[variant]
    original = dict(zip((r[0] for r in FILES), saved_files(variant), strict=True))
    fp = project.digest({name: digest(raw) for name, raw in original.items()})
    identity = dict(format="forgepcb.native-files-identity/1", project_id=PROJECT, revision=revision,
                    project_name=PROJECT, files=[
                        dict(relative_path=k, role=role, document_id=did, sha256=digest(original[k]))
                        for k, role, did in FILES])
    sch, pcb = independent_tables(both_wrong=both_wrong)
    locks, assembly = independent_declarations(fp, revision)
    inventory = dict(format="forgepcb-jlc-pin-inventory-v1", project_id=PROJECT, revision=revision, components=[
        dict(native_id="A44-F-U1", package="PKG-A", pins=["01", "1"]),
        dict(native_id="A44-F-U2", package="PKG-B", pins=["01", "1"])])
    retained = dict(pin_inventory=inventory, schematic_netlist=sch, pcb_netlist=pcb,
                    pose_observation=independent_poses(variant, fp), pose_reference=locks, assembly_intent=assembly)
    paths = {name: ROLES[name][0] + ".json" for name in retained}
    contents = {paths[name]: wire(value) for name, value in retained.items()}
    sources = {name: dict(source_id=ROLES[name][1], sha256=digest(contents[paths[name]])) for name in retained}
    evidence = dict(format="forgepcb.native-files-consumer-evidence/1", project_id=PROJECT, revision=revision,
                    native_fingerprint=fp, editor=EDITOR, frame=FRAME, pin_inventory=sources["pin_inventory"],
                    netlists=dict(schematic=sources["schematic_netlist"], pcb=sources["pcb_netlist"]),
                    pose_reference=sources["pose_reference"], pose_observation=sources["pose_observation"],
                    assembly_intent=sources["assembly_intent"])
    return fp, original | contents | {"identity.json": wire(identity), "evidence.json": wire(evidence)}, paths


class A44FSameVersionTests(TestCase):
    def read(self, directory, raw, paths, *, omit=(), strict=True):
        def saved_state():
            return {p.name: (digest(p.read_bytes()), p.stat().st_mtime_ns) for p in directory.iterdir()}
        before = saved_state()
        self.assertEqual({name: v[0] for name, v in before.items()}, {k: digest(v) for k, v in raw.items()
                         if k not in {paths[key] for key in omit}})
        flags = [(key, name) for key, name in paths.items() if key not in omit]
        argv = [sys.executable, "-X", "utf8", "-B", "-m", "forgepcb", "native-files", "inspect",
                "--entry", "A44-F.eprj3", "--pcb", "board.epcb2", "--page", "first.esch2",
                "--page", "second.esch2", "--identity", "identity.json", "--evidence", "evidence.json"]
        for key, name in flags:
            argv.extend(["--" + key.replace("_", "-"), name])
        for domain in (DOMAINS if strict else ()):
            argv.extend(["--require", domain])
        # Module runs on the project Python path, with only the synthetic temp data as cwd.
        env = dict(os.environ, PYTHONPATH=str(ROOT))
        result = subprocess.run(argv, cwd=directory, env=env, capture_output=True, encoding="utf-8", timeout=40)
        self.assertEqual((result.stderr, before), ("", saved_state()))
        return result.returncode, json.loads(result.stdout)

    def load_case(self, variant, *, both_wrong=False):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        directory = Path(tmp.name)
        fp, raw, paths = inputs(variant, both_wrong=both_wrong)
        for name, data in raw.items():
            (directory / name).write_bytes(data)
        return directory, raw, paths, fp

    def check_case(self, case, states, *, omit=()):
        directory, raw, paths, fp = case
        code, report = self.read(directory, raw, paths, omit=omit)
        self.assertEqual((report["state"], report["identity_state"], report["observed_fingerprint"]),
                         ("OBSERVED", "MATCH", fp), report)
        strict = {r["domain"]: r for r in report["strict"]["domains"]}
        self.assertEqual({name: item["state"] for name, item in strict.items()}, dict(zip(DOMAINS, states)),
                         {name: item.get("issues") for name, item in strict.items()})
        self.assertEqual(code, int(any(s != "MATCH" for s in states)))
        ordinary_code, ordinary = self.read(directory, raw, paths, omit=omit, strict=False)
        self.assertEqual((ordinary_code, ordinary["identity_state"], ordinary["observed_fingerprint"]),
                         (0, "MATCH", fp))
        return ordinary["consumers"], strict

    def test_F1_new_joint_base(self):
        consumers, _ = self.check_case(self.load_case("BASE"), ("MATCH", "MATCH", "MATCH"))
        endpoints = consumers["endpoints"]
        self.assertEqual(endpoints["dual_netlist"]["native_link"]["state"], "MATCH")
        assembly = endpoints["assembly"]
        self.assertEqual((assembly["state"], assembly["intent"]["state"]), ("UNVERIFIED", "READ"))
        rows = {p["object_id"]: (p["state"], p["pose"]["layer"]) for p in assembly["intent"]["plan"]["items"]}
        self.assertEqual(rows, {"A44-F-U1": ("FIT", "T"), "A44-F-U2": ("DNP", "B")})

    def test_F2_movement_face_and_literal_pin_swap(self):
        for variant, states, line in (
            ("MOVE_X", ("MISMATCH", "MATCH", "MATCH"), 7),
            ("FLIP_U2", ("MISMATCH", "MATCH", "MISMATCH"), 7),
            ("SWAP_PINS", ("MATCH", "MISMATCH", "MATCH"), None),
        ):
            with self.subTest(variant=variant):
                case = self.load_case(variant)
                _, raw, _, held = case
                _, base, _ = inputs("BASE")
                # One new PCB cut; no source file from other projects and no collateral native change.
                self.assertEqual([name for name, _, _ in FILES if raw[name] != base[name]], ["board.epcb2"])
                self.assertNotEqual(held, inputs("BASE")[0])
                consumers, strict = self.check_case(case, states)
                if line is not None:
                    bad = strict["saved-poses"]["issues"]
                    self.assertEqual({item["object_id"] for item in bad}, {"A44-F-U2"})
                    self.assertIn("board.epcb2:" + str(line), {item["file"] for item in bad})
                    self.assertEqual(consumers["geometry"]["pose_check"]["observation_state"], "MATCH")
                else:
                    self.assertEqual(consumers["endpoints"]["assembly"]["intent"]["state"], "UNVERIFIED")
                    bad = strict["saved-endpoints"]["issues"]
                    self.assertEqual({(item["object_id"], item["pin"]) for item in bad},
                                     {("A44-F-U2", "01"), ("A44-F-U2", "1")})
                    self.assertEqual({(item["pin"], item["comparison"]["saved"]["raw"]["net"],
                                       item["comparison"]["input"]["raw"]["net"]) for item in bad},
                                     {("01", "N22", "N21"), ("1", "N21", "N22")})

    def test_F3_equal_wrong_tables_do_not_mask_native_pcb(self):
        case = self.load_case("BASE", both_wrong=True)
        _, raw, _, held = case
        base_fp, base, _ = inputs("BASE")
        self.assertEqual(held, base_fp)
        self.assertEqual({name for name in raw if raw[name] != base[name]}, {"sch-table.json", "pcb-table.json", "evidence.json"})
        consumers, strict = self.check_case(case, ("MATCH", "MISMATCH", "MATCH"))
        self.assertEqual(consumers["endpoints"]["dual_netlist"]["state"], "MATCH")
        self.assertEqual(consumers["endpoints"]["assembly"]["intent"]["state"], "UNVERIFIED")
        row_, = strict["saved-endpoints"]["issues"]
        self.assertEqual((row_["object_id"], row_["pin"], row_["comparison"]["saved"]["raw"]["net"],
                          row_["comparison"]["input"]["raw"]["net"]), ("A44-F-U2", "01", "N21", "N22"))

    def test_F4_remove_lock_or_assembly_and_restore(self):
        case = self.load_case("BASE")
        directory, raw, paths, _ = case
        for omitted, expected in (("pose_reference", ("UNVERIFIED", "MATCH", "MATCH")),
                                  ("assembly_intent", ("MATCH", "MATCH", "UNVERIFIED"))):
            with self.subTest(omitted=omitted):
                path = directory / paths[omitted]
                path.unlink()
                try:
                    self.check_case(case, expected, omit=(omitted,))
                finally:
                    path.write_bytes(raw[path.name])
                self.check_case(case, ("MATCH", "MATCH", "MATCH"))
