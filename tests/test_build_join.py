"""实跑双面构建联结；仅模拟生成/客户端边缘，不调用真实 EDA、CAM 或设备。"""
from argparse import Namespace
from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from forgepcb import __main__ as cli
from forgepcb import (assembly_plan, build_binding, build_routing, builder, clearance, emit, fabrication,
                      grid, native_poses, nets, pour_evidence, project)


FRAME = dict(frame="native_top", length_unit="mil", angle_unit="deg")
BOARD = dict(width=600, height=450, layers=2)
WIDTHS = {"A": 10, "B": 10, "GND": 10}
RULES = grid.Rules()
REF = {"uid-01": "K3", "uid-1": "X9", "uid-b": "Z2", "uid-d": "TP0"}
UIDS = tuple(REF)
PINS = ({"01": "GND"}, {"1": "GND", "007": "B"}, {"01": "B", "1": "A", "2": "GND"}, {"1": "A", "02": "B"})
PACKAGES = ("SMT-top", "Wire", "SMT-bottom", "No-mount")
# Independently declared design file, not computed from a native export.
PLACES = ([80, 320, 0], [440, 320, 0], [200, 60, 270], [360, 160, 90])
DESIGN_PADS = ([["01", 0, 0, 30, 30]], [["1", 0, 0, 30, 30], ["007", 50, 0, 30, 30]],
               [["01", 0, 0, 30, 30], ["1", -100, -140, 30, 30], ["2", -200, -120, 30, 30]],
               [["1", 0, 0, 30, 30], ["02", -100, 20, 22, 30]])
# Shape query fixture is actual board coordinates (not center/rotation calculations from design).
PAD_ROWS = ((("01", "GND", 80, 320, 1),), (("1", "GND", 440, 320, 1), ("007", "B", 490, 320, 1)),
            (("01", "B", 200, 60, 2), ("1", "A", 60, 160, 2), ("2", "GND", 80, 260, 2)),
            (("1", "A", 360, 160, 2), ("02", "B", 340, 60, 2)))
# Saved native file and original export are separate producer fixtures.
SAVED = ((80, 320, 0, 1), (440, 320, 0, 1), (200, 60, -90, 2), (360, 160, 90, 2))
SAVED_PADS = (
    {"e6": ("01", "GND", 0, 0, 30, 30)},
    {"e6": ("1", "GND", 0, 0, 30, 30), "e8": ("007", "B", 50, 0, 30, 30)},
    {"e6": ("01", "B", 0, 0, 30, 30), "e8": ("1", "A", -100, -140, 30, 30),
     "e9": ("2", "GND", -200, -120, 30, 30)},
    {"e6": ("1", "A", 0, 0, 30, 30), "e8": ("02", "B", -100, 20, 22, 30)},
)
OWNED = (
    dict(x=80.0002, y=320, angle=0, layer=1, locked=False),
    dict(x=440, y=320, angle=0, layer=1, locked=False),
    dict(x=200, y=60, angle=270, layer=2, locked=True, object_id="uid-b"),
    dict(x=360, y=160, angle=90, layer=2, locked=False),
)
ESCAPE = grid.EscapePlan(("edge",), "uid-b", (
    grid.EscapeEndpoint("01", "B", 2, (200, 60), (0, 1), 10, (200, 160)),
    grid.EscapeEndpoint("1", "A", 2, (60, 160), (0, 1), 4, (60, 200)),
    grid.EscapeEndpoint("2", "GND", 2, (80, 260), (0, -1), 3, (80, 230)),
))
CLEAN = dict(errors=0, warnings=[], findings=[])
DEFAULT_EVIDENCE = object()
# Third producer: absolute synthetic metrology, independent of both native producers and design.
WORLD_RECTANGLES = dict(outline=[0, 0, 600, 450], boundary=[22, 22, 578, 428],
                        fill_id="actual-fill", solid=[72, 252, 99, 268], stroke_width=0)
WORLD_PADS = (
    ("uid-01", "01", "GND", 1, 80, 320, 30, 30),
    ("uid-1", "1", "GND", 1, 440, 320, 30, 30),
    ("uid-1", "007", "B", 1, 490, 320, 30, 30),
    ("uid-b", "01", "B", 2, 200, 60, 30, 30),
    ("uid-b", "1", "A", 2, 60, 160, 30, 30),
    ("uid-b", "2", "GND", 2, 80, 260, 30, 30),
    ("uid-d", "1", "A", 2, 360, 160, 30, 30),
    ("uid-d", "02", "B", 2, 340, 60, 30, 22),
)
WORLD_UNITS = ("saved_boundary", "saved_fill", "saved_stroke_width", "reopened_boundary",
               "reopened_fill", "reopened_stroke_width", "board_world", "pad_world")
WORLD_FRAMES = ("saved_boundary", "saved_fill", "reopened_boundary", "reopened_fill",
                "board_world", "pad_world")


def saved_ground():
    # Synthetic EDA save producer: separate POUR boundary and POURED solid geometry.
    return [
        ("POUR", "native-ground", dict(netName="GND", layerId=2,
         path=[["R", 22, 428, 556, 406, 0, 0]], width=10,
         pourType=dict(pourType="SOLID", fineness=10), keepIsland=False)),
        ("POURED", ["POURED", "native-ground"],
         dict(pourFill=[dict(id="actual-fill", fill=True, strokeWidth=0,
                             path=[["R", 72, 268, 27, 16, 0, 0]])])),
    ]


def reopened_ground(*, exact_path=False):
    # Independent producer literals, never read back from saved_ground or the request.
    # Opt in to the seal-compatible R path only for cases that must pass the seal.
    path = (["R", 72, 268, 27, 16, 0, 0] if exact_path
            else [99, 268, "L", 72, 268, 72, 252, 99, 252, 99, 268])
    return dict(schema=1, pour_id="native-ground", parent_id="native-ground", net="GND", layer=2,
                boundary=["R", 22, 428, 556, 406, 0, 0],
                fills=[dict(id="actual-fill", fill=True, strokeWidth=0, path=path)])



def record(kind, key, body, ticket):
    if type(key) is list:
        key = json.dumps(key)
    return f'{emit.encode(dict(type=kind, id=key, ticket=ticket))}||{emit.encode(body)}|\n'


def text_doc(domain, identifier, rows):
    return "".join(record(kind, key, body, i) for i, (kind, key, body) in enumerate([
        ("DOCHEAD", identifier, dict(docType=domain, uuid=identifier, client="synthetic")), *rows
    ], 1))


class BuildJoinTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def set_case(self, *, rename=False, library_first=None, exact_reopen=False):
        self.out = self.root/str(len(list(self.root.iterdir())))
        self.out.mkdir()
        self.final = self.out/"design.json"
        self.library_first = library_first
        self.ref = REF if not rename else dict(zip(UIDS, ("Z2", "TP0", "K3", "X9"), strict=True))
        self.design = dict(name="join", board=dict(BOARD), pcb=dict(place={
            self.ref[uid]: list(PLACES[i]) for i, uid in enumerate(UIDS)}), parts=[
                dict(id=self.ref[uid], object_id=uid, value="equal", pins=dict(PINS[i]),
                     footprint=dict(name=PACKAGES[i], pads=deepcopy(DESIGN_PADS[i]))) for i, uid in enumerate(UIDS)])
        if rename:
            self.design["parts"].reverse()
        self.circuit = dict(parts={p["id"]: dict(pins=dict(p["pins"]), value=p["value"])
                                   for p in self.design["parts"]})
        self.intent = dict(variant="sparse", coordinates=dict(FRAME), items=[
            dict(object_id=uid, layer="T" if i < 2 else "B",
                 state="DNP" if i == 3 else "FIT", installation=("machine", "hand", "machine", None)[i])
            for i, uid in enumerate(UIDS)])
        if rename:
            self.intent["items"].reverse()
        pages = (emit.Page("left", tuple(self.binding(i) for i in (0, 3))),
                 emit.Page("edge", tuple(self.binding(i) for i in (2, 1))))
        self.plan = emit.Plan(pages[::-1] if rename else pages, {self.ref["uid-b"]: [5.08, 1.524, 270]},
                              None, None)
        self.geodata = self.geometry()
        self.saved_change = {}
        self.saved_pads = deepcopy(SAVED_PADS)
        self.pad_net = lambda owner, pin, local, net: [("PAD_NET", ["PAD_NET", owner, pin, local], dict(padNet=net))]
        self.pad_change = {}
        self.footprint_rows = {}
        self.pcb_rows = []
        self.via_fields = {}
        self.export_change = {}
        self.side_changes = {}
        self.footprint_change = {}
        self.exported = {}
        self.ground_rows = saved_ground()
        self.reopened_ground = reopened_ground(exact_path=exact_reopen)
        self.reopen_drift = False
        self.world_rectangles = deepcopy(WORLD_RECTANGLES)
        self.world_pads = list(WORLD_PADS)
        self.producer_payload = None
        self.original_receipt = None
        self.checkpoint = None
        self.evidence_reads = 0
        self.checkpoint_change = None
        self.metrology_digest = None
        self.metrology_path = self.root/f"{self.out.name}.independent-metrology.json"
        self.after_pour = None

    def binding(self, i):
        uid = UIDS[i]
        return emit.Binding(self.ref[uid], uid, "$"+uid)

    def geometry(self):
        # Deliberately not in design/emit/netlist order and without display refs.
        order = (3, 1, 0, 2)
        return dict(units=dict(pcb="mil"), footprints=[
            dict(native_id=UIDS[i], instance=["edge" if i in (1, 2) else "left"], pads=[
                dict(num=pin, net=net, boardAt=[x, y], layer=layer, hole=None,
                     width=30, height=(22 if (i, pin) == (3, "02") else 30))
                for pin, net, x, y, layer in PAD_ROWS[i][::-1]]) for i in order])

    def make_doc(self, path, order, *, tracks=(), vias=()):
        is_board = path.suffix == ".epcb2"
        items, devices, footprints = [], [], []
        if is_board:
            items += [("CANVAS", "CANVAS", dict(originX=800, originY=900, unit="mm"))]
            for k, role in ((2, "BOTTOM"), (1, "TOP")):
                items.extend([("LAYER", ["LAYER", k], dict(layerId=k, layerType=role, use=True)),
                              ("LAYER_PHYS", ["LAYER_PHYS", k], dict(zIndex=k))])
            items.append(("LAYER", ["LAYER", 11], dict(layerId=11, layerType="BOARD_OUTLINE", use=True)))
            items.append(("POLY", "frame", dict(layerId=11, polyType="BOARD_OUTLINE",
                                               path=["R", 0, BOARD["height"], BOARD["width"], BOARD["height"], 0, 0])))
            for i, t in enumerate(tracks):
                (x, y), (u, v) = t["points"]
                items.append(("LINE", f"track:{i}", dict(
                    netName=t["net"], layerId=t["layer"], width=t["width"], startX=x, startY=y, endX=u, endY=v)))
            for i, v in enumerate(vias):
                x, y = v["at"]
                items.append(("VIA", f"via:{i}", dict(
                    netName=v["net"], centerX=x, centerY=y, viaDiameter=v["diameter"],
                    holeDiameter=v["drill"], viaType="NORMAL") | self.via_fields))
            items.extend(self.pcb_rows)
        for i in order:
            uid, device, loc = UIDS[i], "device:"+UIDS[i], "local:"+UIDS[i]
            pkg = self.footprint_change.get(uid, PACKAGES[i])
            x, y, angle, layer = SAVED[i]
            component = dict(attrs={}, x=x, y=y, angle=angle, layerId=layer, locked=False)
            if is_board:
                component.update(self.saved_change.get(uid, {}))
            items.append(("COMPONENT", loc, component))
            attrs = {"Designator": self.ref[uid], "Device": device, "Footprint": pkg, "Name": "raw"}
            if not is_board:
                attrs.update({"Unique ID": "raw-id", "Channel ID": "raw-channel"})
            items.extend(("ATTR", loc+":"+key, dict(parentId=loc, key=key, value=value))
                         for key, value in attrs.items())
            devices.append(text_doc("DEVICE", device, [("META", "m:"+uid,
                           dict(attributes=dict(Symbol="simple", Footprint=pkg)))]))
            if is_board:
                lib = [("CANVAS", "CANVAS", dict(originX=0, originY=0, unit="mil"))]
                for local, (pin, net, dx, dy, w, h) in self.saved_pads[i].items():
                    pad = dict(num=pin, centerX=dx, centerY=dy, layerId=layer, padAngle=0, hole=None,
                               specialPad=[], defaultPad=dict(padType="RECT", width=w, height=h, radius=0))
                    edit = self.pad_change.get((uid, local), {})
                    pad.update(edit)
                    lib.append(("PAD", local, pad))
                    items.extend(self.pad_net(loc, pin, local, net))
                lib.extend(self.footprint_rows.get(uid, ()))
                library = text_doc("FOOTPRINT", pkg, lib)
                if self.library_first is None:
                    devices.append(library)
                else:
                    footprints.append(library)
        name, domain = ("p-b", "PCB") if is_board else (path.stem, "SCH_PAGE")
        board_doc = text_doc(domain, name, items)
        library_docs = "".join(devices)
        if is_board and self.library_first is not None:
            symbol = text_doc("SYMBOL", "simple", [("PART", "part", dict(name="simple"))])
            library_docs = symbol + "".join(footprints) + library_docs
        contents = (library_docs + board_doc if is_board and self.library_first
                    else board_doc + library_docs)
        path.write_bytes(contents.encode())

    def generator(self, cmd):
        self.assertFalse(self.final.exists())
        if "--geometry" in cmd:
            path = Path(cmd[cmd.index("--design")+1])
            data = json.loads(path.read_bytes())
            if "sides" in data["pcb"]:
                self.assertEqual(data["pcb"]["sides"], {
                    self.ref[uid]: dict(object_id=uid, layer=(1 if i < 2 else 2)) for i, uid in enumerate(UIDS)})
            self.assertNotIn("assembly", data)
            return emit.encode(self.geodata)
        if "--report" in cmd:
            report = Path(cmd[cmd.index("--report")+1])
            stage = report.parent/"raw"
            stage.mkdir()
            design = json.loads(Path(cmd[cmd.index("--design")+1]).read_bytes())
            self.assertNotIn("revision", design)
            self.make_doc(stage/"s-z.esch2", (3, 0))
            self.make_doc(stage/"s-a.esch2", (1, 2))
            self.make_doc(stage/"b.epcb2", (1, 3, 0, 2), tracks=design["pcb"]["tracks"], vias=design["pcb"]["vias"])
            builder.save(stage/"synthetic.eprj3", dict(name="join", format="folder",
                         profile=dict(pcbs={"p-b": {}}, sheets={"s-z": {}, "s-a": {}})))
            builder.save(report, dict(audit=dict(ok=True), netcheck=dict(match=True),
                                      drc=CLEAN, lint=CLEAN, erc=CLEAN, validate=CLEAN, pcb=dict(rats=0)))
        elif "--file" in cmd and Path(cmd[cmd.index("--file")+1]).name == "ground-pour.js":
            dest = Path(cmd[cmd.index("--dir")+1])/"b.epcb2"
            docs = emit.sections(dest, "PCB", saved=True)
            pcb_doc = next(d for d in docs if d[0][1]["docType"] == "PCB")
            base = max(h["ticket"] for h,_ in pcb_doc)
            for i,(kind,key,data) in enumerate(self.ground_rows, base+1):
                pcb_doc.append((dict(type=kind,id=json.dumps(key) if type(key) is list else key,ticket=i),data))
            dest.write_bytes("".join(f"{emit.encode(h)}||{emit.encode(b)}|\n"
                                     for doc in docs for h,b in doc).encode())
            if self.after_pour:
                self.after_pour(dest)
        return emit.encode(dict(ok=True, value=dict(fills=1), summary=dict(error=0, warning=0)))

    def client(self, cmd):
        if cmd[-1] == "doctor":
            return emit.encode(dict(ok=True, value=dict(ok=True, version="synthetic")))

        def side(name, order):
            rows = {}
            for i in order:
                uid = UIDS[i]
                rows[uid] = dict(props={"Designator": self.ref[uid], "Unique ID": uid, "Channel ID": "$"+uid,
                                       "Value": "equal", "Footprint": self.footprint_change.get(uid, PACKAGES[i])},
                                 pinInfoMap={pin: dict(number=pin, net=net) for pin, net in PINS[i].items()})
            self.side_changes.get(name, lambda _: None)(rows)
            return dict(projectId="join", version="2.0.0", components=rows)

        poses = [dict(OWNED[i], ref=self.ref[UIDS[i]]) | self.export_change.get(UIDS[i], {})
                 for i in (3, 2, 0, 1)]
        clean = {"pass": True, "issues": []}
        value = dict(sch=side("sch", (1, 2, 3, 0)), pcb=side("pcb", (0, 3, 1, 2)), poses=poses,
                     groundFills=1, drc=dict(schematic=clean, layout=clean, ratlines=dict(items=[], hasMore=False)))
        opts = json.loads(cmd[cmd.index("--args")+1])
        if opts.get("ground_geometry") and self.reopened_ground is not None:
            value["groundGeometry"] = self.reopened_ground
        if self.reopen_drift:
            scratch = Path(cmd[cmd.index("--dir")+1])/"synthetic.eprj3"
            scratch.write_bytes(scratch.read_bytes()+b" ")

        # Kept by the synthetic observation producer before the builder sees an export.
        self.producer_payload = emit.encode(dict(ok=True, value=value))
        return self.producer_payload

    def export(self, args):
        original = project.snapshot(args.project)
        self.exported["fingerprint"] = revision = project.digest(original)
        try:
            report = cli.export(args)
        finally:
            self.assertEqual(project.snapshot(args.project), original)
        self.exported["observations"] = args.out.read_bytes()
        # Synthetic trusted source channel pins the original producer payload
        # according to the fixed export format; never hash the candidate readback
        # to generate the expected receipt, including for negative cases.
        produced = json.loads(self.producer_payload)
        produced["forgepcb"] = nets.seal(produced, revision, "synthetic")
        self.original_receipt = project.canonical(produced).encode()
        receipt = dict(format=pour_evidence.WORLD_CHECKPOINT, pcb_id="p-b",
                       fingerprint_before=revision, fingerprint_after=project.digest(project.snapshot(args.project)),
                       observation_sha256=sha256(self.original_receipt).hexdigest(),
                       metrology_sha256=self.metrology_digest)
        if self.checkpoint_change:
            self.checkpoint_change(receipt)
        self.checkpoint = project.canonical(receipt).encode()
        return report

    def metrology_original(self, *, pcb_id="p-b", editor="synthetic"):
        data = dict(format=pour_evidence.WORLD_METROLOGY, pcb_id=pcb_id,
                    editor=dict(saved=editor, reopened=editor),
                    units=dict.fromkeys(WORLD_UNITS, "mil"),
                    coordinates=dict.fromkeys(WORLD_FRAMES, "native_top"), world_layer=2,
                    rectangles_mil=deepcopy(self.world_rectangles), world_pads=[
                        dict(object_id=uid, pin=pin, net=net, world_layer=side, rect_mil=list(rect))
                        for uid,pin,net,side,*rect in self.world_pads])
        return project.canonical(data).encode()

    def admit_metrology(self, **scope):
        original = self.metrology_original(**scope)
        self.metrology_path.write_bytes(original)
        self.metrology_digest = sha256(original).hexdigest()
        return pour_evidence.GroundTrust(self.metrology_path, self.metrology_digest)

    def independent_ground(self, *, world=True):
        self.evidence_reads += 1
        self.assertFalse(self.final.exists())
        self.assertTrue((self.out/"project"/"b.epcb2").is_file())
        self.assertTrue((self.out/"nets.json").is_file())
        self.assertIsNotNone(self.original_receipt)
        observed = sha256(self.original_receipt).hexdigest()
        return pour_evidence.GroundEvidence(observed, self.checkpoint if world else None)

    def run_join(self, *, escape=(ESCAPE,), via_cost=280000, two_sided_smd=True, with_intent=True,
                 pose_reader=None, export=None, wire=lambda d, g: {}, ground_reader=DEFAULT_EVIDENCE,
                 trust=DEFAULT_EVIDENCE, defer_ground=False, ground_target=None):
        args = Namespace(out=self.out, scripts=self.root, format_dir=self.root, node="unused")
        decl = self.intent if with_intent else None
        before = deepcopy((self.design, self.circuit, self.intent, self.geodata))
        if ground_reader is DEFAULT_EVIDENCE:
            ground_reader = self.independent_ground if two_sided_smd is True and not defer_ground else None
        if trust is DEFAULT_EVIDENCE:
            trust = self.admit_metrology() if two_sided_smd is True and not defer_ground else None
        with patch.object(builder, "run", self.generator), patch.object(cli, "run", self.client):
            try:
                return builder.build(args, export or self.export, self.circuit, self.design, WIDTHS, RULES,
                                     wire, lambda a,b,_: nets.check(a,b), emit_plan=self.plan,
                                     assembly_intent=decl, escape=escape, via_cost=via_cost,
                                     two_sided_smd=two_sided_smd, pose_reader=pose_reader,
                                     ground_evidence_reader=ground_reader, ground_trust=trust, defer_ground=defer_ground,
                                     ground_target=ground_target)
            finally:
                self.assertEqual(before, (self.design, self.circuit, self.intent, self.geodata))

    def result(self):
        return json.loads(self.final.read_bytes())

    def tables(self):
        bom = ["Designator\tValue\tFootprint\tQuantity\tUnique ID"]
        cpl = ["Designator\tValue\tFootprint\tMid X\tMid Y\tLayer\tRotation\tPins\tUnique ID"]
        for i in (2, 0, 3, 1):
            uid = UIDS[i]
            row = f"{self.ref[uid]}\tequal\t{PACKAGES[i]}"
            x, y, a, layer = SAVED[i]
            side = "T" if layer == 1 else "B"
            bom.append(f"{row}\t1\t{uid}")
            cpl.append(f"{row}\t{x}mil\t{y}mil\t{side}\t{a}\t{len(PINS[i])}\t{uid}")
        result = {name: "\n".join(rows).encode("utf16") for name, rows in (("bom.tsv", bom), ("positions.tsv", cpl))}
        for name, data in result.items():
            (self.out/name).write_bytes(data)
        return result

    def test_mixed_face_two_pages_consumed_by_existing_assembly(self):
        baseline = None
        for rename in (False, True):
            self.set_case(rename=rename)
            # The reopened producer supplies its own exact path for the export seal.
            self.reopened_ground["fills"][0]["path"] = ["R", 72, 268, 27, 16, 0, 0]

            def reader(root, *, fingerprint, observations):
                self.assertEqual(root, self.out/"project")
                self.assertEqual(fingerprint, self.exported["fingerprint"])
                self.assertEqual(observations, self.exported["observations"])
                return native_poses.read_poses(root, fingerprint=fingerprint, observations=observations)[::-1]

            report = self.run_join(pose_reader=reader if rename else None)
            result = self.result()
            routed = (result["pcb"]["tracks"], result["pcb"]["vias"])
            if baseline is None:
                baseline = routed
            else:
                self.assertEqual(routed, baseline)
            fingerprint = project.digest(project.snapshot(self.out/"project"))
            self.assertEqual(report["poses"], dict(status="PASS", parts=4, locked=1))
            self.assertEqual(report["saved_pads"], 8)
            self.assertEqual(report["saved_geometry"], dict(
                report["geometry"], scope="saved_rectangular_pads_lines_through_vias",
                lines=len(routed[0]), vias=len(routed[1])))
            self.assertEqual(report["ground_geometry"]["touching_ground_pads"], 1)
            self.assertEqual(report["ground_geometry"]["scope"], "single_solid_rectangular_ground")
            self.assertEqual(report["ground_audit"]["raw"]["status"], "MATCH")
            self.assertEqual(report["ground_audit"]["equivalence"]["status"], "EQUIVALENT")
            self.assertEqual(self.evidence_reads, 1)
            self.assertEqual(len(report["documents"]), 3)
            self.assertEqual(fingerprint, self.exported["fingerprint"])
            self.assertEqual(report["fingerprint"], fingerprint)
            self.assertEqual(result["revision"], fingerprint)
            self.assertEqual(result["assembly"]["revision"], fingerprint)
            raw = (self.out/"nets.json").read_bytes()
            self.assertEqual(raw, self.exported["observations"])
            sch, pcb, _ = nets.decode(raw)
            for observed in (sch, pcb):
                plan = assembly_plan.resolve(result, native={part.ref: uid for uid, part in observed.items()},
                                             fingerprint=fingerprint)
                self.assertEqual({item["object_id"] for item in plan["items"] if item["included"]},
                                 {"uid-01", "uid-b"})
                bottom = next(item for item in plan["items"] if item["object_id"] == "uid-b")
                self.assertEqual(bottom["pose"], dict(layer="B", x_nm=5080000, y_nm=1524000, rotation_mdeg=270000))
            originals = self.tables()
            selected = fabrication.assembly(self.out, result)
            for data in selected.values():
                self.assertEqual({line.split("\t")[-1] for line in data.decode("utf16").splitlines()[1:]},
                                 {"uid-01", "uid-b"})
            self.assertEqual(originals, {name: (self.out/name).read_bytes() for name in originals})

    def test_mixed_face_two_pages_refuses_equivalent_nonidentical_fill_before_seal(self):
        self.set_case()
        # The default reopened L polygon covers the saved R rectangle but is
        # not its exact original path. It cannot become a sealed receipt.
        with self.assertRaisesRegex(ValueError, r"value\.groundGeometry.*raw\.fills\[0\]\.path"):
            self.run_join()
        self.assertFalse((self.out / "nets.json").exists())
        self.assertFalse(self.final.exists())
        self.assertEqual(self.evidence_reads, 0)

    def test_library_first_delivered_bytes_preserve_mixed_join_and_same_version_evidence(self):
        fingerprints, outcomes = [], []
        for library_first in (False, True):
            with self.subTest(library_first=library_first):
                self.set_case(library_first=library_first, exact_reopen=True)
                report = self.run_join()
                delivered = self.out/"project"
                pcb_file = delivered/"b.epcb2"
                original = pcb_file.read_bytes()
                docs = emit.sections(pcb_file, "PCB", saved=True)
                stock_order = ["SYMBOL"] + ["FOOTPRINT"] * 4 + ["DEVICE"] * 4
                order = stock_order + ["PCB"] if library_first else ["PCB"] + stock_order
                self.assertEqual([d[0][1]["docType"] for d in docs], order)
                fp = project.digest(project.snapshot(delivered))
                observations = (self.out/"nets.json").read_bytes()
                self.assertEqual(observations, self.exported["observations"])
                self.assertEqual(fp, self.exported["fingerprint"])
                self.assertEqual(report["fingerprint"], fp)
                result = self.result()
                self.assertEqual(result["assembly"]["revision"], fp)
                sch, pcb, evidence = nets.decode(observations)
                self.assertEqual(evidence["fingerprint"], fp)
                actual = native_poses.read_poses(delivered, fingerprint=fp, observations=observations)
                bottom = next(row for row in actual if row["object_id"] == "uid-b")
                self.assertEqual((bottom["x"], bottom["y"], bottom["angle"], bottom["layer"], bottom["locked"]),
                                 (200, 60, 270, 2, True))
                self.assertEqual(pcb_file.read_bytes(), original)
                self.assertEqual(report["saved_pads"], 8)
                self.assertEqual(report["poses"], dict(status="PASS", parts=4, locked=1))
                outcomes.append((actual, sch, pcb, report["geometry"], result["pcb"], result["assembly"]["items"]))
                fingerprints.append(fp)
        self.assertEqual(outcomes[0], outcomes[1])
        self.assertNotEqual(fingerprints[0], fingerprints[1])

    def test_reopened_copy_drift_does_not_reseal_observation_to_original(self):
        self.set_case()
        self.reopen_drift = True
        with self.assertRaisesRegex(ValueError, "重开副本已变化"):
            self.run_join()
        self.assertFalse(self.final.exists())
        self.assertFalse((self.out/"nets.json").exists())

    def assert_ground_export_refused(self, build, detail, *, field=None):
        prefix = "导出覆盖 UNKNOWN：value.groundGeometry"
        if field is not None:
            prefix += "." + field
        with self.assertRaises(ValueError) as rejected:
            build()
        self.assertEqual(type(rejected.exception), ValueError)
        self.assertEqual(str(rejected.exception), f"{prefix}：{detail}")
        self.assertEqual(self.evidence_reads, 0)
        self.assertNotIn("observations", self.exported)
        self.assertIsNone(self.original_receipt)
        self.assertIsNone(self.checkpoint)
        for name in ("nets.json", "project", "assembly-bom.tsv", "assembly-positions.tsv"):
            self.assertFalse((self.out / name).exists(), name)
        self.assertFalse(self.final.exists())
        captured = json.loads(self.producer_payload)["value"]
        self.assertEqual(captured["groundFills"], 1)
        return captured

    def test_ground_counts_are_not_a_saved_or_reopened_geometry_receipt(self):
        wrong_fields = {"wrong-export-net": ("net", "A"),
                        "wrong-export-owner": ("parent_id", "other-ground"),
                        "wrong-export-layer": ("layer", 1)}
        preseal = {
            "no-saved": "saved.POUR：no saved record",
            "no-result": "saved.POURED：no saved record",
            "old-export": "请求几何但没有原生观测对象",
            **dict.fromkeys(wrong_fields, "重开覆铜网、实际层或父归属不符"),
            "wrong-saved-layer": "saved.layers：保存版未证明所选层为启用的底铜",
            "different-fill": "raw.fills[0].path：saved/reopened values differ",
            "extra-poured": "saved.POURED：expected exactly one record",
        }
        physical = {
            "arc": ("saved.POURED", "仅支持单个精确轴对齐的闭合实铺矩形"),
            "offset-boundary": ("physical", "保存覆铜边界与独立板框及覆铜约束不符"),
            "isolated": ("physical", "底面实铺没有与已证明的底面 GND 焊盘正面积接触"),
            "foreign-pad": ("physical", "实际覆铜与异网底面焊盘净距不足"),
        }
        for mode in (*preseal, *physical):
            with self.subTest(mode=mode):
                self.set_case(library_first=True, exact_reopen=True)
                self.assertEqual(len(self.reopened_ground["fills"]), 1)
                if mode == "no-saved":
                    self.ground_rows = []
                elif mode == "no-result":
                    self.ground_rows.pop()
                elif mode == "old-export":
                    self.reopened_ground = None
                elif mode in wrong_fields:
                    field, wrong = wrong_fields[mode]
                    self.reopened_ground[field] = wrong
                elif mode == "wrong-saved-layer":
                    self.ground_rows[0][2]["layerId"] = 1
                elif mode == "different-fill":
                    self.reopened_ground["fills"][0]["path"] = ["R", 70, 268, 27, 16, 0, 0]
                elif mode == "offset-boundary":
                    self.ground_rows[0][2]["path"] = [["R", 20, 428, 556, 406, 0, 0]]
                    self.reopened_ground["boundary"] = ["R", 20, 428, 556, 406, 0, 0]
                    self.world_rectangles["boundary"] = [20, 22, 576, 428]
                elif mode == "extra-poured":
                    self.ground_rows.append(("POURED", ["POURED", "extra"], {"pourFill": []}))
                else:
                    shape = {
                        "arc": (99, 268, "ARC", 90, 72, 252),
                        "isolated": ("R", 92, 280, 7, 5, 0, 0),
                        "foreign-pad": ("R", 59, 270, 40, 106, 0, 0),
                    }[mode]
                    self.ground_rows[1][2]["pourFill"][0]["path"] = [list(shape)]
                    self.reopened_ground["fills"][0]["path"] = list(shape)
                    if mode == "isolated":
                        self.world_rectangles["solid"] = [92, 275, 99, 280]
                    elif mode == "foreign-pad":
                        self.world_rectangles["solid"] = [59, 164, 99, 270]

                if mode in preseal:
                    field = wrong_fields[mode][0] if mode in wrong_fields else None
                    captured = self.assert_ground_export_refused(
                        lambda: self.run_join(escape=None), preseal[mode], field=field)
                    if mode == "old-export":
                        self.assertNotIn("groundGeometry", captured)
                    elif field is not None:
                        self.assertEqual(captured["groundGeometry"][field], wrong_fields[mode][1])
                    elif mode == "different-fill":
                        self.assertEqual(captured["groundGeometry"]["fills"][0]["path"],
                                         ["R", 70, 268, 27, 16, 0, 0])
                    continue

                with self.assertRaises(pour_evidence.UnprovenGround) as rejected:
                    self.run_join(escape=None)
                self.assertFalse(self.final.exists())
                self.assertEqual(self.evidence_reads, 1)
                audit = rejected.exception.report
                self.assertEqual(audit["raw"]["status"], "MATCH")
                location, reason = physical[mode]
                self.assertEqual((audit["physical"]["status"], audit["physical"]["location"]),
                                 ("UNKNOWN", location))
                self.assertIn(reason, audit["physical"]["reason"])
                observed = self.exported["observations"]
                self.assertEqual((self.out / "nets.json").read_bytes(), observed)
                self.assertEqual(observed, self.original_receipt)
                self.assertEqual(json.loads(observed)["value"]["groundFills"], 1)
                self.assertEqual(project.digest(project.snapshot(self.out / "project")),
                                 self.exported["fingerprint"])
                if mode != "arc":
                    # Real margin/contact/clearance guard, not an earlier raw or receipt error.
                    self.assertEqual(audit["equivalence"]["status"], "EQUIVALENT")
                    self.assertEqual(audit["evidence"]["registration"]["status"], "PASS")
                    self.assertEqual(audit["evidence"]["pad_world"]["status"], "PASS")

    def test_raw_rr_or_rl_without_world_evidence_never_publishes(self):
        with self.subTest(form="R/L"):
            self.set_case()
            self.assert_ground_export_refused(
                lambda: self.run_join(escape=None, ground_reader=lambda: self.independent_ground(world=False)),
                "raw.fills[0].path：saved/reopened values differ")
        with self.subTest(form="R/R"):
            self.set_case(exact_reopen=True)
            with self.assertRaises(pour_evidence.UnprovenGround) as rejected:
                self.run_join(escape=None, ground_reader=lambda: self.independent_ground(world=False))
            audit = rejected.exception.report
            self.assertEqual(audit["raw"]["status"], "MATCH")
            self.assertEqual(audit["equivalence"]["status"], "UNKNOWN")
            self.assertEqual((audit["physical"]["status"], audit["physical"]["location"]),
                             ("UNKNOWN", "basis.receipt"))
            self.assertEqual(self.evidence_reads, 1)
            self.assertFalse(self.final.exists())
            self.assertEqual((self.out / "nets.json").read_bytes(), self.original_receipt)
        self.set_case(exact_reopen=True)
        with self.assertRaises(pour_evidence.UnprovenGround) as rejected:
            self.run_join(escape=None, ground_reader=None)
        self.assertEqual(rejected.exception.report["raw"]["location"], "reopened.receipt")
        self.assertFalse(self.final.exists())
        self.set_case(exact_reopen=True)
        accepted = self.run_join(escape=None)
        self.assertEqual(accepted["ground_audit"]["raw"]["status"], "MATCH")
        self.assertEqual(accepted["ground_audit"]["equivalence"]["status"], "EQUIVALENT")
        self.assertTrue(self.final.is_file())
    def test_invalid_world_binding_same_wrong_scale_and_late_drift_do_not_publish(self):
        for mode, location in (("stale", "basis.binding"), ("wrong-board", "basis.binding"),
                               ("self-sourced", "basis.source.sha256"),
                               ("same-wrong-scale", "basis.rectangles_mil.solid"),
                               ("foreign-receipt", "reopened.receipt")):
            with self.subTest(mode=mode):
                self.set_case(exact_reopen=True)
                if mode == "stale":
                    self.checkpoint_change = lambda checkpoint: checkpoint.update(fingerprint_after="a"*64)
                elif mode == "wrong-board":
                    self.checkpoint_change = lambda checkpoint: checkpoint.update(pcb_id="wrong-board")
                elif mode == "self-sourced":
                    self.checkpoint_change = lambda checkpoint: checkpoint.update(metrology_sha256=checkpoint["observation_sha256"])
                elif mode == "same-wrong-scale":
                    self.ground_rows[1][2]["pourFill"][0]["path"] = [["R", 7.2, 26.8, 2.7, 1.6, 0, 0]]
                    self.reopened_ground["fills"][0]["path"] = ["R", 7.2, 26.8, 2.7, 1.6, 0, 0]

                def provider():
                    proof = self.independent_ground()
                    if mode == "foreign-receipt":
                        return replace(proof, observations_sha256="a"*64)
                    return proof

                with self.assertRaises(pour_evidence.UnprovenGround) as rejected:
                    self.run_join(escape=None, ground_reader=provider)
                audit = rejected.exception.report
                self.assertEqual(audit["physical"]["location"], location)
                if mode == "same-wrong-scale":
                    self.assertEqual(audit["raw"]["status"], "MATCH")
                    self.assertEqual(audit["equivalence"]["status"], "EQUIVALENT")
                self.assertFalse(self.final.exists())
                self.assertEqual((self.out/"nets.json").read_bytes(), self.original_receipt)
        self.set_case(exact_reopen=True)

        def changed_copy_after_evidence():
            proof = self.independent_ground()
            # Synthetic stand-in for independently observed native settings drift.
            (self.out/"project"/"other.ecfg").write_bytes(b"changed")
            return proof

        with self.assertRaisesRegex(ValueError, "保存焊盘的工程指纹"):
            self.run_join(escape=None, ground_reader=changed_copy_after_evidence)
        self.assertFalse(self.final.exists())
        self.assertEqual((self.out/"nets.json").read_bytes(), self.original_receipt)
        self.assertEqual((self.out/"project"/"other.ecfg").read_bytes(), b"changed")

        # A receipt that genuinely passed on a previous input still expires
        # when the saved document order changes, even though copper did not.
        self.set_case(library_first=True, exact_reopen=True)
        passed = self.run_join(escape=None)
        old = pour_evidence.GroundEvidence(sha256(self.original_receipt).hexdigest(), self.checkpoint)
        self.set_case(library_first=False, exact_reopen=True)

        def carry_previous_world():
            new = self.independent_ground(world=False)
            self.assertNotEqual(self.exported["fingerprint"], passed["fingerprint"])
            self.assertNotEqual(new.observations_sha256, old.observations_sha256)
            return replace(old, observations_sha256=new.observations_sha256)

        with self.assertRaises(pour_evidence.UnprovenGround) as rejected:
            self.run_join(escape=None, ground_reader=carry_previous_world)
        self.assertEqual(rejected.exception.report["physical"]["location"], "basis.binding")
        self.assertFalse(self.final.exists())

    def test_link_cannot_overwrite_existing_contract_while_ground_evidence_is_pending(self):
        self.set_case(exact_reopen=True)
        previous = b"pre-existing contract"
        self.final.write_bytes(previous)
        with self.assertRaises(FileExistsError):
            self.run_join(escape=None)
        self.assertEqual(self.final.read_bytes(), previous)
        self.assertEqual(self.evidence_reads, 0)
        self.assertFalse((self.out/"nets.json").exists())
        self.set_case(exact_reopen=True)

        def late_target():
            proof = self.independent_ground()
            self.final.write_bytes(previous)
            return proof

        with self.assertRaises(FileExistsError):
            self.run_join(escape=None, ground_reader=late_target)
        self.assertEqual(self.evidence_reads, 1)
        self.assertEqual(self.final.read_bytes(), previous)
        self.assertFalse(list(self.out.rglob("delivery.json")))

    def test_accepting_party_must_admit_original_before_any_candidate_producer(self):
        for substitute in ("request", "candidate-output", "stale-pin", "absent-original"):
            with self.subTest(substitute=substitute):
                self.set_case()
                raw = self.metrology_original()
                path = (self.out/"claimed-original.json" if substitute == "candidate-output"
                        else self.metrology_path)
                if substitute == "request":
                    raw = project.canonical(self.design).encode()
                if substitute != "absent-original":
                    path.write_bytes(raw)
                pin = pour_evidence.GroundTrust(path, sha256(raw).hexdigest())
                if substitute == "stale-pin":
                    path.write_bytes(self.metrology_original(editor="other-build"))
                diagnostic = {
                    "request": r"basis\.source\.format", "candidate-output": "outside candidate outputs",
                    "stale-pin": r"basis\.source\.sha256", "absent-original": r"basis\.source",
                }[substitute]
                never_generate = lambda _: self.fail("candidate generation preceded metrology admission")
                with patch.object(self, "generator", side_effect=never_generate):
                    with self.assertRaisesRegex(ValueError, diagnostic):
                        self.run_join(escape=None, trust=pin)
                self.assertFalse(self.final.exists())
                self.assertFalse((self.out/"nets.json").exists())
                self.assertEqual(self.evidence_reads, 0)
                if path.exists():
                    self.assertEqual(path.read_bytes(), self.metrology_original(editor="other-build")
                                     if substitute == "stale-pin" else raw)

    def test_original_and_late_checkpoint_have_independent_scope_controls(self):
        for fault, location in (("no-admission", "basis.receipt"), ("wrong-board", "basis.binding"),
                                ("wrong-editor", "basis.editor"), ("incomplete-pads", "basis.world_pads"),
                                ("different-observation", "basis.binding"),
                                ("late-metrology", "basis.receipt")):
            with self.subTest(fault=fault):
                self.set_case(exact_reopen=True)
                if fault == "incomplete-pads":
                    self.world_pads.pop()
                pin = self.admit_metrology(pcb_id="foreign-board" if fault == "wrong-board" else "p-b",
                                           editor="other-build" if fault == "wrong-editor" else "synthetic")
                original = pin.path.read_bytes()
                if fault == "different-observation":
                    self.checkpoint_change = lambda bind: bind.update(observation_sha256="f"*64)
                if fault == "late-metrology":
                    self.checkpoint_change = lambda bind: bind.update(rectangles_mil=WORLD_RECTANGLES)
                # The late reader operates normally and names a real metrology file;
                # without accepting-party admission it still has no trust authority.
                with self.assertRaises(pour_evidence.UnprovenGround) as error:
                    self.run_join(escape=None, trust=None if fault == "no-admission" else pin)
                audit = error.exception.report
                self.assertEqual(audit["raw"]["status"], "MATCH")
                self.assertEqual(audit["physical"]["location"], location)
                self.assertEqual(audit["physical"]["status"], "UNKNOWN")
                self.assertEqual(self.evidence_reads, 1)
                self.assertEqual(pin.path.read_bytes(), original)
                self.assertEqual((self.out/"nets.json").read_bytes(), self.original_receipt)
                self.assertFalse(self.final.exists())
        with self.subTest(fault=None):
            self.set_case(exact_reopen=True)
            pin = self.admit_metrology()
            original = pin.path.read_bytes()
            accepted = self.run_join(escape=None, trust=pin)
            audit = accepted["ground_audit"]
            self.assertEqual((audit["raw"]["status"], audit["physical"]["status"]), ("MATCH", "PASS"))
            self.assertEqual(pin.path.read_bytes(), original)
            self.assertEqual((self.out / "nets.json").read_bytes(), self.original_receipt)
            self.assertTrue(self.final.is_file())

    def test_independent_original_is_fixed_before_callback_and_rechecked_before_publish(self):
        self.set_case(exact_reopen=True)
        pin = self.admit_metrology()
        original = pin.path.read_bytes()
        self.assertIsNone(self.original_receipt)
        result = self.run_join(escape=None, trust=pin)
        self.assertEqual(result["ground_audit"]["physical"]["status"], "PASS")
        self.assertEqual(pin.path.read_bytes(), original)
        self.assertEqual(json.loads(self.checkpoint)["metrology_sha256"], pin.sha256)
        self.assertEqual(json.loads(self.checkpoint)["fingerprint_before"], result["fingerprint"])
        self.assertEqual(json.loads(self.checkpoint)["fingerprint_after"], result["fingerprint"])
        self.assertEqual(result["ground_audit"]["evidence"]["source"], dict(
            status="PASS", pcb_id="p-b", metrology_sha256=pin.sha256, fingerprint=result["fingerprint"],
            observation_sha256=sha256(self.original_receipt).hexdigest()))

        for phase in ("reopen", "publication"):
            with self.subTest(phase=phase):
                self.set_case(exact_reopen=True)
                pin = self.admit_metrology()
                changed = self.metrology_original(editor="different-original")

                def late_reader():
                    evidence = self.independent_ground()
                    if phase == "reopen":
                        pin.path.write_bytes(changed)
                    return evidence

                real_save = builder.save

                def save(path, data):
                    real_save(path, data)
                    if phase == "publication" and path.name == "delivery.json":
                        pin.path.write_bytes(changed)

                with patch.object(builder, "save", side_effect=save):
                    with self.assertRaisesRegex(ValueError, r"basis\.source.*changed since admission"):
                        self.run_join(escape=None, trust=pin, ground_reader=late_reader)
                self.assertEqual(pin.path.read_bytes(), changed)
                self.assertEqual((self.out/"nets.json").read_bytes(), self.original_receipt)
                self.assertFalse(self.final.exists())

    def prepare_late_fill(self, *, native_fill="assigned-on-save", reopen_as_rectangle=True, ground_target=None):
        calls = []
        original = self.generator
        assigned = []

        def producer(cmd):
            if "--file" in cmd and Path(cmd[cmd.index("--file")+1]).name == "ground-pour.js":
                self.assertFalse(assigned)
                self.assertFalse(self.metrology_path.exists())
                assigned.append(native_fill)
                self.ground_rows[1][2]["pourFill"][0]["id"] = native_fill
                row = self.reopened_ground["fills"][0]
                row["id"] = native_fill
                if reopen_as_rectangle:
                    row["path"] = ["R", 72, 268, 27, 16, 0, 0]
                calls.append("native-save")
            return original(cmd)

        with patch.object(self, "generator", side_effect=producer):
            pending = self.run_join(escape=None, defer_ground=True, ground_target=ground_target)
        self.assertEqual(calls, ["native-save"])
        self.assertEqual(assigned, [native_fill])
        self.assertEqual(pending.report["status"], "UNKNOWN")
        self.assertEqual(pending.report["ground_geometry"]["status"], "UNKNOWN")
        self.assertFalse(self.final.exists())
        self.assertFalse((self.out/"assembly-bom.tsv").exists())
        self.assertFalse((self.out/"assembly-positions.tsv").exists())
        return pending, assigned[0]

    def late_ground(self, fill_id, *, label="ground", pcb_id="p-b", edit=None, inside=False):
        # The independently held synthetic calibration supplies literal world values.
        # Only the identity of the measured fill is discovered after the editor save.
        checkpoint = json.loads(self.checkpoint)
        name = f"{self.out.name}-{label}.json"
        path = (self.out if inside else self.root)/name
        evidence = json.loads(self.metrology_original(pcb_id=pcb_id))
        evidence["rectangles_mil"]["fill_id"] = fill_id
        if edit is not None:
            edit(evidence)
        raw = project.canonical(evidence).encode()
        path.write_bytes(raw)
        metrology = pour_evidence.pin_metrology(pour_evidence.GroundTrust(path, sha256(raw).hexdigest()))
        checkpoint["metrology_sha256"] = sha256(raw).hexdigest()
        return metrology, pour_evidence.GroundEvidence(sha256(self.original_receipt).hexdigest(),
                                                       project.canonical(checkpoint).encode())

    def test_deferred_ground_finishes_original_candidate_without_save_or_reroute(self):
        self.set_case(library_first=True)
        with patch.object(grid, "route", wraps=grid.route) as route, patch.object(
                    self, "client", wraps=self.client) as client:
                pending, fill_id = self.prepare_late_fill()
        self.assertEqual(route.call_count, 1)
        self.assertEqual(client.call_count, 2)  # readiness + one independent reopen
        project_before = project.snapshot(self.out/"project")
        original = (self.out/"nets.json").read_bytes()
        self.assertEqual(original, self.original_receipt)
        early = pour_evidence.audit(self.out/"project", fingerprint=pending.fingerprint, observations=original,
                                         observations_sha256=sha256(self.original_receipt).hexdigest())
        self.assertEqual((early["raw"]["status"], early["equivalence"]["status"], early["physical"]["status"]),
                             ("MATCH", "UNKNOWN", "UNKNOWN"))
        pending.report["status"] = "PASS"
        self.assertEqual(pending.report["status"], "UNKNOWN")

        wrong, old_proof = self.late_ground("actual-fill", label="previous")
        with self.assertRaises(pour_evidence.UnprovenGround) as old:
                pending.complete(metrology=wrong, ground_evidence=old_proof)
        self.assertEqual(old.exception.report["physical"]["location"], "basis.rectangles_mil.solid")
        self.assertFalse(self.final.exists())

        metrology, proof = self.late_ground(fill_id)
        for substitution in (dict(rules=grid.Rules()), dict(design=self.design),
                                 dict(assembly_intent=self.intent), dict(project=self.root)):
                with self.assertRaises(TypeError):
                    pending.complete(metrology=metrology, ground_evidence=proof, **substitution)
        # An unrelated caller edit is not a new authority; the originally frozen intent wins.
        self.intent["variant"] = "different-request"
        with patch.object(builder, "run") as native, patch.object(cli, "run") as reopen, patch.object(
                    builder, "generate") as generate, patch.object(grid, "route") as reroute:
                result = pending.complete(metrology=metrology, ground_evidence=proof)
                for edge in (native, reopen, generate, reroute):
                    edge.assert_not_called()
        audit = result["ground_audit"]
        self.assertEqual((audit["raw"]["status"], audit["equivalence"]["status"], audit["physical"]["status"]),
                             ("MATCH", "EQUIVALENT", "PASS"))
        self.assertEqual(result["fingerprint"], pending.fingerprint)
        self.assertEqual(project.snapshot(self.out/"project"), project_before)
        self.assertEqual((self.out/"nets.json").read_bytes(), original)
        contract = self.result()
        self.assertEqual((contract["variant"], contract["assembly"]["variant"]), ("sparse", "sparse"))
        self.tables()
        tables = fabrication.assembly(self.out, contract)
        self.assertEqual(set(tables), {"assembly-bom.tsv", "assembly-positions.tsv"})
        machine = next(i for i in contract["assembly"]["items"] if i["object_id"] == "uid-b")
        self.assertEqual((machine["installation"], machine["layer"]), ("machine", "B"))
        self.final.unlink()
        with self.assertRaisesRegex(FileExistsError, "已发布"):
                pending.complete(metrology=metrology, ground_evidence=proof)
        self.assertFalse(self.final.exists())

    def test_deferred_ground_refuses_equivalent_nonidentical_fill_before_pending(self):
        self.set_case(library_first=True)
        with patch.object(grid, "route", wraps=grid.route) as route, patch.object(
                self, "client", wraps=self.client) as client:
            captured = self.assert_ground_export_refused(
                lambda: self.prepare_late_fill(reopen_as_rectangle=False),
                "raw.fills[0].path：saved/reopened values differ")
        self.assertEqual(route.call_count, 1)
        self.assertEqual(client.call_count, 2)
        fill, = captured["groundGeometry"]["fills"]
        self.assertEqual((fill["id"], fill["path"]),
                         ("assigned-on-save", [99, 268, "L", 72, 268, 72, 252, 99, 252, 99, 268]))
    def test_deferred_ground_does_not_admit_candidate_or_late_callback_as_metrology(self):
        self.set_case()
        with patch.object(self, "independent_ground") as callback:
            with self.assertRaisesRegex(ValueError, "不接受构建期"):
                self.run_join(escape=None, defer_ground=True, ground_reader=callback)
            callback.assert_not_called()
        self.assertFalse((self.out/"nets.json").exists())
        pending, fill_id = self.prepare_late_fill()
        outside, proof = self.late_ground(fill_id)
        with patch.object(self, "independent_ground") as callback:
            with self.assertRaisesRegex(ValueError, "独立覆铜凭证"):
                pending.complete(metrology=outside, ground_evidence=callback)
            with self.assertRaisesRegex(ValueError, "must pin"):
                pending.complete(metrology=callback, ground_evidence=proof)
            callback.assert_not_called()
        with self.assertRaisesRegex(ValueError, "must pin"):
            pending.complete(metrology=None, ground_evidence=proof)
        inside, claimed = self.late_ground(fill_id, label="inside", inside=True)
        with self.assertRaisesRegex(ValueError, "outside candidate"):
            pending.complete(metrology=inside, ground_evidence=claimed)

        # A request or raw observation cannot be repurposed by giving it its own new digest.
        for content in (project.canonical(self.design).encode(), self.original_receipt):
            source = self.root/"not-metrology.json"
            source.write_bytes(content)
            with self.assertRaisesRegex(ValueError, r"basis\.source\.format"):
                pour_evidence.pin_metrology(pour_evidence.GroundTrust(source, sha256(content).hexdigest()))
        self.assertFalse(self.final.exists())

    def test_deferred_ground_requires_current_board_original_and_absolute_world_evidence(self):
        self.set_case(library_first=True)
        old, old_id = self.prepare_late_fill(native_fill="different-save")
        _, old_proof = self.late_ground(old_id, label="earlier")
        self.set_case(library_first=False)
        pending, fill_id = self.prepare_late_fill()
        good, proof = self.late_ground(fill_id)
        self.assertNotEqual(old.fingerprint, pending.fingerprint)
        old_checkpoint = json.loads(old_proof.checkpoint)
        # The earlier checkpoint has the actual current digest and pin but still the earlier version.
        current_binding = json.loads(proof.checkpoint)
        old_checkpoint.update(observation_sha256=current_binding["observation_sha256"],
                              metrology_sha256=current_binding["metrology_sha256"])
        stale = replace(old_proof, observations_sha256=proof.observations_sha256,
                        checkpoint=project.canonical(old_checkpoint).encode())
        with self.assertRaises(pour_evidence.UnprovenGround) as prior:
            pending.complete(metrology=good, ground_evidence=stale)
        self.assertEqual(prior.exception.report["physical"]["location"], "basis.binding")
        for label, scope, location in (
            ("board", dict(pcb_id="somewhere-else"), "basis.binding"),
            ("layer", dict(edit=lambda m: m.update(world_layer=1)), "basis.world_layer"),
            ("absolute", dict(edit=lambda m: m["rectangles_mil"].update(solid=[7.2, 25.2, 9.9, 26.8])),
             "basis.rectangles_mil.solid"),
            ("pads", dict(edit=lambda m: m["world_pads"].pop()), "basis.world_pads"),
        ):
            with self.subTest(case=label):
                metrology, bound = self.late_ground(fill_id, label=label, **scope)
                with self.assertRaises(pour_evidence.UnprovenGround) as blocked:
                    pending.complete(metrology=metrology, ground_evidence=bound)
                self.assertEqual(blocked.exception.report["physical"]["location"], location)
                self.assertFalse(self.final.exists())
        with self.assertRaises(pour_evidence.UnprovenGround) as changed_receipt:
            pending.complete(metrology=good, ground_evidence=replace(proof, observations_sha256="f"*64))
        self.assertEqual(changed_receipt.exception.report["raw"]["location"], "reopened.receipt")
        substituted = json.loads(proof.checkpoint)
        substituted["metrology_sha256"] = sha256(self.original_receipt).hexdigest()
        with self.assertRaises(pour_evidence.UnprovenGround) as self_source:
            pending.complete(metrology=good, ground_evidence=replace(
                proof, checkpoint=project.canonical(substituted).encode()))
        self.assertEqual(self_source.exception.report["physical"]["location"], "basis.source.sha256")
        self.assertFalse(self.final.exists())

    def test_deferred_ground_detects_candidate_and_metrology_drift_and_excludes_racing_output(self):
        for mode in ("native", "same-bytes-replacement", "observation", "metrology", "late-read", "output", "draft"):
            with self.subTest(mode=mode):
                self.set_case()
                pending, fill_id = self.prepare_late_fill()
                metrology, proof = self.late_ground(fill_id)
                if mode == "native":
                    (self.out/"project"/"later.ecfg").write_bytes(b"changed")
                if mode == "same-bytes-replacement":
                    original_path = self.out/"project"
                    parked = self.out/"original-project"
                    original_path.rename(parked)
                    original_path.mkdir()
                    self.assertEqual(project.snapshot(parked, original_path), project.snapshot(parked))
                if mode == "observation":
                    with (self.out/"nets.json").open("ab") as f:
                        f.write(b" ")
                if mode == "metrology":
                    metrology.path.write_bytes(metrology.data+b" ")
                before_finish = pour_evidence.keep_metrology
                original_save = builder.save

                def keep(pin, **kwargs):
                    result = before_finish(pin, **kwargs)
                    if mode == "late-read" and not kwargs:
                        # Source is read during publication, after physical review and draft write.
                        (self.out/"project"/"later.ecfg").write_bytes(b"changed-during-final-evidence-read")
                    return result

                def save(path, data):
                    if mode == "draft" and path.name == "delivery.json":
                        path.write_bytes(b"{")
                        raise OSError("synthetic interrupted contract write")
                    original_save(path, data)
                    if mode == "output" and path.name == "delivery.json":
                        self.final.write_bytes(b"other delivery")

                with patch.object(pour_evidence, "keep_metrology", side_effect=keep), patch.object(
                        builder, "save", side_effect=save):
                    if mode == "output":
                        with self.assertRaises(FileExistsError):
                            pending.complete(metrology=metrology, ground_evidence=proof)
                        self.assertEqual(self.final.read_bytes(), b"other delivery")
                    elif mode == "draft":
                        with self.assertRaisesRegex(OSError, "interrupted"):
                            pending.complete(metrology=metrology, ground_evidence=proof)
                        self.assertFalse(self.final.exists())
                    else:
                        with self.assertRaisesRegex(ValueError, "发生变化|changed since admission"):
                            pending.complete(metrology=metrology, ground_evidence=proof)
                        self.assertFalse(self.final.exists())
                self.assertFalse(list(self.out.rglob("delivery.json")))

    def test_real_search_obeys_corridors_and_through_via_is_necessary(self):
        self.set_case(exact_reopen=True)
        self.run_join(escape=None)
        baseline = self.result()["pcb"]["tracks"]
        for reserve in (False, True):
            self.set_case(exact_reopen=True)
            plan = replace(ESCAPE, endpoints=(replace(ESCAPE.endpoints[0], reserve_via=reserve), *ESCAPE.endpoints[1:]))
            report = self.run_join(escape=(plan,))
            pcb = self.result()["pcb"]
            self.assertEqual(report["geometry"]["status"], "PASS")
            self.assertNotEqual([t for t in pcb["tracks"] if t["net"] == "A"], [t for t in baseline if t["net"] == "A"])
            self.assertEqual(len(pcb["vias"]), 2)
            self.assertEqual({v["net"] for v in pcb["vias"]}, {"B", "GND"})
            self.assertTrue(all(v["at"] != [200, 160] for v in pcb["vias"]))
            with self.assertRaisesRegex(ValueError, "断路"):
                clearance.verify(BOARD, self.geodata, pcb["tracks"], [], RULES, two_sided_smd=True)
        self.set_case(exact_reopen=True)
        with self.assertRaisesRegex(ValueError, "(B|GND).*搜索失败"):
            self.run_join(via_cost=None)
        self.assertFalse(self.final.exists())

    def test_real_builder_distinguishes_corridor_from_requested_hole(self):
        for reserve in (False, True):
            self.set_case(exact_reopen=True)
            # A copper reservation on B is allowed over an unrelated top pad.
            # Only a requested through hole must keep clearance on both faces.
            top = next(part for part in self.geodata["footprints"] if part["native_id"] == "uid-01")
            top["pads"][0]["boardAt"] = [200, 160]
            self.world_pads[0] = ("uid-01", "01", "GND", 1, 200, 160, 30, 30)
            self.saved_pads[0]["e6"] = ("01", "GND", 120, -160, 30, 30)
            self.design["parts"][0]["footprint"]["pads"][0] = ["01", 120, -160, 30, 30]
            plan = replace(ESCAPE, endpoints=(replace(ESCAPE.endpoints[0], reserve_via=reserve),
                                              *ESCAPE.endpoints[1:]))
            if reserve:
                with self.assertRaisesRegex(ValueError, "受阻或净距不足"):
                    self.run_join(escape=(plan,))
                self.assertFalse(self.final.exists())
            else:
                self.assertEqual(self.run_join(escape=(plan,))["geometry"]["status"], "PASS")

    def test_no_inferred_perm_for_bottom_or_unproven_geometry(self):
        for options in (dict(with_intent=False), dict(two_sided_smd=False), dict(two_sided_smd=True, escape={"K3": 2}),
                        dict(two_sided_smd=1), dict(two_sided_smd=False, with_intent=False)):
            self.set_case()
            with self.subTest(options=options), self.assertRaises(ValueError):
                self.run_join(**options)
            self.assertFalse(self.final.exists())
        for change in (dict(layer=1), dict(layer=True), dict(num="01"), dict(net="B"), dict(num=1)):
            self.set_case()
            self.geodata["footprints"][0]["pads"][-1].update(change)
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "焊盘|物理脚号"):
                self.run_join()
            self.assertFalse(self.final.exists())
        for change in (dict(native_id="uid-1"), dict(native_id="TP0"), dict(mirror=True), dict(ref="X9")):
            self.set_case()
            self.geodata["footprints"][0].update(change)
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "稳定身份|镜像|焊盘"):
                self.run_join()
            self.assertFalse(self.final.exists())

    def test_wrong_saved_and_export_rows_cannot_supply_consumable_contract(self):
        for saved, exported in (
            ({"layerId": 1}, {"layer": 1}), ({"x": 400}, {"x": 400}),
            ({"angle": 90}, {"angle": 90}), ({"mirror": True}, {}),
            ({}, {"object_id": "uid-1"}), ({}, {"locked": False}), ({}, {"layer": 1}),
        ):
            self.set_case()
            self.saved_change["uid-b"], self.export_change["uid-b"] = saved, exported
            with self.subTest(saved=saved, exported=exported), self.assertRaises(ValueError):
                self.run_join()
            self.assertFalse(self.final.exists())

    def test_export_needs_direct_design_reconciliation_not_accumulated_tolerance(self):
        self.set_case(exact_reopen=True)
        # Both differences saved ⇄ design and export ⇄ saved are <= .001;
        # the original export is nevertheless outside design tolerance.
        self.saved_change["uid-01"] = dict(x=80.0007)
        self.export_change["uid-01"] = dict(x=80.0013)
        with self.assertRaisesRegex(ValueError, "位姿不符"):
            self.run_join()
        self.assertFalse(self.final.exists())

    def test_wrong_pins_nets_uid_footprints_in_export_or_actual_copy(self):
        def mutate(mode, rows):
            part = rows["uid-b"]
            if mode == "pin":
                part["pinInfoMap"]["001"] = part["pinInfoMap"].pop("01") | dict(number="001")
            elif mode == "net":
                part["pinInfoMap"]["01"]["net"] = "C"
            elif mode == "uid":
                part["props"]["Unique ID"] = "uid-replacement"
            else:
                part["props"]["Footprint"] = "other"

        for mode in ("pin", "net", "uid", "footprint"):
            self.set_case(exact_reopen=True)
            self.side_changes = dict.fromkeys(("sch", "pcb"), lambda rows: mutate(mode, rows))
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                self.run_join()
            self.assertFalse(self.final.exists())
        self.set_case(exact_reopen=True)
        self.footprint_change["uid-b"] = "old-other"
        self.side_changes = dict.fromkeys(("sch", "pcb"), lambda rows: rows["uid-b"]["props"].update(
            Footprint="SMT-bottom"))
        with self.assertRaisesRegex(ValueError, "交付原生封装"):
            self.run_join()
        self.assertFalse(self.final.exists())

    def test_optional_reader_cannot_substitute_saved_or_original_observations(self):
        self.set_case()
        self.saved_change["uid-b"] = dict(layerId=1)
        self.export_change["uid-b"] = dict(layer=1)
        with self.assertRaises(ValueError):
            self.run_join(pose_reader=lambda *a, **kw: [])
        self.assertFalse(self.final.exists())

    def test_stale_export_resealed_to_new_saved_bytes_still_fails(self):
        self.set_case(exact_reopen=True)
        self.run_join()
        previous = json.loads(self.exported["observations"])
        old = self.exported["fingerprint"]
        self.set_case(exact_reopen=True)
        self.saved_change["uid-b"] = dict(x=210)

        def reseal(args):
            current = project.digest(project.snapshot(args.project))
            self.assertNotEqual(current, old)
            previous["forgepcb"] = nets.seal(previous, current, "synthetic")
            args.out.write_bytes(emit.encode(previous).encode())
            return dict(previous["forgepcb"], status="PASS",
                        native=nets.review(previous["value"]["drc"]), ground_fills=1)

        with self.assertRaisesRegex(ValueError, "位姿"):
            self.run_join(export=reseal)
        self.assertFalse(self.final.exists())

    def test_fresh_seal_does_not_attest_wrong_saved_pad_net(self):
        self.set_case(exact_reopen=True)
        self.run_join(escape=None)
        original_export = json.loads(self.exported["observations"])["value"]
        original_fp = self.exported["fingerprint"]
        for mode in ("renamed-pin", "net", "owner", "deleted", "other-local", "duplicate", "unknown-type"):
            self.set_case(library_first=True, exact_reopen=True)
            default = self.pad_net

            def alter(owner, pin, local, net):
                primary = default(owner, pin, local, net)
                if (owner, pin) != ("local:uid-b", "01"):
                    return primary
                if mode == "renamed-pin":
                    return default(owner, "001", local, net)
                if mode == "net":
                    return default(owner, pin, local, "GND")
                if mode == "owner":
                    return default("local:uid-d", pin, local, net)
                if mode == "deleted":
                    return []
                if mode == "other-local":
                    return default(owner, pin, "e8", net)
                if mode == "duplicate":
                    return primary + default(owner, pin, "unknown-local", net)
                # A newer row with the same PAD_NET key but different type removes the old fact.
                _, key, body = primary[0]
                return primary + [("META", key, body)]

            self.pad_net = alter
            with self.subTest(mode=mode), self.assertRaisesRegex(ValueError, "PAD_NET"):
                self.run_join(escape=None)
            self.assertFalse(self.final.exists())
            observed = json.loads(self.exported["observations"])
            self.assertEqual(observed["value"], original_export)
            self.assertNotEqual(observed["forgepcb"]["fingerprint"], original_fp)
            self.assertEqual(observed["forgepcb"]["fingerprint"], project.digest(project.snapshot(self.out/"project")))
            nets.decode(self.exported["observations"])

    def test_query_and_native_pad_geometry_must_independently_match(self):
        for mode in ("translate-query", "swap-query", "size-query", "native-layer", "native-shape",
                     "native-origin-shift", "native-size"):
            self.set_case(exact_reopen=True)
            btm = next(part for part in self.geodata["footprints"] if part["native_id"] == "uid-b")
            if mode == "translate-query":
                for pad in btm["pads"]:
                    pad["boardAt"][1] += 120
            elif mode == "swap-query":
                a, b, _ = btm["pads"]
                a["boardAt"], b["boardAt"] = b["boardAt"], a["boardAt"]
            elif mode == "size-query":
                btm["pads"][0]["width"] += 1
            else:
                self.pad_change["uid-b", "e6"] = {
                    "native-layer": dict(layerId=1),
                    "native-shape": dict(defaultPad=dict(padType="RECT", width=30, height=30, radius=2)),
                    "native-origin-shift": dict(centerY=120),
                    "native-size": dict(defaultPad=dict(padType="RECT", width=31, height=30, radius=0)),
                }[mode]
            query = mode.endswith("-query")
            with self.subTest(mode=mode), patch.object(grid, "route", wraps=grid.route) as route:
                with self.assertRaisesRegex(ValueError, r"geometry 证据.*uid-b\.2" if query else "封装|焊盘"):
                    self.run_join(escape=None)
                self.assertEqual(route.call_count, 0 if query else 1)
                self.assertEqual("observations" in self.exported, not query)
                self.assertFalse(self.final.exists())

    def test_missing_independent_geometry_never_invokes_generator_or_router(self):
        for omission in ("frame", "cut_corner", "pads"):
            self.set_case()
            if omission == "frame":
                del self.design["board"]["height"]
            elif omission == "cut_corner":
                self.design["board"]["outline_counterclockwise"] = [[0, 0], [600, 0], [580, 450], [0, 450]]
            else:
                self.design["parts"][2]["footprint"].pop("pads")
            with (self.subTest(omission=omission), patch.object(self, "generator") as generator,
                  patch.object(grid, "route") as route):
                with self.assertRaisesRegex(ValueError, "独立.*板框|板框轮廓|缺少独立.*焊盘"):
                    self.run_join()
                generator.assert_not_called()
                route.assert_not_called()
                self.assertFalse((self.out/"project").exists())
                self.assertFalse(self.final.exists())

    def test_saved_candidate_with_via_removed_after_generation_cannot_publish(self):
        self.set_case(exact_reopen=True)
        checked = builder.verify_board
        vanished = []

        def lose_via_after_first_verify(path, design, widths):
            result = checked(path, design, widths)
            if not vanished:
                docs = emit.sections(path, "PCB", saved=True)
                with path.open("w", encoding="utf-8", newline="\n") as f:
                    for doc in docs:
                        for head, body in doc:
                            if head["type"] == "VIA":
                                vanished.append(body["netName"])
                            else:
                                f.write(f"{emit.encode(head)}||{emit.encode(body)}|\n")
            return result

        with patch.object(builder, "verify_board", side_effect=lose_via_after_first_verify) as check:
            with self.assertRaisesRegex(ValueError, "存在断路或孤立铜段"):
                self.run_join(escape=None)
            self.assertEqual(check.call_count, 1)
        self.assertTrue(vanished)
        sch, pcb, seal = nets.decode(self.exported["observations"])
        self.assertEqual(sch, pcb)
        self.assertEqual(seal["fingerprint"], project.digest(project.snapshot(self.out/"project")))
        self.assertFalse(self.final.exists())

    def test_coordinated_pin_omission_cannot_hide_existing_physical_pad(self):
        for remove_native_map, remove_declared_pad in ((False, False), (True, False), (True, True)):
            self.set_case(exact_reopen=True)
            uid, pin = "uid-b", "01"
            ref = self.ref[uid]
            designed = next(part for part in self.design["parts"] if part["id"] == ref)
            designed["pins"].pop(pin)
            if remove_declared_pad:
                designed["footprint"]["pads"] = [r for r in designed["footprint"]["pads"] if r[0] != pin]
            self.circuit["parts"][ref]["pins"].pop(pin)
            btm = next(part for part in self.geodata["footprints"] if part["native_id"] == uid)
            btm["pads"] = [r for r in btm["pads"] if r["num"] != pin]
            self.side_changes = dict.fromkeys(("sch", "pcb"), lambda rows: rows[uid]["pinInfoMap"].pop(pin))
            if remove_native_map:
                default = self.pad_net
                self.pad_net = lambda owner, p, local, net: (
                    [] if (owner, p) == ("local:"+uid, pin) else default(owner, p, local, net))
            with (self.subTest(remove_native_map=remove_native_map, remove_declared_pad=remove_declared_pad),
                  self.assertRaisesRegex(ValueError, "焊盘与引脚未齐套|保存的封装物理焊盘")):
                self.run_join(escape=None)
            self.assertFalse(self.final.exists())
            self.assertEqual("observations" in self.exported, remove_declared_pad)

    def test_fresh_seal_cannot_hide_native_footprint_short_or_unknown_record(self):
        self.set_case(exact_reopen=True)
        self.run_join(escape=None)
        baseline = json.loads(self.exported["observations"])["value"]
        fp = self.exported["fingerprint"]
        # Serialized pad centers in the bottom footprint: 01/B at (0, 0),
        # 1/A at (-100, -140). Empty netName does not make this layer-2 line nonconductive.
        bridge = dict(layerId=2, netName="", width=12, startX=0, startY=0, endX=-100, endY=-140)
        for kind, row in (("LINE", bridge), ("FILL", bridge), ("EVOLVED_PRIMITIVE", {}), ("META", dict(layerId=2, path=[1, 2]))):
            self.set_case(library_first=True, exact_reopen=True)
            self.footprint_rows["uid-b"] = [(kind, "extra", row)]
            with self.subTest(kind=kind), self.assertRaisesRegex(ValueError, "封装含未核验图元"):
                self.run_join(escape=None)
            self.assertFalse(self.final.exists())
            sch, pcb, evidence = nets.decode(self.exported["observations"])
            self.assertEqual(sch, pcb)
            self.assertEqual(json.loads(self.exported["observations"])["value"], baseline)
            self.assertNotEqual(evidence["fingerprint"], fp)
            self.assertEqual(evidence["fingerprint"], project.digest(project.snapshot(self.out/"project")))

    def test_reused_raw_component_cannot_carry_old_attributes_or_pads_into_assembly(self):
        self.set_case(library_first=True, exact_reopen=True)
        baseline = self.run_join(escape=None)
        self.assertEqual(baseline["saved_pads"], 8)
        self.assertTrue(self.final.exists())
        for drop_uid, rejected_kind in ((True, "ATTR"), (False, "PAD_NET")):
            with self.subTest(rejected_kind=rejected_kind):
                self.set_case(library_first=True, exact_reopen=True)
                uid = "uid-b"
                owner = "local:"+uid

                def save_replacement(path):
                    docs = emit.sections(path, "PCB", saved=True)
                    pcb = next(d for d in docs if d[0][1]["docType"] == "PCB")
                    base = max(h["ticket"] for h, _ in pcb)
                    header, old = next((h,b) for h,b in pcb if h["type"] == "COMPONENT" and h["id"] == owner)
                    current = deepcopy(old)
                    old["attrs"]["Unique ID"] = "uid-former"
                    for index, (h,b) in enumerate(list(pcb)):
                        if h["type"] == "ATTR" and b["parentId"] == owner and not drop_uid:
                            current["attrs"][b["key"]] = b["value"]
                            pcb[index] = h, None   # 相同子键的最终记录是它自己的墓碑。
                    if drop_uid:
                        del current["attrs"]["Unique ID"]
                        pcb.append((dict(type="ATTR", id=owner+":previous-uid", ticket=base+900),
                                    dict(parentId=owner, key="Unique ID", value=uid)))
                    pcb.extend(((header | {"ticket": base+1}, None),
                                (header | {"ticket": base+2}, current)))
                    path.write_bytes("".join(f"{emit.encode(h)}||{emit.encode(b) if b is not None else ''}|\n"
                                             for doc in docs for h,b in doc).encode())

                self.after_pour = save_replacement
                with self.assertRaisesRegex(ValueError, f"外置 {rejected_kind} 没有当前代归属证据"):
                    self.run_join(escape=None)
                self.assertFalse(self.final.exists())  # 无已交付装配合同。
                artifact = self.out/"project"
                raw = (artifact/"b.epcb2").read_bytes()
                observed, fp = self.exported["observations"], self.exported["fingerprint"]
                self.assertEqual(fp, project.digest(project.snapshot(artifact)))
                self.assertEqual(nets.decode(observed)[2]["fingerprint"], fp)
                if rejected_kind == "PAD_NET":
                    # 位姿有独立内置事实，仍不能让联合焊盘校验被绕过。
                    pose = next(row for row in native_poses.read_poses(artifact, fingerprint=fp,
                                                                      observations=observed)
                                if row["object_id"] == uid)
                    self.assertEqual((pose["ref"], pose["layer"], pose["angle"]), ("Z2", 2, 270))
                # 封装交付独立解析实际文件，已有原始 COMPONENT 重复守卫。
                plan = build_binding.FootprintPlan({
                    u: build_binding.Footprint(name, name, name) for u,name in zip(UIDS, PACKAGES, strict=True)
                }, None, {})
                with self.assertRaisesRegex(ValueError, "原生器件实例重复"):
                    build_binding.verify_delivery(artifact, self.plan.index(self.circuit), plan)
                self.assertEqual((artifact/"b.epcb2").read_bytes(), raw)

    def test_footprint_local_net_metadata_allows_poses_but_blocks_copper(self):
        meta = dict(netType=None, specialColor=None, retLine=True, differentialName=None,
                    isPositiveNet=False, equalLengthGroupName=None)
        local = [("NET", ["NET", ""], meta), ("NET", ["NET", "one"], meta | {"retLine": False})]
        board_net = ("NET", ["NET", "one"], meta | {"specialColor": "#0000aa"})
        for library_first in (True, False):
            with self.subTest(library_first=library_first):
                self.set_case(library_first=library_first, exact_reopen=True)
                self.pcb_rows = [board_net]
                report = self.run_join(escape=None)
                self.assertEqual(report["poses"], dict(status="PASS", parts=4, locked=1))
                self.assertEqual(report["saved_pads"], 8)
                baseline = self.exported["observations"]
                baseline_poses = native_poses.read_poses(
                    self.out/"project", fingerprint=report["fingerprint"], observations=baseline)

                self.set_case(library_first=library_first, exact_reopen=True)
                self.pcb_rows = [board_net]
                self.footprint_rows["uid-b"] = local
                package = PACKAGES[UIDS.index("uid-b")]
                with self.assertRaisesRegex(ValueError, f"{package} 保存的封装含未核验图元：NET"):
                    self.run_join(escape=None)
                self.assertFalse(self.final.exists())
                delivered = self.out/"project"
                raw = (delivered/"b.epcb2").read_bytes()
                independent = build_routing._footprints(raw)
                self.assertEqual(sum(kind == "NET" for kind, _ in independent[package].values()), 2)
                observations = self.exported["observations"]
                self.assertEqual(observations, (self.out/"nets.json").read_bytes())
                self.assertEqual(json.loads(observations)["value"], json.loads(baseline)["value"])
                fingerprint = project.digest(project.snapshot(delivered))
                self.assertEqual(fingerprint, self.exported["fingerprint"])
                self.assertNotEqual(fingerprint, report["fingerprint"])
                self.assertEqual(native_poses.read_poses(delivered, fingerprint=fingerprint,
                                                         observations=observations), baseline_poses)

    def test_fresh_seal_cannot_hide_native_pcb_copper_or_directives(self):
        self.set_case(exact_reopen=True)
        self.run_join(escape=None)
        baseline = json.loads(self.exported["observations"])["value"]
        fp = self.exported["fingerprint"]
        shape = dict(layerId=2, netName="B", fillStyle="SOLID",
                     path=[60, 160, "L", 200, 160, 200, 60, 60, 60, 60, 160])
        for kind, row in (("FILL", shape), ("STRING", dict(layerId=2, x=200, y=60, text="B")),
                          ("STRING", dict(layerId=4, x=200, y=60, text="B")),
                          ("CONNECT", dict(relatedIds=["local:uid-b", "local:uid-d"])),
                          ("TRACK_OVERRIDE", {}), ("NET", dict(componentId="local:uid-b", net="A")), ("VIA", None)):
            label = {"layer": row["layerId"]} if kind == "STRING" else {}
            with self.subTest(kind=kind, **label):
                self.set_case(library_first=True, exact_reopen=True)
                if kind == "VIA":
                    self.via_fields = {"ruleName": "unproven-span"}
                else:
                    self.pcb_rows = [(kind, "extra", row)]
                with self.assertRaisesRegex(ValueError,
                                            rf"^保存的 PCB 含未核验图元或指令：{kind}(?:（第 \d+ 行）)?$"):
                    self.run_join(escape=None)
                self.assertFalse(self.final.exists())
                observed = self.exported["observations"]
                self.assertEqual((self.out / "nets.json").read_bytes(), observed)
                _, _, evidence = nets.decode(observed)
                self.assertEqual(json.loads(observed)["value"], baseline)
                self.assertNotEqual(evidence["fingerprint"], fp)
                self.assertEqual(evidence["fingerprint"], project.digest(project.snapshot(self.out / "project")))

    def test_extra_native_pour_or_poured_refuses_seal(self):
        shape = dict(layerId=2, netName="B", fillStyle="SOLID",
                     path=[60, 160, "L", 200, 160, 200, 60, 60, 60, 60, 160])
        for kind in ("POUR", "POURED"):
            with self.subTest(kind=kind):
                self.set_case(library_first=True, exact_reopen=True)
                self.pcb_rows = [(kind, "extra", shape)]
                self.assert_ground_export_refused(
                    lambda: self.run_join(escape=None), f"saved.{kind}：expected exactly one record")
    def test_silk_requires_no_net_and_authority_in_its_own_document(self):
        layer = ("LAYER", ["LAYER", 4], dict(layerId=4, layerType="BOT_SILK", use=True))
        line = ("LINE", "mark", dict(layerId=4, width=12, startX=0, startY=0, endX=-100, endY=-140))
        for mode in ("proven", "no-local-layer", "wrong-layer-role", "net-attached"):
            self.set_case(exact_reopen=True)
            self.pcb_rows = [layer, line]
            self.footprint_rows["uid-b"] = {
                "proven": [layer, line],
                "no-local-layer": [line],
                "wrong-layer-role": [(layer[0], layer[1], dict(layer[2], layerType="MECHANICAL")), line],
                "net-attached": [layer, (line[0], line[1], dict(line[2], netName="B"))],
            }[mode]
            if mode == "proven":
                self.assertEqual(self.run_join(escape=None)["saved_pads"], 8)
            else:
                with self.subTest(mode=mode), self.assertRaisesRegex(ValueError, "封装含未核验图元"):
                    self.run_join(escape=None)
                self.assertFalse(self.final.exists())

    def test_copy_export_and_contract_drift_or_interruption_do_not_publish(self):
        for mode in ("saved", "export", "contract", "write"):
            self.set_case(library_first=True)
            save = builder.save

            def disrupted(path, data):
                if path.name == "delivery.json":
                    self.assertFalse(self.final.exists())
                    if mode == "write":
                        path.write_bytes(b"{")
                        raise OSError("interruption")
                    if mode == "contract":
                        data = deepcopy(data)
                        data["assembly"]["items"][0]["layer"] = "B"
                    else:
                        bad = self.out/("project/b.epcb2" if mode == "saved" else "nets.json")
                        bad.write_bytes(bad.read_bytes() + b"\n")
                save(path, data)

            with self.subTest(mode=mode), patch.object(builder, "save", disrupted), self.assertRaises((ValueError, OSError)):
                self.run_join()
            self.assertFalse(self.final.exists())
            self.assertFalse(list(self.out.rglob("delivery.json")))
