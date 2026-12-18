"""CU-02 source, version, coordinate and physical scope; synthetic only."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from forgepcb import grid, nets, pour_evidence, project


EDITOR = "4.1.128.eafc08c8"
PCB_ID = "pcb-cu"
BOARD = dict(width=416, height=318)
DOMAIN_NAMES = ("saved_boundary", "saved_fill", "saved_stroke_width", "reopened_boundary",
                "reopened_fill", "reopened_stroke_width", "board_world", "pad_world")
POINTS_DOMAINS = ("saved_boundary", "saved_fill", "reopened_boundary", "reopened_fill",
                  "board_world", "pad_world")
# Independent exact world reference for this synthetic board, not read from either producer.
RECTANGLES = dict(outline=[0, 0, 416, 318], boundary=[22, 22, 394, 296],
                  fill_id="solid-a", solid=[82, 199, 124, 226], stroke_width=0)
PADS = [dict(object_id="uid-ground", pin="01", net="GND", world_layer=2, rect_mil=[104, 214, 19, 14]),
        dict(object_id="uid-other", pin="1", net="SENSE", world_layer=1, rect_mil=[104, 214, 17, 12])]


def json_bytes(value):
    return json.dumps(value, separators=(",", ":")).encode()


def digest(value):
    return sha256(value).hexdigest()


def doc(kind, ident, rows):
    records = [("DOCHEAD", None, dict(docType=kind, uuid=ident, client="synthetic"))]+rows
    out = []
    for i, (tag, name, body) in enumerate(records):
        head = {"type": tag} if name is None else dict(type=tag, ticket=i, id=(
            json.dumps(name) if isinstance(name, list) else name))
        out.append(json_bytes(head)+b"||"+json_bytes(body)+b"|\r\n")
    return b"".join(out)


def native_pad(num, layer, x, y, w, h):
    return dict(num=num, layerId=layer, centerX=x, centerY=y, padAngle=0, hole=None,
                specialPad=[], defaultPad=dict(padType="RECT", width=w, height=h, radius=0))


class PourEvidenceTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.pin_path = Path(tmp.name)/"independent-metrology.json"
        self.root = Path(tmp.name)/"project"
        self.root.mkdir()
        self.path = self.root/"assembly.epcb2"
        (self.root/"assembly.eprj3").write_bytes(json_bytes(dict(
            name="cu-check", format="folder", profile=dict(pcbs={PCB_ID: {}}, sheets={"pg": {}}))))
        (self.root/"assembly.esch2").write_bytes(doc("SCH_PAGE", "pg", []))
        self.saved_boundary = [["R",22,296,372,274,0,0]]
        self.saved_fills = [dict(id="solid-a", fill=True, strokeWidth=0, path=[["R",82,226,42,27,0,0]])]
        # Runtime fixtures serialize their own values and omit the single outer path array.
        self.runtime = dict(schema=1,pour_id="ground-cu",parent_id="ground-cu",net="GND",layer=2,
                            boundary=["R",22,296,372,274,0,0],
                            fills=[dict(id="solid-a", fill=True, strokeWidth=0, path=["R",82,226,42,27,0,0])])
        self.saved_layer = 2
        self.bottom_role = "BOTTOM"
        self.saved_parent = "ground-cu"
        self.template_layer = 2
        self.extra = []
        self.libraries = True
        self.fp = self.write()

    def write(self):
        records = [("LAYER",["LAYER",i],dict(layerId=i,layerType=role,use=True))
                   for i, role in ((1,"TOP"),(2,self.bottom_role),(11,"BOARD_OUTLINE"))]
        records += [("LAYER_PHYS",["LAYER_PHYS",1],dict(zIndex=10)),
                    ("LAYER_PHYS",["LAYER_PHYS",2],dict(zIndex=20)),
                    ("POLY","frame",dict(layerId=11,polyType="BOARD_OUTLINE",path=["R",0,318,416,318,0,0])),
                    ("POUR","ground-cu",dict(layerId=self.saved_layer,netName="GND",path=self.saved_boundary,width=10,
                                            keepIsland=False,pourType=dict(pourType="SOLID",fineness=10))),
                    ("POURED",["POURED",self.saved_parent],dict(pourFill=self.saved_fills)),
                    ("COMPONENT","raw-g",dict(x=104,y=214,angle=0,layerId=2,locked=False,
                                             attrs={"Unique ID":"uid-ground","Designator":"G7","Footprint":"bottom"})),
                    ("COMPONENT","raw-t",dict(x=104,y=214,angle=0,layerId=1,locked=False,
                                             attrs={"Unique ID":"uid-other","Designator":"S2","Footprint":"top"})),
                    ("PAD_NET",["PAD_NET","raw-g","01","e3"],dict(padNet="GND")),
                    ("PAD_NET",["PAD_NET","raw-t","1","e5"],dict(padNet="SENSE"))]
        library = (doc("FOOTPRINT","bottom",[("CANVAS","CANVAS",dict(originX=0,originY=0,unit="mil")),
                                           ("PAD","e3",native_pad("01",self.template_layer,0,0,19,14))])
                  + doc("FOOTPRINT","top",[("CANVAS","CANVAS",dict(originX=0,originY=0,unit="mil")),
                                          ("PAD","e5",native_pad("1",1,0,0,17,12))])) if self.libraries else b""
        self.path.write_bytes(library+doc("PCB", PCB_ID, records+self.extra))
        return project.digest(project.snapshot(self.root))

    def observation(self, *, pcb_only=False, fingerprint=None, after=None, editor=EDITOR,
                    ground=True, count=None, drc_ok=True, device_match=True):
        revision = self.fp if fingerprint is None else fingerprint
        if pcb_only:
            return json_bytes(dict(format=pour_evidence.PCB_RECEIPT, editor=editor, pcb_id=PCB_ID,
                                   fingerprint_before=revision, fingerprint_after=after or revision,
                                   groundGeometry=self.runtime))
        side = dict(projectId="cu-check",version="2.0.0",components={
            "one":dict(props={"Designator":"G7","Unique ID":"uid-ground"},
                       pinInfoMap={"01":dict(number="01",net="GND")}),
            "two":dict(props={"Designator":"S2","Unique ID":"uid-other"},
                       pinInfoMap={"1":dict(number="1",net="SENSE")})})
        pcb = deepcopy(side)
        if not device_match:
            pcb["components"]["one"]["props"]["Device"] = "different-device"
        drc = dict(schematic=dict(pass_=drc_ok,issues=[] if drc_ok else [{"rule":"schematic_pending"}]),
                   layout={"pass":True, "issues":[]},ratlines=dict(items=[],hasMore=False))
        drc["schematic"]["pass"] = drc["schematic"].pop("pass_")
        raw = dict(ok=True,value=dict(sch=side,pcb=pcb,drc=drc,
                                      groundFills=len(self.runtime["fills"]) if count is None else count))
        if ground:
            raw["value"]["groundGeometry"] = deepcopy(self.runtime)
        raw["forgepcb"] = nets.seal(raw,revision,editor)
        return json_bytes(raw)

    def external_basis(self):
        # A distinct synthetic metrology file; none of its values come from the observation.
        return dict(format=pour_evidence.WORLD_METROLOGY,pcb_id=PCB_ID,
                    editor=dict(saved=EDITOR,reopened=EDITOR), units=dict.fromkeys(DOMAIN_NAMES,"mil"),
                    coordinates=dict.fromkeys(POINTS_DOMAINS,"native_top"),
                    world_layer=2,rectangles_mil=deepcopy(RECTANGLES),world_pads=deepcopy(PADS))

    def audit(self, observation=None, basis=None, *, binding_change=None, **override):
        observed = self.observation() if observation is None else observation
        metrology = checkpoint = None
        if basis is not None:
            # Project files are separate from the metrology holder.
            data = json_bytes(basis)
            path = self.pin_path
            path.write_bytes(data)
            metrology = pour_evidence.pin_metrology(pour_evidence.GroundTrust(path, digest(data)))
            bind = dict(format=pour_evidence.WORLD_CHECKPOINT, pcb_id=PCB_ID, fingerprint_before=self.fp,
                        fingerprint_after=self.fp, observation_sha256=digest(observed), metrology_sha256=digest(data))
            if binding_change:
                binding_change(bind)
            checkpoint = json_bytes(bind)
        args = dict(fingerprint=self.fp, observations=observed, observations_sha256=digest(observed),
                    metrology=metrology, checkpoint=checkpoint, outline=BOARD, rules=grid.Rules())
        args.update(override)
        before = self.path.read_bytes()
        r = pour_evidence.audit(self.root, **args)
        self.assertEqual(self.path.read_bytes(), before)
        return r

    def test_trusted_full_rectangle_and_real_bottom_pad_with_same_xy_top_pad(self):
        observation = self.observation()
        result = self.audit(observation, self.external_basis())
        self.assertEqual(result["raw"]["status"], "MATCH")
        self.assertEqual(result["raw"]["scope"], "full_export")
        self.assertTrue(all(s["status"] == "PASS" for s in result["evidence"].values()), result)
        self.assertEqual(result["physical"], dict(status="PASS", scope="single_solid_rectangular_ground",
                                                  layer=2, net="GND", boundary=1, solid=1, touching_ground_pads=1))

    def test_only_a_proven_exact_r_l_rectangle_is_eligible_for_physical_verification(self):
        # The reverse winding and start vertex are different; the rectangle is not.
        self.runtime["fills"][0]["path"] = [124, 199, "L", 124, 226, 82, 226, 82, 199, 124, 199]
        obs = self.observation()
        no_basis = self.audit(obs)
        self.assertEqual(no_basis["raw"]["status"], "MISMATCH")
        self.assertEqual(no_basis["equivalence"]["status"], "UNKNOWN")
        self.assertEqual(no_basis["physical"]["status"], "UNKNOWN")
        verified = self.audit(obs, self.external_basis())
        self.assertEqual(verified["raw"]["status"], "MISMATCH")
        self.assertEqual(verified["equivalence"]["status"], "EQUIVALENT")
        self.assertEqual(verified["physical"]["status"], "PASS")
        for path, wanted in (
            ([124,199,"L",82,226,124,226,82,199,124,199], "UNKNOWN"),  # crossing diagonals, same bounds
            ([124,199,"L",124,227,82,227,82,199,124,199], "MISMATCH"),  # exactly one mil taller
            ([124,199,"L",124,226,82,226,82,199], "UNKNOWN"),           # no closing vertex
        ):
            with self.subTest(path=path):
                self.runtime["fills"][0]["path"] = path
                obs = self.observation()
                actual = self.audit(obs, self.external_basis())
                self.assertEqual(actual["raw"]["status"], "MISMATCH")
                self.assertEqual(actual["equivalence"]["status"], wanted)
                self.assertEqual(actual["physical"]["status"], "UNKNOWN")

    def test_matching_multi_ring_arc_and_four_strokes_are_raw_not_contact(self):
        outer_inner = [["R",82,226,42,27,0,0],[99,205,"ARC",180,107,205,"ARC",180,99,205]]
        self.saved_fills = [dict(id="solid-a",fill=True,strokeWidth=0,path=outer_inner)]
        self.runtime["fills"] = [dict(id="solid-a",fill=True,strokeWidth=0,path=deepcopy(outer_inner))]
        for i, pos in enumerate((9.1, 9.9, 10.6, 11.3)):
            segment = [pos, 21.4, "L", pos, 22.7]
            self.saved_fills.append(dict(id=f"stroke-{i}",fill=False,strokeWidth=0.2,path=[segment]))
        for i, pos in enumerate((9.1, 9.9, 10.6, 11.3)):
            self.runtime["fills"].append(dict(id=f"stroke-{i}",fill=False,strokeWidth=0.2,
                                              path=[pos,21.4,"L",pos,22.7]))
        self.fp = self.write()
        observation = self.observation(pcb_only=True)
        result = self.audit(observation)
        self.assertEqual((result["raw"]["status"], result["raw"]["fill_records"]), ("MATCH",5))
        self.assertEqual(result["physical"]["status"], "UNKNOWN")
        self.assertEqual(result["evidence"]["units"]["status"], "UNKNOWN")
        # Even when source/versions/units/frame and layer can be established, no ARC solver is used.
        result = self.audit(observation, self.external_basis())
        self.assertEqual(result["evidence"]["world_layer"]["status"], "PASS")
        self.assertEqual(result["evidence"]["registration"]["location"], "saved.POURED")
        self.assertEqual(result["physical"]["status"], "UNKNOWN")
        result = self.audit(self.observation(), self.external_basis())
        self.assertEqual(result["evidence"]["pad_world"]["status"], "PASS")
        self.assertEqual(result["physical"]["status"], "UNKNOWN")

    def test_pcb_only_matching_rectangle_can_never_report_contact(self):
        observed = self.observation(pcb_only=True)
        result = self.audit(observed, self.external_basis())
        self.assertEqual(result["raw"]["status"], "MATCH")
        self.assertEqual(result["evidence"]["registration"]["status"], "PASS")
        self.assertEqual(result["physical"]["status"], "UNKNOWN")
        self.assertEqual(result["physical"]["location"], "physical.scope")

    def test_full_export_netlist_or_drc_issue_is_not_offset_by_zero_ratlines(self):
        for obs, where in ((self.observation(drc_ok=False), "reopened.drc"),
                           (self.observation(device_match=False), "reopened.netlists")):
            result = self.audit(obs, self.external_basis())
            self.assertEqual(result["raw"]["status"], "MATCH")
            self.assertEqual(result["evidence"]["registration"]["status"], "PASS")
            self.assertEqual((result["physical"]["status"], result["physical"]["location"]), ("UNKNOWN",where))

    def test_same_wrong_fill_multiplier_is_not_a_world_proof(self):
        self.saved_fills[0]["path"] = [["R",8.2,22.6,4.2,2.7,0,0]]
        self.runtime["fills"][0]["path"] = ["R",8.2,22.6,4.2,2.7,0,0]
        self.fp = self.write()
        observation = self.observation()
        result = self.audit(observation, self.external_basis())
        self.assertEqual(result["raw"]["status"], "MATCH")
        self.assertEqual(result["evidence"]["units"]["status"], "PASS")
        self.assertEqual(result["physical"]["status"], "UNKNOWN")
        self.assertEqual(result["physical"]["location"], "basis.rectangles_mil.solid")

    def test_mismatched_binding_raw_geometry_does_not_reduce_to_count_or_bounding_box(self):
        expected = deepcopy(self.runtime)
        changes = (
            ("raw.owner", lambda g:g.update(pour_id="other",parent_id="other")),
            ("reopened.parent_id", lambda g:g.update(parent_id="other")),
            ("raw.net", lambda g:g.update(net="SENSE")),
            ("raw.layer", lambda g:g.update(layer=1)),
            ("raw.boundary", lambda g:g["boundary"].__setitem__(1,23)),
            ("raw.fills[0].id", lambda g:g["fills"][0].update(id="replacement")),
            ("raw.fills[0].fill", lambda g:g["fills"][0].update(fill=False)),
            ("raw.fills[0].strokeWidth", lambda g:g["fills"][0].update(strokeWidth=1)),
            ("raw.fills[0].path", lambda g:g["fills"][0].update(path=[82,226,"L",124,226,124,199,82,199,82,226])),
        )
        for location, change in changes:
            self.runtime = deepcopy(expected)
            change(self.runtime)
            with self.subTest(location=location):
                result = self.audit()
                self.assertEqual((result["raw"]["status"],result["raw"]["location"]), ("MISMATCH",location))
                self.assertEqual(result["physical"]["status"], "UNKNOWN")
        self.runtime = expected
        self.saved_parent = "detached"
        self.fp = self.write()
        result = self.audit()
        self.assertEqual(result["raw"]["status"], "MISMATCH")
        self.assertRegex(result["raw"]["location"], r"saved\.POURED@.+\.parent_id")

    def test_missing_trust_version_layer_units_and_misbound_revisions(self):
        obs = self.observation()
        basis = self.external_basis()
        for where, other in (
            ("reopened.receipt",{"observations_sha256":None}),
            ("reopened.receipt",{"observations_sha256":"0"*64}),
            ("saved.revision",{"fingerprint":"0"*64}),
        ):
            result = self.audit(obs, basis, **other)
            self.assertEqual((result["raw"]["status"], result["raw"]["location"]), ("UNKNOWN",where))
        for other in (self.observation(pcb_only=True,after="1"*64), self.observation(fingerprint="0"*64)):
            self.assertEqual(self.audit(other)["raw"]["location"], "reopened.revision")
        self.assertEqual(self.audit(self.observation(ground=False))["raw"]["location"], "reopened.groundGeometry")
        self.assertEqual(self.audit(self.observation(count=True))["raw"]["status"], "MISMATCH")
        self.assertEqual(self.audit(obs, basis, metrology=None)["physical"]["location"], "basis.receipt")

        for edit, where in (
            (lambda b:b.update(metrology_sha256=digest(obs)), "basis.source.sha256"),
            (lambda b:b.update(metrology_sha256=digest(self.path.read_bytes())), "basis.source.sha256"),
            (lambda b:b.update(fingerprint_before="f"*64), "basis.binding"),
        ):
            r = self.audit(obs, basis, binding_change=edit)
            self.assertEqual(r["raw"]["status"], "MATCH")
            self.assertEqual((r["evidence"]["source"]["status"], r["physical"]["location"]), ("UNKNOWN", where))

        for key, change, where in (
            ("version", lambda b:b["editor"].update(saved="4.1.129"), "basis.editor"),
            ("units", lambda b:b["units"].pop("saved_stroke_width"), "basis.units"),
            ("units", lambda b:b["units"].update(reopened_fill="10mil"), "basis.units.reopened_fill"),
            ("coordinates", lambda b:b["coordinates"].update(saved_fill="footprint_local"), "basis.coordinates.saved_fill"),
            ("world_layer", lambda b:b.pop("world_layer"), "basis.world_layer"),
            ("world_layer", lambda b:b.update(world_layer=1), "basis.world_layer"),
            ("pad_world", lambda b:b["world_pads"][0].update(world_layer=1), "basis.world_pads"),
        ):
            changed = deepcopy(basis)
            change(changed)
            with self.subTest(key=key, where=where):
                r = self.audit(obs, changed)
                self.assertEqual(r["raw"]["status"], "MATCH")
                self.assertEqual((r["evidence"][key]["status"], r["physical"]["location"]), ("UNKNOWN",where))

        self.runtime.pop("layer")
        self.assertEqual(self.audit()["raw"]["status"], "UNKNOWN")

    def test_missing_separate_contact_and_unknown_conductor_are_not_promoted(self):
        # A top-library layer does not prove bottom-world contact.
        self.template_layer = 1
        self.fp = self.write()
        observed = self.observation()
        result = self.audit(observed, self.external_basis())
        self.assertEqual(result["raw"]["status"], "MATCH")
        self.assertEqual(result["evidence"]["pad_world"]["status"], "UNKNOWN")
        self.assertEqual(result["physical"]["status"], "UNKNOWN")

        self.template_layer = 2
        self.extra.append(("FILL", "unexpected-copper", dict(layerId=2, netName="SENSE")))
        self.fp = self.write()
        observed = self.observation()
        result = self.audit(observed, self.external_basis())
        self.assertEqual(result["raw"]["status"], "MATCH")
        self.assertEqual(result["physical"]["status"], "UNKNOWN")
        self.assertIn("未核验图元", result["physical"]["reason"])

    def test_unproven_contact_after_all_geometry_matches(self):
        # A supported rectangle can be precisely known and still miss the actual pad.
        self.saved_fills[0]["path"] = [["R",150,226,42,27,0,0]]
        self.runtime["fills"][0]["path"] = ["R",150,226,42,27,0,0]
        self.fp = self.write()
        observation = self.observation()
        basis = self.external_basis()
        basis["rectangles_mil"]["solid"] = [150,199,192,226]
        result = self.audit(observation,basis)
        self.assertTrue(all(s["status"] == "PASS" for s in result["evidence"].values()))
        self.assertEqual(result["physical"]["status"], "UNKNOWN")
        self.assertIn("正面积接触",result["physical"]["reason"])

    def test_same_display_float_and_receipt_seal_do_not_mask_raw_decimal_difference(self):
        self.runtime["fills"][0]["path"][1] = 82.0
        observed = self.observation()
        moved = observed.replace(b'["R",82.0,226,42,27,0,0]', b'["R",82.000000000000000001,226,42,27,0,0]')
        self.assertNotEqual(observed, moved)
        self.assertEqual(nets.decode(observed), nets.decode(moved))
        report = self.audit(moved)
        self.assertEqual((report["raw"]["status"], report["raw"]["location"]),
                         ("MISMATCH", "raw.fills[0].path"))
        self.assertEqual(report["physical"]["status"], "UNKNOWN")

    def test_wrong_pcb_only_document_cannot_use_a_current_fingerprint(self):
        obs = self.observation(pcb_only=True).replace(b'"pcb_id":"pcb-cu"',b'"pcb_id":"neighbor"')
        self.assertEqual(self.audit(obs)["raw"]["location"], "reopened.revision")

    def test_layer_2_label_requires_the_actual_saved_bottom_copper_role(self):
        self.bottom_role = "SIGNAL"
        self.fp = self.write()
        obs = self.observation()
        result = self.audit(obs, self.external_basis())
        self.assertEqual(result["raw"]["status"], "MATCH")
        self.assertEqual(result["evidence"]["world_layer"]["status"], "UNKNOWN")
        self.assertEqual(result["physical"]["location"], "saved.layers")

    def test_concurrent_native_drift_invalidates_preliminary_match(self):
        observation = self.observation()
        runtime = pour_evidence._runtime

        def drift(*args):
            value = runtime(*args)
            # Native configuration changed while the equivalent PCB bytes did not.
            (self.root/"editor.ecfg").write_bytes(b"changed")
            return value

        with patch.object(pour_evidence, "_runtime", side_effect=drift):
            result = pour_evidence.audit(self.root,fingerprint=self.fp,observations=observation,
                                         observations_sha256=digest(observation))
        self.assertEqual((result["raw"]["status"],result["raw"]["location"]), ("UNKNOWN","saved.revision"))
        self.assertEqual(result["physical"]["status"], "UNKNOWN")
