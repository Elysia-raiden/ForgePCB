"""Y14: real saved poses, independent rectangle/pad envelopes, real access review."""
from dataclasses import asdict, replace
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from forgepcb import clearance, native_poses, nets, placement_review as mechanical, project
from forgepcb.constraints import scaled_integer
from forgepcb.grid import Rules
from forgepcb.interface_locks import Pose
from forgepcb.source_checks import Source


PROJECT = "public-synthetic-access-coupon"
UID_TARGET, UID_MOVABLE, UID_CONNECTOR = "native-heater", "native-shield", "native-plug"
BOARD_HEADER = (
    '{"type":"DOCHEAD"}||{"docType":"PCB","uuid":"coupon","client":"synthetic"}|\n'
    '{"type":"LAYER","id":"[\\"LAYER\\",1]","ticket":1}||{"layerId":1,"layerType":"TOP","use":true}|\n'
    '{"type":"LAYER_PHYS","id":"[\\"LAYER_PHYS\\",1]","ticket":1}||{"zIndex":0}|\n'
    '{"type":"LAYER","id":"[\\"LAYER\\",2]","ticket":1}||{"layerId":2,"layerType":"BOTTOM","use":true}|\n'
    '{"type":"LAYER_PHYS","id":"[\\"LAYER_PHYS\\",2]","ticket":1}||{"zIndex":1}|\n'
)
SAVED_FIXED = (
    '{"type":"COMPONENT","id":"a","ticket":1}||{"x":300,"y":250,"angle":0,"layerId":1,"locked":true,'
    '"attrs":{"Unique ID":"native-heater","Designator":"U1"}}|\n'
    '{"type":"COMPONENT","id":"c","ticket":1}||{"x":620,"y":250,"angle":0,"layerId":1,"locked":true,'
    '"attrs":{"Unique ID":"native-plug","Designator":"J1"}}|\n'
)
SAVED_MOVABLE = (
    '{"type":"COMPONENT","id":"b","ticket":1}||{"x":420,"y":250,"angle":0,"layerId":1,"locked":false,'
    '"attrs":{"Unique ID":"native-shield","Designator":"M1"}}|\n'
)
# Exact native bytes and the independently recorded export/copper fixtures
# below are separate sources. The software must join them, not copy intent
# poses into a saved observation or generate an expected check from a result.
SAVED = {
    "base": SAVED_FIXED + SAVED_MOVABLE,
    "tradeoff": SAVED_FIXED + SAVED_MOVABLE.replace('"x":420', '"x":530'),
    "smt-clear": SAVED_FIXED + SAVED_MOVABLE.replace('"x":420', '"x":452'),
    "mover-back": SAVED_FIXED + SAVED_MOVABLE.replace('"layerId":1', '"layerId":2'),
    "target-back": SAVED_FIXED.replace('"layerId":1,"locked":true,'
                                       '"attrs":{"Unique ID":"native-heater"',
                                       '"layerId":2,"locked":true,'
                                       '"attrs":{"Unique ID":"native-heater"') + SAVED_MOVABLE,
}
OUTWARD = {
    "base": ((300, 1), (420, 1)),
    "tradeoff": ((300, 1), (530, 1)),
    "smt-clear": ((300, 1), (452, 1)),
    "mover-back": ((300, 1), (420, 2)),
    "target-back": ((300, 2), (420, 1)),
}
# Independent axis-aligned copper-only capture in mil (ref, pin, net, x, y, copper layer).
PADS = {
    "base": (("U1", "01", "sense", 300, 250, 1), ("M1", "1", "shield", 420, 250, 1),
             ("J1", "1", "plug", 620, 250, 1)),
    "tradeoff": (("U1", "01", "sense", 300, 250, 1), ("M1", "1", "shield", 530, 250, 1),
                 ("J1", "1", "plug", 620, 250, 1)),
    "smt-clear": (("U1", "01", "sense", 300, 250, 1), ("M1", "1", "shield", 452, 250, 1),
                  ("J1", "1", "plug", 620, 250, 1)),
    "mover-back": (("U1", "01", "sense", 300, 250, 1), ("M1", "1", "shield", 420, 250, 2),
                   ("J1", "1", "plug", 620, 250, 1)),
    "target-back": (("U1", "01", "sense", 300, 250, 2), ("M1", "1", "shield", 420, 250, 1),
                    ("J1", "1", "plug", 620, 250, 1)),
}


def sha(raw):
    return sha256(raw).hexdigest()


def source(label, content):
    return Source("synthetic:" + label, "fixture-evidence-1", project.digest(content))


def nm(mil):
    return scaled_integer(str(mil), "mil")


def box(x0, y0, x1, y1, z):
    return mechanical.Box(mechanical.Rect(nm(x0), nm(y0), nm(x1), nm(y1)),
                          None if z is None else tuple(map(nm, z)))


BOUND = box(0, 0, 1000, 700, (-160, 160))
BOARD = mechanical.Board(source("chassis limits", (1000, 700, 60, -160, 160)),
                         BOUND.xy, nm(60), BOUND.z_nm, nm(8), nm(6))


def body(uid, x, y, height, faces=("front",)):
    return mechanical.Part(uid, source("component envelope intent:" + uid, (x, y, height, faces)),
                           faces, (0,), tuple(mechanical.FaceShape(face,
                               source("measured envelope:" + uid + ":" + face, (x, y, height)),
                               box(-x, -y, x, y, height)) for face in faces))


def need(identity, obj, purpose, heading=None):
    return mechanical.Need(identity, obj, purpose, source("required:" + identity, (obj, purpose, heading)), heading)


def sweep(need_id, label, bounds, z, heading=None):
    return mechanical.Access(need_id, "front", source(label, (bounds, z, heading)),
                             (box(*bounds, z),), BOUND, nm(6), heading)


def scene(mode, *, shield_height=(0, 50), plug_height=(0, 45)):
    heater = body(UID_TARGET, 20, 18, (0, 35), ("front", "back"))
    shield = body(UID_MOVABLE, 20, 20, shield_height, ("front", "back"))
    plug = body(UID_CONNECTOR, 20, 18, plug_height)
    test = need("required-probe", UID_TARGET, "test")
    connector = need("unplug", UID_CONNECTOR, "connector", (-1, 0, 0))
    services = (
        sweep("required-probe", "independent probe envelope", (92, -8, 110, 8), (5, 70)),
        sweep("unplug", "connector withdrawal envelope", (-140, -14, -75, 14), (15, 48), (-1, 0, 0)),
    )
    if mode == "rework":
        process = need("service-tool", UID_TARGET, "rework")
        access = sweep("service-tool", "rework tool envelope", (70, -16, 150, 16), (12, 45))
    elif mode == "manual":
        process = need("service-tool", UID_TARGET, "assembly")
        access = sweep("service-tool", "manual solder tool envelope", (72, -10, 140, 10), (10, 40))
    elif mode == "smt":
        process = need("service-tool", UID_TARGET, "assembly")
        access = sweep("service-tool", "smt placement envelope", (28, -10, 58, 10), (10, 40))
    else:
        raise ValueError("requires an explicit synthetic operation mode")
    return mechanical.Scene(PROJECT, "base", mode, source("approved operation", mode), BOARD,
                            (heater, shield, plug), (), (test, connector, process), (*services, access), True)


class Coupon:
    def __init__(self, directory):
        self.directory = Path(directory)
        self.captures = {}

    def captured(self, variant):
        if variant in self.captures:
            return self.captures[variant]
        where = self.directory / variant
        where.mkdir()
        raws = {
            "fixture.eprj3": b'{"name":"fixture","format":"folder","profile":{"pcbs":{"coupon":{}},"sheets":{"sch":{}}}}',
            "sheet.esch2": b'{"type":"DOCHEAD"}||{"docType":"SCH_PAGE","uuid":"sch","client":"synthetic"}|\n',
            "coupon.epcb2": (BOARD_HEADER + SAVED[variant]).encode("utf-8"),
        }
        registered = {name: sha(data) for name, data in raws.items()}
        for name, data in raws.items():
            (where / name).write_bytes(data)
        expected = project.digest(registered)
        export_target, export_mover = OUTWARD[variant]
        pose_rows = [
            dict(ref="U1", object_id=UID_TARGET, x=export_target[0], y=250, angle=0, layer=export_target[1],
                 locked=True),
            dict(ref="J1", object_id=UID_CONNECTOR, x=620, y=250, angle=0, layer=1, locked=True),
            dict(ref="M1", object_id=UID_MOVABLE, x=export_mover[0], y=250, angle=0, layer=export_mover[1],
                 locked=False),
        ]
        components = {
            "U1": dict(props={"Unique ID": UID_TARGET, "Designator": "U1"},
                       pinInfoMap={"01": {"number": "01", "net": "sense"}}),
            "M1": dict(props={"Unique ID": UID_MOVABLE, "Designator": "M1"},
                       pinInfoMap={"1": {"number": "1", "net": "shield"}}),
            "J1": dict(props={"Unique ID": UID_CONNECTOR, "Designator": "J1"},
                       pinInfoMap={"1": {"number": "1", "net": "plug"}}),
        }
        side = dict(projectId=PROJECT, version="2.0.0", components=components)
        exported = dict(ok=True, value=dict(sch=side, pcb=side, poses=pose_rows))
        exported["forgepcb"] = nets.seal(exported, expected, "independent-synthetic-export")
        rows = native_poses.read_poses(where, fingerprint=expected, observations=json.dumps(exported).encode())
        if project.snapshot(where) != registered:
            raise AssertionError("saved synthetic observations changed during read")
        captured = tuple(mechanical.Positioned(row["object_id"], Pose(
            nm(row["x"]), nm(row["y"]), scaled_integer(str(row["angle"]), "deg"),
            {1: "front", 2: "back"}[row["layer"]])) for row in rows)
        result = (Source("synthetic:raw-saved-layout:" + variant, variant, expected), captured)
        self.captures[variant] = result
        return result

    def layout(self, variant, mode):
        source, positions = self.captured(variant)
        return mechanical.Layout(PROJECT, variant, mode, source, positions)

    def copper(self, variant):
        stamped = []
        part_by_ref = {r[0]: r[1] for r in (("U1", UID_TARGET), ("M1", UID_MOVABLE), ("J1", UID_CONNECTOR))}
        by_uid = {p.object_id: p.pose for p in self.captured(variant)[1]}
        for ref, num, net, x, y, layer in PADS[variant]:
            pose = by_uid[part_by_ref[ref]]
            if (nm(x), nm(y), {1: "front", 2: "back"}[layer]) != (pose.x_nm, pose.y_nm, pose.face):
                raise AssertionError("independent copper capture does not match the native anchor")
            stamped.append(dict(ref=ref, pads=[dict(num=num, net=net, boardAt=[x, y],
                           width=10, height=10, layer=layer, hole=0, shape="rect")]))
        return clearance.verify(dict(width=1000, height=700, layers=2),
                                dict(units={"pcb": "mil"}, footprints=stamped), (), (),
                                Rules(clearance=6, edge=8), two_sided_smd=True)

    def run(self, mode, variant="base", *, owner=None, **heights):
        current = scene(mode, **heights)
        parent, proposal = (self.layout(key, mode) for key in ("base", variant))
        grants = ()
        if owner is not None:
            # A fixture-held Move is permission to evaluate one already named
            # saved alternative. It does not authorize any engineering write.
            origin = {p.object_id: p.pose for p in parent.placements}[owner]
            after = {p.object_id: p.pose for p in proposal.placements}[owner]
            held = source("exact local comparison request", (owner, asdict(origin), asdict(after), mode))
            grants = (mechanical.Move(owner, PROJECT, "base", mode, origin, after, held),)
        return mechanical.evaluate(current, parent, proposal, grants=grants)


def check(report, code, need_id, pair):
    row, = [row for row in report["checks"] if row["code"] == code
            and row.get("need_id") == need_id and row["objects"] == pair]
    return row


def service(report, need_id, owner=UID_TARGET, blocker=UID_MOVABLE):
    return check(report, "service_body_clearance", need_id, (owner, blocker))


def status(report):
    return tuple(report[key] for key in ("status", "planar", "spatial", "access"))


class ServiceSweepAccessFlow(TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.coupon = Coupon(temporary.name)

    def test_same_saved_pads_and_clear_bodies_do_not_clear_rework_tool(self):
        self.assertEqual(self.coupon.copper("base"),
                         dict(status="PASS", objects=3, min_checked_gap_mil=110.0))
        looked = self.coupon.run("rework")
        self.assertEqual(status(looked), ("FAIL", "PASS", "PASS", "FAIL"))
        self.assertEqual(looked["changes"], [])
        self.assertTrue(all(row["status"] == "PASS" for row in looked["checks"] if row["code"] == "body_clearance"))
        hit = service(looked, "service-tool")
        self.assertEqual((hit["kind"], hit["status"], hit["measured_nm"], hit["margin_nm"]),
                         ("rework", "FAIL", nm(-36), nm(-42)))
        self.assertEqual(hit["service_source"]["reference"], "synthetic:rework tool envelope")
        self.assertEqual(hit["source"]["reference"], "synthetic:measured envelope:native-shield:front")
        self.assertEqual(looked["physical_verification"], "NOT_REQUESTED")

    def test_hand_and_smt_are_distinct_but_smt_does_not_waive_the_hard_probe(self):
        manual, smt = (self.coupon.run(mode) for mode in ("manual", "smt"))
        self.assertEqual(manual["boxes"], smt["boxes"])
        self.assertEqual((manual["proposal_source"], smt["proposal_source"]),
                         (manual["parent_source"], smt["parent_source"]))
        self.assertEqual((service(manual, "service-tool")["status"],
                          service(smt, "service-tool")["status"]), ("FAIL", "PASS"))
        self.assertEqual((service(manual, "service-tool")["measured_nm"],
                          service(smt, "service-tool")["measured_nm"]), (nm(-30), nm(42)))
        for report in (manual, smt):
            probe = service(report, "required-probe")
            self.assertEqual((probe["kind"], probe["status"], probe["measured_nm"]), ("test", "FAIL", nm(-10)))
            self.assertEqual(status(report), ("FAIL", "PASS", "PASS", "FAIL"))

        # Separate positive control: a proven local shift that clears both
        # the required probe and the existing connector sweep in SMT.
        clear = self.coupon.run("smt", "smt-clear", owner=UID_MOVABLE)
        self.assertEqual(status(clear), ("PASS", "PASS", "PASS", "PASS"))
        self.assertEqual(service(clear, "required-probe")["measured_nm"], nm(22))
        self.assertEqual(service(clear, "unplug", owner=UID_CONNECTOR)["measured_nm"], nm(8))
        self.assertEqual(clear["physical_verification"], "NOT_REQUESTED")

    def test_same_xy_other_face_uses_z_and_missing_face_sweep_is_unknown(self):
        # Only the blocker is on the other surface. CAD top view XY remains
        # fixed, but independent board-thickness and height evidence separates z.
        saved_a = self.coupon.layout("base", "rework")
        saved_b = self.coupon.layout("mover-back", "rework")
        a, b = ({p.object_id: asdict(p.pose) for p in layout.placements}[UID_MOVABLE]
                for layout in (saved_a, saved_b))
        self.assertEqual(a | {"face": "back"}, b)
        opposite = self.coupon.run("rework", "mover-back", owner=UID_MOVABLE)
        self.assertEqual(opposite["boxes"][UID_MOVABLE]["envelope"]["z_nm"], (nm(-110), nm(-60)))
        self.assertEqual(service(opposite, "service-tool")["measured_nm"], nm(72))
        self.assertEqual(service(opposite, "required-probe")["measured_nm"], nm(65))
        self.assertEqual(status(opposite), ("PASS", "PASS", "PASS", "PASS"))
        self.assertEqual(self.coupon.copper("mover-back")["status"], "PASS")

        # Moving the owner to a face with no reviewed tool/probe evidence is
        # not a mirror of the front service contract and does not imply access.
        unrecorded = self.coupon.run("rework", "target-back", owner=UID_TARGET)
        self.assertEqual(status(unrecorded), ("UNKNOWN", "PASS", "PASS", "UNKNOWN"))
        for which in ("service-tool", "required-probe"):
            row = check(unrecorded, "service_or_owner_geometry_missing", which, (UID_TARGET,))
            self.assertEqual(row["status"], "UNKNOWN")
            self.assertNotIn(which, unrecorded["service_boxes"])

    def test_known_planar_clearance_cannot_substitute_for_missing_height(self):
        missing = self.coupon.run("rework", shield_height=None)
        self.assertEqual(status(missing), ("UNKNOWN", "PASS", "UNKNOWN", "UNKNOWN"))
        self.assertIsNone(missing["boxes"][UID_MOVABLE]["envelope"]["z_nm"])
        self.assertIsNone(service(missing, "service-tool")["measured_nm"])
        self.assertIsNone(service(missing, "required-probe")["margin_nm"])
        # Unknown elsewhere is not a new reason to drop a proved rejection.
        known_mover = self.coupon.run("rework", plug_height=None)
        self.assertEqual(status(known_mover), ("FAIL", "PASS", "UNKNOWN", "FAIL"))
        self.assertEqual(service(known_mover, "service-tool")["status"], "FAIL")
        gap = check(known_mover, "service_coverage_or_height_missing", "unplug", (UID_CONNECTOR,))
        self.assertEqual(gap["status"], "UNKNOWN")

    def test_one_approved_local_move_releases_probe_but_blocks_connector(self):
        before = self.coupon.run("rework")
        after = self.coupon.run("rework", "tradeoff", owner=UID_MOVABLE)
        self.assertEqual(self.coupon.copper("tradeoff"),
                         dict(status="PASS", objects=3, min_checked_gap_mil=80.0))
        self.assertEqual(status(after), ("FAIL", "PASS", "PASS", "FAIL"))
        self.assertEqual(tuple(service(r, "required-probe")["measured_nm"] for r in (before, after)),
                         (nm(-10), nm(100)))
        self.assertEqual(tuple(service(r, "required-probe")["status"] for r in (before, after)),
                         ("FAIL", "PASS"))
        self.assertEqual(tuple(service(r, "unplug", owner=UID_CONNECTOR)["measured_nm"] for r in (before, after)),
                         (nm(40), nm(-34)))
        self.assertEqual(tuple(service(r, "unplug", owner=UID_CONNECTOR)["status"] for r in (before, after)),
                         ("PASS", "FAIL"))
        movement, = after["changes"]
        self.assertEqual(movement["object_id"], UID_MOVABLE)
        self.assertTrue(movement["whitelisted"])
        self.assertEqual(after["physical_verification"], "NOT_REQUESTED")
        self.assertEqual(self.coupon.layout("base", "rework").revision, "base")
