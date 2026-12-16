from dataclasses import replace
from hashlib import sha256
import json
import unittest

from forgepcb.interface_locks import Pose
from forgepcb.placement_review import (Access, Board, Box, FaceShape, Layout, Move, Need, Obstacle,
                                      Part, Positioned, Rect, Scene, evaluate)
from forgepcb.source_checks import Source


def source(key, version="1"):
    return Source("synthetic:" + key, version, sha256((key + ":" + version).encode()).hexdigest())


def part(key, face="front", xy=Rect(-3, -3, 3, 3), height=(0, 4), **kwargs):
    return Part(key, source("contract:" + key), kwargs.pop("allowed_faces", (face,)),
                kwargs.pop("allowed_angles_mdeg", (0, 90000, 180000, 270000)),
                (FaceShape(face, source("envelope:" + key), Box(xy, height)),), **kwargs)


def pose(x, y, angle=0, face="front"):
    return Pose(x, y, angle, face)


def obstacle(key, box, *, gap=1, kind="standoff", planar=False, blocks=True, faces=("front",)):
    return Obstacle(key, kind, source(key), box, faces, gap, planar, blocks)


class ReviewTests(unittest.TestCase):
    def setUp(self):
        self.board = Board(source("chassis"), Rect(0, 0, 100, 100), 5, (-25, 25), 2, 1)
        self.port = part("connector?", xy=Rect(-4, -4, 18, 4))
        self.load = part("load-α")
        self.battery = part("cell:under", "back", height=(0, 12))
        self.scene = Scene("project", "v1", "hand", source("layout requirements"), self.board,
                           (self.port, self.load, self.battery), (), (), (), True)
        self.parent = Layout("project", "v1", "hand", source("prior read"),
                             (Positioned(self.port.object_id, pose(40, 20)),
                              Positioned(self.load.object_id, pose(75, 75)),
                              Positioned(self.battery.object_id, pose(40, 20, 0, "back"))))

    def candidate(self, **kwargs):
        positions = tuple(Positioned(p.object_id, kwargs.get(p.object_id, p.pose))
                          for p in self.parent.placements)
        return replace(self.parent, revision="v2", source=source("proposed layout"), placements=positions)

    def grant(self, obj, target, **kwargs):
        old = next(p.pose for p in self.parent.placements if p.object_id == obj)
        return Move(obj, kwargs.pop("project_id", "project"), kwargs.pop("parent_revision", "v1"),
                    kwargs.pop("mode", "hand"), old, target, source("move ticket"), **kwargs)

    def test_rotated_body_not_center_is_checked_and_old_layout_stays_unchanged(self):
        target = pose(81, 81, 90000)
        plan = self.candidate(**{self.port.object_id: target})
        report = evaluate(self.scene, self.parent, plan, grants=(self.grant(self.port.object_id, target),))
        check = next(r for r in report["checks"] if r["code"] == "board_edge"
                     and r["objects"] == (self.port.object_id,))
        self.assertEqual(report["status"], "FAIL")
        self.assertEqual(report["preserve_revision"], "v1")
        self.assertEqual(check["measured_nm"], 1)
        self.assertEqual(check["margin_nm"], -1)
        self.assertEqual(report["boxes"][self.port.object_id]["envelope"]["xy"]["y1"], 99)
        self.assertTrue(report["changes"][0]["whitelisted"])
        self.assertEqual(self.parent.revision, "v1")
        json.dumps(report, allow_nan=False)

    def test_t09_bottom_battery_carrier_and_missing_height_keep_two_dimensions_separate(self):
        carrier = obstacle("carrier", Box(Rect(30, 10, 55, 25), (-24, -18)), faces=("back",))
        scene = replace(self.scene, obstacles=(carrier,))
        report = evaluate(scene, self.parent, self.candidate())
        self.assertEqual((report["status"], report["planar"], report["spatial"]), ("PASS", "PASS", "PASS"))
        battery = report["boxes"][self.battery.object_id]["envelope"]
        self.assertEqual(battery["z_nm"], (-17, -5))
        closer = replace(carrier, box=replace(carrier.box, z_nm=(-22, -16)))
        hit = evaluate(replace(scene, obstacles=(closer,)), self.parent, self.candidate())
        self.assertEqual((hit["status"], hit["planar"], hit["spatial"]), ("FAIL", "PASS", "FAIL"))
        bad = next(r for r in hit["checks"] if r["objects"] == (self.battery.object_id, "carrier"))
        self.assertEqual((bad["measured_nm"], bad["margin_nm"]), (-1, -2))
        unknown_shape = replace(self.battery.shapes[0], envelope=replace(self.battery.shapes[0].envelope,
                                                                       z_nm=None))
        unknown = replace(self.battery, shapes=(unknown_shape,))
        report = evaluate(replace(scene, parts=(self.port, self.load, unknown)), self.parent, self.candidate())
        self.assertEqual((report["status"], report["planar"], report["spatial"]), ("UNKNOWN", "PASS", "UNKNOWN"))

    def test_x06_nearer_candidate_cannot_fill_reserved_corridor(self):
        corridor = obstacle("fanout reserve", Box(Rect(64, 61, 70, 72), None),
                            kind="corridor", planar=True, blocks=False)
        scene = replace(self.scene, obstacles=(corridor,))
        near, far = pose(66, 66), pose(80, 80)
        black = evaluate(scene, self.parent, self.candidate(**{self.load.object_id: near}),
                         grants=(self.grant(self.load.object_id, near),))
        white = evaluate(scene, self.parent, self.candidate(**{self.load.object_id: far}),
                         grants=(self.grant(self.load.object_id, far),))
        self.assertEqual((black["status"], white["status"]), ("FAIL", "PASS"))
        failure = next(r for r in black["checks"] if r["code"] == "corridor" and r["status"] == "FAIL")
        self.assertEqual(failure["objects"], (self.load.object_id, "fanout reserve"))
        self.assertEqual(failure["source"]["reference"], "synthetic:fanout reserve")

    def test_insertion_heading_restraint_independent_of_locked_pose_and_distance(self):
        port_pose = pose(40, 20)
        need = Need("insert", self.port.object_id, "connector", source("connector spec"), (1, 0, 0))
        access = Access("insert", "front", source("mating sweep"),
                        (Box(Rect(18, -3, 35, 3), (2, 8)),), Box(Rect(0, 0, 120, 100), (0, 18)),
                        1, (1, 0, 0))
        scene = replace(self.scene, required_services=(need,), services=(access,))
        good = evaluate(scene, self.parent, self.candidate())
        self.assertEqual(good["access"], "PASS")
        quarter = replace(port_pose, angle_mdeg=90000)
        bad = evaluate(scene, self.parent, self.candidate(**{self.port.object_id: quarter}),
                       grants=(self.grant(self.port.object_id, quarter),))
        self.assertEqual((bad["planar"], bad["access"], bad["status"]), ("PASS", "FAIL", "FAIL"))
        heading = next(r for r in bad["checks"] if r["code"] == "service_heading")
        self.assertEqual((heading["observed"], heading["expected"]), ((0, 1, 0), (1, 0, 0)))
        standoff = obstacle("mating wall", Box(Rect(66, 17, 68, 23), (2, 9)))
        blocked = evaluate(replace(scene, obstacles=(standoff,)), self.parent, self.candidate())
        self.assertEqual((blocked["planar"], blocked["spatial"], blocked["access"]), ("PASS", "PASS", "FAIL"))

    def test_y14_manual_tool_fixture_and_probe_access_depend_on_explicit_mode(self):
        need = Need("probe", self.load.object_id, "test", source("test point"))
        solder = Need("tool", self.load.object_id, "assembly", source("process sheet"))
        free_volume = Box(Rect(65, 65, 115, 90), (1, 23))
        probe = Access("probe", "front", source("probe geometry"), (Box(Rect(0, 0, 5, 3), (2, 12)),),
                       free_volume, 1)
        hand = Access("tool", "front", source("hand soldering"),
                      (Box(Rect(2, 0, 17, 4), (2, 10)),), free_volume, 1)
        machine = replace(hand, volumes=(Box(Rect(2, 0, 7, 4), (2, 10)),), source=source("pick and place"))
        fixture = obstacle("tool fixture", Box(Rect(86, 72, 91, 80), (4, 10)))
        manual_scene = replace(self.scene, required_services=(need, solder), services=(probe, hand),
                               obstacles=(fixture,))
        manual = evaluate(manual_scene, self.parent, self.candidate())
        automatic = evaluate(replace(manual_scene, mode="machine", services=(probe, machine)),
                             replace(self.parent, mode="machine"), replace(self.candidate(), mode="machine"))
        self.assertEqual((manual["access"], automatic["access"]), ("FAIL", "PASS"))
        blocker = next(r for r in manual["checks"] if r.get("need_id") == "tool" and r["status"] == "FAIL")
        self.assertEqual((blocker["kind"], blocker["objects"]), ("assembly", (self.load.object_id, "tool fixture")))
        blocked_probe = replace(fixture, obstacle_id="probe cover", box=Box(Rect(79, 75, 82, 80), (7, 11)))
        report = evaluate(replace(manual_scene, obstacles=(blocked_probe,)), self.parent, self.candidate())
        self.assertTrue(any(r.get("need_id") == "probe" and r["status"] == "FAIL" for r in report["checks"]))

    def test_missing_service_clearance_or_3d_never_passes_access(self):
        need = Need("cable", self.port.object_id, "cable", source("cable ask"), (1, 0, 0))
        service = Access("cable", "front", source("bend envelope"),
                         (Box(Rect(18, -3, 35, 3), (2, 8)),), Box(Rect(0, 0, 110, 100), (0, 18)),
                         1, (1, 0, 0))
        scene = replace(self.scene, required_services=(need,), services=(service,))
        for services in ((), (replace(service, gap_nm=None),),
                         (replace(service, allowed=replace(service.allowed, z_nm=None)),),
                         (replace(service, volumes=(replace(service.volumes[0], z_nm=None),)),)):
            report = evaluate(replace(scene, services=services), self.parent, self.candidate())
            self.assertEqual((report["status"], report["planar"], report["access"]), ("UNKNOWN", "PASS", "UNKNOWN"))

    def test_lock_and_scope_exact_grants_are_in_addition_to_clear_space(self):
        target = pose(80, 80)
        proposal = self.candidate(**{self.load.object_id: target})
        for delta in ((), (self.grant(self.load.object_id, pose(80, 81)),),
                      (self.grant(self.load.object_id, target, mode="machine"),),
                      (self.grant(self.load.object_id, target, project_id="another"),),
                      (self.grant(self.load.object_id, target, parent_revision="older"),)):
            bad = evaluate(self.scene, self.parent, proposal, grants=delta)
            self.assertEqual(bad["status"], "FAIL")
            self.assertTrue(any(r["code"] == "pose_delta_not_whitelisted" for r in bad["checks"]))
        locked = replace(self.load, locked=pose(75, 75))
        bad = evaluate(replace(self.scene, parts=(locked, self.port, self.battery)), self.parent, proposal,
                       grants=(self.grant(self.load.object_id, target),))
        self.assertEqual(bad["status"], "FAIL")
        self.assertTrue(any(r["code"] == "locked_pose" for r in bad["checks"]))
        self.assertEqual(evaluate(replace(self.scene, parent_revision="wrong"), self.parent, proposal)["status"],
                         "STALE")

    def test_placement_window_unsupported_rotation_and_incomplete_inventory(self):
        target = pose(90, 90)
        confined = replace(self.load, allowed_xy=Rect(70, 70, 84, 84))
        scene = replace(self.scene, parts=(self.port, confined, self.battery))
        result = evaluate(scene, self.parent, self.candidate(**{self.load.object_id: target}),
                          grants=(self.grant(self.load.object_id, target),))
        self.assertTrue(any(r["code"] == "placement_window" and r["status"] == "FAIL"
                            for r in result["checks"]))
        angle = pose(75, 75, 45000)
        explicit = replace(self.load, allowed_angles_mdeg=(0, 45000))
        result = evaluate(replace(self.scene, parts=(self.port, explicit, self.battery)), self.parent,
                          self.candidate(**{self.load.object_id: angle}),
                          grants=(self.grant(self.load.object_id, angle),))
        self.assertEqual(result["status"], "UNKNOWN")
        self.assertTrue(any(r["code"] == "unsupported_nonorthogonal_pose" for r in result["checks"]))
        result = evaluate(replace(self.scene, inventory_complete=False), self.parent, self.candidate())
        self.assertEqual((result["status"], result["planar"], result["spatial"]), ("UNKNOWN", "UNKNOWN", "UNKNOWN"))

    def test_order_determinism_and_geometry_not_physical_verification(self):
        before = evaluate(self.scene, self.parent, self.candidate())
        scene = replace(self.scene, parts=tuple(reversed(self.scene.parts)))
        same = evaluate(scene, replace(self.parent, placements=tuple(reversed(self.parent.placements))),
                        self.candidate())
        self.assertEqual(before, same)
        self.assertEqual(before["physical_verification"], "NOT_REQUESTED")
        self.assertEqual(before["access"], "NOT_REQUESTED")

    def test_measurement_record_preserves_unknown_edge_gap_and_known_violation(self):
        scene = replace(self.scene, board=replace(self.board, edge_gap_nm=None))
        report = evaluate(scene, self.parent, self.candidate())
        self.assertEqual(report["planar"], "UNKNOWN")
        check = next(r for r in report["checks"] if r["code"] == "board_edge")
        self.assertIsNone(check["minimum_nm"])
        self.assertIsNone(check["margin_nm"])
        outside = pose(100, 70)
        rejected = evaluate(scene, self.parent, self.candidate(**{self.load.object_id: outside}),
                            grants=(self.grant(self.load.object_id, outside),))
        self.assertEqual(rejected["status"], "FAIL")
        self.assertTrue(any(r["code"] == "board_edge" and r["status"] == "FAIL"
                            for r in rejected["checks"]))
