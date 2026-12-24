"""Unknown board thickness cannot hide a proven relative bottom-face collision."""
import unittest
from dataclasses import asdict
from hashlib import sha256

from forgepcb.interface_locks import Pose
from forgepcb.placement_review import (
    Access, Board, Box, FaceShape, Layout, Need, Part, Positioned, Rect, Scene, evaluate,
)
from forgepcb.source_checks import Source


def _source(key):
    return Source("synthetic:a235r:" + key, "1", sha256(key.encode()).hexdigest())


def _box(x0, y0, x1, y1, z):
    return Box(Rect(x0, y0, x1, y1), z)


def _scenario(*, service=False, target_x=44, thickness=None, gap=1,
              owner_z=(0, 12), target_z=(0, 4), tool_z=(2, 12), target_face="back"):
    def part(name, face, z):
        return Part(name, _source(name + ":contract"), (face,), (0, 90000, 180000, 270000),
                    (FaceShape(face, _source(name + ":shape"), _box(-3, -3, 3, 3, z)),))
    board = Board(_source("board"), Rect(0, 0, 100, 100), thickness, (-40, 30), 1, 1 if service else gap)
    parts = (part("a", "back", owner_z), part("b", target_face, target_z))
    needs = (Need("probe", "a", "test", _source("need")),) if service else ()
    tools = (Access("probe", "back", _source("tool"), (_box(12, -1, 16, 1, tool_z),),
                    _box(0, 0, 100, 100, (-40, 0)), gap),) if service else ()
    scene = Scene("test", "p", "probe", _source("scene"), board, parts, (), needs, tools, True)
    poses = (Positioned("a", Pose(40, 20, 0, "back")), Positioned("b", Pose(target_x, 20, 0, target_face)))
    return scene, Layout("test", "p", "probe", _source("parent"), poses), Layout("test", "c", "probe", _source("proposal"), poses)


class BackRelativeClearanceTests(unittest.TestCase):
    def check(self, expected, *, service=False, **kwargs):
        args = _scenario(service=service, **kwargs)
        before = tuple(asdict(v) for v in args)
        report = evaluate(*args)
        self.assertEqual(tuple(asdict(v) for v in args), before)
        self.assertEqual(report["physical_verification"], "NOT_REQUESTED")
        self.assertEqual(report["changes"], [])
        group = "access" if service else "spatial"
        code = "service_body_clearance" if service else "body_clearance"
        row, = (r for r in report["checks"]
                if (r["group"], r["code"], r["objects"]) == (group, code, ("a", "b")))
        self.assertEqual(tuple(row[k] for k in ("status", "measured_nm", "minimum_nm", "margin_nm")), expected)
        if service:
            self.assertEqual((row["need_id"], row["sweep_index"]), ("probe", 0))
        if kwargs.get("thickness") is None:
            self.assertIsNone(report["boxes"]["a"]["envelope"]["z_nm"])
            if kwargs.get("target_face", "back") == "back":
                self.assertIsNone(report["boxes"]["b"]["envelope"]["z_nm"])
            if service:
                self.assertIsNone(report["service_boxes"]["probe"]["sweeps"][0]["z_nm"])
        return report

    def test_intrusion_with_and_without_thickness_is_failure(self):
        for service, x in ((False, 44), (True, 54)):
            for thickness in (None, 1, 5, 9):
                with self.subTest(service=service, thickness=thickness):
                    report = self.check(("FAIL", -2, 1, -3), service=service, target_x=x, thickness=thickness)
                    self.assertEqual(report["status"], "FAIL")

    def test_missing_threshold_still_proves_intrusion(self):
        for service, x in ((False, 44), (True, 54)):
            with self.subTest(service=service):
                self.check(("FAIL", -2, None, None), service=service, target_x=x, gap=None)

    def test_service_contact_and_positive_below_limit(self):
        for local_near, gap, want in ((4, 1, ("FAIL", 0, 1, -1)),
                                      (5, 2, ("FAIL", 1, 2, -1)),
                                      (4, None, ("UNKNOWN", None, None, None)),
                                      (5, 1, ("UNKNOWN", None, 1, None)),
                                      (6, 1, ("UNKNOWN", None, 1, None))):
            with self.subTest(local_near=local_near, gap=gap):
                self.check(want, service=True, target_x=54, gap=gap, tool_z=(local_near, 12))
        self.check(("PASS", 1, 1, 0), service=True, target_x=54, thickness=5, tool_z=(5, 12))

    def test_body_contact_and_positive_below_limit(self):
        self.check(("FAIL", 0, 1, -1), target_x=46)
        self.check(("FAIL", 1, 2, -1), target_x=47, gap=2)
        self.check(("UNKNOWN", None, 0, None), target_x=46, gap=0)
        self.check(("UNKNOWN", None, 1, None), target_x=47)
        self.check(("UNKNOWN", None, 1, None), target_x=48)

    def test_missing_height_and_opposite_face_stay_unknown(self):
        self.check(("UNKNOWN", None, 1, None), target_z=None)
        self.check(("UNKNOWN", None, 1, None), owner_z=None)
        self.check(("UNKNOWN", None, 1, None), target_face="front")
        self.check(("UNKNOWN", None, 1, None), service=True, target_x=54, tool_z=None)
        self.check(("UNKNOWN", None, 1, None), service=True, target_x=54, target_z=None)
        self.check(("UNKNOWN", None, 1, None), service=True, target_x=54, target_face="front")

    def test_owner_height_is_not_the_tool_height(self):
        self.check(("FAIL", -2, 1, -3), service=True, target_x=54, owner_z=None)
