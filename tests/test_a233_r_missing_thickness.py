"""A233: unknown thickness can prove a single existing window impossible."""
from dataclasses import asdict
from hashlib import sha256
from unittest import TestCase

from forgepcb.interface_locks import Pose
from forgepcb.placement_review import (
    Access, Board, Box, FaceShape, Layout, Need, Part, Positioned, Rect, Scene, evaluate,
)
from forgepcb.source_checks import Source


def source(key):
    return Source("synthetic:R233:" + key, "1", sha256(("R233:" + key + ":1").encode()).hexdigest())


def fixture(thickness, window, local, tool_local, tool_window, gap, face="back", x=50):
    board = Board(source("board"), Rect(0, 0, 100, 100), thickness, window, 1, 1)
    shape = FaceShape(face, source("shape"), Box(Rect(-2, -2, 2, 2), local))
    part = Part("cell", source("part"), (face,), (0,), (shape,))
    need = Need("probe", "cell", "test", source("need"))
    access = Access("probe", face, source("tool"), (Box(Rect(-1, -1, 1, 1), tool_local),),
                    Box(Rect(0, 0, 100, 100), tool_window), gap)
    scene = Scene("p", "v1", "hand", source("scene"), board, (part,), (), (need,), (access,), True)
    positions = (Positioned("cell", Pose(x, 50, 0, face)),)
    parent = Layout("p", "v1", "hand", source("old"), positions)
    proposal = Layout("p", "v2", "hand", source("new"), positions)
    return scene, parent, proposal


class MissingThicknessTests(TestCase):
    def check_case(self, args, states, groups):
        inputs = fixture(*args)
        before = [asdict(obj) for obj in inputs]
        report = evaluate(*inputs)
        self.assertEqual([asdict(obj) for obj in inputs], before)
        self.assertEqual(report["changes"], [])
        self.assertEqual(report["physical_verification"], "NOT_REQUESTED")
        for index, name in enumerate(("pcb_z_window", "height_window", "service_z_window")):
            row, = (r for r in report["checks"] if r["code"] == name)
            self.assertEqual(row["status"], states[index], name)
            self.assertEqual(row["minimum_nm"], args[5] if index == 2 else 0)
            if args[0] is None and (index == 0 or len(args) == 6 or args[6] == "back"):
                self.assertIsNone(row["measured_nm"], name)
                self.assertIsNone(row["margin_nm"], name)
        self.assertEqual(tuple(report[k] for k in ("planar", "spatial", "access", "status")), groups)
        return report

    def test_impossible_without_assumed_measurement(self):
        self.check_case((None, (0, 25), (0, 12), (2, 12), (-12, 0), 0),
                        ("FAIL", "FAIL", "FAIL"), ("PASS", "FAIL", "FAIL", "FAIL"))

    def test_exact_single_thickness_is_not_accepted_without_measurement(self):
        args = ((-13, 0), (0, 12), (2, 12), (-13, 0), 0)
        self.check_case((None, *args), ("UNKNOWN",) * 3,
                        ("PASS", "UNKNOWN", "UNKNOWN", "UNKNOWN"))
        for thickness, states, groups, measurements in (
            (1, ("PASS",) * 3, ("PASS",) * 4, (0, 0, 0)),
            (2, ("PASS", "FAIL", "FAIL"), ("PASS", "FAIL", "FAIL", "FAIL"), (0, -1, -1)),
        ):
            report = self.check_case((thickness, *args), states, groups)
            self.assertEqual(tuple(r["measured_nm"] for r in report["checks"]
                                   if r["code"] in ("pcb_z_window", "height_window", "service_z_window")),
                             measurements)

    def test_negative_window_and_individual_witnesses_without_conjunction(self):
        self.check_case((None, (-20, -1), (1, 4), (2, 5), (-8, -5), 0),
                        ("FAIL", "UNKNOWN", "UNKNOWN"), ("PASS", "FAIL", "UNKNOWN", "FAIL"))
        self.check_case((None, (-14, 0), (0, 13), (2, 5), (-24, -21), 0),
                        ("UNKNOWN",) * 3, ("PASS", "UNKNOWN", "UNKNOWN", "UNKNOWN"))

    def test_positive_and_unknown_gap_proofs(self):
        for window, gap, service in (((-8, -4), 1, "FAIL"), ((-5, -1), None, "FAIL"),
                                     ((-6, -3), None, "UNKNOWN")):
            with self.subTest(window=window, gap=gap):
                self.check_case((None, (-40, 0), (1, 6), (2, 5), window, gap),
                                ("UNKNOWN", "UNKNOWN", service),
                                ("PASS", "UNKNOWN", service, service))

    def test_missing_evidence_and_front_are_not_reclassified(self):
        for args in ((None, (-1, 0), None, None, (-1, 0), 0),
                     (None, None, (0, 12), (2, 12), None, 0)):
            self.check_case(args, ("UNKNOWN",) * 3, ("PASS", "UNKNOWN", "UNKNOWN", "UNKNOWN"))
        self.check_case((None, (-5, 25), (0, 12), (2, 12), (0, 20), 1, "front"),
                        ("UNKNOWN", "PASS", "PASS"), ("PASS", "UNKNOWN", "PASS", "UNKNOWN"))

    def test_existing_planar_and_access_hard_errors_are_retained(self):
        report = self.check_case((None, (-12, 25), (0, 12), (2, 12), (-13, 0), 0, "back", 0),
                                 ("UNKNOWN", "FAIL", "UNKNOWN"), ("FAIL", "FAIL", "FAIL", "FAIL"))
        for code, measured, minimum, margin in (("board_edge", -2, 1, -3), ("service_xy_window", -1, 0, -1)):
            row, = (r for r in report["checks"] if r["code"] == code)
            self.assertEqual((row["status"], row["measured_nm"], row["minimum_nm"], row["margin_nm"]),
                             ("FAIL", measured, minimum, margin))
