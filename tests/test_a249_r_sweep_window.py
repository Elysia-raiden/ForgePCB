"""A249: a nonempty local sweep cannot fit when the height budget is exhausted."""
from dataclasses import asdict, replace
from hashlib import sha256
from unittest import TestCase
from forgepcb.interface_locks import Pose
from forgepcb.placement_review import Access, Board, Box, FaceShape, Layout, Need, Part, Positioned, Rect, Scene, evaluate
from forgepcb.source_checks import Source

def source(label):
    return Source("synthetic:a249:" + label, "1", sha256(label.encode()).hexdigest())

def fixture(face, thickness, window, gap, local, *, allowed=True):
    board = Board(source("board"), Rect(0, 0, 100, 100), thickness, (-40, 40), 1, 1)
    body = FaceShape(face, source("body"), Box(Rect(-2, -2, 2, 2), (0, 3)))
    part = Part("cell", source("contract"), (face,), (0,), (body,))
    need = Need("probe", "cell", "test", source("need"))
    service = Access("probe", face, source("tool"), (Box(Rect(-1,-1,1,1), local),),
                     Box(Rect(-10**31, -10**31, 10**31, 10**31), window) if allowed else None, gap)
    scene = Scene("a249", "v1", "hand", source("scene"), board, (part,), (), (need,), (service,), True)
    placement = (Positioned("cell", Pose(50, 50, 0, face)),)
    return scene, Layout("a249", "v1", "hand", source("parent"), placement), Layout("a249", "v2", "hand", source("proposal"), placement)

class EmptySweepWindowTests(TestCase):
    def checked(self, face, thickness, window, gap, local, expected, measured=None, **options):
        args = fixture(face, thickness, window, gap, local, **options)
        frozen = tuple(asdict(obj) for obj in args)
        result = evaluate(*args)
        self.assertEqual(tuple(asdict(obj) for obj in args), frozen)
        self.assertEqual(result["changes"], [])
        self.assertEqual(result["physical_verification"], "NOT_REQUESTED")
        row, = (r for r in result["checks"] if r["code"] == "service_z_window")
        self.assertEqual((row["objects"], row["need_id"], row["sweep_index"]), (("cell",), "probe", 0))
        self.assertEqual(row["source"], asdict(args[0].services[0].source))
        self.assertEqual(row["minimum_nm"], gap)
        self.assertEqual(row["measured_nm"], measured)
        self.assertEqual(row["margin_nm"], None if measured is None or gap is None else measured-gap)
        self.assertEqual(row["status"], expected)
        self.assertEqual(result["service_boxes"]["probe"]["sweeps"][0]["z_nm"],
                         None if local is None or face == "back" and thickness is None else
                         local if face == "front" else (-thickness-local[1], -thickness-local[0]))
        if expected == "FAIL":
            self.assertEqual((result["status"], result["access"]), ("FAIL", "FAIL"))
        return result

    def test_under_equal_and_over_for_both_faces(self):
        for face, lower in (("front", 0), ("back", -13)):
            for width, expected in ((7, "FAIL"), (8, "FAIL"), (9, "UNKNOWN")):
                with self.subTest(face=face, width=width):
                    self.checked(face, 5, (lower, lower+width), 4, None, expected)

    def test_missing_board_thickness_and_exact_integer(self):
        for face in ("front", "back"):
            for thickness in (None, 5):
                for label, window, gap, expected in (
                    ("translated", (10**25,10**25+8), 4, "FAIL"),
                    ("large exact", (-10**25,10**25), 10**25, "FAIL"),
                    ("large extra", (-10**25,10**25+1), 10**25, "UNKNOWN"),
                ):
                    with self.subTest(face=face, thickness=thickness, label=label):
                        self.checked(face, thickness, window, gap, None, expected)

    def test_controls_and_known_positive_height(self):
        for face, narrow, wide in (("front", (0,8), (0,9)), ("back", (-13,-5), (-14,-5))):
            with self.subTest(face=face):
                self.checked(face, 5, narrow, 4, (4,5), "FAIL", 3)
                self.checked(face, 5, wide, 4, (4,5), "PASS", 4)
                self.checked(face, 5, narrow, None, None, "UNKNOWN")
                self.checked(face, 5, None, 4, None, "UNKNOWN")
                self.checked(face, 5, narrow, 4, None, "UNKNOWN", allowed=False)
                self.checked(face, 5, narrow, 0, None, "UNKNOWN")
        self.checked("back", None, (0,8), 4, (4,5), "FAIL")
        self.checked("back", None, (-14,-5), 4, (4,5), "UNKNOWN")

    def test_coverage_and_each_sweep_kept_separate(self):
        scene, parent, proposal = fixture("front", 5, (0,8), 4, None)
        a = scene.services[0]
        known = replace(a.volumes[0], z_nm=(4,5))
        scene = replace(scene, inventory_complete=False, services=(replace(a, volumes=(known,a.volumes[0])),))
        report = evaluate(scene, parent, proposal)
        rows = [r for r in report["checks"] if r["code"] == "service_z_window"]
        self.assertEqual([(r["sweep_index"],r["status"],r["measured_nm"],r["minimum_nm"],r["margin_nm"]) for r in rows],
                         [(0,"FAIL",3,4,-1),(1,"FAIL",None,4,None)])
        self.assertTrue(any(r["code"] == "service_coverage_or_height_missing" and r["status"] == "UNKNOWN" for r in report["checks"]))
        no_sweep = replace(scene, services=(replace(a, volumes=()),))
        absent = evaluate(no_sweep,parent,proposal)
        self.assertFalse(any(r["code"]=="service_z_window" for r in absent["checks"]))
        self.assertEqual(absent["access"],"UNKNOWN")
