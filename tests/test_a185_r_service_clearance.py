"""A proven service sweep violation survives a missing second clearance limit."""

import ast
from dataclasses import asdict, replace
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace
from unittest import TestCase

from forgepcb import placement_review as pr
from forgepcb.interface_locks import Pose
from forgepcb.source_checks import Source


def _fixture():
    fixture = Path(__file__).with_name("test_placement_review.py")
    tree = ast.parse(fixture.read_bytes())
    functions = [node for node in tree.body if isinstance(node, ast.FunctionDef)
                 and node.name in {"source", "part", "pose"}]
    review, = (node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "ReviewTests")
    methods = [node for node in review.body if isinstance(node, ast.FunctionDef)
               and node.name in {"setUp", "candidate"}]
    assert len(functions) == 3 and len(methods) == 2
    env = {name: getattr(pr, name) for name in ("Part", "Rect", "FaceShape", "Box", "Board", "Scene",
                                                "Layout", "Positioned")}
    env.update(Pose=Pose, Source=Source, replace=replace, sha256=sha256)
    exec(compile(ast.Module(body=functions + methods, type_ignores=[]), "public placement fixtures", "exec"), env)
    holder = SimpleNamespace()
    env["setUp"](holder)
    return holder, env["candidate"](holder), env["source"]


def _input(access_gap, obstacle_gap, *, x0=81, missing_z=False, extra=False, reverse=False):
    f, proposal, source = _fixture()
    probe = pr.Need("probe", f.load.object_id, "test", source("test point"))
    access = pr.Access("probe", "front", source("probe geometry"),
                       (pr.Box(pr.Rect(0, 0, 5, 3), (2, 12)),),
                       pr.Box(pr.Rect(65, 65, 115, 90), (0, 23)), access_gap)
    faces = ("front",)
    obstacle = pr.Obstacle("tool fixture", "standoff", source("tool fixture"),
                           pr.Box(pr.Rect(x0, 72, 91, 80), None if missing_z else (4, 10)),
                           faces, obstacle_gap, False, True)
    obstacles = (obstacle,)
    if extra:
        spare = pr.Obstacle("stable fixture", "standoff", source("stable fixture"),
                            pr.Box(pr.Rect(100, 72, 108, 80), (4, 10)), faces, 2, False, True)
        obstacles += (spare,)
    scene = replace(f.scene, required_services=(probe,), services=(access,),
                    obstacles=obstacles[::-1] if reverse else obstacles)
    return scene, f.parent, proposal


class PartialServiceClearanceTests(TestCase):
    def checked(self, access_gap, obstacle_gap, want, **options):
        objects = _input(access_gap, obstacle_gap, **options)
        before = [asdict(value) for value in objects]
        report = pr.evaluate(*objects)
        self.assertEqual([asdict(value) for value in objects], before)
        self.assertEqual(report["changes"], [])
        self.assertEqual(report["physical_verification"], "NOT_REQUESTED")
        row, = (r for r in report["checks"] if r["group"] == "access" and r["code"] == "service_standoff"
                and r["objects"] == ("load-α", "tool fixture") and r["need_id"] == "probe" and r["sweep_index"] == 0)
        self.assertEqual(tuple(row[k] for k in ("status", "measured_nm", "minimum_nm", "margin_nm")), want)
        self.assertEqual((report["status"], report["access"]), (want[0], want[0]))
        self.assertEqual((row["source"]["reference"], row["need_source"]["reference"], row["service_source"]["reference"]),
                         ("synthetic:tool fixture", "synthetic:test point", "synthetic:probe geometry"))
        body, = (r for r in report["checks"] if r["group"] == "spatial" and r["code"] == "standoff"
                 and r["objects"] == ("load-α", "tool fixture"))
        self.assertEqual(body["measured_nm"], None if options.get("missing_z") else options.get("x0", 81) - 78)
        self.assertEqual(report["service_boxes"]["probe"]["sweeps"][0]["xy"]["x1"], 80)
        self.assertEqual(report["boxes"]["load-α"]["envelope"]["xy"]["x1"], 78)
        return report

    def test_each_known_violated_limit_stays_failure_without_exact_combined_limit(self):
        for limits, minimum, margin in (((2, 1), 2, -1), ((1, 2), 2, -1),
                                        ((2, None), None, None), ((None, 2), None, None)):
            with self.subTest(limits=limits):
                self.checked(*limits, ("FAIL", 1, minimum, margin))

    def test_missing_limit_at_or_above_known_boundary_is_not_pass(self):
        for limits in ((1, None), (None, 1), (0, None), (None, 0), (None, None)):
            with self.subTest(limits=limits):
                self.checked(*limits, ("UNKNOWN", 1, None, None))
        self.checked(1, 1, ("PASS", 1, 1, 0))
        self.checked(0, 0, ("PASS", 1, 0, 1))

    def test_contact_and_negative_intrusion_keep_signed_measurement(self):
        for limits, want in (((0, None), ("UNKNOWN", 0, None, None)),
                             ((1, None), ("FAIL", 0, None, None)),
                             ((0, 0), ("PASS", 0, 0, 0))):
            with self.subTest(limits=limits):
                self.checked(*limits, want, x0=80)
        self.checked(None, None, ("FAIL", -1, None, None), x0=79)

    def test_no_spatial_measurement_cannot_prove_a_known_threshold_failure(self):
        self.checked(2, None, ("UNKNOWN", None, None, None), missing_z=True)
        self.checked(None, 2, ("UNKNOWN", None, None, None), missing_z=True)

    def test_obstacle_order_keeps_the_other_complete_row(self):
        args = (2, None, ("FAIL", 1, None, None))
        first = self.checked(*args, extra=True)
        second = self.checked(*args, extra=True, reverse=True)
        self.assertEqual(first, second)
        far, = (row for row in first["checks"] if row["code"] == "service_standoff"
                and row["objects"] == ("load-α", "stable fixture"))
        self.assertEqual(tuple(far[k] for k in ("status", "measured_nm", "minimum_nm", "margin_nm")),
                         ("PASS", 20, 2, 18))
