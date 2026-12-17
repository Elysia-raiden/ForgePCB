"""双面矩形贴片：合成局部几何，实跑 grid.route 并独立改动结果复检。"""
from copy import deepcopy
from dataclasses import replace
import unittest

from forgepcb import clearance, grid


BOARD = dict(width=420, height=320, layers=2)
RULES = grid.Rules()


def scene(*items):
    parts = []
    for index, (net, x, y, layer) in enumerate(items):
        pad = dict(num="01", net=net, layer=layer, hole=None,
                   boardAt=[x, y], width=30, height=30)
        parts.append(dict(instance=[str(index)], native_id="pad", pads=[pad]))
    return dict(units=dict(pcb="mil"), footprints=parts)


def plan(index, endpoint):
    return grid.EscapePlan((str(index),), "pad", (endpoint,))


def route(g, escape=None, **options):
    widths = {p["net"]: 10 for f in g["footprints"] for p in f["pads"]}
    return grid.route(BOARD, g, widths, list(widths), RULES, escape=escape,
                      two_sided_smd=True, **options)


def verify(g, lines=(), holes=()):
    return clearance.verify(BOARD, g, lines, holes, RULES, two_sided_smd=True)


class PadSidesTests(unittest.TestCase):
    def test_opt_in_required_on_both_entries(self):
        g = scene(("N", 80, 160, 2), ("N", 340, 160, 2))
        lines, holes, _ = route(g, via_cost=None)
        self.assertFalse(holes)
        self.assertEqual([t["layer"] for t in lines], [2])
        self.assertEqual(verify(g, lines)["status"], "PASS")
        for kw in ({}, dict(two_sided_smd=False), dict(two_sided_smd=1), dict(two_sided_smd="yes")):
            with self.subTest(kw=kw), self.assertRaises(ValueError):
                grid.route(BOARD, g, {"N": 10}, ["N"], **kw)
            with self.assertRaises(ValueError):
                clearance.verify(BOARD, g, lines, holes, RULES, **kw)

    def test_mixed_net_requires_real_layer_change_even_at_identical_xy(self):
        for x in (80, 340):
            g = scene(("N", 80, 160, 1), ("N", x, 160, 2))
            with self.subTest(x=x), self.assertRaisesRegex(ValueError, "搜索失败"):
                route(g, via_cost=None)
            lines, holes, stats = route(g)
            self.assertGreater(stats["N"], 0)
            self.assertEqual(len(holes), 1)
            self.assertEqual({t["layer"] for t in lines}, {1, 2})
            self.assertEqual(verify(g, lines, holes)["status"], "PASS")
            for broken in ([], lines):
                with self.assertRaisesRegex(ValueError, "断路"):
                    verify(g, broken)
            with self.assertRaisesRegex(ValueError, "断路"):
                verify(g, [dict(t, layer=1) for t in lines], holes)
            with self.assertRaisesRegex(ValueError, "贯通孔"):
                verify(g, lines, [dict(holes[0], layer=1)])

    def test_overlapping_different_nets_have_separate_endpoints_and_obstacles(self):
        g = scene(("A", 80, 160, 1), ("A", 340, 160, 1),
                  ("B", 80, 160, 2), ("B", 340, 160, 2))
        lines, holes, _ = route(g, via_cost=None)
        self.assertEqual([(t["net"], t["layer"]) for t in lines], [("A", 1), ("B", 2)])
        self.assertFalse(holes)
        self.assertEqual(verify(g, lines)["status"], "PASS")
        g["footprints"][2]["pads"][0]["layer"] = 1
        with self.assertRaisesRegex(ValueError, "重合"):
            route(g)
        with self.assertRaisesRegex(ValueError, "净距"):
            verify(g, lines)

    def test_same_layer_pad_blocks_real_path_opposite_does_not(self):
        for side in (1, 2):
            def first_lines(other):
                g = scene(("A", 60, 160, side), ("A", 360, 160, side),
                          ("B", 200, 160, other), ("B", 200, 260, other))
                lines, holes, _ = route(g, via_cost=None)
                self.assertFalse(holes)
                self.assertEqual(verify(g, lines)["status"], "PASS")
                return [t for t in lines if t["net"] == "A"]
            self.assertEqual(len(first_lines(3-side)), 1)
            self.assertGreater(len(first_lines(side)), 1)

    def test_continuous_pad_check_without_escape(self):
        # 同网异格，边距 9.9 mil；搜索本身不检查同网焊盘净距。
        g = scene(("A", 80, 160, 2), ("A", 119.9, 160, 2))
        with self.assertRaisesRegex(ValueError, "净距"):
            route(g)
        g["footprints"][1]["pads"][0]["boardAt"][0] = 120
        lines, holes, _ = route(g)
        self.assertEqual(verify(g, lines, holes)["min_checked_gap_mil"], 10)

    def test_through_via_checks_each_pad_layer_independently(self):
        for layer in (1, 2):
            g = scene(("A", 100, 160, layer))
            for net in ("A", "B"):
                hole = dict(net=net, at=[137.9, 160], diameter=26, drill=12)
                with self.subTest(layer=layer, net=net), self.assertRaisesRegex(ValueError, "净距"):
                    verify(g, holes=[hole])
            self.assertEqual(verify(g, holes=[dict(hole, at=[138, 160])])["min_checked_gap_mil"], 10)

    def test_real_via_avoids_both_pad_faces(self):
        mixed = (("N", 80, 160, 1), ("N", 340, 160, 2))
        _, baseline, _ = route(scene(*mixed))
        x, y = baseline[0]["at"]
        for side in (1, 2):
            # 原过孔距新增焊盘边缘不足，须重选孔位。
            g = scene(*mixed, ("B", x, y+35, side), ("B", x, y+110, side))
            lines, holes, _ = route(g)
            self.assertNotIn(baseline[0], holes)
            self.assertEqual(verify(g, lines, holes)["status"], "PASS")

    def test_crossing_channel_and_pad_on_opposite_faces_only(self):
        g = scene(("A", 60, 160, 1), ("A", 360, 160, 1),
                  ("B", 200, 60, 2), ("B", 200, 260, 2))
        a = grid.EscapeEndpoint("01", "A", 1, (60, 160), (1, 0), 14, (200, 160))
        b = grid.EscapeEndpoint("01", "B", 2, (200, 60), (0, 1), 10, (200, 160))
        saved = deepcopy(g)
        result = route(g, (plan(0, a), plan(2, b)), via_cost=None)
        self.assertEqual(g, saved)
        self.assertEqual(result, route(g, (plan(2, b), plan(0, a)), via_cost=None))
        self.assertFalse(result[1])
        self.assertEqual(len(result[0]), 2)
        # 贯通孔不能压到对面的通道；未申请孔的底层通道可以经过顶层焊盘。
        for spec in ((plan(0, replace(a, reserve_via=True)), plan(2, b)),
                     (plan(2, replace(b, reserve_via=True)), plan(0, a))):
            with self.assertRaisesRegex(ValueError, "受阻"):
                route(g, spec)
        g["footprints"][1]["pads"][0]["boardAt"] = [200, 160]
        route(g, (plan(2, b),), via_cost=None)
        with self.assertRaisesRegex(ValueError, "受阻"):
            route(g, (plan(2, replace(b, reserve_via=True)),))
        g["footprints"][1]["pads"][0]["layer"] = 2
        with self.assertRaisesRegex(ValueError, "受阻"):
            route(g, (plan(2, b),))

    def test_bottom_channel_changes_earlier_bottom_route_but_not_top(self):
        b = grid.EscapeEndpoint("01", "B", 2, (200, 60), (0, 1), 10, (200, 160))
        for side in (1, 2):
            g = scene(("A", 60, 160, side), ("A", 360, 160, side),
                      ("B", 200, 60, 2), ("B", 340, 60, 2))
            straight = route(g, via_cost=None)[0]
            reserved = route(g, (plan(2, b),), via_cost=None)[0]
            self.assertEqual(len(straight), 2)
            self.assertEqual(straight == reserved, side == 1)
            # 若另外预留孔位，两层都需避让，但预留不会生成真实孔。
            detour, holes, _ = route(g, (plan(2, replace(b, reserve_via=True)),), via_cost=None)
            self.assertNotEqual(straight, detour)
            self.assertFalse(holes)

    def test_short_bottom_escape_is_not_a_hole_and_requires_exact_layer(self):
        g = scene(("N", 80, 160, 2), ("N", 340, 160, 2))
        ep = grid.EscapeEndpoint("01", "N", 2, (80, 160), (1, 0), 1, (90, 160))
        self.assertEqual(route(g, (plan(0, ep),)), route(g))
        with self.assertRaisesRegex(ValueError, "受阻"):
            route(g, (plan(0, replace(ep, reserve_via=True)),))
        for layer in (1, 3, True, 2.0, "2", None):
            with self.subTest(layer=layer), self.assertRaisesRegex(ValueError, "起点或层"):
                route(g, (plan(0, replace(ep, layer=layer)),))

    def test_old_double_column_retains_top_only_contract(self):
        g = scene(("N", 80, 160, 1), ("N", 340, 160, 1))
        first, other = g["footprints"]
        second = other["pads"][0]
        second["num"] = "1"
        first["pads"].append(second)
        g["footprints"] = [first]
        escape = (grid.Escape(("0",), "pad", (("1", "N"), ("01", "N")), 5),)
        original = grid.route(BOARD, g, {"N": 10}, ["N"], escape=escape)
        self.assertEqual(route(g, escape), original)
        second["layer"] = 2
        with self.assertRaises(ValueError):
            route(g, escape)

    def test_corrupted_track_cannot_claim_both_layers(self):
        g = scene(("N", 80, 160, 1), ("N", 340, 160, 2))
        for layer in (1, 2, 3, None, True, 1.0, "1"):
            with self.subTest(layer=layer), self.assertRaises(ValueError):
                verify(g, [dict(net="N", width=10, layer=layer, points=[[80, 160], [340, 160]])])

    def test_unsupported_geometry_rejected_before_search_and_in_verify(self):
        for change in (dict(layer=0), dict(layer=3), dict(layer=2.0), dict(layer=True),
                       dict(layer="2"), dict(layer=None), dict(hole=8), dict(shape="circle"),
                       dict(rotation=45), dict(width=float("nan")), dict(height=-2),
                       dict(boardAt=[80]), dict(boardAt=[80, float("inf")]), dict(boardAt=[16, 160])):
            g = scene(("N", 80, 160, 2), ("N", 340, 160, 2))
            g["footprints"][0]["pads"][0].update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                route(g)
            with self.assertRaises(ValueError):
                verify(g, [dict(net="N", width=10, layer=2, points=[[80, 160], [340, 160]])])
