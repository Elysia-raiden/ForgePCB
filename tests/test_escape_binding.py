"""仅用合成小片段，经过真正的预留、搜索和连续几何终检。"""
from copy import deepcopy
from dataclasses import replace
import unittest
from unittest.mock import patch

from forgepcb import clearance, grid


BOARD = dict(width=600, height=450, layers=2)
TARGET = grid.Escape(("right",), "chip", (("01", "B"), ("2", "B"), ("3", "C"), ("4", "C")), 5)


def scene():
    def footprint(ref, instance, *points):
        pads = [dict(num=num, net=net, boardAt=[x, y], width=30, height=30, layer=1, hole=None)
                for num, net, x, y in points]
        return dict(ref=ref, instance=[instance], native_id="chip", pads=pads)

    cross = footprint("U1", "left", ("1", "A", 180, 70), ("2", "A", 180, 380))
    target = footprint("U2", "right", ("01", "B", 100, 160), ("2", "B", 500, 160),
                       ("3", "C", 100, 290), ("4", "C", 500, 290))
    return dict(units=dict(pcb="mil"), footprints=[cross, target])


def route(g, escape=(TARGET,), rules=grid.Rules()):
    return grid.route(BOARD, g, {"A": 10, "B": 10, "C": 10}, ["A", "B", "C"],
                      rules, escape=escape, via_cost=20000)


class EscapeTests(unittest.TestCase):
    def test_identity_not_ref_or_position(self):
        g = scene()
        saved = deepcopy(g)
        result = route(g)
        self.assertEqual(g, saved)
        lines, holes, _ = result
        self.assertNotEqual(lines, route(g, None)[0])
        self.assertTrue(holes)
        a, b = g["footprints"]
        a["ref"], b["ref"] = b["ref"], a["ref"]
        g["footprints"].reverse()
        b["pads"].reverse()
        self.assertEqual(result, route(g, (replace(TARGET, endpoints=TARGET.endpoints[::-1]),)))
        a["ref"] = b["ref"]
        self.assertEqual(result, route(g))
        report = clearance.verify(BOARD, g, lines, holes, grid.Rules())
        self.assertEqual(report["status"], "PASS")
        self.assertGreaterEqual(report["min_checked_gap_mil"], grid.Rules().clearance)
        with self.assertRaisesRegex(ValueError, "净距"):
            clearance.verify(BOARD, g, lines, holes + [holes[0]], grid.Rules())

    def test_declaration_order_and_scoped_native_id(self):
        g = scene()
        a = g["footprints"][0]
        a["pads"][1]["boardAt"] = [500, 70]
        other = grid.Escape(("left",), "chip", (("1", "A"), ("2", "A")), 3)
        result = route(g, (TARGET, other))
        g["footprints"].reverse()
        self.assertEqual(result, route(g, (other, TARGET)))
        clearance.verify(BOARD, g, *result[:2], grid.Rules())

    def test_legacy_only_on_unannotated_geometry(self):
        g = scene()
        expected = route(g)
        with self.assertRaisesRegex(ValueError, "位号"):
            route(g, {"U2": 5})
        for part in g["footprints"]:
            del part["instance"], part["native_id"]
        self.assertEqual(expected, route(g, {"U2": 5}))
        self.assertEqual(route(g, {}), route(g, None))
        for bad in ((TARGET,), {"unknown": 5}, {"U2": 0}, {"U2": False}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                route(g, bad)
        g["footprints"][0]["ref"] = "U2"
        with self.assertRaisesRegex(ValueError, "歧义"):
            route(g, {"U2": 5})

    def test_missing_ambiguous_or_wrong_object(self):
        for bad in ((), (TARGET, TARGET), (replace(TARGET, native_id="U2"),),
                    (replace(TARGET, instance=("left",)),), (replace(TARGET, instance="right"),),
                    (replace(TARGET, instance=("missing",)),), (replace(TARGET, native_id=" "),)):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                route(scene(), bad)
        g = scene()
        a, b = g["footprints"]
        a["instance"] = b["instance"]
        with self.assertRaisesRegex(ValueError, "歧义"):
            route(g)
        del a["instance"]
        with self.assertRaisesRegex(ValueError, "实例"):
            route(g)

    def test_exact_complete_pin_to_net_binding(self):
        ends = TARGET.endpoints
        for invalid in (None, (), ends[1:], ends + ends[:1], ends + (("5", "C"),),
                        (("1", "B"), *ends[1:]), (("01", "C"), *ends[1:])):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                route(scene(), (replace(TARGET, endpoints=invalid),))
        for change in ({"num": "2"}, {"net": "C"}, {"num": None}):
            g = scene()
            g["footprints"][1]["pads"][0].update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                route(g)
        g = scene()
        g["footprints"][1]["pads"].pop()
        with self.assertRaisesRegex(ValueError, "端点"):
            route(g)

    def test_positive_integer_steps_and_two_columns(self):
        for bad in (0, -1, True, False, 1.5, "5", None):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                route(scene(), (replace(TARGET, steps=bad),))
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                route(scene(), rules=grid.Rules(step=bad))
        with self.assertRaisesRegex(ValueError, "相遇"):
            route(scene(), (replace(TARGET, steps=14),))
        g = scene()
        # 物理跨度 221 mil 看似可用；吸附后只剩 22 格，交错引出会相遇。
        for pad in g["footprints"][1]["pads"]:
            if pad["boardAt"][0] == 500:
                pad["boardAt"][0] = 321
        with self.assertRaisesRegex(ValueError, "相遇"):
            route(g)

    def test_clearance_for_same_net_pads_and_no_display_ref(self):
        g = scene()
        expected = route(g)
        for part in g["footprints"]:
            del part["ref"]
        self.assertEqual(route(g), expected)
        # 同网焊盘虽在不同格点，铜边相接，纯网格搜索无法发现。
        a = g["footprints"][0]
        a["pads"][0]["boardAt"] = [80, 70]
        a["pads"][1]["boardAt"] = [110, 70]
        with self.assertRaisesRegex(ValueError, "净距"):
            route(g)

    def test_invalid_geometry(self):
        for change in ({"boardAt": [200, 160]}, {"boardAt": [500, 160]}, {"boardAt": [50]},
                       {"boardAt": [float("nan"), 160]}, {"boardAt": [20, 160]},
                       {"width": float("inf")}, {"height": 0}, {"width": 8}, {"layer": 2}, {"hole": 1}):
            g = scene()
            g["footprints"][1]["pads"][0].update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                route(g)
        with self.assertRaises(ValueError):
            route(scene(), rules=grid.Rules(clearance=-1))


def single():
    g = scene()
    _, target = g["footprints"]
    left, right, upper_left, upper_right = target["pads"]
    target["pads"] = [left, upper_left]
    right["boardAt"] = [500, 110]
    upper_right["boardAt"] = [500, 360]
    g["footprints"].append(dict(target, instance=["mate"], pads=[right, upper_right]))
    plan = grid.EscapePlan(("right",), "chip", (
        grid.EscapeEndpoint("01", "B", 1, (100, 160), (1, 0), 5, (150, 160)),
        grid.EscapeEndpoint("3", "C", 1, (100, 290), (1, 0), 13, (230, 290)),
    ))
    return g, plan


class PerEndpointTests(unittest.TestCase):
    def test_single_column_changes_route_and_is_stable(self):
        g, plan = single()
        stable = deepcopy(g)
        lines, vias, stats = route(g, (plan,))
        self.assertEqual(g, stable)
        # A 先布；改变晚布网络 C 的出口长度应改变实际选路，不只是解析成功。
        shorter = replace(plan, endpoints=(plan.endpoints[0], replace(plan.endpoints[1], steps=5, end=(150, 290))))
        for specs in (None, (shorter,)):
            other_lines, _, _ = route(g, specs)
            self.assertNotEqual([t for t in lines if t["net"] == "A"],
                                [t for t in other_lines if t["net"] == "A"])
        self.assertTrue(vias)
        self.assertGreaterEqual(clearance.verify(BOARD, g, lines, vias, grid.Rules())["min_checked_gap_mil"],
                                grid.Rules().clearance)
        for i, part in enumerate(g["footprints"]):
            part["ref"] = f"X{90-i}"
            part["pads"].reverse()
        g["footprints"].reverse()
        self.assertEqual(route(g, (replace(plan, endpoints=plan.endpoints[::-1]),)), (lines, vias, stats))

    def test_explicit_two_columns_equivalent_to_legacy(self):
        g = scene()
        ends = [
            ("01", "B", (100, 160), 1, 5, (150, 160)),
            ("2", "B", (500, 160), -1, 5, (450, 160)),
            ("3", "C", (100, 290), 1, 11, (210, 290)),
            ("4", "C", (500, 290), -1, 11, (390, 290)),
        ]
        plan = grid.EscapePlan(TARGET.instance, TARGET.native_id, tuple(
            grid.EscapeEndpoint(pin, n, 1, a, (dx, 0), k, b, reserve_via=True)
            for pin, n, a, dx, k, b in ends))
        explicit = route(g, (plan,))
        self.assertEqual(explicit, route(g, (TARGET,)))
        for part in g["footprints"]:
            del part["instance"], part["native_id"]
        self.assertEqual(explicit, route(g, {"U2": 5}))

    def test_fail_closed_binding_and_grid(self):
        g, plan = single()
        one, two = plan.endpoints
        for change in (
            dict(pin="1"), dict(pin="3"), dict(net="C"), dict(layer=2), dict(layer=True),
            dict(start=(100, 290)), dict(start=(101, 160)), dict(start=(100,)),
            dict(direction=(0, 0)), dict(direction=(2, 0)), dict(direction=(True, 0)),
            dict(steps=0), dict(steps=1.5), dict(steps=True), dict(steps=6),
            dict(end=(151, 160)), dict(end=(float("inf"), 160)),
            dict(reserve_via=1), dict(reserve_via="yes"),
        ):
            bad = replace(plan, endpoints=(replace(one, **change), two))
            with self.subTest(change=change), self.assertRaises(ValueError):
                route(g, (bad,))
        for bad in (replace(plan, endpoints=(one,)), replace(plan, endpoints=()),
                    replace(plan, instance=("mate",)), replace(plan, native_id="U2")):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                route(g, (bad,))
        with self.assertRaises(ValueError):
            route(g, (plan, plan))
        # 焊盘移动不足一格时，起点声明也不可无声沿用。
        g["footprints"][1]["pads"][0]["boardAt"] = [104, 160]
        with self.assertRaisesRegex(ValueError, "起点"):
            route(g, (plan,))
        allowed = replace(plan, endpoints=(replace(one, start=(104, 160)), two))
        clearance.verify(BOARD, g, *route(g, (allowed,))[:2], grid.Rules())

    def test_rejects_board_overflow_and_continuous_obstruction(self):
        g, plan = single()
        one, two = plan.endpoints
        for bad in (replace(one, direction=(-1, 0), steps=8, end=(20, 160)),
                    replace(one, steps=10**12, end=(100+10**13, 160))):
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "板边"):
                route(g, (replace(plan, endpoints=(bad, two)),))
        g["footprints"][0]["pads"][1]["boardAt"] = [180, 290]
        with self.assertRaisesRegex(ValueError, "受阻或净距不足"):
            route(g, (plan,))

    def test_only_requested_hole_checks_same_and_other_net_pads(self):
        for instance, mate, position in ((0, 1, [230, 326]), (2, 1, [250, 320])):
            g, plan = single()
            g["footprints"][instance]["pads"][mate]["boardAt"] = position
            lines, holes, _ = route(g, (plan,))
            clearance.verify(BOARD, g, lines, holes, grid.Rules())
            one, two = plan.endpoints
            with self.subTest(position=position), self.assertRaisesRegex(ValueError, "净距不足"):
                route(g, (replace(plan, endpoints=(one, replace(two, reserve_via=True))),))

    def test_rejects_conflicting_declarations_in_either_order(self):
        g, plan = single()
        one, two = plan.endpoints
        ends = replace(one, steps=13, end=(230, 160)), replace(two, direction=(1, -1), end=(230, 160))
        for items in (ends, ends[::-1]):
            with self.assertRaisesRegex(ValueError, "受阻或净距不足"):
                route(g, (replace(plan, endpoints=items),))


class OptionalViaTests(unittest.TestCase):
    RULES = grid.Rules(step=10, clearance=10, diameter=26, tight_bounds=True)
    WIDTHS = {"A": 6, "B": 6, "C": 6}

    def route_and_read_search(self, g, plan):
        search = grid.search
        received = []

        def capture(bounds, blocked, no_via, *args, **kwargs):
            received.append((frozenset(blocked), frozenset(no_via)))
            return search(bounds, blocked, no_via, *args, **kwargs)

        with patch.object(grid, "search", capture):
            lines, holes, stats = grid.route(BOARD, g, self.WIDTHS, list(self.WIDTHS),
                                             self.RULES, escape=(plan,), via_cost=20000)
        self.assertEqual(clearance.verify(BOARD, g, lines, holes, self.RULES)["status"], "PASS")
        return received, (lines, holes, stats)

    def test_required_short_single_side_channel_without_hole(self):
        g, plan = single()
        for pad in g["footprints"][1]["pads"]:
            pad["width"] = 20
        one, two = plan.endpoints
        short = replace(plan, endpoints=(
            replace(one, steps=2, end=(120, 160)),
            replace(two, steps=1, end=(110, 290)),
        ))
        # 10 mil 网格、线宽 6、净距 10；出口距 pad 边分别为 10/0 mil。
        self.route_and_read_search(g, short)
        for i, ep in enumerate(short.endpoints):
            endpoints = list(short.endpoints)
            endpoints[i] = replace(ep, reserve_via=True)
            with self.subTest(pin=ep.pin), self.assertRaisesRegex(ValueError, "受阻或净距不足"):
                self.route_and_read_search(g, replace(short, endpoints=tuple(endpoints)))

    def test_far_hole_reaches_real_search_only_on_request(self):
        g, plan = single()
        received_without, _ = self.route_and_read_search(g, plan)
        one, two = plan.endpoints
        requested = replace(plan, endpoints=(replace(one, reserve_via=True), two))
        received_with, _ = self.route_and_read_search(g, requested)
        # A 首先布；距 B 出口 30 mil，超出通道对过孔的膨胀，
        # 却落入两个直径 26 mil 的孔加 10 mil 净距所要求的 36 mil 禁区。
        self.assertNotIn((18, 16), received_without[0][1])
        self.assertIn((18, 16), received_with[0][1])
        self.assertNotIn((26, 29), received_with[0][1])  # C 未申请孔，不能跟随 B 虚增禁区。

    def test_channel_and_hole_use_distinct_board_edge_radius(self):
        g, plan = single()
        one, two = plan.endpoints
        one = replace(one, direction=(-1, 0), steps=8, end=(20, 160))
        self.route_and_read_search(g, replace(plan, endpoints=(one, two)))
        with self.assertRaisesRegex(ValueError, "板边净距"):
            self.route_and_read_search(g, replace(plan, endpoints=(replace(one, reserve_via=True), two)))

    def test_only_two_actual_hole_reservations_conflict(self):
        g, plan = single()
        first, second = g["footprints"][1]["pads"]
        first.update(width=20, height=12)
        second.update(boardAt=[100, 190], width=20, height=12)
        one, two = plan.endpoints
        two = replace(two, start=(100, 190), steps=5, end=(150, 190))
        self.route_and_read_search(g, replace(plan, endpoints=(replace(one, reserve_via=True), two)))
        both = replace(one, reserve_via=True), replace(two, reserve_via=True)
        with self.assertRaisesRegex(ValueError, "净距不足"):
            self.route_and_read_search(g, replace(plan, endpoints=both))
