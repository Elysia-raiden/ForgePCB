"""局部合成读回：独立设计面别、原始锁与原生位姿，不调用客户端。"""
from copy import deepcopy
import unittest

from forgepcb import mechanical


class MechanicalSidesTests(unittest.TestCase):
    def setUp(self):
        # 完全相同的平面位姿；若靠几何或顺序识别，将无法核实这两件。
        self.expected = {"A": [125, -50, 270], "B": [125, -50, 270]}
        self.locks = {"B": [3.175, -1.27, 270]}
        self.sides = dict(
            coordinates=dict(frame="native_top", length_unit="mil", angle_unit="deg"),
            native_layers={"T": 1, "B": 2},
            items=[dict(ref="A", object_id="id-01", layer="T", locked=False),
                   dict(ref="B", object_id="id-1", layer="B", locked=True)])
        self.rows = [dict(ref="B", object_id="id-1", x=125, y=-50, angle=270, layer=2, locked=True),
                     dict(ref="A", object_id="id-01", x=125, y=-50, angle=270, layer=1, locked=False)]

    def read(self, **overrides):
        inputs = dict(rows=self.rows, expected=self.expected, locks=self.locks, sides=self.sides)
        return mechanical.readback(**(inputs | overrides))

    def test_same_xy_opposite_faces_and_independent_order(self):
        before = deepcopy((self.rows, self.expected, self.locks, self.sides))
        result = dict(status="PASS", parts=2, locked=1)
        self.assertEqual(self.read(), result)
        self.assertEqual(self.read(rows=self.rows[::-1]), result)
        self.assertEqual(self.read(sides=self.sides | dict(items=self.sides["items"][::-1])), result)
        self.assertEqual(before, (self.rows, self.expected, self.locks, self.sides))

    def test_renumber_and_wrap_rotation(self):
        self.rows[0].update(ref="ALT", angle=-90)
        self.sides["items"][1]["ref"] = "ALT"
        self.expected["ALT"] = self.expected.pop("B")
        with self.assertRaises(ValueError):  # 旧位号的锁不得沿用。
            self.read()
        self.locks = {"ALT": [3.175, -1.27, 630]}
        self.assertEqual(self.read()["status"], "PASS")

    def test_no_bottom_display_mirror_or_angle_reversal(self):
        row, other = self.rows
        for change in (dict(x=375), dict(x=-125), dict(y=50), dict(angle=90),
                       dict(angle=270.001), dict(frame="bottom_view")):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.read(rows=[row | change, other])

    def test_native_layers_are_strict_integers(self):
        for index, wrong in ((0, [1, 0, 3, "2", 2.0, None]), (1, [True, 2, "T", 1.0])):
            for value in wrong:
                rows = deepcopy(self.rows)
                rows[index]["layer"] = value
                with self.subTest(index=index, value=value), self.assertRaises(ValueError):
                    self.read(rows=rows)

    def test_reject_unproved_frame_units_and_layer_mapping(self):
        for mapping in ({"T": 2, "B": 1}, {"T": 1}, {"T": True, "B": 2},
                        {"T": 1, "B": 2.0}, {"T": 1, "B": 2, "M": 3}, None):
            with self.subTest(mapping=mapping), self.assertRaises(ValueError):
                self.read(sides=self.sides | dict(native_layers=mapping))
        for change in (dict(frame="bottom_view"), dict(length_unit="mm"),
                       dict(angle_unit="rad"), dict(origin="per_face")):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.read(sides=self.sides | dict(coordinates=self.sides["coordinates"] | change))

    def test_no_ref_fallback_for_missing_or_swapped_identity(self):
        b, a = self.rows
        legacy = {k: v for k, v in b.items() if k != "object_id"}
        for rows in ([legacy, a], [b | dict(object_id="id-01"), a],
                     [b | dict(object_id="id-01"), a | dict(object_id="id-1")],
                     [b | dict(object_id="unknown"), a]):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                self.read(rows=rows)

    def test_rows_must_cover_design_exactly_once(self):
        b, a = self.rows
        for rows in ([], [b], [b, b], [b, a, a], [b, a | dict(ref="extra")]):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                self.read(rows=rows)
        with self.assertRaises(ValueError):
            self.read(rows=[], expected={}, locks={}, sides=self.sides | dict(items=[]))

    def test_independent_declaration_must_be_complete_and_unambiguous(self):
        a, b = self.sides["items"]
        for items in ([], [b], [a, a], [b, a, b], [a, b | dict(object_id="id-01")],
                      [a, b | dict(ref="extra")], [a, b | dict(layer="T")],
                      [a, b | dict(layer="?")], [a, b | dict(object_id=" ")]):
            with self.subTest(items=items), self.assertRaises(ValueError):
                self.read(sides=self.sides | dict(items=items))
        with self.assertRaises(ValueError):
            self.read(sides={})

    def test_lock_set_and_native_lock_flags_are_exact(self):
        b, a = self.rows
        for rows in ([b | dict(locked=False), a], [b | dict(locked=1), a],
                     [b, a | dict(locked=True)], [b, a | dict(locked=0)]):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                self.read(rows=rows)
        for locks in ({}, self.locks | {"extra": [0, 0, 0]}, {"B": [3.175, -1.27, 90]},
                      {"B": [3.176, -1.27, 270]}):
            with self.subTest(locks=locks), self.assertRaises(ValueError):
                self.read(locks=locks)

    def test_readback_tolerance_cannot_mask_lock_displacement(self):
        b, a = self.rows
        self.assertEqual(self.read(rows=[b | dict(x=125.0003), a | dict(y=-50.001)])["status"], "PASS")
        with self.assertRaises(ValueError):
            self.read(rows=[b | dict(x=125.0005), a])
        with self.assertRaises(ValueError):
            self.read(rows=[b, a | dict(y=-50.0011)])
        with self.assertRaises(ValueError):
            self.read(expected=self.expected | {"B": [125.0005, -50, 270]})

    def test_bad_numbers_and_incomplete_inputs(self):
        b, a = self.rows
        for value in (float("nan"), float("inf"), False, "125", None, 10**400):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    self.read(rows=[b, a | dict(x=value)])
                with self.assertRaises(ValueError):
                    self.read(expected=self.expected | {"A": [value, -50, 270]})
                with self.assertRaises(ValueError):
                    self.read(locks={"B": [3.175, value, 270]})
        for source in (self.sides, self.sides["items"][0], b):
            for field in list(source):
                value = source.pop(field)
                with self.subTest(field=field), self.assertRaises(ValueError):
                    self.read()
                source[field] = value

    def test_legacy_three_args_are_still_top_only(self):
        row = dict(ref="R", layer=1, x=100, y=200, angle=0, locked=True)
        expected, locks = {"R": [100, 200, 0]}, {"R": [2.54, 5.08, 0]}
        self.assertEqual(mechanical.readback([row], expected, locks), dict(status="PASS", parts=1, locked=1))
        for change in (dict(layer=2), dict(angle=90), dict(locked=False)):
            with self.assertRaises(ValueError):
                mechanical.readback([row | change], expected, locks)
