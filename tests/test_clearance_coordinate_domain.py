import unittest
from forgepcb import clearance, grid


def evaluate(obj, axis, value):
    rules = grid.Rules(edge=0, clearance=0, diameter=1, drill=.5)
    xy = [20, 20]
    xy[axis] = value
    geometry = dict(units={"pcb": "mil"}, footprints=[])
    tracks, vias = [], []
    if obj == "pad":
        pad = dict(boardAt=xy, width=1, height=1, net="A", layer=1, num="1", hole=None)
        geometry["footprints"].append(dict(ref="X", pads=[pad]))
    elif obj == "via":
        vias.append(dict(at=xy, diameter=1, drill=.5, net="A"))
    else:
        pts = [xy, [30, 30]]
        tracks.append(dict(net="A", points=pts if obj == "start" else pts[::-1], layer=1, width=1))
    return clearance.verify(dict(width=100, height=100, layers=2), geometry, tracks, vias, rules)


class CoordinateTests(unittest.TestCase):
    def test_boolean_is_not_a_physical_coordinate(self):
        for obj in ("pad", "via", "start", "end"):
            for axis in (0, 1):
                with self.subTest(obj=obj, axis=axis):
                    control = evaluate(obj, axis, 1)
                    self.assertEqual(control["status"], "PASS")
                    with self.assertRaises(ValueError):
                        evaluate(obj, axis, True)
                    self.assertEqual(control, evaluate(obj, axis, 1.0))
                    self.assertEqual(evaluate(obj, axis, .75)["status"], "PASS")

    def test_via_one_shot_numeric_coordinates(self):
        rules = grid.Rules()
        via = dict(at=iter((36, 41)), net="A", diameter=rules.diameter, drill=rules.drill)
        result = clearance.verify(dict(width=100, height=100), dict(footprints=[]), [], [via], rules)
        self.assertEqual(result["status"], "PASS")
