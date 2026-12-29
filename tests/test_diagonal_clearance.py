import math
from itertools import product
import unittest

from forgepcb import clearance, grid


class DiagonalClearance(unittest.TestCase):
    def test_order_independent_contact_and_minimum(self):
        # The nearest point projects into the first segment in both fixtures.
        # Exact centre distances: 180/30 = 6 and 900/50 = 18 mil.
        for z, y, width, rule in (((98,56),58,6,0), ((110,72),78,8,10)):
            for rev, flip, swap in product((False, True), repeat=3):
                a = [(80,32),z]
                b = [(92,y),(92,y+8)]
                tracks = [dict(points=a[::-1] if rev else a, net="A", layer=1, width=width),
                          dict(points=b[::-1] if flip else b, net="B", layer=1, width=width)]
                if swap:
                    tracks.reverse()
                with self.subTest(z=z, rev=rev, flip=flip, swap=swap):
                    args = (dict(width=224, height=160), dict(footprints=[]),
                            tracks, [], grid.Rules(clearance=rule))
                    if rule == 0:
                        with self.assertRaisesRegex(ValueError, "净距不足"):
                            clearance.verify(*args)
                    else:
                        self.assertEqual(clearance.verify(*args)["min_checked_gap_mil"], 10)

    def test_small_margin_and_scaled_violation(self):
        for s in (8, 2.**-540, 2.**520):
            widths = (6., math.nextafter(4., 0.)) if s == 8 else (s/4, s/4)
            d = 1 if s == 8 else s/16
            c = (5.5*s + 4*d, 6*s - 3*d)
            tracks = [dict(net='A', points=[(4*s,4*s),(7*s,8*s)], width=widths[0], layer=1),
                      dict(net='B', points=[c,(c[0]+4*d,c[1]-3*d)], width=widths[1], layer=1)]
            rules = grid.Rules(edge=0, clearance=2.**-53 if s == 8 else s/8, diameter=s/8, drill=s/16)
            for lines in (tracks, tracks[::-1]):
                args = (dict(width=16*s,height=16*s), dict(footprints=[]), lines, [], rules)
                if s == 8:
                    self.assertEqual(clearance.verify(*args)["min_checked_gap_mil"], 2.**-52)
                else:
                    with self.assertRaisesRegex(ValueError, "净距不足"):
                        clearance.verify(*args)

    def test_lossy_half_width_is_not_a_zero_radius(self):
        eps = math.ulp(0.)
        for width in (eps, 3*eps):
            tracks = [dict(net=n, points=[(1,y),(2,y)], width=width, layer=1)
                      for n,y in (('A',8*eps), ('B',8*eps+width))]
            with self.assertRaisesRegex(ValueError, "无法准确折半"):
                clearance.verify(dict(width=8,height=8), dict(footprints=[]), tracks, [],
                                 grid.Rules(edge=0, clearance=0))
