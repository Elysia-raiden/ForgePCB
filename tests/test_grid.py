import unittest

from forgepcb import clearance, grid


BOARD = dict(width=500, height=400, layers=2)


def geometry(*items):
    pads = [dict(num=str(i), net=n, layer=1, hole=None, boardAt=[x,y], width=30, height=30)
            for i, (n,x,y) in enumerate(items)]
    return dict(units=dict(pcb="mil"), footprints=[dict(ref="U", pads=pads)])


def line(net, a, b, side=1):
    return dict(net=net, points=[a,b], layer=side, width=10)


class GridTests(unittest.TestCase):
    def test_join_keeps_tee(self):
        g = geometry(("A",60,110), ("A",260,110), ("A",170,310))
        lines, holes, _ = grid.route(BOARD,g,{"A":10},["A"])
        self.assertEqual(len(lines), 3)
        self.assertFalse(holes)
        self.assertTrue(all([170,110] in t["points"] for t in lines))
        clearance.verify(BOARD,g,lines,holes,grid.Rules())
        with self.assertRaisesRegex(ValueError, "断路"):
            clearance.verify(BOARD,g,lines[:-1],holes,grid.Rules())

    def test_diagonal_midpoint_and_parallel(self):
        a = line("A",(50,50),(350,350))
        b = line("B",(50,350),(350,50))
        for segment in [b, line("B",(50,78),(350,378))]:
            with self.assertRaisesRegex(ValueError, "净距"):
                clearance.verify(BOARD,geometry(),[a,segment],[],grid.Rules())
        b["layer"] = 2
        clearance.verify(BOARD,geometry(),[a,b],[],grid.Rules())

    def test_cannot_use_bottom_to_avoid_via_gap(self):
        v = dict(at=(250,200), net="A", drill=12, diameter=26)
        for side in (1,2):
            with self.assertRaisesRegex(ValueError,"净距"):
                clearance.verify(BOARD, geometry(), [line("B",(100,227),(400,227),side)],
                                 [v], grid.Rules())
        with self.assertRaisesRegex(ValueError, "净距"):
            clearance.verify(BOARD,geometry(("A",250,200)),[],[v],grid.Rules())

    def test_forced_crossing(self):
        g = geometry(("A",50,200),("A",450,200),("B",250,40),("B",250,360))
        lines, holes, _ = grid.route(BOARD,g,{"A":10,"B":10},["A","B"])
        self.assertEqual(len(holes),2)
        clearance.verify(BOARD,g,lines,holes,grid.Rules())
        with self.assertRaisesRegex(ValueError,"断路"):
            clearance.verify(BOARD,g,lines,holes[:-1],grid.Rules())

    def test_bad_pad_and_edge(self):
        g = geometry(("A",54,100),("A",200,200))
        p = g["footprints"][0]["pads"][0]
        p["width"] = 17
        with self.assertRaisesRegex(ValueError,"接入"):
            grid.route(BOARD,g,{"A":10},["A"])
        p["hole"] = 1
        with self.assertRaisesRegex(ValueError,"不受支持"):
            grid.route(BOARD,g,{"A":10},["A"])
        with self.assertRaisesRegex(ValueError,"板边"):
            clearance.verify(BOARD,geometry(),[line("A",(20,200),(100,100))],[],grid.Rules())
