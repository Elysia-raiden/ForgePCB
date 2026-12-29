from types import SimpleNamespace
from unittest import TestCase
from forgepcb import export_coverage, ground_role


class TargetCoverage(TestCase):
    def test_declared_export_requires_two_sides_but_audit_can_check_one(self):
        anchor = ground_role.GroundTarget("GND","U","01")
        side = {"U": SimpleNamespace(pins={"01":"GND"})}
        shape = ["R", 0, 99, 100, 99, 0, 0]
        value = dict(groundGeometry=dict(schema=1, pour_id="G", parent_id="G", net="GND",
                     layer=2, boundary=shape, fills=[dict(id="f",fill=True,strokeWidth=0,path=shape)]))
        ground_role.check_netlists((side,), anchor)
        export_coverage.ground_geometry(value,1)
        export_coverage.ground_geometry(value,1,target=anchor.wire(),sides=(side,dict(side)))
        export_coverage.ground_geometry(value,1,target=anchor.wire(),sides=iter([side,side]))
        def unstable():
            row = {}
            yield row
            row.update(side)
            yield side

        for bad in (unstable(),iter([side]),iter([side,side,side]),None, [], (), [side], [side]*3, (side, {}), ({}, side)):
            with self.subTest(sides=bad), self.assertRaises(ValueError):
                export_coverage.ground_geometry(value,1,target=anchor.wire(),sides=bad)
