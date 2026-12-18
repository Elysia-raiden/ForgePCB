"""仅合成的已保存原生矩形和独立客户端数据；不代表真实 EDA 联合验收。"""
from copy import deepcopy
from decimal import Decimal
import json
import unittest

from forgepcb import board, grid, native_pour, nets


FP = "a"*64
MEMBER = ("uid-native", "01")
PADS = {MEMBER: ("GND", 2, 80, 260, 30, 30)}
BOX = dict(width=600, height=450)


class NativePourTests(unittest.TestCase):
    def setUp(self):
        boundary = ["R", 22, 428, 556, 406, 0, 0]
        fill = dict(id="fill-local", fill=True, strokeWidth=0, path=[["R", 72, 268, 27, 16, 0, 0]])
        ident = "pour-local"
        self.pour = {
            "POUR": {ident: dict(layerId=2, netName="GND", path=[boundary], width=10,
                                  pourType=dict(pourType="SOLID", fineness=10), keepIsland=False)},
            "POURED": {board.normalized(json.dumps(["POURED",ident])): dict(pourFill=[fill])},
            "LAYER": {'["LAYER",1]': dict(layerType="TOP", use=True),
                      '["LAYER",2]': dict(layerType="BOTTOM", use=True),
                      '["LAYER",11]': dict(layerType="BOARD_OUTLINE", use=True)},
            "POLY": {"perimeter": dict(layerId=11, polyType="BOARD_OUTLINE", path=["R",0,450,600,450,0,0])},
            "LAYER_PHYS": {'["LAYER_PHYS",1]': dict(zIndex=10), '["LAYER_PHYS",2]': dict(zIndex=20)},
            "LINE": {}, "VIA": {},
        }
        self.opened = dict(schema=1, pour_id=ident, parent_id=ident, net="GND", layer=2,
                           boundary=deepcopy(boundary), fills=[deepcopy(fill)])

    def observation(self, ground, *, fp=FP, count=1):
        side = dict(projectId="projection", version="2.0.0", components={
            "visual-tag": dict(props={"Unique ID": "uid-native", "Designator": "K7"},
                               pinInfoMap={"01":dict(number="01", net="GND")})})
        raw = dict(ok=True,value=dict(sch=side,pcb=side,groundFills=count))
        if ground is not None:
            raw["value"]["groundGeometry"] = ground
        raw["forgepcb"] = nets.seal(raw,fp,"synthetic")
        return json.dumps(raw).encode()

    def verify(self, *, raw=None,pads=PADS):
        return native_pour.verify(self.pour, fingerprint=FP, observations=(
            self.observation(self.opened) if raw is None else raw),
            saved_pads=pads, outline=BOX, rules=grid.Rules())

    def line(self, a, b, *, layer=2):
        return dict(netName="other", layerId=layer, startX=a[0], startY=a[1],
                    endX=b[0], endY=b[1], width=4)

    def test_pass_and_same_xy_top_foreign_is_not_bottom_copper(self):
        self.pour["LINE"]["above"] = self.line((72,252),(99,268),layer=1)
        report = self.verify(pads=PADS|{("other","1"):("other",1,80,260,30,30)})
        self.assertEqual(report, dict(status="PASS",scope="single_solid_rectangular_ground",
                                      layer=2,net="GND",boundary=1,solid=1,touching_ground_pads=1))

    def test_boundary_is_not_solid_and_legacy_count_does_not_qualify(self):
        with self.assertRaisesRegex(native_pour.UnknownPour,"独立重开几何"):
            self.verify(raw=self.observation(None))
        self.pour["POURED"].clear()
        with self.assertRaisesRegex(native_pour.UnknownPour,"分别存在"):
            self.verify()

    def test_known_current_seal_consistency_not_fabricated_from_expected(self):
        with self.assertRaisesRegex(ValueError,"不是当前"):
            self.verify(raw=self.observation(self.opened,fp="b"*64))
        with self.assertRaisesRegex(ValueError,"计数与几何"):
            self.verify(raw=self.observation(self.opened,count=True))
        detached = self.opened|{"parent_id":"other"}
        with self.assertRaisesRegex(ValueError,"父归属"):
            self.verify(raw=self.observation(detached))

    def test_arc_and_multi_ring_not_an_outer_rectangle_or_a_filled_hole(self):
        old_fill, = self.pour["POURED"].values()
        old_path = old_fill["pourFill"][0]["path"]
        for path in (
            [[72,268,"ARC",90,99,252]],
            old_path+[["R",75,263,1,1,0,0]],
            [[72,268,"L",99,252,72,252,99,268,72,268]],
        ):
            old_fill["pourFill"][0]["path"] = path
            with self.subTest(path=path), self.assertRaisesRegex(native_pour.UnknownPour, "矩形|轮廓"):
                self.verify()

    def test_contact_requires_positive_area_on_ground_bottom_pad(self):
        for pads in ({MEMBER:("GND",1,80,260,30,30)},
                     {MEMBER:("GND",2,114,260,30,30)},
                     {}):
            with self.subTest(pads=pads), self.assertRaisesRegex(ValueError,"正面积接触"):
                self.verify(pads=pads)

    def test_exact_line_clearance_including_diagonal_and_corner(self):
        # Bounding boxes overlap, but this diagonal is far from the solid rectangle.
        self.pour["LINE"]["far"] = self.line((0,100),(200,300))
        self.assertEqual(self.verify()["status"],"PASS")
        self.pour["LINE"]["far"] = self.line((35,280),(155,280))
        self.assertEqual(self.verify()["status"],"PASS")  # exactly 10 mil beyond the radius
        self.pour["LINE"]["far"] = self.line((35,Decimal("279.9999999999999999")),
                                               (155,Decimal("279.9999999999999999")))
        with self.assertRaisesRegex(ValueError,"异网底面线段"):
            self.verify()
        self.pour["LINE"]["far"] = self.line((20,280),(150,220))
        with self.assertRaisesRegex(ValueError,"异网底面线段"):
            self.verify()

    def test_saved_perimeter_is_independent_and_not_rounded_before_geometry(self):
        self.pour["POLY"]["perimeter"]["path"][3] = Decimal("599.9999999999999999")
        with self.assertRaisesRegex(ValueError, "板框尺寸不符"):
            self.verify()
        self.pour["POLY"]["perimeter"]["path"][3] = 600
        self.pour["LAYER"]['["LAYER",11]']["layerType"] = "MECHANICAL"
        with self.assertRaisesRegex(ValueError, "板框的层身份"):
            self.verify()

    def test_exact_via_clearance_and_actual_pad_not_route_reservation(self):
        self.pour["VIA"]["foreign"] = dict(netName="other", centerX=114, centerY=260, viaDiameter=10)
        self.assertEqual(self.verify()["status"],"PASS")
        self.pour["VIA"]["foreign"]["centerX"] = Decimal("113.9999999999999999")
        with self.assertRaisesRegex(ValueError,"异网贯通过孔"):
            self.verify()
        self.pour["VIA"].clear()
        with self.assertRaisesRegex(ValueError,"异网底面焊盘"):
            self.verify(pads=PADS|{("u2","1"):("other",2,112,260,10,10)})

    def test_extra_or_orphan_copper_cannot_be_consumed(self):
        fill, = self.pour["POURED"].values()
        self.pour["POURED"]["orphan-key"] = fill
        with self.assertRaisesRegex(ValueError,"额外覆铜"):
            self.verify()
        self.pour["POURED"] = {'["POURED","stray"]':fill}
        with self.assertRaisesRegex(ValueError,"实铺未绑定"):
            self.verify()
