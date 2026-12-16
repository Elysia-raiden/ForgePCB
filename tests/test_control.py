from pathlib import Path
import tempfile
import unittest

from forgepcb import control, emit, mechanical, resources, terminals


BASE = Path(__file__).resolve().parents[1]/"examples"/"control"


class ControllerTests(unittest.TestCase):
    def setUp(self):
        self.spec,self.lib,self.layout,self.profile = (
            resources.read(BASE/(name+".json")) for name in ("board","stm32g030f6p6","layout","firmware"))

    def test_mapping(self):
        c = control.plan(self.spec,self.lib,self.layout,self.profile)
        p = c["parts"]
        # 与原理图生成器独立保存的样例物理脚对照。
        names = ("SDA IO02 IO03 VCC GND NRST IO07 IO08 CON_TX CON_RX IO11 IO12 IO13 "
                 "IO14 IO15 IO16 IO17 SWDIO SWCLK SCL").split()
        self.assertEqual(p["U1"]["pins"],{str(i):k for i,k in enumerate(names,1)})
        self.assertEqual(list(p["J1"]["pins"].values()),["VCC","NRST","SWDIO","SWCLK","GND"])
        self.assertEqual(c["mechanical"]["clearance_3d"],"UNKNOWN")
        self.assertEqual(p["J5"]["pins"]["1"],"IO17")
        self.assertEqual(p["J2"]["pins"],{"1":"CON_TX","2":"CON_RX","3":"GND"})

    def test_alternative_needs_new_firmware(self):
        self.spec["ports"]["console"]["instances"]=["USART1"]
        self.spec["ports"]["sensor"]["instances"]=["I2C2"]
        with self.assertRaisesRegex(ValueError,"固件模式"):
            control.plan(self.spec,self.lib,self.layout,self.profile)
        c=control.plan(self.spec,self.lib,self.layout)
        self.assertEqual(c["parts"]["U1"]["pins"]["16"],"SCL")
        self.assertEqual(c["parts"]["U1"]["pins"]["20"],"CON_TX")

    def test_mechanical_bounds(self):
        for patch in ({"board_mm":[34,28]}, {"keepouts_mm":[[20,15,21,16]]}):
            with self.assertRaisesRegex(ValueError,"包络冲突"):
                control.plan(self.spec,self.lib,self.layout|patch)
        changed=self.layout["locked_mm"]|{"J1":[22.1,25.6,0]}
        result=mechanical.check(self.layout,changed,{k:[1,1] for k in changed})
        self.assertEqual(result["issues"][0][:2],["locked","J1"])

    def test_rotated_extent(self):
        spec=dict(board_mm=[10,10],locked_mm={},keepouts_mm=[],edge_mm=.5,gap_mm=.2)
        sizes={"J":[6,1]}
        self.assertEqual(mechanical.check(spec,{"J":[2,5,90]},sizes)["status"],"PASS")
        self.assertEqual(mechanical.check(spec,{"J":[2,5,0]},sizes)["status"],"FAIL")

    def test_check_actual_lock(self):
        expected = {"J1":[100,200,0]}
        locks = {"J1":[2.54,5.08,0]}
        row = dict(ref="J1",x=100,y=200,angle=0,layer=1,locked=True)
        self.assertEqual(mechanical.readback([row],expected,locks)["locked"],1)
        for diff in [dict(x=100.01),dict(layer=2),dict(angle=90),dict(locked=False)]:
            with self.assertRaisesRegex(ValueError,"J1"):
                mechanical.readback([row|diff],expected,locks)

    def test_native_eof_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"core.esch2"
            head='{"type":"DOCHEAD"}||{"docType":"SCH_PAGE"}'
            path.write_text(head,encoding="utf8")
            self.assertEqual(len(emit.sections(path,"SCH_PAGE",saved=True)),1)
            for broken in (head[:-1],head+"\n"+head,head.replace("PAGE","PAGE]")[:-2]+"}"):
                path.write_text(broken,encoding="utf8")
                with self.assertRaises(ValueError):
                    emit.sections(path,"SCH_PAGE",saved=True)

    def test_missing_port_is_not_repaired_by_matching_wire_name(self):
        ends = {(1,50,20):("TX","U1.9"),(2,30,80):("TX","J2.1")}
        wires = [(1,"TX",(50,20),(60,20)),(2,"TX",(10,80),(30,80))]
        marks = [(1,60,20,"TX"),(2,10,80,"TX")]
        self.assertEqual(terminals.verify(ends,wires,marks)["status"],"PASS")
        for wrong in [marks[:1],marks+[marks[1]], [marks[0],(2,11,80,"TX")]]:
            with self.assertRaisesRegex(ValueError,"J2.1"):
                terminals.verify(ends,wires,wrong)
