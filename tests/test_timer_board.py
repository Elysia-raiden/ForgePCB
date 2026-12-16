from copy import deepcopy
from pathlib import Path
import tempfile
import unittest

from forgepcb import emit, layout, nets, timer, timer_board


class TimerBoardTests(unittest.TestCase):
    def setUp(self):
        self.circuit = timer.design(timer.Spec(5,1,[35,25],12.5))
        self.parts = self.circuit["parts"]
        self.side = {r: nets.Part(r, p["pins"].copy(),
                                  dict(Value=p["value"], Device="dev"+r, Footprint=p["package"]))
                     for r, p in self.parts.items()}

    def test_both_sides_wrong(self):
        timer_board.verify_parts(self.side, self.side, self.parts)
        self.side["R1"].attrs["Value"] = "100R"
        with self.assertRaisesRegex(ValueError,"R1"):
            timer_board.verify_parts(self.side,self.side,self.parts)

    def test_missing_identity(self):
        pcb = deepcopy(self.side)
        pcb["C3"].attrs["Device"] = None
        with self.assertRaisesRegex(ValueError,"不一致"):
            timer_board.verify_parts(self.side,pcb,self.parts)
        with self.assertRaisesRegex(ValueError,"Device"):
            timer_board.verify_parts(pcb,pcb,self.parts)

    def test_swapped_mapping(self):
        self.side["U1"].pins.update({"1":"VCC","8":"GND"})
        with self.assertRaisesRegex(ValueError,"引脚"):
            timer_board.verify_parts(self.side,self.side,self.parts)

    def test_resize(self):
        a = layout.prepare(self.circuit)
        b = layout.prepare(timer.design(timer.Spec(5,2,[40,28],17)))
        self.assertAlmostEqual(b["board"]["width"]*.0254,40,5)
        self.assertNotEqual(a["pcb"]["place"]["U1"], b["pcb"]["place"]["U1"])
        self.assertAlmostEqual(b["pcb"]["place"]["J1"][1]*.0254,17,5)
        self.assertEqual(b["pcb"]["place"]["J1"][0],a["pcb"]["place"]["J1"][0])
        d = {p[0]:p[1:] for p in layout.footprint("SOIC8")["pads"]}
        self.assertAlmostEqual((d[8][0]-d[1][0])*.0254,5.4,5)
        self.assertEqual(d[1][1]-d[2][1],50)
        self.assertEqual(d[8][1],d[1][1])
        self.assertEqual(d[5][1],d[4][1])

    def test_emitter_preserves_existing(self):
        with tempfile.TemporaryDirectory() as folder:
            dest = Path(folder)
            with self.assertRaises(FileExistsError):
                emit.materialize(dest,dest,self.circuit)
            p = dest / "broken.esch2"
            p.write_bytes(b'{"type":"DOCHEAD"}||{}')
            with self.assertRaisesRegex(ValueError,"终止符"):
                emit.sections(p,"SCH_PAGE")

    def test_native_gate(self):
        clean = dict(schematic=dict(issues=[]), layout=dict(issues=[]),
                     ratlines=dict(items=[], hasMore=False))
        for side in ("schematic", "layout"):
            clean[side]["pass"] = True
        self.assertEqual(nets.review(clean)["status"],"PASS")
        for side, field, value in [("layout","pass",False), ("schematic","issues",[{"warn":1}]),
                                   ("ratlines","total",1), ("ratlines","hasMore",True),
                                   ("ratlines","items",[{"net":"DIS"}])]:
            bad = deepcopy(clean)
            bad[side][field] = value
            self.assertEqual(nets.review(bad)["status"],"FAIL")
