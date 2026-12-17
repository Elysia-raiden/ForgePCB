from pathlib import Path
import tempfile
import unittest
from zipfile import ZipFile

from forgepcb import fabrication, plots, silk


class PlotTests(unittest.TestCase):
    def test_text_to_mask_accounts_for_width(self):
        mask = ("%AMRoundRect*1,1,$1,$2,$3*20,1,$1,$2,$3,$4,$5,0*%\n"
                "%ADD10RoundRect,0.1X-0.5X0.25X0.5X0.25*%\n"
                "G04 Pad Start*\nG54D10*\nG01X1000000Y1000000D03*\nG04 Pad End*")
        text = ("%ADD11C,0.2*%\nG04 Text Start*\nG54D11*\n"
                "G01X100000Y1500000D02*\nG01X1800000Y1500000D01*\nG04 Text End*")
        self.assertEqual(silk.check(text,mask)["min_gap_nm"],100000)
        self.assertEqual(silk.check(text.replace("1500000","1499999"),mask)["violations"],1)
        with self.assertRaisesRegex(ValueError,"极性"):
            silk.check("%LPC*%\n"+text,mask)
        with self.assertRaisesRegex(ValueError,"开窗范围"):
            silk.check(text,mask.replace("G54D10","G54D99"))

    def test_holes(self):
        text = "M48\n;TYPE=PLATED\nMETRIC,LZ,0000.000000\nT01C0.3048\n%\nG90\nT01\nX2.54Y5.08\nM30"
        vias = [dict(drill=12,at=[100,200])]
        self.assertEqual(plots.drill(text,vias),1)
        for old,new in (("2.54","2.55"), ("0.3048","0.3000"), ("G90","G91"), ("M30","")):
            with self.assertRaises(ValueError):
                plots.drill(text.replace(old,new), vias)

    def test_metric_tracks(self):
        data = "%ADD15C,0.254*%\nG04 Track Start*\nG54D15*\nG01X0Y0D02*\nG01X100Y200D01*\nG04 Track End*"
        self.assertEqual(list(plots.segments(data,"Track")), [((0,0),(100,200),254000)])
        for old,new in (("G01","G02"),("D02","D01"),("Track End","Track")):
            with self.assertRaises(ValueError):
                list(plots.segments(data.replace(old,new),"Track"))

    def test_unhandled_units_and_duplicate_layers(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"samples.zip"
            valid = "%FSLAX46Y46*%\n%MOMM*%\nM02*"
            for name, payload in [("alt.GTL",valid), ("second.GBL",valid.replace("MM","IN"))]:
                with ZipFile(path,"w") as z:
                    z.writestr("top.GTL",valid)
                    z.writestr(name,payload)
                with self.assertRaises(ValueError):
                    plots.parse_zip(path)

    def test_hand_solder_is_not_a_placement(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            positions = "Designator\tMid X\tMid Y\tLayer\tRotation\tPins\tValue\tFootprint\n"
            bom = "Designator\tQuantity\tValue\tFootprint\n"
            parts, declarations = [], []
            for i, (ref, installation) in enumerate([("R1", "machine"), ("J1", "hand")], 1):
                positions += f"{ref}\t{i*2.54}mm\t1.27mm\tT\t0\t2\tX\tP\n"
                bom += f"{ref}\t1\tX\tP\n"
                uid = f"native:{i}"
                parts.append(dict(id=ref, object_id=uid, pins={"1":"a","2":"b"},
                                  value="X", footprint=dict(name="P")))
                declarations.append(dict(object_id=uid, state="FIT", installation=installation, layer="T"))
            (root/"positions.tsv").write_text(positions,encoding="utf-16")
            (root/"bom.tsv").write_text(bom,encoding="utf-16")
            design = {"parts": parts, "pcb": {"place": {"R1": [100,50,0], "J1": [200,50,0]}},
                      "revision": "candidate:one", "variant": "manual-and-machine",
                      "assembly": {"revision": "candidate:one", "variant": "manual-and-machine",
                                   "coordinates": {"frame": "native_top", "length_unit": "mil",
                                                   "angle_unit": "deg"},
                                   "items": declarations}}
            originals = {p: p.read_bytes() for p in root.iterdir()}
            for data in fabrication.assembly(root,design).values():
                self.assertIn("R1",data.decode("utf-16"))
                self.assertNotIn("J1",data.decode("utf-16"))
            self.assertEqual({p: p.read_bytes() for p in root.iterdir()}, originals)
            (root/"bom.tsv").write_text(bom.replace("X","Y"),encoding="utf-16")
            with self.assertRaisesRegex(ValueError,"bom"):
                fabrication.assembly(root,design)
