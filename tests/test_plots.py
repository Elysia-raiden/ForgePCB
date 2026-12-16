from pathlib import Path
import tempfile
import unittest
from zipfile import ZipFile

from forgepcb import fabrication, plots


class PlotTests(unittest.TestCase):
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
            parts = []
            for i, ref in enumerate(["R1","J1"],1):
                positions += f"{ref}\t{i*2.54}mm\t1.27mm\tT\t0\t2\tX\tP\n"
                bom += f"{ref}\t1\tX\tP\n"
                parts.append(dict(id=ref,pins={"1":"a","2":"b"},value="X",footprint=dict(name="P")))
            (root/"positions.tsv").write_text(positions,encoding="utf-16")
            (root/"bom.tsv").write_text(bom,encoding="utf-16")
            design = {"parts":parts,"pcb":{"place":{"R1":[100,50,0],"J1":[200,50,0]}}}
            for data in fabrication.assembly(root,design).values():
                self.assertIn("R1",data.decode("utf-16"))
                self.assertNotIn("J1",data.decode("utf-16"))
            (root/"bom.tsv").write_text(bom.replace("X","Y"),encoding="utf-16")
            with self.assertRaisesRegex(ValueError,"bom"):
                fabrication.assembly(root,design)
