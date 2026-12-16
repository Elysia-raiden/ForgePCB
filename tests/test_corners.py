from argparse import Namespace
import json
import os
from pathlib import Path
import tempfile
import unittest

from forgepcb import corners, oscillator, timer


EXAMPLES = Path(__file__).resolve().parents[1]/"examples"/"timer"


class CornerTests(unittest.TestCase):
    def setUp(self):
        self.design = timer.design(timer.Spec.read(EXAMPLES/"1hz.json"))

    def test_cartesian_and_unchanged_input(self):
        tolerances = {"R1":.01,"R2":.01,"C1":.05}
        cases = dict(corners.variants(self.design,tolerances))
        values = {tuple(c["parts"][ref]["value"] for ref in ("R1","R2","C1")) for c in cases.values()}
        self.assertEqual(len(values),8)
        self.assertEqual(cases["HLH"]["parts"]["C1"]["value"],"2310nF")
        self.assertEqual(cases["HLH"]["parts"]["R2"]["value"],"297000R")
        self.assertEqual(self.design["parts"]["C1"]["value"],"2200nF")
        for bad in ({"R1":.1},tolerances | {"C1":True},tolerances | {"C1":.9}):
            with self.assertRaises(ValueError):
                list(corners.variants(self.design,bad))

    def test_incomplete_solver_cannot_pass(self):
        def solver(case, model, library, path):
            if path.name == "HLL":
                raise RuntimeError("求解未收敛")
            return {"status":"PASS","frequency_hz":1,"error_fraction":0,
                    "model_sha256":"changed" if path.name=="HLH" else "same"}

        with tempfile.TemporaryDirectory() as folder:
            args = Namespace(tolerance=EXAMPLES/"tight.json",out=Path(folder),model=None,ngspice=None)
            summary = corners.run(args,self.design,{"model_sha256":"same"},solver)
            self.assertEqual(summary["status"],"UNKNOWN")
            self.assertEqual(summary["unknown"],["HLL","HLH"])

    @unittest.skipUnless(os.getenv("FORGEPCB_NGSPICE"),"未配置 ngspice 库")
    def test_real_extremes_and_nominal(self):
        with tempfile.TemporaryDirectory() as folder:
            args = Namespace(source=EXAMPLES/"2hz.json",out=Path(folder)/"timer",
                             model=EXAMPLES/"tlc555.json",ngspice=Path(os.environ["FORGEPCB_NGSPICE"]),
                             tolerance=EXAMPLES/"wide.json")
            report = oscillator.build(args)
            self.assertEqual(report["nominal_status"],"PASS")
            self.assertEqual(report["status"],"FAIL")
            self.assertEqual(len(report["corners"]["failed"]),8)
            self.assertEqual(len(list(args.out.glob("corners/*/wave.json"))),8)
            checks = json.loads((args.out/"corners.json").read_bytes())
            self.assertTrue(all(len(r["periods_s"])==5 for r in checks["results"]))
