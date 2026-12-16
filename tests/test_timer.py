import json
import math
import os
from pathlib import Path
import tempfile
import unittest

from forgepcb import oscillator, timer


class TimerTests(unittest.TestCase):
    def setUp(self):
        self.spec = timer.Spec(5, 1, [35, 25], 12.5)
        self.design = timer.design(self.spec)

    def test_frequency_sweep(self):
        designs = set()
        for hz in (.5, 1, 1.3, 2, 7.5, 10):
            ra, rb, nf, predicted, duty = timer.select(hz)
            self.assertLess(abs(predicted/hz - 1), .05)
            self.assertTrue(.52 <= duty <= .60)
            designs.add((ra, rb, nf))
        self.assertEqual(len(designs), 6)

    def test_bad_input(self):
        for hz, y in [(0, 10), (math.nan, 10), (True, 10), (1, 24)]:
            with self.subTest(hz=hz, y=y), self.assertRaises(ValueError):
                timer.Spec(5, hz, [35, 25], y)

    def test_wrong_reset_net(self):
        groups = {r: p["pins"] for r, p in self.design["parts"].items()}
        timer.verify_pins(groups)
        groups["U1"]["4"] = "GND"
        with self.assertRaisesRegex(ValueError, "U1.4"):
            timer.verify_pins(groups)

    def test_missing_model_cannot_pass(self):
        with tempfile.TemporaryDirectory() as d:
            report = oscillator.simulate(self.design, None, None, Path(d))
            self.assertEqual(report["status"], "UNKNOWN")
            self.assertFalse(list(Path(d).iterdir()))

    def test_frequency_is_observed_not_predicted(self):
        times = [i/1000 for i in range(10001)]
        wave = {"time_s": times, "voltage_v": [5 if t % .8 < .4 else 0 for t in times],
                "timing_v": [2.5 + math.sin(2*math.pi*t/.8) for t in times]}
        result = oscillator.measure(wave, 1, 5)
        self.assertEqual(result["status"], "FAIL")
        self.assertAlmostEqual(result["frequency_hz"], 1.25, places=3)
        wave["time_s"][300] = .25
        with self.assertRaises(ValueError):
            oscillator.measure(wave, 1, 5)

    @unittest.skipUnless(os.getenv("FORGEPCB_NGSPICE"), "未配置 ngspice 库")
    def test_solver_responds_to_actual_capacitance(self):
        base = Path(__file__).resolve().parents[1] / "examples/timer"
        for n in (1, 2):
            with tempfile.TemporaryDirectory() as d:
                spec = timer.Spec.read(base / f"{n}hz.json")
                design = timer.design(spec)
                args = (design, base / "tlc555.json", Path(os.environ["FORGEPCB_NGSPICE"]), Path(d))
                good = oscillator.simulate(*args)
                self.assertEqual(good["status"], "PASS")
                self.assertEqual(len(good["periods_s"]), 5)
                self.assertIn("Sdis", (Path(d) / "nominal.cir").read_text(encoding="ascii"))
                cap = design["parts"]["C1"]
                cap["value"] = f"{int(cap['value'][:-2]) // 2}nF"
                bad = oscillator.simulate(*args)
                self.assertEqual(bad["status"], "FAIL")
                self.assertAlmostEqual(bad["frequency_hz"]/good["frequency_hz"], 2, delta=.03)
                self.assertIn("time_s", json.loads((Path(d) / "wave.json").read_bytes()))
