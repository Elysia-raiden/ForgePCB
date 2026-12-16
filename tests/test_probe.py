import math
import unittest
from unittest.mock import patch

from forgepcb.constraints import Bound, intersect
from forgepcb.probe import verify_rc, main


class WidthTests(unittest.TestCase):
    def test_equal_limit_different_units(self):
        result = intersect([Bound("板厂", "0.1016", "mm")], [Bound("逃线", "4", "mil")])
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["min_nm"], 101600)

    def test_conflict_not_last_rule_wins(self):
        limits = [Bound("板厂", "120", "um"), Bound("BGA", "0.09", "mm")]
        result = intersect(limits, [Bound("走廊", "4", "mil")])
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["min_sources"], ["板厂"])
        self.assertEqual(result["max_sources"], ["走廊"])

    def test_missing_or_invalid(self):
        self.assertEqual(intersect([], [])["status"], "UNKNOWN")
        for value, unit in [("0.5", "nm"), ("4", "unknown"), ("NaN", "mil")]:
            with self.subTest(value=value), self.assertRaises(ValueError):
                Bound("输入", value, unit).nm()


class WaveTests(unittest.TestCase):
    def setUp(self):
        times = [i / 100 for i in range(501)]
        self.wave = dict(time_s=times, voltage_v=[math.exp(-t) for t in times])

    def test_bad_single_point(self):
        self.assertEqual(verify_rc(self.wave, 1)["status"], "PASS")
        self.wave["voltage_v"][100] += .01
        self.assertEqual(verify_rc(self.wave, 1)["status"], "FAIL")

    def test_missing_samples_or_invalid_data(self):
        for index, value in [(100, math.nan), (500, 4.98), (50, .49)]:
            wave = {k: v.copy() for k, v in self.wave.items()}
            wave["time_s"][index] = value
            with self.subTest(index=index), self.assertRaises(ValueError):
                verify_rc(wave, 1)

    def test_existing_folder_is_not_a_target(self):
        with patch("sys.argv", ["probe", "--out", "."]), patch("sys.stderr"):
            with self.assertRaises(SystemExit) as error:
                main()
        self.assertEqual(error.exception.code, 2)
