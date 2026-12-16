import unittest
from pathlib import Path

from forgepcb import resources as res


DATA = Path(__file__).resolve().parents[1]/"examples"/"control"


class ResourceTests(unittest.TestCase):
    def setUp(self):
        self.board = res.read(DATA/"board.json")
        self.lib = res.read(DATA/"stm32g030f6p6.json")
        self.fw = res.read(DATA/"firmware.json")

    def test_backtrack_whole_interface(self):
        r = res.solve(self.board,self.lib)
        self.assertEqual(r["status"],"PASS")
        self.assertEqual({f["resource"] for f in r["rejected"]},{"1","20"})
        a = r["assignments"]
        self.assertEqual(a["console"]["instance"],"USART2")
        self.assertEqual([a["console"]["signals"][k]["pad"] for k in ["TX","RX"]],["9","10"])
        self.assertEqual(res.check_modes(r,self.lib,self.fw)["status"],"PASS")
        self.assertEqual(r["firmware"]["status"],"UNKNOWN")

    def test_bonded_gpio_not_independent(self):
        self.board["ports"]["storage"] = dict(instances=["SPI1"],
            signals=dict(SCK="CLK",MISO="SDI",MOSI="SDO"),peer=dict(SCK="in",MISO="out",MOSI="in"))
        self.board["modes"]["reset"].append("storage")
        r = res.solve(self.board,self.lib)
        self.assertEqual(r["status"],"FAIL")
        self.assertTrue(any(f["resource"]=="20" and "PB3" in f["second"] and "PB6" in f["first"]
                            for f in r["rejected"]))
        self.assertNotIn("assignments",r)

    def test_pinned_and_alternative(self):
        self.board["ports"]["console"]["instances"] = ["USART1"]
        self.assertEqual(res.solve(self.board,self.lib)["status"],"FAIL")
        self.board["ports"]["sensor"]["instances"] = ["I2C2"]
        self.assertEqual(res.solve(self.board,self.lib)["status"],"PASS")

    def test_mode_injected_alias_and_missing_clock(self):
        r = res.solve(self.board,self.lib)
        self.fw["run"]["pins"]["PB3"] = [0,"out"]
        self.fw["reset"]["pins"]["PA13"] = [1,"out"]
        self.fw["run"]["enabled"].remove("I2C1")
        errors = res.check_modes(r,self.lib,self.fw)["issues"]
        self.assertTrue(any(e.get("pad")=="20" and e["code"]=="bonded" for e in errors))
        self.assertTrue(any(e["mode"]=="reset" and e["code"]=="mux" for e in errors))
        self.assertTrue(any(e["code"]=="peripherals" for e in errors))

    def test_double_drive_and_missing_pullup(self):
        self.board["ports"]["console"]["peer"]["TX"] = "out"
        r = res.solve(self.board,self.lib)
        self.assertEqual(r["status"],"FAIL")
        self.assertEqual(r["rejected"][0]["code"],"double_drive")
        self.board["ports"]["console"]["peer"]["TX"] = "in"
        del self.board["pullups"]["SCL"]
        r = res.solve(self.board,self.lib)
        self.assertEqual(r["status"],"FAIL")
        self.assertIn("missing_pullup",{f["code"] for f in r["rejected"]})

    def test_budget_is_not_unsat(self):
        with self.assertRaisesRegex(RuntimeError,"预算"):
            res.solve(self.board,self.lib,budget=1)
        for change in [dict(device="STM32G030K6T6"),dict(supply_mv=5000),dict(extra=42)]:
            with self.assertRaises(ValueError):
                res.solve(self.board|change,self.lib)
