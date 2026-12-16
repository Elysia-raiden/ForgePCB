import unittest
from pathlib import Path

from forgepcb import resources as res
from forgepcb.project import digest


DATA = Path(__file__).resolve().parents[1]/"examples"/"control"


class PriorityTests(unittest.TestCase):
    def setUp(self):
        self.lib = dict(device="test", package="pkg", supply_mv=[3000,3600],
                        source=dict(url="https://example.invalid", revision="1",
                                    pinout="test", sha256="0"*64),
                        pads={"p1":["x"], "p2":["y"], "p3":["z"]},
                        functions={k:{"TX":[pin,0,"out"]} for k,pin in
                                   [("A1","x"), ("A2","y"), ("B1","x"), ("B2","z")]})
        self.spec = dict(device="test", package="pkg", supply_mv=3300, fixed={},
                         ports={k:dict(instances=[k.upper()+"1",k.upper()+"2"],
                                       signals={"TX":k}, peer={"TX":"in"}) for k in "ab"},
                         modes={"run":["a","b"]}, pullups={})

    def assert_choice(self, report, expected):
        self.assertEqual(report["status"], "PASS")
        self.assertEqual({k:v["instance"] for k,v in report["assignments"].items()}, expected)

    def test_object_order_does_not_change_choice(self):
        ab = res.solve(self.spec, self.lib)
        self.spec["ports"] = dict(reversed(self.spec["ports"].items()))
        ba = res.solve(self.spec, self.lib)
        self.assertEqual(ab["requirements"], ba["requirements"])
        for result in (ab, ba):
            self.assert_choice(result, {"a":"A1", "b":"B2"})
            self.assertEqual(result["rejected"], [
                dict(code="pad", resource="p1", first="a:A1.TX@x", second="b:B1.TX@x", count=1)])
        self.assertEqual(ab, ba)

    def test_priority_and_candidate_order_are_meaningful(self):
        default = res.solve(self.spec, self.lib)
        priority = res.solve(self.spec | {"port_priority":["b","a"]}, self.lib)
        self.assert_choice(priority, {"a":"A2", "b":"B1"})
        self.assertEqual(priority["execution"]["port_priority"], ["b","a"])
        self.assertNotEqual(priority["execution_digest"], default["execution_digest"])
        self.spec["ports"]["a"]["instances"].reverse()
        preferred = res.solve(self.spec, self.lib)
        self.assert_choice(preferred, {"a":"A2", "b":"B1"})
        self.assertNotEqual(preferred["requirements"], default["requirements"])
        self.assertNotEqual(preferred["execution_digest"], default["execution_digest"])

    def test_execution_dependencies(self):
        result = res.solve(self.spec, self.lib, budget=3)
        self.assert_choice(result, {"a":"A1", "b":"B2"})
        expected = dict(requirements=digest(self.spec), library=digest(self.lib),
                        port_priority=["a","b"], ordering_policy="role_id_ascii_v1",
                        budget=3, solver_version="pin_assignment_v2")
        self.assertEqual(result["execution"], expected)
        self.assertEqual(result["execution_digest"], digest(expected))
        larger = res.solve(self.spec, self.lib, budget=4)
        self.assertEqual(result["assignments"], larger["assignments"])
        self.assertNotEqual(result["execution_digest"], larger["execution_digest"])
        with self.assertRaisesRegex(RuntimeError, "预算"):
            res.solve(self.spec, self.lib, budget=2)

    def test_invalid_priority_is_not_ignored(self):
        for value in (["a","a"], ["a"], ["a","x"], "ab", [], None, ["a",{}]):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "port_priority"):
                res.solve(self.spec | {"port_priority":value}, self.lib)
        with self.assertRaises(ValueError):
            res.solve(self.spec | {"port_priority":["a","b"], "extra":0}, self.lib)

    def test_order_independent_rejection_evidence(self):
        self.spec["ports"]["b"]["instances"] = ["B1"]
        self.spec["ports"]["a"]["instances"] = ["A1"]
        # 同一候选同时出现方向错误与共脚冲突，反转角色顺序不应改变拒绝项。
        self.lib["functions"]["B1"]["RX"] = ["z",1,"in"]
        self.spec["ports"]["b"]["signals"]["RX"] = "rx"
        self.spec["ports"]["b"]["peer"]["RX"] = "in"
        report = res.solve(self.spec, self.lib)
        self.assertEqual(report["status"], "FAIL")
        self.assertEqual({e["code"] for e in report["rejected"]}, {"pad","direction"})
        self.assertNotIn("assignments", report)
        for obj, key in ((self.lib,"pads"), (self.lib["functions"],"B1"),
                         (self.lib,"functions"), (self.spec["ports"]["b"],"signals")):
            obj[key] = dict(reversed(obj[key].items()))
        self.assertEqual(res.solve(self.spec, self.lib), report)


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
