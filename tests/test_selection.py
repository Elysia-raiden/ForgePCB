"""合成资料测试 R05d：不进行厂商查询、实物测试或实际采购。"""
from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
import json
import unittest
from unittest.mock import patch

from forgepcb import boundary as b, selection as sel, source_checks as s
from forgepcb.project import digest


RAW = (b"Synthetic, X-A in P2: 1=x I2C.SDA AF0 od; 2=y I2C.SCL AF0 od; "
       b"3=z UART.TX AF1 out")
SOURCE = s.Source("fake-manual", "1", sha256(RAW).hexdigest())
TABLE = s.PinTable(SOURCE, "group-A", "review-1", "p.1", ("independent",), "X-A", "P2",
                   (("1", "SDA"), ("2", "SCL"), ("3", "TX")), True)
PINOUT = s.verify("r1", "group-A", artifact=RAW, assertion=TABLE, reviewed_hash=TABLE.fingerprint,
                  extraction=replace(TABLE, version="lib-1", lineage=("importer",)), withdrawn=False)
# 独立人工转录及预先固定的摘要；不得根据 LIB 更新期望。
ASSERTION = s.LibraryAssertion(
    s.Source("https://example.invalid", "1", sha256(RAW).hexdigest()),
    "r1", "group-A", "review-1", "p.1", ("manual-reader",), "X-A", "P2",
    (("1", ("x",)), ("2", ("y",)), ("3", ("z",))),
    (("I2C", "SDA", "1", "x", 0, "od"), ("I2C", "SCL", "2", "y", 0, "od"),
     ("UART", "TX", "3", "z", 1, "out")), True)
REVIEW = s.LibraryReview(RAW, ASSERTION, "78c98c0f2b2bed9961a0992827e08ba13b4f05654ae69161648468e5d87ad860",
                          "lib-1", ("importer", "normalizer"), False)
PIN_ASSERTION = replace(ASSERTION, functions=(), lineage=("manual-pin-reader",))
PIN_REVIEW = s.LibraryPinoutReview(RAW, PIN_ASSERTION, "39dc55bb7eba692abe1c7939177f09472e3a785c8c1eb266dc5b08a10e3855ed",
                                   "lib-1", ("importer", "normalizer"), False)
LIB = dict(device="X-A", package="P2", source=dict(url="https://example.invalid", revision="1",
                                                  pinout="p.1", sha256=SOURCE.sha256),
           supply_mv=[2700, 3600], pads={"1":["x"], "2":["y"], "3":["z"]},
           functions={"I2C": {"SDA":["x", 0, "od"], "SCL":["y", 0, "od"]},
                      "UART": {"TX":["z", 1, "out"]}})
SPEC = dict(device="X-A", package="P2", supply_mv=3300, fixed={},
            ports={"sensor":dict(instances=["I2C"], signals={"SDA":"data", "SCL":"clock"},
                                 peer={"SDA":"od", "SCL":"od"}),
                   "host":dict(instances=["UART"], signals={"TX":"tx"}, peer={"TX":"in"})},
            modes={"run":["sensor","host"], "reset":["host"]}, pullups={"data":4700, "clock":4700})
AUX = dict(startups=["cold", "warm"],
           peripherals={name:dict(dma=["D0","D1"], clocks={"bus":[1000000,2000000]})
                        for name in ("I2C","UART")})
EXPECTED = {"run": dict(startup="cold", ports={"sensor":dict(dma="D0", clock="bus", hz=1000000),
                                             "host":dict(dma="D1", clock="bus", hz=1000000)}),
            "reset":dict(startup="warm", ports={"host":dict(dma="D0", clock="bus", hz=2000000)})}
PROFILES = {"run":dict(enabled=["I2C","UART"], pins={"x":[0,"od"], "y":[0,"od"], "z":[1,"out"]},
                       inactive="high_z"),
            "reset":dict(enabled=["UART"], pins={"z":[1,"out"]}, inactive="high_z")}
COST = sel.CostInputs("demo", "r1", "group-A", "run", 10, 30,
                      (b.Demand("io","X-A",1), b.Demand("control","X-A",1)),
                      {"X-A":3}, {"X-A":b.Quote("CNY","10",5,((5,11),))},
                      b.Fees("CNY","10",0,0,0,0))


def limits(via="allowed", state="confirmed", hard=60):
    rows = [b.Fact("manufacturing","process:vip",via,state,"test","user",
                   ("run","reset"),"new-process","before-package")]
    rows += [b.Fact("economic",key,value,"confirmed","test","user",("run",),"order","before-buying")
             for key,value in (("quantity",2),("currency","CNY"),("hard_limit",hard),("target",52))]
    return b.Boundary("demo","r1",tuple(rows))


def assess(**changes):
    options = dict(candidate="group-A", limits=limits(), required=(("manufacturing","process:vip"),),
                   cost=COST, spec=SPEC, library=LIB, auxiliary=AUX, expected=EXPECTED,
                   contract_version="contract-1", reviewed=sel.ReviewedHardware(digest([LIB,AUX]), library_review=REVIEW),
                   firmware=None, now=20)
    return sel.assess(**(options | changes))


def export(**changes):
    original = dict(version="local-1", binding=assess()["firmware"]["expected_binding"],
                    profiles=PROFILES, features=EXPECTED)
    data = json.dumps(original | changes, sort_keys=True).encode("utf-8")
    return sel.FirmwareExport("synthetic-export", sha256(data).hexdigest(), data)


class SelectionTests(unittest.TestCase):
    def test_y01_boundary_precedes_footprint_evaluation(self):
        for settings, status in [(limits("forbidden"), "REJECT"), (limits(None,"pending"), "HOLD"),
                                 (limits("allowed","proposed"), "HOLD")]:
            with self.subTest(settings=settings), patch.object(sel.resources, "solve") as solve:
                report = assess(limits=settings)
                self.assertEqual(report["status"], status)
                self.assertIsNone(report["cost"])
                solve.assert_not_called()

    def test_y02_groups_material_and_never_treats_missing_quote_as_free(self):
        for changes, status, reason in [(dict(cost=replace(COST,quotes={})), "HOLD","cost_unknown"),
                                        (dict(limits=limits(hard=54)), "REJECT","hard_budget"),
                                        (dict(now=30), "HOLD","cost_out_of_date")]:
            with self.subTest(changes=changes), patch.object(sel.resources,"solve") as solve:
                report = assess(**changes)
                self.assertEqual((report["status"], report["reason"]), (status, reason))
                solve.assert_not_called()
        report = assess(firmware=export())
        item, = report["cost"]["items"]
        self.assertEqual((item["required"], item["reused"], item["buy"], item["payment"]), (4, 3, 5, 55))
        self.assertEqual(report["cost"]["per_board_material"], 22)
        self.assertTrue(report["cost"]["target_exceeded"])
        self.assertEqual(report["status"], "CANDIDATE")

    def test_y10_declaration_and_hardware_separated_with_local_export(self):
        missing = assess()
        self.assertEqual((missing["status"], missing["reason"]), ("HOLD","versioned_local_export_required"))
        self.assertEqual(missing["hardware"]["status"], "PASS")
        self.assertEqual(missing["firmware"]["status"], "UNKNOWN")
        declared = assess(firmware=export())
        self.assertEqual(declared["firmware"]["vendor_api"], "UNKNOWN")
        self.assertEqual((declared["status"], declared["firmware"]["status"], declared["hardware_test"]),
                         ("CANDIDATE", "PASS", "UNKNOWN"))
        self.assertEqual(declared["firmware"]["version"], "local-1")
        self.assertEqual(declared["firmware"]["observed"], EXPECTED)
        self.assertEqual(declared["hardware"]["assignment"]["assignments"]["host"]["signals"]["TX"]["peer"], "in")

    def test_y10_dma_clock_startup_and_port_differences(self):
        for field, value, detail in (("dma","D0","dma_conflict"), ("hz",2000000,"shared_clock"),
                                     ("startup","warm","startup")):
            changed = deepcopy(EXPECTED)
            entry = changed["run"] if field == "startup" else changed["run"]["ports"]["host"]
            entry[field] = value
            report = assess(firmware=export(features=changed))
            self.assertEqual(report["status"], "REJECT")
            self.assertEqual(report["hardware"]["status"], "PASS")
            issues = report["firmware"]["issues"]
            self.assertTrue(any(i["mode"] == "run" and i["code"] == detail for i in issues))
            self.assertFalse(any(i["mode"] == "reset" for i in issues))
        changed = deepcopy(EXPECTED)
        changed["run"]["ports"]["host"]["dma"], changed["run"]["ports"]["sensor"]["dma"] = "D0", "D1"
        issues = assess(firmware=export(features=changed))["firmware"]["issues"]
        self.assertEqual({(i["port"],i["resource"],i["expected"],i["observed"]) for i in issues},
                         {("host","dma","D1","D0"), ("sensor","dma","D0","D1")})
        changed = deepcopy(PROFILES)
        changed["reset"]["pins"]["z"][0] = 0
        issues = assess(firmware=export(profiles=changed))["firmware"]["issues"]
        self.assertTrue(any(i["mode"] == "reset" and i["code"] == "mux" and i["pin"] == "z" for i in issues))

    def test_t08_pullup_and_double_drive(self):
        for code in ("missing_pullup", "double_drive"):
            with self.subTest(code=code):
                spec = deepcopy(SPEC)
                if code == "missing_pullup":
                    spec["pullups"].pop("data")
                else:
                    spec["ports"]["host"]["peer"]["TX"] = "out"
                report = assess(spec=spec)
                self.assertEqual((report["status"], report["reason"]), ("REJECT","pin_assignment"))
                issues = report["hardware"]["assignment"]["rejected"]
                self.assertEqual({i["code"] for i in issues}, {code})
                self.assertEqual(report["hardware_test"], "UNKNOWN")

    def test_stale_unknown_and_conflicting_review(self):
        proof = sel.ReviewedHardware(digest([LIB,AUX]),PINOUT)
        wrong_rev = replace(proof, pinout=replace(PINOUT, revision="r0"))
        wrong_scope = replace(proof, pinout=replace(PINOUT, scope="another"))
        for review in (None, wrong_rev, wrong_scope, replace(proof, fingerprint="b"*64)):
            self.assertEqual(assess(reviewed=review)["reason"], "independent_review")
            self.assertEqual(assess(reviewed=review)["status"], "HOLD")
        lib = deepcopy(LIB)
        lib["pads"].update({"1": ["y"], "2": ["x"]})
        bound = sel.ReviewedHardware(digest([lib, AUX]), PIN_REVIEW)
        self.assertEqual(assess(library=lib, reviewed=bound)["status"], "REJECT")
        partial_pinout = replace(PIN_ASSERTION, pads=PIN_ASSERTION.pads[:2], complete=False)
        incomplete_failure = replace(PIN_REVIEW, assertion=partial_pinout,
                                     reviewed_hash=partial_pinout.fingerprint)
        report = assess(library=lib, reviewed=replace(bound, pinout=incomplete_failure))
        self.assertEqual((report["status"], report["hardware"]["status"]), ("REJECT", "FAIL"))
        self.assertTrue(report["hardware"]["review"]["gap"])
        self.assertEqual(assess(solver_budget=1)["reason"], "search_budget")

    def test_r10a_incomplete_pinout_pass_does_not_authorize_selection(self):
        firmware = export()
        self.assertEqual(assess(firmware=firmware)["status"], "CANDIDATE")
        partial = replace(PINOUT, gap="物理脚序覆盖不全")
        proof = sel.ReviewedHardware(digest([LIB, AUX]), partial)
        report = assess(reviewed=proof, firmware=firmware)
        self.assertEqual((report["status"], report["reason"]), ("HOLD", "independent_review"))
        self.assertEqual(report["hardware"]["status"], "UNKNOWN")
        self.assertIn(partial.gap, report["hardware"]["reviews"]["pinout"]["review"]["gap"])
        self.assertEqual(report["hardware"]["reviews"]["pinout"]["archived"]["gap"], partial.gap)
        self.assertEqual(report["firmware"]["status"], "NOT_REQUESTED")

    def test_coverage_missing_never_infers_capacity(self):
        caps = deepcopy(AUX)
        caps["peripherals"].pop("UART")
        proof = sel.ReviewedHardware(digest([LIB,caps]), library_review=REVIEW)
        report = assess(auxiliary=caps, reviewed=proof)
        self.assertEqual((report["status"], report["reason"]), ("HOLD","capability_gap"))
        self.assertTrue(any(i["resource"] == "UART" for i in report["hardware"]["issues"]))

    def test_export_integrity_and_strict_shape(self):
        invalid = replace(export(), data=b"{}")
        self.assertEqual(assess(firmware=invalid)["reason"], "export_source_mismatch")
        self.assertEqual(assess(firmware=export(), contract_version="contract-2")["reason"],
                         "export_binding_mismatch")
        self.assertEqual(assess(firmware=export(profiles={}))["reason"], "invalid_export")
        raw = b'{"version":"v1","version":"v2"}'
        self.assertEqual(assess(firmware=sel.FirmwareExport("source",sha256(raw).hexdigest(),raw))["reason"],
                         "invalid_export")
        with self.assertRaises(ValueError):
            assess(cost=replace(COST, candidate="another"))
