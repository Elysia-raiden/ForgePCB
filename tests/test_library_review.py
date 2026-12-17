"""R03a-01：合成原件、独立断言与求解实际使用的库分开。"""
from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
import json
import unittest
from unittest.mock import patch

from forgepcb import identity, resources, selection, source_checks as s
from forgepcb.project import digest
from forgepcb.receipts import assess_evidence
if __package__:
    from .test_selection import ASSERTION, AUX, LIB, PINOUT, PIN_ASSERTION, PIN_REVIEW, PROFILES, REVIEW, SPEC, assess, export
else:
    from test_selection import ASSERTION, AUX, LIB, PINOUT, PIN_ASSERTION, PIN_REVIEW, PROFILES, REVIEW, SPEC, assess, export


def evaluate(lib=LIB, review=REVIEW, **changes):
    registration = selection.ReviewedHardware(digest([lib, AUX]), library_review=review)
    return assess(library=lib, reviewed=registration, **changes)


def verify(lib=LIB, review=REVIEW):
    return s.verify_library("r1", "group-A", library=lib, review=review)


def reread(**changes):
    # 模拟另一条外部复核记录，仅以独立断言为起点，不使用待验库。
    assertion = replace(ASSERTION, **changes)
    return replace(REVIEW, assertion=assertion, reviewed_hash=assertion.fingerprint)


def reverse_keys(value):
    if type(value) is dict:
        return {k: reverse_keys(v) for k, v in reversed(value.items())}
    return value


class LibraryReviewTests(unittest.TestCase):
    def test_x03_y10_verified_and_solved_snapshot(self):
        firmware = export()
        report = evaluate(firmware=firmware)
        self.assertEqual(report["status"], "CANDIDATE")
        self.assertEqual(report, evaluate(reverse_keys(LIB), firmware=firmware))
        hardware = report["hardware"]
        self.assertEqual(hardware["review"]["check_id"], "source.library")
        self.assertEqual(hardware["provenance"]["library"], hardware["assignment"]["library"])
        self.assertEqual(hardware["provenance"]["verifier"], s.LIBRARY_VERIFIER)
        self.assertEqual(hardware["provenance"]["review"], ASSERTION.fingerprint)
        self.assertEqual(hardware["review"]["input_hash"], report["firmware"]["expected_binding"]["review"])
        self.assertEqual(hardware["coverage"]["required"], hardware["coverage"]["asserted"])
        self.assertEqual(set(hardware["coverage"]["compared"]),
                         {"model", "package", "pad:1", "pad:2", "pad:3",
                          "mux:I2C.SCL", "mux:I2C.SDA", "mux:UART.TX"})
        self.assertEqual(hardware["coverage"]["required"]["mux:I2C.SDA"],
                         dict(gpio="x", pad="1", af=0, drive="od"))
        self.assertEqual(report["hardware_test"], "UNKNOWN")

    def test_no_replayed_or_repackaged_pass(self):
        firmware = export()
        for receipt in (PINOUT, replace(PINOUT, evidence=("artifact:" + ASSERTION.source.sha256,)),
                        verify()["receipt"], replace(verify()["receipt"], check_id="source.pinout")):
            wrapped = selection.ReviewedHardware(digest([LIB, AUX]), receipt)
            self.assertEqual(assess(reviewed=wrapped, firmware=firmware)["status"], "HOLD")
            self.assertEqual(evaluate(review=receipt, firmware=firmware)["status"], "HOLD")
        changed = deepcopy(LIB)
        changed["pads"].update({"1": ["y"], "2": ["x"]})
        old = selection.ReviewedHardware(digest([LIB, AUX]), PINOUT, REVIEW)
        report = assess(library=changed, reviewed=old, firmware=firmware)
        self.assertEqual((report["status"], report["hardware"]["status"]), ("HOLD", "STALE"))
        self.assertEqual(evaluate(changed, firmware=firmware)["status"], "REJECT")

    def test_t05_both_netlists_and_firmware_follow_wrong_pads(self):
        lib = deepcopy(LIB)
        lib["pads"].update({"1": ["y"], "2": ["x"]})
        wrong = resources.solve(SPEC, lib)
        self.assertEqual(resources.check_modes(wrong, lib, PROFILES)["status"], "PASS")
        pins = {item["pad"]: identity.Pin(item["net"]) for port in wrong["assignments"].values()
                for item in port["signals"].values()}

        def netlist(ref):
            part = identity.Component((), "42", "p", ref, "P2", pins)
            return identity.Snapshot("demo", {"p": "Sheet"}, {"data": "", "clock": "", "tx": ""}, (part,))

        self.assertEqual(identity.compare(netlist("A"), netlist("B"))["status"], "PASS")
        self.assertEqual(pins["1"].net_id, "clock")
        binding = assess()["firmware"]["expected_binding"]
        binding.update(capabilities=digest([lib, AUX]), assignment=wrong["execution_digest"],
                       review=verify(lib)["receipt"].input_hash)
        firmware = export(binding=binding)
        with patch.object(resources, "solve") as solver:
            result = evaluate(lib, firmware=firmware)
            solver.assert_not_called()
        self.assertEqual((result["status"], result["firmware"]["status"]), ("REJECT", "NOT_REQUESTED"))
        findings = {f["cause"]: f for f in result["hardware"]["review"]["findings"]}
        self.assertEqual(set(findings), {"pad:1", "pad:2", "mux:I2C.SCL", "mux:I2C.SDA"})
        self.assertEqual(json.loads(findings["mux:I2C.SDA"]["observed"])["pad"], "2")
        self.assertIn('"pad":"1"', findings["mux:I2C.SDA"]["expected_ref"])

    def test_y10_individual_facts_and_synchronized_af_export(self):
        for key, value, cause in (("device", "X-B", "model"), ("package", "P3", "package"),
                                  ("alias", "extra", "pad:1"), ("gpio", "y", "mux:I2C.SDA"),
                                  ("af", 4, "mux:I2C.SDA"), ("drive", "in", "mux:I2C.SDA"),
                                  ("instance", "UART2", "mux:UART.TX"), ("role", "RX", "mux:UART.TX")):
            with self.subTest(key=key):
                lib = deepcopy(LIB)
                bus = lib["functions"]["I2C"]
                firmware = None
                if key == "alias":
                    lib["pads"]["1"].append(value)
                elif key == "gpio":
                    bus["SDA"][0], bus["SCL"][0] = value, "x"
                elif key == "af":
                    bus["SDA"][1] = value
                    assignment = resources.solve(SPEC, lib)
                    profiles = deepcopy(PROFILES)
                    profiles["run"]["pins"]["x"][0] = value
                    self.assertEqual(resources.check_modes(assignment, lib, profiles)["status"], "PASS")
                    binding = assess()["firmware"]["expected_binding"]
                    binding.update(capabilities=digest([lib, AUX]), assignment=assignment["execution_digest"],
                                   review=verify(lib)["receipt"].input_hash)
                    firmware = export(binding=binding, profiles=profiles)
                elif key == "drive":
                    bus["SDA"][2] = value
                elif key == "instance":
                    lib["functions"][value] = lib["functions"].pop("UART")
                elif key == "role":
                    uart = lib["functions"]["UART"]
                    uart[value] = uart.pop("TX")
                else:
                    lib[key] = value
                result = evaluate(lib, firmware=firmware)
                self.assertEqual((result["status"], result["hardware"]["status"]), ("REJECT", "FAIL"))
                self.assertIn(cause, {f["cause"] for f in result["hardware"]["review"]["findings"]})

    def test_same_pad_multiple_aliases_and_instances(self):
        raw = b"X-A P2: 01=x/x2 I2C.SDA 0 od, ALT.TX=x2 4 out; 1=y I2C.SCL 0 od; 3=z UART.TX 1 out"
        source = replace(ASSERTION.source, sha256=sha256(raw).hexdigest())
        review = replace(reread(source=source, pads=(("01", ("x2", "x")), ("1", ("y",)), ("3", ("z",))),
                                functions=(("I2C", "SDA", "01", "x", 0, "od"),
                                           ("I2C", "SCL", "1", "y", 0, "od"),
                                           ("UART", "TX", "3", "z", 1, "out"),
                                           ("ALT", "TX", "01", "x2", 4, "out"))), artifact=raw)
        lib = deepcopy(LIB)
        lib["source"]["sha256"] = source.sha256
        lib["pads"] = {"01": ["x", "x2"], "1": ["y"], "3": ["z"]}
        lib["functions"]["ALT"] = {"TX": ["x2", 4, "out"]}
        result = evaluate(lib, review)
        self.assertEqual(result["hardware"]["status"], "PASS")
        self.assertIn("mux:ALT.TX", result["hardware"]["coverage"]["compared"])
        lib["functions"]["ALT"]["TX"][0] = "x"
        self.assertEqual(evaluate(lib, review)["status"], "REJECT")
        lib["functions"]["ALT"]["TX"][0] = "x2"
        lib["pads"]["01"].remove("x2")
        bad = verify(lib, review)["receipt"]
        self.assertEqual(assess_evidence(bad).effective_verdict, "FAIL")
        self.assertIn("pad:01", {f.cause for f in bad.findings})
        with self.assertRaises(ValueError):
            resources.solve(SPEC, lib)

    def test_stale_and_unavailable_inputs(self):
        for change in (dict(artifact=b"edited"), dict(verifier="old"), dict(reviewed_hash="0"*64),
                       dict(assertion=replace(ASSERTION, version="edited"))):
            report = evaluate(review=replace(REVIEW, **change))
            self.assertEqual((report["status"], report["hardware"]["status"]), ("HOLD", "STALE"))
        for key, value in (("pinout", "p.2"), ("revision", "2"), ("url", "https://other.invalid")):
            lib = deepcopy(LIB)
            lib["source"][key] = value
            report = evaluate(lib)
            self.assertEqual(report["hardware"]["assessment"]["validity"], "STALE")
            self.assertFalse(report["hardware"]["coverage"]["compared"])
        for review in (reread(scope="other"), reread(revision="r2"), reread(locator="p.2")):
            self.assertEqual(verify(review=review)["receipt"].verdict, "STALE")
        for review in (None, replace(REVIEW, withdrawn=True), replace(REVIEW, artifact=None),
                       replace(REVIEW, assertion=None), replace(REVIEW, reviewed_hash=None),
                       reread(lineage=("importer", "re-export")), reread(lineage=(digest(LIB),)),
                       replace(REVIEW, lineage=(ASSERTION.fingerprint,))):
            result = evaluate(review=review, firmware=export())
            self.assertEqual((result["status"], result["hardware"]["status"]), ("HOLD", "UNKNOWN"))
            self.assertFalse(result["hardware"]["coverage"]["compared"])

    def test_partial_assertion_and_confirmed_failure(self):
        partial = reread(functions=tuple(row for row in ASSERTION.functions if row[0] != "UART"))
        check = verify(review=partial)
        self.assertEqual(check["coverage"]["unasserted"], ("mux:UART.TX",))
        self.assertEqual(assess_evidence(check["receipt"]).coverage, "INCOMPLETE")
        self.assertEqual(evaluate(review=partial)["status"], "HOLD")
        self.assertEqual(evaluate(review=reread(complete=False))["status"], "HOLD")
        lib = deepcopy(LIB)
        lib["functions"]["I2C"]["SDA"][0] = "y"
        receipt = verify(lib, partial)["receipt"]
        self.assertTrue(receipt.gap)
        self.assertEqual(assess_evidence(receipt).effective_verdict, "FAIL")
        self.assertEqual(evaluate(lib, partial)["status"], "REJECT")
        with self.assertRaises(ValueError):
            resources.solve(SPEC, lib)

    def test_binding_changes_and_no_mutable_snapshot_race(self):
        original = verify()["receipt"]
        for review in (reread(version="review-2"), replace(REVIEW, lineage=("other",)),
                       replace(REVIEW, extraction_version="lib-2")):
            self.assertNotEqual(verify(review=review)["receipt"].input_hash, original.input_hash)
            self.assertEqual(evaluate(review=review, firmware=export())["reason"], "export_binding_mismatch")
        lib = deepcopy(LIB)
        solve = resources.solve
        firmware = export()

        def mutate_caller(spec, snapshot, budget):
            lib["pads"].update({"1": ["y"], "2": ["x"]})
            return solve(spec, snapshot, budget)

        with patch.object(resources, "solve", side_effect=mutate_caller):
            result = evaluate(lib, firmware=firmware)
        self.assertEqual(result["hardware"]["assignment"]["library"], digest(LIB))
        self.assertEqual(result["status"], "CANDIDATE")
        self.assertEqual(evaluate(lib, firmware=firmware)["status"], "REJECT")

    def test_r03a02_tx_gap_does_not_mask_two_current_wrong_pins(self):
        partial = reread(pads=(("3", ("z",)),), functions=(("UART", "TX", "3", "z", 1, "out"),),
                         complete=False, locator=ASSERTION.locator)
        swapped = deepcopy(LIB)
        swapped["pads"].update({"1": ["y"], "2": ["x"]})
        review = selection.ReviewedHardware(digest([swapped, AUX]), PIN_REVIEW, partial)
        firmware = export()
        with patch.object(resources, "solve") as solver:
            alone = assess(library=swapped, reviewed=replace(review, library_review=None))
            combined = assess(library=swapped, reviewed=review, firmware=firmware)
            solver.assert_not_called()
        for result in (alone, combined):
            self.assertEqual((result["status"], result["hardware"]["status"]), ("REJECT", "FAIL"))
            sources = result["hardware"]["reviews"]
            self.assertEqual(result["hardware"]["review"], sources["pinout"]["review"])
            self.assertEqual([f["cause"] for f in sources["pinout"]["review"]["findings"]], ["pin:1", "pin:2"])
            self.assertIn("review:" + PIN_REVIEW.reviewed_hash, sources["pinout"]["review"]["evidence"])
            self.assertEqual(sources["pinout"]["provenance"]["library"], digest(swapped))
        gap = combined["hardware"]["reviews"]["library"]
        self.assertEqual(gap["review"]["verdict"], "UNKNOWN")
        self.assertIn("pad:3", gap["coverage"]["compared"])
        self.assertEqual(gap["provenance"]["review"], partial.reviewed_hash)
        wrong = combined["hardware"]["reviews"]["pinout"]["review"]["findings"]
        self.assertEqual([json.loads(row["observed"]) for row in wrong], [["y"], ["x"]])
        self.assertEqual(assess(library=swapped, reviewed=replace(review, pinout=None))["status"], "HOLD")

    def test_r03a02_string_pins_01_and_1_with_ep_gap(self):
        raw = b"X-A P2: pad 01=x; pad 1=y; pad EP=GND"
        source = replace(ASSERTION.source, sha256=sha256(raw).hexdigest())
        pin_assertion = replace(PIN_ASSERTION, source=source, pads=(("01", ("x",)), ("1", ("y",)),
                                                                  ("EP", ("GND",))))
        only_gnd = replace(ASSERTION, source=source, pads=(("EP", ("GND",)),), functions=(), complete=False)
        lib = deepcopy(LIB)
        lib["source"]["sha256"] = source.sha256
        lib["pads"] = {"01": ["y"], "1": ["x"], "EP": ["GND"]}
        del lib["functions"]["UART"]  # 此 P2 合成变体无此复用。
        pins = replace(PIN_REVIEW, artifact=raw, assertion=pin_assertion,
                       reviewed_hash=pin_assertion.fingerprint)
        partial = replace(REVIEW, artifact=raw, assertion=only_gnd, reviewed_hash=only_gnd.fingerprint)
        review = selection.ReviewedHardware(digest([lib, AUX]), pins, partial)
        report = assess(library=lib, reviewed=review)
        self.assertEqual((report["status"], report["hardware"]["status"]), ("REJECT", "FAIL"))
        both = report["hardware"]["reviews"]
        self.assertEqual(both["library"]["review"]["verdict"], "UNKNOWN")
        self.assertEqual(both["library"]["coverage"]["asserted"]["pad:EP"], ("GND",))
        self.assertEqual([f["cause"] for f in both["pinout"]["review"]["findings"]], ["pin:01", "pin:1"])
        self.assertEqual(len({f["cause"] for f in both["pinout"]["review"]["findings"]}), 2)

    def test_r03a02_rechecks_not_legacy_fail_replay_and_full_positive(self):
        swapped = deepcopy(LIB)
        swapped["pads"].update({"1": ["y"], "2": ["x"]})
        old = s.verify_library_pinout("r1", "group-A", library=swapped, review=PIN_REVIEW)["receipt"]
        self.assertEqual(old.verdict, "FAIL")
        caps = digest([LIB, AUX])
        report = assess(reviewed=selection.ReviewedHardware(caps, old, REVIEW))
        self.assertEqual((report["status"], report["hardware"]["status"]), ("HOLD", "UNKNOWN"))
        pinout = report["hardware"]["reviews"]["pinout"]
        self.assertEqual(pinout["archived"]["verdict"], "FAIL")
        self.assertFalse(pinout["review"]["findings"])
        self.assertIn("重新核对", pinout["review"]["gap"])
        self.assertTrue(pinout["recheck_required"])
        # 改正后的当前库经同一独立脚序断言重验，旧坏库 FAIL 不会被缓存。
        both = selection.ReviewedHardware(caps, PIN_REVIEW, REVIEW)
        report = assess(reviewed=both)
        self.assertEqual(report["hardware"]["reviews"]["pinout"]["review"]["verdict"], "PASS")
        binding = report["firmware"]["expected_binding"]
        self.assertEqual(assess(reviewed=both, firmware=export(binding=binding))["status"], "CANDIDATE")
        partial = reread(pads=(("3", ("z",)),), functions=(("UART", "TX", "3", "z", 1, "out"),),
                         complete=False)
        for full in (None, partial):
            report = assess(reviewed=replace(both, library_review=full), firmware=export(binding=binding))
            self.assertEqual((report["status"], report["hardware"]["status"]), ("HOLD", "UNKNOWN"))

    def test_r03a02_each_evidence_keeps_its_own_freshness_and_coverage(self):
        lib = deepcopy(LIB)
        lib["pads"].update({"1": ["y"], "2": ["x"]})
        caps = digest([lib, AUX])
        partial = reread(pads=(("3", ("z",)),), functions=(), complete=False)
        for field, value in (("revision", "r0"), ("scope", "other"), ("locator", "p.2")):
            wrong_assertion = replace(PIN_ASSERTION, **{field: value})
            pins = replace(PIN_REVIEW, assertion=wrong_assertion, reviewed_hash=wrong_assertion.fingerprint)
            report = assess(library=lib, reviewed=selection.ReviewedHardware(caps, pins, partial))
            self.assertEqual((report["status"], report["hardware"]["status"]), ("HOLD", "STALE"))
            self.assertFalse(report["hardware"]["review"]["findings"])
        withdrawn_pins = replace(PIN_REVIEW, withdrawn=True)
        report = assess(library=lib, reviewed=selection.ReviewedHardware(caps, withdrawn_pins, partial))
        self.assertEqual((report["status"], report["hardware"]["status"]), ("HOLD", "UNKNOWN"))
        self.assertFalse(report["hardware"]["review"]["findings"])
        for other in (replace(partial, withdrawn=True), replace(partial, verifier="obsolete"), REVIEW):
            report = assess(library=lib, reviewed=selection.ReviewedHardware(caps, PIN_REVIEW, other))
            self.assertEqual((report["status"], report["hardware"]["status"]), ("REJECT", "FAIL"))
            reports = report["hardware"]["reviews"]
            self.assertTrue(reports["pinout"]["review"]["findings"])
            self.assertEqual(reports["library"]["provenance"]["review"], other.reviewed_hash)
            self.assertEqual(reports["library"]["provenance"]["withdrawn"], other.withdrawn)
        # 复用事实坏到不能解码时，物理脚的有效证据仍不丢失。
        lib["functions"]["I2C"]["SDA"][1] = None
        caps = digest([lib, AUX])
        report = assess(library=lib, reviewed=selection.ReviewedHardware(caps, PIN_REVIEW, REVIEW))
        self.assertEqual((report["status"], report["hardware"]["status"]), ("REJECT", "FAIL"))

    def test_solver_report_bound_to_a_different_library(self):
        changed = deepcopy(LIB)
        changed["pads"].update({"1": ["y"], "2": ["x"]})
        assignment = resources.solve(SPEC, changed)
        firmware = export()
        with patch.object(resources, "solve", return_value=assignment):
            report = evaluate(firmware=firmware)
        self.assertEqual((report["hardware"]["status"], report["status"]), ("STALE", "HOLD"))
        self.assertEqual(report["firmware"]["status"], "NOT_REQUESTED")

    def test_no_ambiguous_or_coerced_assertion(self):
        lib = deepcopy(LIB)
        lib["pads"][1] = lib["pads"].pop("1")
        self.assertEqual(verify(lib)["receipt"].verdict, "UNKNOWN")
        self.assertEqual(assess(library=lib)["status"], "HOLD")
        for fields in (dict(pads=((1, ("x",)),)), dict(pads=(("1", ("x", "x")),)),
                       dict(pads=(("1", ("x",)), ("2", ("x",)))),
                       dict(functions=ASSERTION.functions * 2), dict(lineage=()),
                       dict(functions=(("I2C", "SDA", "1", "x", True, "od"),)),
                       dict(functions=(("I2C", "SDA", "2", "x", 0, "od"),))):
            with self.assertRaises(ValueError):
                replace(ASSERTION, **fields)
