"""全部为合成资料；双网表相符不证明生成它们的库正确。"""
from dataclasses import replace
from hashlib import sha256
import unittest

from forgepcb import identity
from forgepcb.receipts import ReceiptLog
from forgepcb.source_checks import PinTable, Source, verify


RAW = b"Demo issue B\r\nX-A, P2: 01 -> CLK, 1 -> DATA\r\n"
SOURCE = Source("demo-manual", "B", sha256(RAW).hexdigest())
ASSERTION = PinTable(SOURCE, "part:42", "review-1", "p.1", ("independent-reading",),
                     "X-A", "P2", (("01", "CLK"), ("1", "DATA")), True)
REVIEWED = ASSERTION.fingerprint
LIBRARY = PinTable(SOURCE, "part:42", "parser-3", "p.1 table", ("parser", "library"),
                   "X-A", "P2", (("1", "DATA"), ("01", "CLK")), True)


def check(**changes):
    options = dict(revision="r1", scope="part:42", artifact=RAW, extraction=LIBRARY,
                   assertion=ASSERTION, reviewed_hash=REVIEWED, withdrawn=False)
    return verify(**(options | changes))


def netlist(table, ref):
    pins = {pad: identity.Pin(signal) for pad, signal in table.pins}
    part = identity.Component((), "42", "p", ref, table.package, pins)
    return identity.Snapshot("demo", {"p": "Sheet"}, {"CLK": "", "DATA": ""}, (part,))


class SourceChecks(unittest.TestCase):
    def test_shared_swap_and_withdrawal(self):
        good = check()
        self.assertEqual(good.verdict, "PASS")
        swapped = replace(LIBRARY, pins=(("01", "DATA"), ("1", "CLK")))
        same = identity.compare(netlist(swapped, "A"), netlist(swapped, "B"))
        self.assertEqual(same["status"], "PASS")
        bad = check(extraction=swapped)
        self.assertEqual(bad.verdict, "FAIL")
        self.assertEqual([f.cause for f in bad.findings], ["pin:01", "pin:1"])
        self.assertEqual(len({f.finding_id for f in bad.findings}), 2)
        self.assertEqual(bad.findings[0].observed, '"DATA"')
        self.assertIn('"CLK"', bad.findings[0].expected_ref)
        self.assertEqual(bad.evidence, ("artifact:" + sha256(RAW).hexdigest(),
                                        "extraction:" + swapped.fingerprint,
                                        "assertion:" + REVIEWED, "review:" + REVIEWED))
        self.assertNotEqual(good.input_hash, bad.input_hash)
        self.assertEqual(ASSERTION.fingerprint, REVIEWED)
        self.assertEqual(SOURCE.sha256, sha256(RAW).hexdigest())
        log = ReceiptLog("r1", [good.key])
        log.record(bad)
        self.assertEqual(log.page()["verdict"], "FAIL")
        log.revise("r2")
        missing = check(revision="r2", extraction=swapped, withdrawn=True)
        log.record(missing)
        self.assertEqual(missing.verdict, "UNKNOWN")
        self.assertEqual(log.page()["verdict"], "UNKNOWN")

    def test_model_suffix_package_and_complete_coverage(self):
        for changes, cause in [({"model": "X-B"}, "model"), ({"package": "P3"}, "package"),
                               ({"pins": (("01", "CLK"),)}, "pin:1"),
                               ({"pins": LIBRARY.pins + (("EP", "NC"),)}, "pin:EP")]:
            with self.subTest(cause=cause):
                report = check(extraction=replace(LIBRARY, **changes))
                self.assertEqual(report.verdict, "FAIL")
                self.assertEqual([f.cause for f in report.findings], [cause])
                self.assertEqual(report.findings[0].severity, "blocking")

    def test_missing_tampered_or_wrong_source(self):
        for changes in [dict(artifact=None), dict(artifact=b""), dict(artifact=RAW.rstrip()),
                        dict(assertion=None), dict(extraction=None), dict(reviewed_hash=None),
                        dict(reviewed_hash="a"*64), dict(scope="part:43"),
                        dict(assertion=replace(ASSERTION, model="X-B")),
                        dict(extraction=replace(LIBRARY, scope="part:43")),
                        dict(extraction=replace(LIBRARY, source=replace(SOURCE, revision="C")))]:
            with self.subTest(changes=changes):
                report = check(**changes)
                self.assertEqual(report.verdict, "UNKNOWN")
                self.assertTrue(report.gap)
                self.assertFalse(report.findings)

    def test_relabelled_or_transitively_shared_assertions(self):
        for table in [LIBRARY, replace(ASSERTION, lineage=("parser", "different-export")),
                      replace(ASSERTION, lineage=(LIBRARY.fingerprint,))]:
            report = check(assertion=table, reviewed_hash=table.fingerprint)
            self.assertEqual(report.verdict, "UNKNOWN")
            self.assertIn("自证", report.gap)

    def test_partial_evidence(self):
        partial = replace(ASSERTION, complete=False, pins=(("01", "CLK"),))
        options = dict(assertion=partial, reviewed_hash=partial.fingerprint)
        self.assertEqual(check(**options).verdict, "UNKNOWN")
        self.assertEqual(check(extraction=replace(LIBRARY, complete=False)).verdict, "UNKNOWN")
        conflict = replace(LIBRARY, pins=(("01", "OTHER"), ("1", "DATA")))
        report = check(extraction=conflict, **options)
        self.assertEqual(report.verdict, "FAIL")
        self.assertTrue(report.gap)
        self.assertEqual([f.cause for f in report.findings], ["pin:01"])

    def test_order_and_version_binding(self):
        changed = replace(LIBRARY, pins=LIBRARY.pins[::-1], lineage=LIBRARY.lineage[::-1])
        self.assertEqual(check(extraction=changed), check())
        for field in ("version", "locator"):
            self.assertNotEqual(check(extraction=replace(LIBRARY, **{field: "new"})).input_hash,
                                check().input_hash)
            self.assertEqual(check(assertion=replace(ASSERTION, **{field: "new"})).verdict,
                             "UNKNOWN")

    def test_malformed_tables(self):
        for changes in [dict(pins=()), dict(pins=((1, "CLK"),)), dict(pins=(("1", ""),)),
                        dict(pins=(("1", "CLK"), ("1", "DATA"))), dict(lineage=()),
                        dict(lineage=("same", "same")), dict(complete=1), dict(locator=" ")]:
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                replace(LIBRARY, **changes)
