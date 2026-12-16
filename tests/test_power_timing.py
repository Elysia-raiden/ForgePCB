"""仅验证合成模型上的复位/时钟/电源判据，不是物理证据。"""
from dataclasses import replace
import unittest

from forgepcb import power_timing as p
from forgepcb.receipts import ReceiptLog
from forgepcb.source_checks import Source


COLD = p.Case("cold", "base", (("load", "light"), ("temp", 0)))
WARM = p.Case("warm", "battery", (("battery", True),))
POWER = p.Event("rail", "rail_stable", low_mv=1000, high_mv=2000, hold_us=100)
RESET = p.Event("reset_n", "rise")
CLOCK = p.Event("ready", "rise")
COLD_RULE = p.Delay("cold-release", "cold", POWER, RESET, 500, 800, (("reset_n", False),))
WARM_RULE = p.Delay("warm-release", "warm", CLOCK, RESET, 20, 40,
                    (("battery_present", True), ("reset_n", False)))
COLD_TRACE = p.Trace(COLD, (("rail", 0), ("reset_n", False)),
                     ((2900, "rail", 1000), (3500, "reset_n", True)), 3700)
WARM_TRACE = p.Trace(WARM, (("battery_present", True), ("ready", False), ("reset_n", False)),
                     ((30, "ready", True), (50, "reset_n", True)), 100)


def source(kind, subject, **changes):
    args = dict(revision="r1", scope="sequence-A", subject_hash=subject.fingerprint,
                origin=kind, reviewer=kind + "-reviewer",
                source=Source(kind + "-original", "v1", ("a" if kind == "requirement" else "b") * 64),
                locator="synthetic-row", lineage=(kind + "-procedure",), complete=True)
    return p.Review(**(args | changes))


def run(*, modes=("cold", "warm"), cases=(COLD, WARM), rules=(COLD_RULE, WARM_RULE),
        traces=(COLD_TRACE, WARM_TRACE), **changes):
    setup = dict(modes=modes, cases=cases, rules=rules, traces=traces,
                 requirement_reviews={(r.mode, r.id): source("requirement", r) for r in rules},
                 circuit_reviews={t.case.key: source("circuit", t) for t in traces},
                 complete=True, budget=100)
    return p.verify("r1", "sequence-A", **(setup | changes))


class PowerTimingTests(unittest.TestCase):
    def test_y13_exact_delay_boundaries_and_receipt(self):
        result = run()
        self.assertEqual(result["receipt"].verdict, "PASS")
        cold, warm = result["comparisons"]
        self.assertEqual((cold["start_us"], cold["end_us"], cold["delay_us"], cold["margin_us"]),
                         (3000, 3500, 500, 0))
        self.assertEqual((warm["delay_us"], warm["margin_us"]), (20, 0))
        self.assertEqual(result["hardware"], "UNKNOWN")
        same = run(modes=("warm", "cold"), cases=(WARM, COLD), rules=(WARM_RULE, COLD_RULE),
                   traces=(WARM_TRACE, COLD_TRACE))
        self.assertEqual(result, same)
        log = ReceiptLog("r1", [result["receipt"].key])
        log.record(result["receipt"])
        self.assertEqual(log.page()["verdict"], "PASS")

    def test_y13_reachable_failure_replays_witness(self):
        early = replace(COLD_TRACE, changes=((2900, "rail", 1000), (3300, "reset_n", True)))
        result = run(traces=(early, WARM_TRACE))
        receipt = result["receipt"]
        self.assertEqual(receipt.verdict, "FAIL")
        finding, = receipt.findings
        self.assertEqual((finding.mode, finding.objects, finding.margin, finding.unit),
                         ("cold", ("rail", "reset_n"), -200, "us"))
        self.assertIn("requirement-original", finding.expected_ref)
        self.assertIn("trace:" + early.fingerprint, receipt.evidence)
        cold, _ = result["comparisons"]
        self.assertEqual((cold["delay_us"], cold["mechanical"]), (300, "FAIL"))
        self.assertEqual(cold["witness"]["case"]["conditions"], COLD.conditions)
        self.assertEqual(cold["witness"]["changes"], early.changes)

    def test_y13_no_cross_case_extrema_or_unbound_cases(self):
        heavy = p.Case("cold", "corner", (("load", "heavy"), ("temp", 0)))
        later = replace(COLD_TRACE, case=heavy,
                        changes=((3300, "rail", 1000), (3900, "reset_n", True)), until_us=4000)
        result = run(cases=(COLD, WARM, heavy), traces=(COLD_TRACE, WARM_TRACE, later))
        self.assertEqual(result["receipt"].verdict, "PASS")  # 3500−3400 是非法拼接。
        wrong = replace(COLD_TRACE, case=replace(COLD, conditions=(("load", "other"), ("temp", 0))))
        self.assertIn(("cold", "base", None, "joint_condition_mismatch"),
                      run(traces=(wrong, WARM_TRACE))["coverage"])

    def test_y08_missing_same_source_and_disputed_review(self):
        early = replace(COLD_TRACE, changes=((2900, "rail", 1000), (3300, "reset_n", True)))
        req = source("requirement", COLD_RULE)
        options = {WARM.key: source("circuit", WARM_TRACE)}
        for proof, detail in [(None, "missing_review"),
                              (source("circuit", early, reviewer=req.reviewer), "not_independent"),
                              (source("circuit", early, source=req.source), "not_independent"),
                              (source("circuit", early, lineage=req.lineage), "not_independent"),
                              (source("circuit", early, lineage=(req.subject_hash,)), "not_independent"),
                              (source("circuit", COLD_TRACE), "review_disagreement"),
                              (source("circuit", early, revision="r0"), "review_disagreement"),
                              (source("circuit", early, complete=False), "incomplete_review"),
                              (source("circuit", early, withdrawn=True), "incomplete_review")]:
            with self.subTest(detail=detail, proof=proof):
                evidence = options if proof is None else options | {COLD.key: proof}
                result = run(traces=(early, WARM_TRACE), circuit_reviews=evidence)
                self.assertIn(("cold", "base", "cold-release", detail), result["coverage"])
                self.assertEqual(result["receipt"].verdict, "UNKNOWN")
                self.assertEqual(result["comparisons"][0]["mechanical"], "FAIL")

    def test_source_threshold_cannot_be_silently_relaxed(self):
        lower = replace(COLD_RULE, min_us=300)
        inputs = {("cold", "cold-release"): source("requirement", COLD_RULE),
                  ("warm", "warm-release"): source("requirement", WARM_RULE)}
        report = run(rules=(lower, WARM_RULE), requirement_reviews=inputs)
        self.assertEqual(report["receipt"].verdict, "UNKNOWN")
        self.assertIn(("cold", "base", "cold-release", "review_disagreement"), report["coverage"])

    def test_t08_warm_start_prerequisite_and_clock_failure(self):
        dead_battery = replace(WARM_TRACE, initial=(("battery_present", False), ("ready", False),
                                                  ("reset_n", False)))
        result = run(traces=(COLD_TRACE, dead_battery))
        self.assertEqual(result["receipt"].verdict, "UNKNOWN")
        self.assertIn(("warm", "battery", "warm-release", "precondition_unproved"), result["coverage"])
        late_reset = replace(WARM_TRACE, changes=((30, "ready", True), (80, "reset_n", True)))
        result = run(traces=(COLD_TRACE, late_reset))
        finding, = result["receipt"].findings
        self.assertEqual((finding.mode, finding.cause, finding.margin), ("warm", "above_max", -10))

    def test_transient_or_repeated_events_are_not_pass(self):
        for changes in [((2900, "rail", 1000), (3000, "rail", 0), (3500, "reset_n", True)),
                        ((2900, "rail", 999), (3500, "reset_n", True)),
                        ((2900, "rail", 1000), (3400, "reset_n", True), (3500, "reset_n", False),
                         (3600, "reset_n", True))]:
            with self.subTest(changes=changes):
                trace = replace(COLD_TRACE, changes=changes)
                result = run(traces=(trace, WARM_TRACE))
                self.assertEqual(result["receipt"].verdict, "UNKNOWN")
                self.assertIn(("cold", "base", "cold-release", "unproved_or_repeated_event"),
                              result["coverage"])

    def test_no_empty_modes_or_timeout_as_pass(self):
        for options, code in [(dict(cases=(COLD,), traces=(COLD_TRACE,)), "missing_cases"),
                              (dict(rules=(COLD_RULE,)), "missing_rules"),
                              (dict(traces=(COLD_TRACE,)), "missing_trace"),
                              (dict(complete=False), "coverage_incomplete"),
                              (dict(budget=0), "timeout")]:
            with self.subTest(options=options):
                result = run(**options)
                self.assertEqual(result["receipt"].verdict, "UNKNOWN")
                self.assertTrue(any(row[-1] == code for row in result["coverage"]))

    def test_independent_failure_not_hidden_by_other_gap(self):
        early = replace(COLD_TRACE, changes=((2900, "rail", 1000), (3300, "reset_n", True)))
        result = run(traces=(early,))
        self.assertEqual(result["receipt"].verdict, "FAIL")
        self.assertIn(("warm", "battery", None, "missing_trace"), result["coverage"])

    def test_strict_input_domain(self):
        with self.assertRaises(ValueError):
            replace(COLD_TRACE, changes=((2900, "rail", True),))
        with self.assertRaises(ValueError):
            replace(COLD_TRACE, changes=((2900, "rail", 1000), (2900, "rail", 2000)))
        with self.assertRaises(ValueError):
            replace(POWER, hold_us=0)
        with self.assertRaises(ValueError):
            replace(COLD_RULE, min_us=801)
        with self.assertRaises(ValueError):
            run(modes=())
