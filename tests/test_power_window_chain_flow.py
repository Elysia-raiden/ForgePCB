"""Actual modeled power windows through the existing CheckResult evidence gate.

The synthetic trace schedule is fixed independently. This is not a graph
solver, a simulation-to-trace bridge, or hardware evidence.
"""
from dataclasses import replace
from fractions import Fraction
import json
import unittest
from unittest.mock import patch

from forgepcb import circuit_evidence, power_timing as timing, receipts

if __package__:
    from . import test_circuit_evidence as circuit_fixture
    from . import test_power_timing as timing_fixture
else:
    import test_circuit_evidence as circuit_fixture
    import test_power_timing as timing_fixture


REVISION = "r1"
SCOPE = "sequence-A"
KEY = "power.timing", SCOPE
REQUIRED_WITH_MODEL = KEY, (circuit_evidence.CHECK_ID, circuit_fixture.CASE.scope)
WINDOW = timing.Case("startup", "nominal", (("battery", True),))
SIM_ONLY = timing.Case("maintenance", "no-modeled-window", (("source", "separate-simulation"),))
RAIL = timing.Event("rail", "rail_stable", 1700, 1900, 100)
RESET = timing.Event("reset_n", "rise")
CLOCK = timing.Event("clock_ready", "rise")


def trace(reset=1320):
    # Single-source synthetic schedule, not extracted from the verifier.
    return timing.Trace(WINDOW, (("rail", 0), ("reset_n", False), ("clock_ready", False)),
                        ((1000, "rail", 1800), (reset, "reset_n", True), (1500, "clock_ready", True)), 1600)


def rule(name, first, last, low, high, *, mode=WINDOW.mode):
    return timing.Delay(name, mode, first, last, low, high)


def verified(rules, traces, *, cases=(WINDOW,), complete=True):
    modes = tuple(sorted({case.mode for case in cases}))
    return timing.verify(
        REVISION, SCOPE, modes=modes, cases=cases, rules=rules, traces=traces, complete=complete, budget=100,
        requirement_reviews={(r.mode, r.id): timing_fixture.source("requirement", r) for r in rules},
        circuit_reviews={t.case.key: timing_fixture.source("circuit", t) for t in traces})


def exact_units(milliseconds, volts):
    """Fixture conversion independent of the code under test (which takes µs, mV)."""
    time = Fraction(milliseconds) * 1000
    voltage = Fraction(volts) * 1000
    assert time.denominator == voltage.denominator == 1
    return time.numerator, voltage.numerator


def actual_gate(*originals, revision=REVISION, required=(KEY,)):
    log = receipts.ReceiptLog(revision, required)
    for result in originals:
        log.record(result)
    return log.page(limit=50)


def first_conflict(events_by_name, windows):
    """Independent oracle for this fixture's single-edge, closed integer windows.

    An early end violates its lower bound when it occurs. A late end violates
    its upper bound at the first integer instant after the deadline, even if
    the later observed edge lets the actual verifier report a concrete delta.
    This dates the conflict on the completed fixture, not online detection.
    """
    violations = []
    for window in windows:
        start, end = events_by_name[window.start], events_by_name[window.end]
        if window.min_us is not None and end < start + window.min_us:
            violations.append((end, window.id, "below_min", end - start - window.min_us))
        if window.max_us is not None and end > start + window.max_us:
            violations.append((start + window.max_us + 1, window.id, "above_max", start + window.max_us - end))
    return min(violations) if violations else None


class PowerWindowChainTests(unittest.TestCase):
    def assert_actual_first(self, result, windows, expected):
        original = result["receipt"]
        page = actual_gate(original)
        self.assertEqual(page["verdict"], "FAIL", "receipt gate lost the confirmed violation")
        by_rule = {item["rule"]: item for item in page["items"]}
        self.assertIn(expected[1], by_rule, "receipt gate lost the first independently timed violation")
        observed = {r["rule"]: r for r in result["comparisons"]}
        # Use only issues actually retained by the real gate, not every
        # candidate window or an ordering of verdict strings/margin sizes.
        events = {}
        relevant = []
        for window in windows:
            if window.id in by_rule:
                row = observed[window.id]
                for event, observed_at in ((window.start, row["start_us"]), (window.end, row["end_us"])):
                    self.assertEqual(events.setdefault(event, observed_at), observed_at)
                relevant.append(window)
        self.assertEqual(first_conflict(events, relevant), expected)
        finding = by_rule[expected[1]]
        self.assertEqual((finding["cause"], finding["margin"], finding["unit"]),
                         (expected[2], expected[3], "us"))
        self.assertEqual(json.loads(finding["observed"])["delay_us"], observed[expected[1]]["delay_us"])
        self.assertEqual(receipts.assess_evidence(original, revision=REVISION, key=KEY).effective_verdict, "FAIL")

    def test_two_overlapping_closed_windows_and_exact_equivalent_units(self):
        a = rule("min-lower", RAIL, RESET, 200, 300)
        b = rule("max-upper", RAIL, RESET, 250, 400)
        # Both exact endpoints of [250, 300] pass. Opposite numeric/bit
        # conventions may not be mixed into the already normalized API.
        for reset in (1350, 1400):
            with self.subTest(reset=reset):
                local = trace(reset)
                self.assertIsNone(first_conflict({RAIL: 1100, RESET: reset}, (a, b)))
                native = verified((a, b), (local,))
                time, level = exact_units(Fraction(reset, 1000), "1.8")
                low, low_level = exact_units("0.25", "1.7")
                hold, high_level = exact_units("0.1", "1.9")
                material = replace(RAIL, low_mv=low_level, high_mv=high_level, hold_us=hold)
                other = (replace(a, start=material), replace(b, start=material, min_us=low))
                from_scaled_fixture = replace(local, changes=((1000, "rail", level), (time, "reset_n", True),
                                                              (1500, "clock_ready", True)))
                self.assertEqual(native, verified(tuple(reversed(other)), (from_scaled_fixture,)))
                self.assertEqual(actual_gate(native["receipt"])["verdict"], "PASS")
                self.assertEqual(native["hardware"], "UNKNOWN")
        for invalid in (0.25, "0.25 ms", True):
            with self.assertRaises(ValueError):
                replace(b, min_us=invalid)
        for invalid in (1.7, "1.7 V", False):
            with self.assertRaises(ValueError):
                replace(RAIL, low_mv=invalid)
        with self.assertRaises(ValueError):
            replace(b, min_us=401)  # crossed bounds within a single invalid declaration
        with self.assertRaises(ValueError):
            replace(local, changes=((1.0, "rail", 1800),))  # never guess the time base

    def test_crossed_windows_earliest_deadline_and_actual_gate_fault(self):
        # Separate individually valid constraints for the same event pair,
        # with no common delay. The witness is the actual jointly modeled
        # trace, not a claim to solve the unconstrained circuit.
        windows = (rule("first-min", RAIL, RESET, 250, 600),
                   rule("other-clock", RAIL, CLOCK, 100, 350),
                   rule("upper-deadline", RAIL, RESET, 100, 200))
        expected = first_conflict({RAIL: 1100, RESET: 1320, CLOCK: 1500}, windows)
        self.assertEqual(expected, (1301, "upper-deadline", "above_max", -20))
        report = verified(windows, (trace(),))
        self.assert_actual_first(report, windows, expected)
        self.assertEqual(set(f.rule for f in report["receipt"].findings),
                         {"first-min", "other-clock", "upper-deadline"})

        # Intentional single gate fault: omit the earliest bound's finding
        # during the real ReceiptLog intake, while leaving other actual
        # violations. A test that only checked FAIL would still pass.
        real_record = receipts.ReceiptLog.record

        def lose_first(log, original):
            remaining = tuple(f for f in original.findings if f.rule != expected[1])
            return real_record(log, replace(original, findings=remaining))

        with patch.object(receipts.ReceiptLog, "record", lose_first):
            self.assertEqual(actual_gate(report["receipt"])["verdict"], "FAIL")
            with self.assertRaisesRegex(AssertionError, "lost the first independently timed violation"):
                self.assert_actual_first(report, windows, expected)

    def test_observed_cycle_is_a_real_violation_repeated_edge_without_proof_is_not(self):
        one = timing.Event("enable", "rise")
        two = timing.Event("clock", "rise")
        three = timing.Event("release", "rise")
        schedule = timing.Trace(WINDOW, (("enable", False), ("clock", False), ("release", False)),
                                ((100, "enable", True), (120, "clock", True), (140, "release", True)), 200)
        windows = (rule("advance-clock", one, two, 10, 50), rule("advance-release", two, three, 10, 50),
                   rule("cycle-back", three, one, 1, 50))
        expected = first_conflict({one: 100, two: 120, three: 140}, windows)
        self.assertEqual(expected, (100, "cycle-back", "below_min", -41))
        self.assert_actual_first(verified(windows, (schedule,)), windows, expected)
        only_repeated = (windows[0],)
        repeated = replace(schedule, changes=schedule.changes + ((160, "enable", False), (180, "enable", True)))
        out = verified(only_repeated, (repeated,))
        self.assertEqual(out["comparisons"][0]["mechanical"], "UNKNOWN")
        self.assertIn((WINDOW.mode, WINDOW.id, only_repeated[0].id, "unproved_or_repeated_event"), out["coverage"])
        self.assertEqual(actual_gate(out["receipt"])["verdict"], "UNKNOWN")
        self.assertEqual(actual_gate(verified(windows, ())["receipt"])["verdict"], "UNKNOWN")

    def test_missing_or_unstable_rail_never_becomes_a_confirmed_pass(self):
        target = (rule("correct-reset", RAIL, RESET, 100, 500),)
        normal = trace()
        self.assertEqual(actual_gate(verified(target, (normal,))["receipt"])["verdict"], "PASS")
        # Missing actual rail = unevaluable. A rail leaving its allowed band
        # exactly when the hold would expire provides no stable event either.
        missing = replace(normal, initial=(("reset_n", False), ("clock_ready", False)),
                          changes=tuple(row for row in normal.changes if row[1] != "rail"))
        slips = replace(normal, changes=normal.changes + ((1100, "rail", 0),))
        for record in (missing, slips):
            with self.subTest(record=record):
                report = verified(target, (record,))
                self.assertEqual(report["comparisons"][0]["mechanical"], "UNKNOWN")
                self.assertIn((WINDOW.mode, WINDOW.id, target[0].id, "unproved_or_repeated_event"), report["coverage"])
                self.assertEqual(actual_gate(report["receipt"])["verdict"], "UNKNOWN")

    def test_missing_true_simulation_model_does_not_hide_independent_failure(self):
        good_models = circuit_fixture.prepare()
        good = circuit_evidence.observe(good_models, circuit_fixture.stub(good_models))["receipt"]
        bad_unit = circuit_evidence.observe(
            good_models, circuit_fixture.stub(good_models, voltage_unit="V"))["receipt"]
        self.assertEqual((bad_unit.verdict, bad_unit.gap), ("UNKNOWN", "units_mismatch"))
        gap_model = circuit_fixture.prepare(models=circuit_fixture.MODELS[:-1])
        self.assertIn("model:sink", gap_model.request.missing)
        self.assertEqual(gap_model.request.wait_reason, "waiting_for_inputs")
        unavailable = circuit_evidence.observe(gap_model, None)["receipt"]
        self.assertEqual((unavailable.verdict, unavailable.gap), ("UNKNOWN", "model:sink"))
        self.assertNotEqual(unavailable.key, KEY)
        self.assertEqual(good.verdict, "PASS")

        # Sampled-circuit evidence is a separate required slot. No sampled
        # waveform is promoted to a power-window trace or allowed to hide an
        # already observed, genuinely independent violation.
        target = rule("late-reset", RAIL, RESET, 300, 500)
        absent = rule("unmodeled", CLOCK, RESET, 0, 500, mode=SIM_ONLY.mode)
        broken = verified((target, absent), (trace(),), cases=(WINDOW, SIM_ONLY))
        self.assertIn((SIM_ONLY.mode, SIM_ONLY.id, None, "missing_trace"), broken["coverage"])
        power = broken["receipt"]
        self.assertEqual((power.verdict, receipts.assess_evidence(power, revision=REVISION, key=KEY).coverage),
                         ("FAIL", "INCOMPLETE"))
        for paired in (good, unavailable, bad_unit):
            gate = actual_gate(power, paired, required=REQUIRED_WITH_MODEL)
            self.assertEqual(gate["verdict"], "FAIL")
            self.assertEqual(gate["items"][0]["rule"], target.id)
        sound = verified((replace(target, min_us=200),), (trace(),))["receipt"]
        self.assertEqual(actual_gate(sound, good, required=REQUIRED_WITH_MODEL)["verdict"], "PASS")
        self.assertEqual(actual_gate(sound, unavailable, required=REQUIRED_WITH_MODEL)["verdict"], "UNKNOWN")
        self.assertEqual(actual_gate(sound, bad_unit, required=REQUIRED_WITH_MODEL)["verdict"], "UNKNOWN")
        self.assertEqual(actual_gate(sound, required=REQUIRED_WITH_MODEL)["missing"], 1)
        self.assertEqual(actual_gate(sound, required=REQUIRED_WITH_MODEL)["verdict"], "UNKNOWN")

    def test_partial_pass_and_stale_receipts_never_close_through_gate(self):
        windows = (rule("limited", RAIL, RESET, 200, 400),)
        complete = verified(windows, (trace(),))["receipt"]
        incomplete = verified(windows, (trace(),), complete=False)
        self.assertEqual((incomplete["comparisons"][0]["mechanical"], incomplete["receipt"].verdict),
                         ("PASS", "UNKNOWN"))
        self.assertTrue(incomplete["receipt"].gap)
        self.assertEqual(actual_gate(incomplete["receipt"])["verdict"], "UNKNOWN")
        # Deliberately malformed evidence assertion: a measured PASS with
        # a stated coverage gap remains inadmissible at the actual gate.
        candidate = replace(complete, gap=incomplete["receipt"].gap)
        actual = receipts.assess_evidence(candidate, revision=REVISION, key=KEY)
        self.assertEqual((actual.reported_verdict, actual.coverage, actual.effective_verdict),
                         ("PASS", "INCOMPLETE", "UNKNOWN"))
        self.assertEqual(actual_gate(candidate)["verdict"], "UNKNOWN")
        self.assertEqual(actual_gate(complete, revision="newly-bound-revision")["verdict"], "UNKNOWN")
        with self.assertRaises(ValueError):
            receipts.ReceiptLog(REVISION, (KEY,)).record(replace(complete, scope="another-window"))


if __name__ == "__main__":
    unittest.main()
