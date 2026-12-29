"""Synthetic contract tests for the bounded, ideal RC reference measurement.

Only stdlib and the measurement API are used. The traces are analytical samples,
not simulator, laboratory, or authenticated acquisition evidence.
"""
from dataclasses import replace
import hashlib
import math
import unittest

from forgepcb._rc_reference.rc_measure import (
    ACCapture, ACWindow, IdealRC, Source, StepCapture, StepWindow, measure,
)


MODEL = IdealRC(2000.0, 62.5e-6, 0.0, "open")
TAU = 0.125
FC = 4.0 / math.pi
DELAY = 0.03125
RISE = 0.0009765625
HEIGHT = 2.5


def _source(tag):
    return Source(f"synthetic:{tag}", hashlib.sha256(tag.encode("ascii")).hexdigest())


def _low_pass_row(frequency):
    # Cartesian real/imaginary from the independent magnitude and phase form.
    normalized = frequency / FC
    magnitude = (1.0 + normalized**2)**-0.5
    phase = -math.atan(normalized)
    return frequency, magnitude * math.cos(phase), magnitude * math.sin(phase)


def _ac_capture():
    frequencies = tuple(0.76 * FC * 1.075**i for i in range(9))
    points = tuple(map(_low_pass_row, frequencies))
    return ACCapture(_source("ac"), points), ACWindow(frequencies[0], frequencies[-1], 1.1)


def _step_row(time, *, delay=DELAY, rise=RISE, height=HEIGHT):
    # A linear ramp is an average of ideal steps starting at different times.
    # Integrate 1 - exp(-(t - v)/tau) over its causal launch times v.
    launch_duration = min(rise, max(0.0, time - delay))
    early = math.exp(-(time - delay) / TAU) if launch_duration else 1.0
    late = math.exp(-(time - delay - launch_duration) / TAU) if launch_duration else 1.0
    output = (launch_duration - TAU * (late - early)) / rise
    return time, height * launch_duration / rise, height * output


def _step_capture(*, stop=0.75, rise=RISE):
    times = {i * TAU / 25 for i in range(1 + int(stop * 25 / TAU))}
    times = {t for t in times if t <= stop}
    times |= {0.0, DELAY, DELAY + rise / 2.0, DELAY + rise, stop}
    points = tuple(_step_row(t, rise=rise) for t in sorted(times))
    return StepCapture(_source("step"), points), StepWindow(stop, TAU / 20, DELAY, rise, HEIGHT)


def _swap_row(capture, index, row):
    rows = list(capture.points)
    rows[index] = row
    return replace(capture, points=tuple(rows))


class ReferenceMeasureTests(unittest.TestCase):
    def setUp(self):
        self.ac, self.aw = _ac_capture()
        self.step, self.sw = _step_capture()

    def run_measure(self, model=MODEL, **changes):
        inputs = dict(ac=self.ac, ac_window=self.aw, step=self.step, step_window=self.sw)
        return measure(model, **(inputs | changes))

    def assert_gap(self, branch, expected):
        self.assertEqual((branch.status, branch.gap, branch.intersections),
                         ("MISSING_EVIDENCE", expected, ()))

    def assert_interval(self, hit, capture, analytical_time, channel, units, threshold):
        self.assertEqual((hit.source, hit.observed_channel, hit.axis_unit, hit.ordinate_unit),
                         (capture.source, channel, *units))
        self.assertAlmostEqual(hit.threshold, threshold, places=14)
        self.assertEqual(hit.lower.index + 1, hit.upper.index)
        for point in (hit.lower, hit.upper):
            self.assertEqual((point.coordinate, *point.channels), capture.points[point.index])
        self.assertLess(hit.lower.coordinate, analytical_time)
        self.assertLessEqual(analytical_time, hit.upper.coordinate)

    def test_ac_and_ramped_step_measure_independent_crossings_on_original_rows(self):
        result = self.run_measure()
        self.assertEqual(result.status, "MEASURED")
        self.assertAlmostEqual(result.nominal_tau_s, TAU, places=15)
        self.assertAlmostEqual(result.nominal_fc_hz, FC, places=15)
        self.assertEqual((result.ac.status, result.step.status), ("MEASURED", "MEASURED"))
        self.assertIsNone(result.ac.gap)
        self.assertIsNone(result.step.gap)

        (hit,) = result.ac.intersections
        threshold = math.sqrt(0.5)
        self.assertEqual(hit.name, "ac_minus_3db")
        self.assert_interval(hit, self.ac, FC, "magnitude", ("Hz", "V/V"), threshold)
        self.assertGreater(math.hypot(*hit.lower.channels), threshold)
        self.assertLess(math.hypot(*hit.upper.channels), threshold)

        input_hit, *output_hits = result.step.intersections
        self.assertEqual(input_hit.name, "step_input_50")
        midpoint = DELAY + RISE / 2
        self.assert_interval(input_hit, self.step, midpoint, "source_voltage", ("s", "V"), HEIGHT / 2)
        self.assertEqual(input_hit.upper.coordinate, midpoint)
        self.assertEqual(input_hit.upper.channels[0], HEIGHT / 2)

        mean_launch_factor = TAU * (math.exp(RISE / TAU) - 1.0) / RISE
        self.assertEqual([hit.name for hit in output_hits],
                         ["step_output_63_2", "step_output_90", "step_output_99"])
        for hit, fraction in zip(output_hits, (1.0 - math.exp(-1.0), .9, .99)):
            crossing = DELAY + TAU * math.log(mean_launch_factor / (1.0 - fraction))
            self.assert_interval(hit, self.step, crossing, "output_voltage", ("s", "V"), HEIGHT * fraction)
            self.assertLess(hit.lower.channels[1], hit.threshold)
            self.assertGreaterEqual(hit.upper.channels[1], hit.threshold)

    def test_loaded_or_nonzero_impedance_model_cannot_make_any_measurement(self):
        for model in (replace(MODEL, source_impedance_ohm=50),
                      replace(MODEL, termination="50_ohm"),
                      replace(MODEL, source_impedance_ohm=True)):
            with self.subTest(model=model):
                result = self.run_measure(model)
                self.assertEqual(result.status, "MISSING_EVIDENCE")
                self.assertIsNone(result.nominal_tau_s)
                self.assertIsNone(result.nominal_fc_hz)
                for branch in (result.ac, result.step):
                    self.assert_gap(branch, "ideal_zero_ohm_source_and_open_load_unproven")

    def test_bad_nominal_values_and_unverified_units_hide_both_branches(self):
        bad_models = (
            (None, "rc_assumptions_unavailable"),
            (replace(MODEL, capacitance_unit="uF"), "rc_value_units_not_si"),
            (replace(MODEL, resistance=0), "nominal_rc_value_unverified"),
            (replace(MODEL, capacitance=math.nan), "nominal_rc_value_unverified"),
            (replace(MODEL, resistance=1e308, capacitance=10), "nominal_rc_value_unverified"),
            (replace(MODEL, resistance=1e-300, capacitance=1e-100), "nominal_rc_value_unverified"),
            (replace(MODEL, resistance=1e-310, capacitance=1), "nominal_rc_value_unverified"),
        )
        for model, gap in bad_models:
            with self.subTest(model=model):
                result = self.run_measure(model)
                self.assertEqual((result.status, result.nominal_tau_s, result.nominal_fc_hz),
                                 ("MISSING_EVIDENCE", None, None))
                self.assert_gap(result.ac, gap)
                self.assert_gap(result.step, gap)

    def test_missing_capture_or_malformed_provenance_is_branch_local(self):
        result = self.run_measure(ac=None)
        self.assertEqual(result.status, "PARTIAL")
        self.assert_gap(result.ac, "ac_samples_unavailable")
        self.assertEqual(result.step.status, "MEASURED")

        result = self.run_measure(step=replace(self.step, source=Source("synthetic:step", "0" * 63)))
        self.assertEqual(result.status, "PARTIAL")
        self.assertEqual(result.ac.status, "MEASURED")
        self.assert_gap(result.step, "step_source_reference_unverified")

        result = measure(MODEL)
        self.assertEqual(result.status, "MISSING_EVIDENCE")
        self.assertAlmostEqual(result.nominal_tau_s, TAU)
        self.assert_gap(result.ac, "ac_samples_unavailable")
        self.assert_gap(result.step, "step_samples_unavailable")

    def test_ac_wrong_units_bad_rows_or_axis_are_rejected(self):
        frequency, real, imag = self.ac.points[2]
        cases = (
            (replace(self.ac, axis_unit="kHz"), "ac_axis_or_transfer_units_not_si"),
            (replace(self.ac, transfer_unit="dB"), "ac_axis_or_transfer_units_not_si"),
            (_swap_row(self.ac, 2, (frequency, math.inf, imag)), "ac_sample_shape_or_numbers_unverified"),
            (_swap_row(self.ac, 2, (frequency, True, imag)), "ac_sample_shape_or_numbers_unverified"),
            (_swap_row(self.ac, 2, self.ac.points[1]), "ac_frequency_axis_non_increasing_or_nonpositive"),
            (replace(self.ac, points=(self.ac.points[0],) * 100_001), "ac_sample_shape_or_numbers_unverified"),
        )
        for capture, gap in cases:
            with self.subTest(gap=gap, rows=len(capture.points)):
                result = self.run_measure(ac=capture)
                self.assertEqual(result.status, "PARTIAL")
                self.assert_gap(result.ac, gap)

    def test_ac_coverage_and_density_do_not_accept_truncated_or_thinned_rows(self):
        cases = (
            (dict(ac_window=None), "ac_window_unverified"),
            (dict(ac_window=replace(self.aw, max_adjacent_ratio=math.nextafter(1.1, math.inf))),
             "ac_window_unverified"),
            (dict(ac=replace(self.ac, points=self.ac.points[:-1])), "ac_window_not_covered"),
            (dict(ac=replace(self.ac, points=self.ac.points[:3] + self.ac.points[4:])),
             "ac_sample_gap_exceeds_contract"),
        )
        for changes, gap in cases:
            with self.subTest(gap=gap):
                result = self.run_measure(**changes)
                self.assert_gap(result.ac, gap)
                self.assertEqual(result.status, "PARTIAL")

    def test_complex_conjugate_has_correct_magnitude_but_wrong_rc_phase(self):
        inverted = replace(self.ac, points=tuple((f, re, -im) for f, re, im in self.ac.points))
        result = self.run_measure(ac=inverted)
        self.assert_gap(result.ac, "ac_complex_response_disagrees_with_nominal_rc")
        self.assertEqual(result.status, "PARTIAL")

    def test_valid_ac_band_without_crossing_returns_no_interval(self):
        rows = self.ac.points[:4]
        result = self.run_measure(ac=replace(self.ac, points=rows),
                                  ac_window=replace(self.aw, end_frequency_hz=rows[-1][0]))
        self.assertEqual(result.status, "PARTIAL")
        self.assert_gap(result.ac, "ac_crossing_not_bracketed")

    def test_close_to_the_nominal_ac_response_but_multiple_crossings_are_ambiguous(self):
        threshold = math.sqrt(.5)
        rows = []
        for ratio, perturbation in ((.99, 0), (.999999, -2e-6), (1.000001, 2e-6), (1.01, 0)):
            f, re, im = _low_pass_row(FC * ratio)
            if perturbation:
                scale = (threshold + perturbation) / math.hypot(re, im)
                re, im = re * scale, im * scale
            rows.append((f, re, im))
        window = ACWindow(rows[0][0], rows[-1][0], 1.1)
        result = self.run_measure(ac=replace(self.ac, points=tuple(rows)), ac_window=window)
        self.assertEqual(result.status, "PARTIAL")
        self.assert_gap(result.ac, "ac_crossing_not_unique")

    def test_step_limits_include_one_percent_rise_and_tau_over_20_sampling(self):
        capture, window = _step_capture(rise=TAU / 100)
        self.assertEqual(self.run_measure(step=capture, step_window=window).status, "MEASURED")
        for invalid in (replace(window, max_step_s=math.nextafter(TAU / 20, math.inf)),
                        replace(window, rise_s=math.nextafter(TAU / 100, math.inf)),
                        replace(window, delay_s=-.5),
                        replace(window, step_height_v=0)):
            with self.subTest(invalid=invalid):
                result = self.run_measure(step=capture, step_window=invalid)
                self.assert_gap(result.step, "step_window_or_stimulus_unverified")
                self.assertEqual(result.ac.status, "MEASURED")

    def test_step_bad_units_rows_coverage_or_density_are_explicit(self):
        t, source, output = self.step.points[20]
        cases = (
            (replace(self.step, voltage_unit="mV"), "step_axis_or_voltage_units_not_si"),
            (_swap_row(self.step, 20, (t, source, math.nan)), "step_sample_shape_or_numbers_unverified"),
            (_swap_row(self.step, 20, self.step.points[19]), "step_time_axis_non_increasing_or_negative"),
            (replace(self.step, points=self.step.points[1:]), "step_window_not_covered"),
            (replace(self.step, points=self.step.points[:-1]), "step_window_not_covered"),
            (replace(self.step, points=self.step.points[:20] + self.step.points[21:]),
             "step_sample_gap_exceeds_contract"),
        )
        for capture, gap in cases:
            with self.subTest(gap=gap):
                result = self.run_measure(step=capture)
                self.assert_gap(result.step, gap)
                self.assertEqual(result.status, "PARTIAL")

    def test_step_actual_source_and_output_are_independently_checked(self):
        t, source, output = self.step.points[20]
        cases = (
            ((t, source - .01, output), "step_source_disagrees_with_declared_stimulus"),
            ((t, source, output - .01), "step_response_disagrees_with_nominal_rc"),
        )
        for row, gap in cases:
            with self.subTest(gap=gap):
                result = self.run_measure(step=_swap_row(self.step, 20, row))
                self.assertEqual(result.status, "PARTIAL")
                self.assert_gap(result.step, gap)

    def test_short_step_does_not_expose_earlier_crossings_as_a_full_measurement(self):
        capture, window = _step_capture(stop=0.5)
        final_output = capture.points[-1][2]
        self.assertGreater(final_output, .9 * HEIGHT)
        self.assertLess(final_output, .99 * HEIGHT)
        result = self.run_measure(step=capture, step_window=window)
        self.assertEqual(result.status, "PARTIAL")
        self.assert_gap(result.step, "step_output_99_crossing_not_bracketed")


if __name__ == "__main__":
    unittest.main()
