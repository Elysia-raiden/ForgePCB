"""Private pure audit of an ideal, open-load one-pole RC capture.

The caller owns binding/authentication of nominal facts, acquisition windows and
source IDs/digests. This module does no file I/O, parsing, fitting, receipt
issuance, or finding/dispatch decisions. Its measured values are intervals on
real input rows, never numerical point estimates.
"""
from dataclasses import dataclass
import math
import re


_MAX_SAMPLES = 100_000
_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/+-]{0,159}")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_AXIS_REL = 1e-9
_AC_SHAPE_ABS = 1e-5
_STEP_SOURCE_REL = 1e-7
_STEP_SHAPE_REL = 5e-4
_T63 = -math.expm1(-1.0)


@dataclass(frozen=True, slots=True)
class IdealRC:
    resistance: float
    capacitance: float
    source_impedance_ohm: float
    termination: str
    resistance_unit: str = "ohm"
    capacitance_unit: str = "F"


@dataclass(frozen=True, slots=True)
class Source:
    ref: str
    sha256: str


@dataclass(frozen=True, slots=True)
class ACWindow:
    start_frequency_hz: float
    end_frequency_hz: float
    max_adjacent_ratio: float


@dataclass(frozen=True, slots=True)
class StepWindow:
    stop_time_s: float
    max_step_s: float
    delay_s: float
    rise_s: float
    step_height_v: float


@dataclass(frozen=True, slots=True)
class ACCapture:
    source: Source
    # (f, Re(Vout/Vin), Im(Vout/Vin)); never mix magnitude/phase with these fields.
    points: tuple[tuple[float, float, float], ...]
    axis_unit: str = "Hz"
    transfer_unit: str = "V/V"


@dataclass(frozen=True, slots=True)
class StepCapture:
    source: Source
    # (t, actual source V, actual measured V).
    points: tuple[tuple[float, float, float], ...]
    axis_unit: str = "s"
    voltage_unit: str = "V"


@dataclass(frozen=True, slots=True)
class Point:
    index: int                  # Zero-based data row index; header not counted.
    coordinate: float
    channels: tuple[float, float]


@dataclass(frozen=True, slots=True)
class Intersection:
    name: str
    source: Source
    axis_unit: str
    ordinate_unit: str
    observed_channel: str
    threshold: float
    lower: Point
    upper: Point


@dataclass(frozen=True, slots=True)
class Branch:
    status: str
    gap: str | None = None
    intersections: tuple[Intersection, ...] = ()


@dataclass(frozen=True, slots=True)
class Result:
    status: str
    nominal_tau_s: float | None
    nominal_fc_hz: float | None
    ac: Branch
    step: Branch


def _finite(value):
    if type(value) not in (int, float):
        return False
    try:
        return math.isfinite(value)
    except OverflowError:
        return False


def _missing(gap):
    return Branch("MISSING_EVIDENCE", gap)


def _source_ok(source):
    return (type(source) is Source and type(source.ref) is str and _LABEL.fullmatch(source.ref) is not None
            and type(source.sha256) is str and _SHA256.fullmatch(source.sha256) is not None)


def _rows_ok(rows):
    return (type(rows) is tuple and 2 <= len(rows) <= _MAX_SAMPLES
            and all(type(row) is tuple and len(row) == 3 and all(map(_finite, row)) for row in rows))


def _nominal(model):
    if type(model) is not IdealRC:
        return "rc_assumptions_unavailable", None, None
    if (type(model.resistance_unit) is not str or type(model.capacitance_unit) is not str
            or model.resistance_unit != "ohm" or model.capacitance_unit != "F"):
        return "rc_value_units_not_si", None, None
    if (not _finite(model.source_impedance_ohm) or model.source_impedance_ohm != 0
            or type(model.termination) is not str or model.termination != "open"):
        return "ideal_zero_ohm_source_and_open_load_unproven", None, None
    if not all(_finite(v) and v > 0 for v in (model.resistance, model.capacitance)):
        return "nominal_rc_value_unverified", None, None
    # Divide before forming 2*pi*tau to avoid accidental overflow in the nominal pole.
    tau = float(model.resistance) * float(model.capacitance)
    fc = (1.0 / math.tau) / tau if _finite(tau) and tau > 0 else 0.0
    if not _finite(fc) or not 0 < fc:
        return "nominal_rc_value_unverified", None, None
    return None, tau, fc


def _axis_close(actual, expected):
    return math.isclose(actual, expected, rel_tol=_AXIS_REL, abs_tol=0.0)


def _find_interval(rows, values, threshold, direction):
    sides = tuple(direction * (value - threshold) for value in values)
    if sides[0] >= 0 or sides[-1] <= 0:
        return None, "crossing_not_bracketed"
    first = next(i for i, side in enumerate(sides) if side >= 0)
    # Reach the level once, then remain strictly beyond it in the samples.
    # In particular, an exact-level plateau or return to the old side is ambiguous.
    if any(side <= 0 for side in sides[first + 1:]):
        return None, "crossing_not_unique"
    return tuple(Point(i, rows[i][0], rows[i][1:]) for i in (first - 1, first)), None


def _ac(capture, window, fc):
    if type(capture) is not ACCapture:
        return _missing("ac_samples_unavailable")
    if (type(capture.axis_unit) is not str or capture.axis_unit != "Hz"
            or type(capture.transfer_unit) is not str or capture.transfer_unit != "V/V"):
        return _missing("ac_axis_or_transfer_units_not_si")
    if not _source_ok(capture.source):
        return _missing("ac_source_reference_unverified")
    if (type(window) is not ACWindow
            or not all(map(_finite, (window.start_frequency_hz, window.end_frequency_hz, window.max_adjacent_ratio)))
            or not 0 < window.start_frequency_hz < window.end_frequency_hz
            or not 1 < window.max_adjacent_ratio <= 1.1):
        return _missing("ac_window_unverified")
    rows = capture.points
    if not _rows_ok(rows):
        return _missing("ac_sample_shape_or_numbers_unverified")
    if rows[0][0] <= 0 or any(not a[0] < b[0] for a, b in zip(rows, rows[1:])):
        return _missing("ac_frequency_axis_non_increasing_or_nonpositive")
    if (not _axis_close(rows[0][0], window.start_frequency_hz)
            or not _axis_close(rows[-1][0], window.end_frequency_hz)):
        return _missing("ac_window_not_covered")
    if any(b[0] / a[0] > window.max_adjacent_ratio * (1 + _AXIS_REL) for a, b in zip(rows, rows[1:])):
        return _missing("ac_sample_gap_exceeds_contract")
    for f, re, im in rows:
        ratio = f / fc
        if not math.isfinite(ratio):
            return _missing("ac_nominal_reference_unrepresentable")
        expected = 1 / complex(1, ratio)
        if math.hypot(re - expected.real, im - expected.imag) > _AC_SHAPE_ABS:
            return _missing("ac_complex_response_disagrees_with_nominal_rc")
    threshold = 1 / math.sqrt(2)
    bracket, gap = _find_interval(rows, tuple(math.hypot(re, im) for _, re, im in rows), threshold, -1)
    if gap:
        return _missing("ac_" + gap)
    return Branch("MEASURED", intersections=(
        Intersection("ac_minus_3db", capture.source, "Hz", "V/V", "magnitude", threshold, *bracket),))


def _ramp_at(t, delay, rise, tau):
    elapsed = t - delay
    if elapsed <= 0:
        return 0.0, 0.0
    if elapsed <= rise:
        return elapsed / rise, (elapsed + tau * math.expm1(-elapsed / tau)) / rise
    ratio = rise / tau
    return 1.0, 1 + math.expm1(-ratio) / ratio * math.exp(-(elapsed - rise) / tau)


def _step(capture, window, tau):
    if type(capture) is not StepCapture:
        return _missing("step_samples_unavailable")
    if (type(capture.axis_unit) is not str or capture.axis_unit != "s"
            or type(capture.voltage_unit) is not str or capture.voltage_unit != "V"):
        return _missing("step_axis_or_voltage_units_not_si")
    if not _source_ok(capture.source):
        return _missing("step_source_reference_unverified")
    if (type(window) is not StepWindow or not all(map(_finite, (window.stop_time_s, window.max_step_s,
            window.delay_s, window.rise_s, window.step_height_v)))
            or not 0 < window.max_step_s <= tau / 20 or not 0 <= window.delay_s
            or not 0 < window.rise_s / tau <= .01 or not 0 < window.step_height_v
            or not (window.delay_s + window.rise_s < window.stop_time_s)):
        return _missing("step_window_or_stimulus_unverified")
    rows = capture.points
    if not _rows_ok(rows):
        return _missing("step_sample_shape_or_numbers_unverified")
    if rows[0][0] < 0 or any(not a[0] < b[0] for a, b in zip(rows, rows[1:])):
        return _missing("step_time_axis_non_increasing_or_negative")
    if rows[0][0] != 0 or not _axis_close(rows[-1][0], window.stop_time_s):
        return _missing("step_window_not_covered")
    slack = window.max_step_s * (1 + _AXIS_REL)
    if any(b[0] - a[0] > slack for a, b in zip(rows, rows[1:])):
        return _missing("step_sample_gap_exceeds_contract")
    height = float(window.step_height_v)
    for t, source, observed in rows:
        expected_source, expected_output = _ramp_at(t, window.delay_s, window.rise_s, tau)
        if abs(source / height - expected_source) > _STEP_SOURCE_REL:
            return _missing("step_source_disagrees_with_declared_stimulus")
        if abs(observed / height - expected_output) > _STEP_SHAPE_REL:
            return _missing("step_response_disagrees_with_nominal_rc")
    iny = tuple(row[1] for row in rows)
    outy = tuple(row[2] for row in rows)
    intersections = []
    for name, channel, samples, proportion in (
        ("step_input_50", "source_voltage", iny, .5),
        ("step_output_63_2", "output_voltage", outy, _T63),
        ("step_output_90", "output_voltage", outy, .9),
        ("step_output_99", "output_voltage", outy, .99),
    ):
        threshold = height * proportion
        bracket, gap = _find_interval(rows, samples, threshold, 1)
        if gap:
            return _missing(name + "_" + gap)
        intersections.append(Intersection(name, capture.source, "s", "V", channel, threshold, *bracket))
    return Branch("MEASURED", intersections=tuple(intersections))


def measure(model, *, ac=None, ac_window=None, step=None, step_window=None):
    """Report sampled brackets or explicit gaps. MEASURED is not a verdict."""
    gap, tau, fc = _nominal(model)
    if gap:
        return Result("MISSING_EVIDENCE", None, None, _missing(gap), _missing(gap))
    a, t = _ac(ac, ac_window, fc), _step(step, step_window, tau)
    n = (a.status == "MEASURED") + (t.status == "MEASURED")
    return Result(("MISSING_EVIDENCE", "PARTIAL", "MEASURED")[n], tau, fc, a, t)
