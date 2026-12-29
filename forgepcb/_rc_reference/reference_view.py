"""Private display projection for an already-returned local RC Reading.

No read, grant, solver, transport, or receipt. Keep this behind the existing
in-process holder; neither of its arguments is a wire format.
"""
from dataclasses import dataclass
from enum import Enum
import math
import re

from .current import Reading
from .rc_measure import Branch, Intersection, Point, Result, Source


_HEX32 = re.compile(r"[0-9a-f]{32}")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_AC = (("ac_minus_3db", "magnitude", 1 / math.sqrt(2)),)
_STEP = (
    ("step_input_50", "source_voltage", 0.5),
    ("step_output_63_2", "output_voltage", -math.expm1(-1.0)),
    ("step_output_90", "output_voltage", 0.9),
    ("step_output_99", "output_voltage", 0.99),
)


class Phase(Enum):
    SAVED_EDIT = "SAVED_EDIT_REFERENCE"
    NOMINAL = "NOMINAL_REFERENCE"
    WHAT_IF = "WHAT_IF_ONLY"
    RESTORE = "RESTORED_REFERENCE"


@dataclass(frozen=True, slots=True)
class Selection:
    """Local holder's selected run and phase, not inferred from the Reading."""

    revision: str
    board: str
    page: str
    source_sha256: str
    run: str
    phase: Phase


def _matches(pattern, value):
    return type(value) is str and pattern.fullmatch(value) is not None


def _display_label(value):
    return (type(value) is str and 0 < len(value) <= 160
            and value == value.strip() and value.isprintable())


def _finite(value):
    if type(value) not in (int, float):
        return False
    try:
        return math.isfinite(value)
    except OverflowError:
        return False


def _sample(point, *, ac):
    if (type(point) is not Point or type(point.index) is not int
            or not 0 <= point.index < 100_000
            or not _finite(point.coordinate) or point.coordinate < 0
            or (ac and point.coordinate == 0)
            or type(point.channels) is not tuple or len(point.channels) != 2
            or not all(map(_finite, point.channels))):
        return None
    labels = ("transfer_real", "transfer_imag") if ac else ("source_voltage", "output_voltage")
    return dict(row_index=point.index, coordinate=point.coordinate,
                channels=dict(zip(labels, point.channels)))


def _brackets(branch, role, run, contract):
    if (type(branch) is not Branch or type(branch.status) is not str
            or branch.status != "MEASURED" or branch.gap is not None
            or type(branch.intersections) is not tuple
            or len(branch.intersections) != len(contract)):
        return None
    ac = role == "ac"
    axis, ordinate = ("Hz", "V/V") if ac else ("s", "V")
    wanted_ref = f"{run}/{role}/result.tsv"
    digest = None
    rows = []
    for item, (name, channel, threshold) in zip(branch.intersections, contract):
        if (type(item) is not Intersection
                or not all(type(v) is str for v in
                           (item.name, item.axis_unit, item.ordinate_unit, item.observed_channel))
                or (item.name, item.axis_unit, item.ordinate_unit, item.observed_channel)
                   != (name, axis, ordinate, channel)
                or not _finite(item.threshold) or item.threshold != threshold
                or type(item.source) is not Source or type(item.source.ref) is not str
                or item.source.ref != wanted_ref or not _matches(_HEX64, item.source.sha256)
                or (digest is not None and digest != item.source.sha256)):
            return None
        digest = item.source.sha256
        lower, upper = _sample(item.lower, ac=ac), _sample(item.upper, ac=ac)
        if (lower is None or upper is None or lower["row_index"] + 1 != upper["row_index"]
                or not lower["coordinate"] < upper["coordinate"]):
            return None
        # In this fast-ramp one-pole profile, consecutive crossings are
        # separated by more than one sample both in time and in row order.
        if rows:
            previous = rows[-1]["upper"]
            if (previous["row_index"] >= lower["row_index"]
                    or previous["coordinate"] >= lower["coordinate"]):
                return None
        if ac:
            left, right = (math.hypot(*p.channels) for p in (item.lower, item.upper))
            bracketed = _finite(left) and _finite(right) and left > threshold >= right
        else:
            left, right = (p["channels"][channel] for p in (lower, upper))
            bracketed = left < threshold <= right
        if not bracketed:
            return None
        rows.append(dict(name=name, axis_unit=axis, ordinate_unit=ordinate,
                         observed_channel=channel, threshold=threshold, lower=lower, upper=upper))
    return dict(retained_samples_sha256=digest, brackets=rows)


def project(reading: Reading | None, *, selected: Selection) -> dict | None:
    """Produce a five-bracket 1 V step and AC reference card, or no card.

    Call immediately with the already-held read and the holder's current
    selection. This cannot recheck a live registration or revoke a card after
    a later change. The output labels/digests are local references only.
    """
    if (type(reading) is not Reading or type(selected) is not Selection
            or type(selected.phase) is not Phase):
        return None
    names = ("revision", "board", "page", "source_sha256", "run")
    fields = tuple(getattr(reading, n) for n in names)
    expected = tuple(getattr(selected, n) for n in names)
    if (not all(type(s) is str for s in expected)
            or not all(map(_display_label, fields[:3]))
            or not _matches(_HEX64, fields[3]) or not _matches(_HEX32, fields[4])
            or fields != expected):
        return None
    result = reading.measurement
    if type(result) is not Result or type(result.status) is not str or result.status != "MEASURED":
        return None
    ac = _brackets(result.ac, "ac", reading.run, _AC)
    step = _brackets(result.step, "step", reading.run, _STEP)
    if ac is None or step is None or ac["retained_samples_sha256"] == step["retained_samples_sha256"]:
        return None
    return dict(format="forgepcb.rc-slice-reference/1", status="REFERENCE_ONLY",
                phase=selected.phase.value, read_only=True, engineering_approval=False,
                authorizes_dispatch=False, authorizes_release=False,
                local_reference=dict(zip(("retained_revision", "board_label", "page_label",
                                          "retained_source_sha256", "experiment_run"), fields)),
                measurements=dict(ac=ac, step=step))
