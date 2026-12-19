"""Z09: partition already measured UTF-8 preflight bytes, not transfers or bills.

The authorized archive, fact origins, historical meter attestations and the
final authorization fence are those of context_overlap. This read neither
grants reuse nor measures savings on a hypothetical rebuilt request. In
particular, an admitted preflight is not evidence that any receiver got it.
"""
from dataclasses import dataclass
from typing import Callable

from . import context_budget, context_overlap as overlap


@dataclass(frozen=True)
class Row:
    fact: str
    disposition: str  # NECESSARY / OMISSION_CANDIDATE / UNKNOWN
    wire_row_bytes: int
    reasons: tuple[str, ...]


@dataclass(frozen=True)
class Bytes:
    prior_wire_bytes: int
    current_wire_bytes: int
    necessary_row_bytes: int
    omission_candidate_row_bytes: int
    unknown_bytes: int  # Unknown rows plus all bytes outside the actual rows.
    frame_bytes: int  # Inside unknown_bytes, not an additional part of the total.


@dataclass(frozen=True)
class Result:
    status: str  # REVIEWED / UNKNOWN
    reason: str
    rows: tuple[Row, ...] = ()
    sizes: Bytes | None = None
    page_window_changed: bool | None = None
    measurement: str | None = None  # SAME_BASIS / DIFFERENT_BASIS / CONFLICT / UNKNOWN


_UNVERIFIED = Result("UNKNOWN", "comparison_unverified")
_METER_REASONS = frozenset(("meter_unknown", "meter_changed"))


def _measurement(before, after):
    old_model = before.request.target.channel in context_budget.MODEL
    new_model = after.request.target.channel in context_budget.MODEL
    if ((old_model and before.meter is None) or (new_model and after.meter is None)):
        return "UNKNOWN"
    if (old_model, before.meter) != (new_model, after.meter):
        return "DIFFERENT_BASIS"
    if (old_model and before.assessment.input_hash == after.assessment.input_hash
            and before.assessment.input_tokens != after.assessment.input_tokens):
        # Same pinned preflight input, target and claimed meter cannot
        # establish a repeat under contradictory historical measurements.
        return "CONFLICT"
    return "SAME_BASIS"


def _window(capture):
    return capture.limit, 0 if capture.cursor is None else capture.cursor[1]


def _changed(old, row, before, after):
    # These compare two admitted archives under the existing authorization
    # contract. They don't read any other page, including to find a missing
    # row. Reasons specific to a rendered row come from context_overlap.
    reasons = []
    if (old.scope.revision, old.scope.fingerprint, old.scope.binding_hash) != (
            row.scope.revision, row.scope.fingerprint, row.scope.binding_hash):
        reasons.append("version_changed")
    if (old.scope.selector != row.scope.selector
            or set(before.request.objects) != set(after.request.objects)):
        reasons.append("scope_changed")
    if old.purpose != row.purpose:
        reasons.append("purpose_changed")
    if old.target != row.target:
        reasons.append("target_changed")
    return tuple(reasons)


def _classify(observed, fragment, *, prior, old_permit, old_rows,
              boundary, required, measurement):
    reasons = [*boundary, *(r for r in observed.reasons if r not in _METER_REASONS)]
    if observed.fact not in old_rows:
        # An omitted hint in the earlier page is not a delivered row. Even
        # identical bytes from another fact are not a previous occurrence.
        reasons.append("not_rendered_on_prior_page" if observed.fact in old_permit.selection.selected_facts
                       else "no_prior_fact_identity")
    elif observed.prior != prior:
        return None

    if observed.fact in required:
        reasons.append("current_request_requires_row")
    if fragment.verdict == "FAIL":
        reasons.append("keep_negative_evidence")
    elif fragment.severity in ("blocking", "important"):
        reasons.append("keep_critical_context")

    if reasons:  # Independent content/boundary reason, even if the meters don't match.
        disposition = "NECESSARY"
    elif fragment.coverage != "complete" or (fragment.kind == "check" and fragment.verdict == "UNKNOWN"):
        disposition = "UNKNOWN"
        reasons.append("fact_coverage_incomplete")
    elif measurement == "SAME_BASIS" and observed.disposition == "REPEATED":
        disposition = "OMISSION_CANDIDATE"
        reasons.append("same_authorized_row")
    else:
        disposition = "UNKNOWN"
        if measurement == "SAME_BASIS":
            reasons.append("repeat_unverified")
    meter_reason = {"UNKNOWN": "meter_unknown", "DIFFERENT_BASIS": "meter_changed",
                    "CONFLICT": "meter_measurements_conflict"}.get(measurement)
    if meter_reason:
        reasons.append(meter_reason)
    return Row(observed.fact, disposition, observed.wire_row_bytes, tuple(dict.fromkeys(reasons)))


def compare(query: overlap.Query, *, current: Callable[[], overlap.Authority | None],
            load: Callable[[overlap.Permit], overlap.Capture | None]) -> Result:
    """Review exactly two authorized local evaluations, in (prior, current) order.

    Reuse the existing archive admission and byte-identical R10c replay. Only
    the actual rendered current rows can enter the byte partition. A missing
    arm, lost right, stale pin, or contradictory order has one neutral outcome;
    we don't use its absence to infer a zero, gap count or replaced fact.

    NECESSARY means retaining that current row for the proposed equivalent
    context; OMISSION_CANDIDATE is only a comparison of actual rows under
    this authorized pair, never permission to omit, reach a recipient, change
    a budget or count a saving. The caller serializes its authorities/archive
    as for context_overlap; no cross-service atomicity is supplied here.
    """
    if (type(query) is not overlap.Query or type(query.evaluations) is not tuple
            or len(query.evaluations) != 2 or not callable(current) or not callable(load)):
        return _UNVERIFIED
    loaded = {}

    def scoped_load(permit):
        capture = load(permit)
        # Called only with the selected valid current Permit from compare.
        # Use nothing from a capture that does not survive its final fence.
        loaded[permit.key] = permit, capture
        return capture

    verified = overlap.compare(query, current=current, load=scoped_load)
    if (verified.status != "OBSERVED" or tuple(p.evaluation for p in verified.pages) != query.evaluations):
        return _UNVERIFIED

    prior, following = query.evaluations
    old_permit, before = loaded[prior]
    new_permit, after = loaded[following]
    historical = {r.fact for r in verified.facts if r.evaluation == prior}
    current_rows = tuple(r for r in verified.facts if r.evaluation == following)
    if not current_rows:
        return _UNVERIFIED
    # _verified in context_overlap proved the exact request, grants, selected
    # facts and origins. Fewer rows were actually rendered than selected on
    # some pages. Never enumerate outside that granted selected set.
    actual = {f.fact_id: f for f in after.fragments}
    boundary = _changed(old_permit, new_permit, before, after)
    meter = _measurement(before, after)
    rows = tuple(_classify(r, actual[r.fact], prior=prior, old_permit=old_permit, old_rows=historical,
                           boundary=boundary, required=after.request.required, measurement=meter)
                 for r in current_rows)
    if any(r is None for r in rows):
        return _UNVERIFIED
    old_bytes, new_bytes = (p.preflight_wire_bytes for p in verified.pages)
    frame = new_bytes - sum(r.wire_row_bytes for r in rows)
    if frame < 0:
        return _UNVERIFIED
    needed = sum(r.wire_row_bytes for r in rows if r.disposition == "NECESSARY")
    candidate = sum(r.wire_row_bytes for r in rows if r.disposition == "OMISSION_CANDIDATE")
    sizes = Bytes(old_bytes, new_bytes, needed, candidate, new_bytes - needed - candidate, frame)
    return Result("REVIEWED", "preflight_rows_only", rows, sizes, _window(before) != _window(after), meter)
