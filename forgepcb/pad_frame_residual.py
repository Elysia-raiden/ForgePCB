"""Q66-A12: check a supplied local-to-world pad frame, never fit a new board.

The native pose review proves the current instance, datum and mounted layer.
Local coordinates and measured world centers must be separately supplied by
the trusted reviewer; native placement or a design cannot generate the latter.
Residuals use exact nm and coordinate-wise error bounds in the stated datum.
Even exactly convertible mixed-unit coordinates support diagnostic ranges, not
an overall MATCH. Range limits are clipped to the integer Frame coordinate
and origin domain before a basis counts as supported.
Only the existing signed quarter-turn bases are assessed, not arbitrary
rotations, through-hole geometry, contact, fit or manufacturing authority.
"""
from dataclasses import dataclass

from . import adapters, board_delta, jlc_adapter, pose_delta


@dataclass(frozen=True)
class Scope:
    project_id: str
    revision: str
    board_id: str
    datum: str
    instance_id: str
    footprint_revision: str


@dataclass(frozen=True)
class LocalPad:
    pin: str
    position: adapters.Point


@dataclass(frozen=True)
class WorldPad:
    pin: str
    position: adapters.Point
    physical_layer: int | None  # canonical index, not native layer label or viewing face


@dataclass(frozen=True)
class LocalDeclaration:
    scope: Scope
    source_id: str
    pads: tuple[LocalPad, ...]


@dataclass(frozen=True)
class WorldMeasurement:
    scope: Scope
    source_id: str
    pads: tuple[WorldPad, ...]


@dataclass(frozen=True)
class Candidate:
    frame: adapters.Frame
    physical_layer: int | None


@dataclass(frozen=True)
class Grant:
    """Current, independently reviewed native, local, and measurement inputs.

    The authorizer provides exact objects for the requested instance/version.
    The caller, not this module, verifies that the measured centers, declared
    footprint, literal pins, applicable error bounds, and native instance link
    come from independent current sources. Distinct source IDs alone are not
    authentication. No grant is produced or carried across calls here.
    """

    scope: Scope
    pose_review: pose_delta.VersionReview
    local: LocalDeclaration
    world: WorldMeasurement
    tolerance: adapters.Quantity


@dataclass(frozen=True)
class Residual:
    pin: str
    dx_nm: int  # observed minus proposed
    dy_nm: int


@dataclass(frozen=True)
class Report:
    status: str = "UNKNOWN"
    planar: str = "UNKNOWN"
    layer: str = "UNKNOWN"
    reason: str | None = None
    residuals: tuple[Residual, ...] = ()
    tolerance_nm: int | None = None
    compatible_bases: int | None = None
    # Diagnostic shift intervals relative to the proposed origin, and only
    # for the proposed basis. Never a selected placement or generated frame.
    offset_x_nm: tuple[int, int] | None = None
    offset_y_nm: tuple[int, int] | None = None
    candidate_within_error: bool | None = None
    scope: str = "scoped_pad_center_residual"
    authorizes_write: bool = False


_INVALID = (ArithmeticError, AttributeError, KeyError, RecursionError, TypeError, ValueError)
_ZERO = adapters.Frame((0, 0), (1, 0), (0, 1), "front")
_MAX_PADS = 4096
# The signed integer domain enforced by adapters.Frame and Frame.point.
_COORD_MIN, _COORD_MAX = -(2**63), 2**63 - 1


def _text(value):
    return type(value) is str and bool(value) and value == value.strip() and value.isprintable()


def _scope(scope):
    return type(scope) is Scope and all(map(_text, (scope.project_id, scope.revision, scope.board_id,
                                                   scope.datum, scope.instance_id, scope.footprint_revision)))


class _Unproved(ValueError):
    pass


def _bound_instance(observed, scope, review):
    if (type(observed) is not adapters.Observation or type(review) is not pose_delta.VersionReview
            or type(review.source) is not board_delta.SourceReview
            or type(review.source.binding) is not jlc_adapter.Binding
            or (observed.project_id, observed.revision) != (scope.project_id, scope.revision)
            or (review.source.binding.project_id, review.source.binding.revision) != (
                scope.project_id, scope.revision)
            or (review.board_id, review.source.frame_scope) != (scope.board_id, scope.datum)):
        raise _Unproved("native_scope_or_revision_unproved")
    request = pose_delta.Scope(scope.project_id, scope.board_id, scope.datum, (scope.instance_id,))
    choices, _ = pose_delta._links(review, request)
    if choices is None or scope.instance_id not in choices:
        raise _Unproved("independent_instance_link_unproved")
    admitted, issue = pose_delta._admit(observed, review, request)
    if admitted is None:
        raise _Unproved(issue)
    item, issue = pose_delta._get(admitted, choices[scope.instance_id])
    if item is None:
        raise _Unproved(issue)
    # _admit has already checked the physical rank against the actual PCB
    # record and the verified observation's layer map.
    return dict(observed.layers)[str(item[1].body["layerId"])]


def _points(rows, kind):
    if type(rows) is not tuple or not 0 < len(rows) <= _MAX_PADS:
        raise _Unproved("incomplete_pad_points")
    result = {}
    for row in rows:
        if type(row) is not kind or not _text(row.pin) or row.pin in result:
            raise _Unproved("unknown_or_ambiguous_pad_identity")
        # Reuse the exact existing unit registry and integer-nm check;
        # never parse missing units, round sub-nm values, or infer a scale.
        result[row.pin] = _ZERO.point(row.position)
    return result


def _evidence(grant, scope):
    a, b = grant.local, grant.world
    if (type(a) is not LocalDeclaration or type(b) is not WorldMeasurement
            or a.scope != scope or b.scope != scope or not _text(a.source_id)
            or not _text(b.source_id) or a.source_id == b.source_id):
        raise _Unproved("independent_local_or_world_scope_unproved")
    first, last = _points(a.pads, LocalPad), _points(b.pads, WorldPad)
    if first.keys() != last.keys():
        raise _Unproved("literal_pad_sets_differ")
    if type(grant.tolerance) is not adapters.Quantity:
        raise _Unproved("error_bound_unproved")
    eps = adapters._integer(grant.tolerance.exact("length"))
    if eps < 0:
        raise _Unproved("error_bound_unproved")
    mixed = len({q.unit for row in (*a.pads, *b.pads) for q in row.position}) != 1
    return first, last, eps, mixed


def _rank_two(points):
    a = points[0]
    b = next((p for p in points[1:] if p != a), None)
    return b is not None and any(
        (b[0] - a[0]) * (p[1] - a[1]) != (b[1] - a[1]) * (p[0] - a[0])
        for p in points[1:])


def _origin_ranges(basis, observed, local, eps):
    x, y = basis
    lows, highs = [_COORD_MIN, _COORD_MIN], [_COORD_MAX, _COORD_MAX]
    for (u, v), target in zip(local, observed, strict=True):
        for axis, found in enumerate(target):
            # This offset is not an absolute point. In particular a reflected
            # INT64_MIN temporarily requires +2**63; an allowed origin can
            # still put the final point into the legal carrier.
            offset = x[axis] * u + y[axis] * v
            lows[axis] = max(lows[axis], max(_COORD_MIN, found - eps) - offset)
            highs[axis] = min(highs[axis], min(_COORD_MAX, found + eps) - offset)
            if lows[axis] > highs[axis]:
                return None
    return tuple(zip(lows, highs, strict=True))


def _basis_diagnosis(candidate, local, measured, eps):
    supplied = candidate.frame
    declared_basis = supplied.x_basis, supplied.y_basis
    origin = supplied.origin_nm
    supported = {}
    # Only Frame's existing signed quarter-turn bases. For each, intersect
    # the per-point bounds in the legal carrier; never choose a fitted
    # origin, guess correspondences, or minimize residuals.
    for x in adapters._AXES:
        for y in adapters._AXES:
            if sum(a * b for a, b in zip(x, y, strict=True)) != 0:
                continue
            basis = x, y
            limits = _origin_ranges(basis, measured, local, eps)
            if limits is not None:
                handedness = x[0] * y[1] - x[1] * y[0]
                supported[basis] = (handedness, limits)

    candidate_range = supported.get(declared_basis)
    if candidate_range is not None:
        shift = tuple((lo - given, hi - given) for (lo, hi), given in zip(candidate_range[1], origin, strict=True))
    else:
        shift = None

    if not _rank_two(local) or not _rank_two(measured):
        diagnosis, reason = "DEGENERATE", "insufficient_two_dimensional_points"
    elif len(supported) > 1:
        diagnosis, reason = "AMBIGUOUS", "multiple_supported_bases_within_bound"
    elif not supported:
        diagnosis, reason = "NO_SUPPORTED_BASIS", "no_supported_basis_within_bound"
    else:
        (basis, (handedness, limits)), = supported.items()
        if basis == declared_basis:
            if all(lo <= given <= hi for (lo, hi), given in zip(limits, origin, strict=True)):
                diagnosis, reason = "MATCH", None
            else:
                diagnosis, reason = "OFFSET", "proposed_origin_outside_feasible_interval"
        elif supplied.handedness != handedness:
            diagnosis, reason = "MIRROR", "different_handedness_within_bound"
        else:
            diagnosis, reason = "ROTATED_AXES", "different_axes_within_bound"
    return diagnosis, reason, len(supported), shift


def _world_layer(observed, physical, candidate, rows):
    known = set(dict(observed.layers).values())
    wanted = candidate.physical_layer
    measured = tuple(row.physical_layer for row in rows)
    if wanted is not None and (type(wanted) is not int or wanted not in known):
        raise _Unproved("candidate_world_layer_unproved")
    if any(layer is not None and (type(layer) is not int or layer not in known) for layer in measured):
        raise _Unproved("measured_world_layer_unproved")
    if (wanted is not None and wanted != physical
            or any(layer is not None and layer != physical for layer in measured)):
        return "MISMATCH"
    if wanted is None or any(layer is None for layer in measured):
        return "UNKNOWN"
    return "MATCH"


def review(observation: adapters.Observation, scope: Scope, candidate: Candidate, *, authorize) -> Report:
    """Verify the supplied hypothesis with independently authorized local and actual points.

    The authorizer semantically binds calibration, datum, current capture,
    physical layer (when observed), instance generation and pin correspondence.
    This service never obtains measurements, edits the board or chooses a fix.
    """
    def grant():
        try:
            result = authorize(scope)
            return result if type(result) is Grant and result.scope == scope else None
        except Exception:
            return None

    if not _scope(scope):
        return Report(reason="scope_unproved")
    evidence = grant()
    if evidence is None:
        return Report(reason="authorization_unavailable")
    try:
        if type(candidate) is not Candidate or type(candidate.frame) is not adapters.Frame:
            raise _Unproved("candidate_frame_unproved")
        actual_layer = _bound_instance(observation, scope, evidence.pose_review)
        first, last, eps, mixed = _evidence(evidence, scope)
        layer = _world_layer(observation, actual_layer, candidate, evidence.world.pads)
        pins = sorted(first)
        local = {pad.pin: pad.position for pad in evidence.local.pads}
        measured = [last[pin] for pin in pins]
        try:
            # The units, types and local points have already been checked.
            # The actual supplied Frame still enforces its output domain.
            projected = [candidate.frame.point(local[pin]) for pin in pins]
        except ValueError:
            projected = None
        residuals = () if projected is None else tuple(
            Residual(pin, x - u, y - v) for pin, (x, y), (u, v)
            in zip(pins, measured, projected, strict=True))
        within = projected is not None and all(max(abs(row.dx_nm), abs(row.dy_nm)) <= eps for row in residuals)
        planar, reason, count, offset = _basis_diagnosis(candidate, [first[pin] for pin in pins], measured, eps)
        if layer == "MISMATCH":
            status, reason = "MISMATCH", "canonical_world_layer_conflict"
        elif layer == "UNKNOWN" or mixed or planar in ("DEGENERATE", "AMBIGUOUS"):
            status = "RANGE_ONLY"
            if layer == "UNKNOWN":
                reason = "world_layer_not_fully_observed"
            elif mixed and reason is None:
                reason = "mixed_coordinate_units_range_only"
        elif projected is None:
            status, reason = "MISMATCH", "candidate_projection_outside_coordinate_domain"
        else:
            status = "MATCH" if planar == "MATCH" else "MISMATCH"
        result = Report(status=status, planar=planar, layer=layer, reason=reason, residuals=residuals,
                        tolerance_nm=eps, compatible_bases=count, candidate_within_error=within,
                        offset_x_nm=offset[0] if offset is not None else None,
                        offset_y_nm=offset[1] if offset is not None else None)
    except _Unproved as gap:
        result = Report(reason=str(gap))
    except _INVALID:
        result = Report(reason="unsupported_units_or_exact_coordinates")
    return result if grant() == evidence else Report(reason="authorization_unavailable")
