"""Bounded exact witness for two already-supported rectangular board captures.

This compares only independently proposed signed axes and an independently
measured uniform scale. It is not a registration solver, pad fit, geometry
repair or declaration that an apparent transform had a specific cause.
"""
from dataclasses import dataclass

from . import adapters, board_delta, jlc_adapter, pose_delta


_INVALID = (ValueError, TypeError, AttributeError, KeyError, ArithmeticError, RecursionError)
_UNCHECKED = ("acquisition_authenticity", "whole_board_and_pin_equivalence", "physical_or_manufacturing",
              "native_reopen_or_write_authority")
_OUTER_ROLES = frozenset(("TOP", "BOTTOM"))


def _name(value):
    return type(value) is str and bool(value) and value == value.strip() and value.isprintable()


@dataclass(frozen=True)
class Scope:
    project_id: str
    board_id: str
    frame_scope: str
    before_revision: str
    after_revision: str

    def __post_init__(self):
        if not all(map(_name, (self.project_id, self.board_id, self.frame_scope,
                               self.before_revision, self.after_revision))):
            raise ValueError("需要独立钉住的工程、板框、坐标域和两次版本")


@dataclass(frozen=True)
class Axes:
    """Candidate relative basis on the authorized normalized top-view plane."""

    x: tuple[int, int]
    y: tuple[int, int]

    def __post_init__(self):
        # Frame is the sole validator of signed orthogonal unit bases.
        adapters.Frame((0, 0), self.x, self.y, "front")


@dataclass(frozen=True)
class LayerPair:
    """Independent native IDs on each side for the same declared physical outer role."""

    before: str
    after: str
    role: str


@dataclass(frozen=True)
class Reference:
    """One independently observed/pinned mark, with both native coordinates."""

    id: str
    before: adapters.Point
    after: adapters.Point


@dataclass(frozen=True)
class Scale:
    """Independent before/after lengths of the selected reference scale, not outline widths."""

    before: adapters.Quantity
    after: adapters.Quantity


@dataclass(frozen=True, repr=False)
class Review:
    """Current trusted authority. No element can be built from the answer under test.

    Each SourceReview grants inspection of the corresponding complete retained
    originals. Only the resulting proposed transform may be disclosed; the
    comparisons below never emit raw original locators or reference values.
    """

    scope: Scope
    before: board_delta.SourceReview
    after: board_delta.SourceReview
    native_board_ids: tuple[str, str]
    layers: tuple[LayerPair, ...]
    axes: tuple[Axes, ...]
    references: tuple[Reference, ...]
    scale: Scale | None


def _response(status, reason=None, *, candidates=(), indistinguishable=()):
    return dict(status=status, reason=reason, candidates=tuple(candidates),
                indistinguishable=tuple(indistinguishable), scope="single_static_rectangle_transform",
                unverified=_UNCHECKED, authorizes_write=False)


def _authority(authorize, scope):
    try:
        review = authorize(scope)
        if type(review) is not Review or type(review.scope) is not Scope or review.scope != scope:
            return None
        if (type(review.native_board_ids) is not tuple or len(review.native_board_ids) != 2
                or not all(map(_name, review.native_board_ids))):
            return None
        inputs = (review.before, review.after)
        if any(type(source) is not board_delta.SourceReview or source.frame_scope != scope.frame_scope
               for source in inputs):
            return None
        for source, revision in zip(inputs, (scope.before_revision, scope.after_revision), strict=True):
            binding = source.binding
            if (type(binding) is not jlc_adapter.Binding
                    or (binding.project_id, binding.revision) != (scope.project_id, revision)):
                return None
        # Pins include inspection permission, not unrelated line-disclosure grants.
        return review, (scope, tuple((r.binding, r.frame_scope, r.whole_read) for r in inputs),
                        review.native_board_ids, review.layers, review.axes, review.references, review.scale)
    except Exception:
        # A failed independent source can include private details.
        return None


def _contract(review):
    if (type(review.layers) is not tuple or not 1 <= len(review.layers) <= 2
            or any(type(p) is not LayerPair or not _name(p.before) or not _name(p.after)
                   or type(p.role) is not str or p.role not in _OUTER_ROLES for p in review.layers)
            or any(len({getattr(p, field) for p in review.layers}) != len(review.layers)
                   for field in ("before", "after", "role"))):
        return "independent_layer_pairs_missing"
    if (type(review.axes) is not tuple or not 1 <= len(review.axes) <= 8
            or any(type(axes) is not Axes for axes in review.axes)
            or len(set(review.axes)) != len(review.axes)):
        return "independent_axes_missing"
    if (type(review.references) is not tuple or not 1 <= len(review.references) <= 64
            or any(type(mark) is not Reference or not _name(mark.id) for mark in review.references)
            or len({mark.id for mark in review.references}) != len(review.references)):
        return "independent_reference_pairs_missing"
    return None


def _scale(review):
    ratio = review.scale
    if (type(ratio) is not Scale or type(ratio.before) is not adapters.Quantity
            or type(ratio.after) is not adapters.Quantity):
        raise ValueError
    old, new = ratio.before.exact("length"), ratio.after.exact("length")
    if old <= 0 or new <= 0:
        raise ValueError
    return new / old


def _capture(observation, source, native_board):
    checked, _ = board_delta._admitted_capture(observation, source)
    outline = checked["outline"].get("outline_nm")
    if (checked["board_id"] != native_board or observation.status != "READ"
            or outline is None or len(outline) != 4):
        raise ValueError
    # Existing raw role/order validation refuses duplicate native slot claims,
    # even when an adapter dictionary had a single surviving layer per slot.
    layers = pose_delta._placement_layers(checked["_pcb"], observation)
    return frozenset(outline), {str(native): role for native, (_, role) in layers.items()}


def _metric(axes, scale, point):
    x, y = point
    return tuple(scale * (a * x + b * y) for a, b in zip(axes.x, axes.y, strict=True))


def _candidate(axes, scale, marks, left, right):
    first, last = marks[0]
    offset = tuple(a - b for a, b in zip(last, _metric(axes, scale, first), strict=True))

    def predict(point):
        return tuple(a + b for a, b in zip(_metric(axes, scale, point), offset, strict=True))

    if any(predict(a) != b for a, b in marks) or frozenset(map(predict, left)) != right:
        return None
    # Observe exact agreement before considering representation of the
    # translation; a compatible but out-of-domain hypothesis is not evidence
    # of uniqueness of the remaining response.
    origin = tuple(adapters._integer(value) for value in offset)
    frame = adapters.Frame((0, 0), axes.x, axes.y, "front")
    mirror = frame.handedness == -1
    rotation = None if mirror else frame.offset_mdeg // 1000
    changes = tuple(name for name, changed in (
        ("mirror", mirror), ("rotation", rotation not in (None, 0)), ("uniform_scale", scale != 1),
        ("origin", origin != (0, 0))) if changed)
    return dict(x_basis=axes.x, y_basis=axes.y, mirror=mirror, rotation_degrees=rotation,
                uniform_scale=(scale.numerator, scale.denominator), origin_shift_nm=origin, differences=changes)


def compare(before, after, *, scope: Scope, authorize):
    """Test only declared hypotheses; never infer scale or choose a symmetric solution.

    Native mark lengths are converted with the bound observation frame.
    A trusted mark pair fixes translation for each basis. All marks and the
    four corner sets must then correspond exactly. A compatible reflection
    is a numeric orientation of the evidence, not a physical flip or cause.
    """
    if type(scope) is not Scope:
        return _response("UNKNOWN", "independent_scope_required")
    allowed = _authority(authorize, scope)
    if allowed is None:
        return _response("UNKNOWN", "independent_authority_required")
    review, pin = allowed

    def still_authorized():
        current = _authority(authorize, scope)
        return current is not None and current[1] == pin

    def give(result):
        return result if still_authorized() else _response("UNKNOWN", "authorization_changed")

    issue = _contract(review)
    if issue:
        return give(_response("UNKNOWN", issue))
    try:
        scale = _scale(review)
    except _INVALID:
        return give(_response("UNKNOWN", "reference_scale_units_unverified"))

    # Each snapshot must be checked while that exact review remains in effect.
    try:
        left, left_layers = _capture(before, review.before, review.native_board_ids[0])
    except _INVALID:
        return give(_response("UNKNOWN", "before_rectangle_unverified"))
    if not still_authorized():
        return _response("UNKNOWN", "authorization_changed")
    try:
        right, right_layers = _capture(after, review.after, review.native_board_ids[1])
    except _INVALID:
        return give(_response("UNKNOWN", "after_rectangle_unverified"))

    for pair in review.layers:
        first, last = left_layers.get(pair.before), right_layers.get(pair.after)
        if None in (first, last):
            return give(_response("UNKNOWN", "unverified_physical_layer_pair"))
        if first != pair.role or last != pair.role:
            return give(_response("MISMATCH", "physical_layer_pair_conflict"))
    try:
        marks = tuple((before.frame.point(r.before), after.frame.point(r.after)) for r in review.references)
    except _INVALID:
        return give(_response("UNKNOWN", "reference_coordinates_or_units_unverified"))

    candidates, unresolved = [], False
    for axes in sorted(review.axes, key=lambda axes: (axes.x, axes.y)):
        try:
            proposed = _candidate(axes, scale, marks, left, right)
        except (ArithmeticError, ValueError):
            unresolved = True
            continue
        if proposed is not None:
            candidates.append(proposed)
    if unresolved:
        return give(_response("UNKNOWN", "compatible_transform_outside_exact_range", candidates=candidates))
    if not candidates:
        return give(_response("MISMATCH", "no_declared_transform_matches"))
    if len(candidates) > 1:
        varying = ["axes"]
        if len({item["origin_shift_nm"] for item in candidates}) > 1:
            varying.append("origin")
        return give(_response("AMBIGUOUS", "multiple_declared_transforms_match",
                              candidates=candidates, indistinguishable=varying))
    return give(_response("EXPLAINED" if candidates[0]["differences"] else "MATCH", candidates=candidates))
