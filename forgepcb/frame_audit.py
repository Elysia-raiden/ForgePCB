"""Static coordinate checks on the original values retained by an adapter."""
from fractions import Fraction

from . import adapters
from .interface_locks import Pose


_ERRORS = (ArithmeticError, TypeError, ValueError)


def _text(value):
    return type(value) is str and bool(value.strip())


def _point(value):
    return (type(value) is tuple and len(value) == 2
            and all(type(axis) is int and -2**63 <= axis < 2**63 for axis in value))


def _inverse_point(frame, source, canonical):
    """Compare exact source values in their own axis units, not a resaved spelling."""
    return frame.native_point(canonical, source[0].unit, source[1].unit) == tuple(
        Fraction(q.value) for q in source)


def _inverse_angle(frame, source, canonical):
    """Angles modulo one turn; source sign, precision and unit remain untouched."""
    turn = Fraction(360000) / adapters.Quantity("1", source.unit).exact("angle")
    return frame.native_angle(canonical, source.unit) == Fraction(source.value) % turn


def _same_point(frame, source, canonical):
    return frame.point(source) == canonical and _inverse_point(frame, source, canonical)


def _same_angle(frame, source, canonical):
    return frame.angle(source) == canonical and _inverse_angle(frame, source, canonical)


class _Finding(ValueError):
    def __init__(self, code, *, status="UNKNOWN", locator=None, native_id=None, **position):
        self.status = status
        self.detail = {"code": code, **position}
        if _text(locator):
            self.detail["locator"] = locator
        if _text(native_id):
            self.detail["native_id"] = native_id


def _outline(frame, outline):
    if type(outline) is not adapters.Outline or type(outline.source) is not adapters.NativeOutline:
        raise _Finding("missing_outline_source")
    original = outline.source
    if (not _text(original.locator) or type(original.holes) is not tuple
            or type(outline.holes_nm) is not tuple):
        raise _Finding("unknown_outline", locator=original.locator)
    if len(original.holes) != len(outline.holes_nm):
        raise _Finding("outline_ring_count", status="MISMATCH", locator=original.locator)
    vertices = 0
    for i, (native, canonical) in enumerate(zip((original.outer, *original.holes),
                                                (outline.outer_nm, *outline.holes_nm))):
        where = dict(locator=original.locator, ring=i)
        try:
            if type(native) is not tuple or type(canonical) is not tuple or not all(map(_point, canonical)):
                raise ValueError
            # This validates the retained native ring and removes only its single optional
            # closure vertex as in the adapter contract. It cannot replace any observed point.
            size = len(adapters._ring(frame, native))
        except _ERRORS:
            raise _Finding("unknown_outline_ring", **where) from None
        if len(canonical) != size:
            raise _Finding("outline_vertex_count", status="MISMATCH", **where)
        for j, (source, observed) in enumerate(zip(native, canonical)):
            if not _same_point(frame, source, observed):
                raise _Finding("outline_position", status="MISMATCH", vertex=j, **where)
        vertices += size
    return {"outline_rings": 1 + len(original.holes), "outline_vertices": vertices}


def _placements(frame, layers, values):
    if type(values) is not tuple:
        raise _Finding("missing_placement_projection")
    seen = set()
    for item in values:
        if type(item) is not adapters.Placement or type(item.source) is not adapters.NativePlacement:
            raise _Finding("missing_placement_source")
        raw, pose = item.source, item.pose
        where = dict(locator=raw.locator, native_id=raw.native_id)
        if (type(raw.instance) is not tuple or not all(map(_text, raw.instance)) or not _text(raw.native_id)
                or not _text(raw.locator)):
            raise _Finding("unknown_placement_identity", **where)
        key = raw.instance, raw.native_id
        if key in seen:
            raise _Finding("duplicate_placement", **where)
        seen.add(key)
        if (type(pose) is not Pose or not _point((pose.x_nm, pose.y_nm))
                or type(pose.angle_mdeg) is not int or not 0 <= pose.angle_mdeg < 360000
                or raw.board_face not in ("front", "back") or pose.face not in ("front", "back")
                or type(item.physical_layer) is not int or not _text(raw.layer) or raw.layer not in layers):
            raise _Finding("unknown_placement_pose_or_layer", **where)
        actual = layers[raw.layer]
        if (pose.face != raw.board_face or item.physical_layer != actual or
                actual != (0 if raw.board_face == "front" else len(layers) - 1)):
            raise _Finding("placement_layer_or_face", status="MISMATCH", **where)
        try:
            if type(raw.orientation) is not adapters.Quantity:
                raise ValueError
            same_point = _same_point(frame, raw.position, (pose.x_nm, pose.y_nm))
            same_angle = _same_angle(frame, raw.orientation, pose.angle_mdeg)
        except _ERRORS:
            raise _Finding("unknown_placement_units_or_coordinates", **where) from None
        if not same_point:
            raise _Finding("placement_position", status="MISMATCH", **where)
        if not same_angle:
            raise _Finding("placement_angle", status="MISMATCH", **where)
    return {"placements": len(values)}


_UNVERIFIED = (
    "native_extraction_and_frame_declaration",
    "unobserved_objects_and_whole_board",
    "physical_geometry_and_manufacturing",
    "editor_reopen_and_write_authority",
)


def audit(observation: adapters.Observation) -> dict:
    """Check one admitted geometry observation, without modifying or opening anything.

    A MATCH is limited to numerical correspondence with the retained native
    operands under the observation's declared frame. It does not establish
    that a mutually consistent extraction/frame was correct in the editor.
    """
    result = {"status": "UNKNOWN", "unverified": list(_UNVERIFIED)}
    try:
        if (type(observation) is not adapters.Observation or type(observation.scope) is not adapters.Scope
                or type(observation.artifact) is not adapters.Artifact or type(observation.profile) is not adapters.Profile
                or not _text(observation.project_id) or not _text(observation.revision)):
            raise _Finding("missing_observation")
        scope = observation.scope
        result["scope"] = {"object_kind": scope.object_kind, "region": scope.region, "mode": scope.mode}
        result["source"] = {"project_id": observation.project_id, "revision": observation.revision,
                            "artifact_sha256": observation.artifact.sha256}
        if (type(observation.related) is not tuple
                or any(type(item) is not adapters.Artifact for item in observation.related)):
            raise _Finding("unknown_related_artifacts")
        result["source"]["related_sha256"] = [a.sha256 for a in observation.related]
        if (scope.object_kind != "geometry" or observation.action not in ("read", "readback")
                or not _text(observation.capability_evidence)
                or observation.capability_evidence != observation.profile.evidence_for(observation.action, scope)):
            raise _Finding("unknown_geometry_scope")
        if (type(observation.gaps) is not tuple or any(type(row) is not adapters.Gap for row in observation.gaps)
                or type(observation.opaque) is not tuple
                or any(type(row) is not adapters.Opaque for row in observation.opaque)):
            raise _Finding("unknown_coverage")
        if observation.status in ("STALE", "ERROR"):
            raise _Finding("stale_or_invalid_observation")
        unknown = next((row for row in observation.opaque if row.affects(scope)), None)
        if unknown is not None:
            raise _Finding("unsupported_observed_influence", locator=unknown.locator, native_id=unknown.native_id)
        if observation.gaps:
            gap = observation.gaps[0]
            raise _Finding("incomplete_observed_coverage", locator=gap.locator, native_id=gap.native_id)
        if (type(observation.status) is not str or observation.status != "READ"
                or type(observation.reason) is not tuple or observation.reason):
            raise _Finding("incomplete_observation")
        if (type(observation.frame) is not adapters.Frame or type(observation.rounding_error_nm) is not int
                or type(observation.rounding_error_mdeg) is not int
                or observation.rounding_error_nm != 0 or observation.rounding_error_mdeg != 0):
            raise _Finding("unknown_exact_frame")
        try:
            layers = dict(adapters._layers(observation.layers))
            if not layers:
                raise ValueError
        except _ERRORS:
            raise _Finding("unknown_layer_map") from None
        outline = _outline(observation.frame, observation.outline)
        placement = _placements(observation.frame, layers, observation.placements)
        result.update(status="MATCH", coverage={**outline, **placement, "physical_layers": len(layers)})
    except _Finding as issue:
        result.update(status=issue.status, issue=issue.detail)
    return result
