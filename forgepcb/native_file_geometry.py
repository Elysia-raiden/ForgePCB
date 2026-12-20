"""Scoped geometry from the existing offline file capture, never a board verdict."""

from dataclasses import dataclass, field, replace
from decimal import Decimal
from hashlib import sha256
import json
import re

from . import adapters, jlc_adapter, mechanical, native_poses, nets, project


@dataclass(frozen=True)
class PoseReference:
    """Independent native-top mil/degree positions and mm/degree locks."""

    expected: dict
    locks: dict
    sides: dict


POSE_REFERENCE_FORMAT = "forgepcb.native-files-pose-reference/1"
_SOURCE_FIELDS = ("source_id", "project_id", "revision", "native_fingerprint", "editor")
_COORDINATES = {"frame": "native_top", "length_unit": "mil", "angle_unit": "deg"}
_REFERENCE_KEYS = {"ref", "object_id", "layer", "locked", "position_mil_deg", "lock_mm_deg"}
_SHA = re.compile(r"[0-9a-f]{64}")
_ERRORS = (AttributeError, ArithmeticError, KeyError, RecursionError, TypeError, ValueError)


@dataclass(frozen=True)
class PoseEvidenceSource:
    """External expected source, digest and cut. The locator is never opened."""

    source_id: str
    locator: str
    sha256: str
    project_id: str
    revision: str
    native_fingerprint: str
    editor: str


class PoseEvidenceError(ValueError):
    def __init__(self, code, locator=None):
        super().__init__(code)
        self.code, self.locator = code, locator


@dataclass(frozen=True)
class RetainedPoseObservation:
    source: PoseEvidenceSource
    raw: bytes = field(repr=False)


@dataclass(frozen=True)
class _PoseReferenceItem:
    ref: str
    object_id: str
    layer: str
    position: tuple
    lock: tuple | None


@dataclass(frozen=True)
class RetainedPoseReference:
    source: PoseEvidenceSource
    native_layers: tuple[tuple[str, int], ...]
    items: tuple[_PoseReferenceItem, ...]

    def _reference(self):
        return PoseReference(
            {row.ref: row.position for row in self.items},
            {row.ref: row.lock for row in self.items if row.lock is not None},
            dict(coordinates=dict(_COORDINATES), native_layers=dict(self.native_layers),
                 items=[dict(ref=row.ref, object_id=row.object_id, layer=row.layer,
                             locked=row.lock is not None) for row in self.items]),
        )


def _identifier(value):
    return type(value) is str and value == value.strip() and value.isprintable() and 0 < len(value) <= 160


def _assert_source(raw, source, lane):
    if (type(source) is not PoseEvidenceSource
            or not all(_identifier(getattr(source, key)) for key in (*_SOURCE_FIELDS, "locator"))
            or not all(type(value) is str and _SHA.fullmatch(value)
                       for value in (source.sha256, source.native_fingerprint))):
        raise PoseEvidenceError(f"{lane}_source_unverified")
    if type(raw) is not bytes or sha256(raw).hexdigest() != source.sha256:
        raise PoseEvidenceError(f"{lane}_digest_mismatch", source.locator)


def decode_pose_observation(raw: bytes, *, source: PoseEvidenceSource) -> RetainedPoseObservation:
    """Verify the held original nets.json without changing its legacy format."""
    lane = "pose_observation"
    _assert_source(raw, source, lane)
    try:
        _, _, seal = nets.decode(raw)
        body = json.loads(raw, object_pairs_hook=nets.unique_object)["value"]
    except _ERRORS:
        raise PoseEvidenceError(f"{lane}_invalid", source.locator) from None
    if (not seal or type(seal["schema"]) is not int or seal["schema"] != 1
            or (seal["fingerprint"], seal["editor"]) != (source.native_fingerprint, source.editor)):
        raise PoseEvidenceError(f"{lane}_cut_or_editor_mismatch", source.locator)
    if any(body[side]["projectId"] != source.project_id for side in ("sch", "pcb")):
        raise PoseEvidenceError(f"{lane}_project_mismatch", source.locator)
    return RetainedPoseObservation(source, raw)


def decode_pose_reference(raw: bytes, *, source: PoseEvidenceSource) -> RetainedPoseReference:
    """Keep separately retained position, UID, face and lock roles immutable."""
    lane = "pose_reference"
    _assert_source(raw, source, lane)
    try:
        data = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=nets.unique_object)
        if (type(data) is not dict or set(data) != {"format", "coordinates", "native_layers", "items", *_SOURCE_FIELDS}
                or data["format"] != POSE_REFERENCE_FORMAT or data["coordinates"] != _COORDINATES
                or type(data["items"]) is not list or not data["items"]):
            raise ValueError
        if any(data[key] != getattr(source, key) for key in _SOURCE_FIELDS):
            raise PoseEvidenceError(f"{lane}_source_or_cut_mismatch", source.locator)
        layers = data["native_layers"]
        if (type(layers) is not dict or layers != {"T": 1, "B": 2}
                or any(type(layer) is not int for layer in layers.values())):
            raise ValueError
        refs, ids, rows = set(), set(), []
        for row in data["items"]:
            if type(row) is not dict or row.keys() != _REFERENCE_KEYS:
                raise ValueError
            ref, uid = row["ref"], row["object_id"]
            position, lock = row["position_mil_deg"], row["lock_mm_deg"]
            if (not _identifier(ref) or not _identifier(uid) or ref in refs or uid in ids
                    or row["layer"] not in ("T", "B") or type(row["locked"]) is not bool
                    or type(position) is not list or (lock is not None and type(lock) is not list)
                    or row["locked"] is not (lock is not None)):
                raise ValueError
            mechanical._pose(ref, position)
            if lock is not None:
                mechanical._pose(ref, lock)
            refs.add(ref)
            ids.add(uid)
            rows.append(_PoseReferenceItem(ref, uid, row["layer"], tuple(position),
                                           None if lock is None else tuple(lock)))
    except PoseEvidenceError:
        raise
    except _ERRORS:
        raise PoseEvidenceError(f"{lane}_invalid", source.locator) from None
    return RetainedPoseReference(source, tuple(sorted(layers.items())), tuple(rows))


@dataclass(frozen=True)
class GeometryEvidence:
    """Supplied by the host, not created from the candidate under review."""

    binding: jlc_adapter.Binding
    observations: bytes | None = field(default=None, repr=False)
    observations_sha256: str | None = None
    reference: PoseReference | None = None
    retained_observation: RetainedPoseObservation | None = None
    retained_reference: RetainedPoseReference | None = None


def _gap(code, locator, native_id=None):
    return dict(code=code, locator=locator, native_id=native_id)


def _lane(state="UNVERIFIED", items=()):
    return dict(state=state, items=list(items))


def _read_artifacts(snapshot, binding):
    """Check the frame grant and the main reader's admitted byte set agree."""
    identity = snapshot.matched_identity
    if (identity is None or type(binding) is not jlc_adapter.Binding
            or (identity.project_id, identity.revision) != (binding.project_id, binding.revision)):
        return None
    rows = (snapshot.entry, snapshot.pcb, *snapshot.pages)
    artifacts = tuple(jlc_adapter.artifact(row.data, location=row.relative_path) for row in rows)
    hashes = {a.location: a.sha256 for a in artifacts}
    if (len(hashes) != len(rows) or hashes != dict(binding.hashes)
            or any(hashes[row.relative_path] != row.sha256 for row in rows)):
        return None
    return artifacts


def _layer_id(kind, native):
    return json.dumps((kind, int(native)), separators=(",", ":"))


def _project_geometry(result, observation):
    # Known subfields of an incomplete view are observations only. Keep opaque
    # objects visible and do not borrow attributes or lock facts from a design.
    result["gaps"].extend(_gap(g.reason, g.locator, g.native_id or None) for g in observation.gaps)
    if observation.frame is None or observation.status not in ("READ", "UNKNOWN"):
        return
    frame = observation.frame
    result["frame"] = dict(state="OBSERVED", origin_nm=frame.origin_nm, x_basis=frame.x_basis,
                           y_basis=frame.y_basis, source_view=frame.observed_face)
    outline = observation.outline
    if outline is not None and outline.rectangular:
        result["outline"] = _lane("OBSERVED", [dict(
            outer_nm=outline.outer_nm, locator=outline.source.locator)])
    elif not observation.gaps:
        result["gaps"].append(_gap("outline_unverified", observation.artifact.location))
    path = observation.related[0].location
    records = {(r.kind, r.native_id): r.locator for r in observation.records}
    thicknesses = {row.layer: row for row in observation.thicknesses}
    invalid = {(g.locator, g.native_id) for g in observation.gaps if g.reason == "invalid_layer"}
    layers, thickness = [], []
    for native, index in observation.layers:
        phys = _layer_id("LAYER_PHYS", native)
        locator = records.get(("LAYER_PHYS", phys), path)
        layers.append(dict(native_layer=native, physical_index=index,
                           source=records.get(("LAYER", _layer_id("LAYER", native)), path),
                           physical_source=locator))
        item = thicknesses.get(native)
        if item is None:
            code = "invalid_layer_thickness_or_record" if (locator, phys) in invalid else "missing_layer_thickness"
            result["gaps"].append(_gap(code, locator, phys))
        thickness.append(dict(native_layer=native, state="OBSERVED" if item is not None else "UNVERIFIED",
                              nm=item.nm if item is not None else None, locator=locator))
    if layers:
        result["layers"] = _lane("OBSERVED", layers)
        status = "OBSERVED" if all(row["state"] == "OBSERVED" for row in thickness) else "UNVERIFIED"
        result["thickness"] = _lane(status, thickness)
    if observation.placements:
        result["file_placements"] = _lane("OBSERVED", [
            dict(object_id=row.source.native_id, face=row.source.board_face,
                 x_nm=row.pose.x_nm, y_nm=row.pose.y_nm, rotation_mdeg=row.pose.angle_mdeg,
                 native_layer=row.source.layer, locator=row.source.locator)
            for row in observation.placements
        ])


def _pose_locator(pcb, primary, components, error):
    # Existing readers report a native row key, a designator, or a line.
    # Convert that diagnostic to the corresponding original source address,
    # without using a missing or unconfirmed designator to fill the result.
    detail = str(error)
    if primary is not None:
        for ref in sorted(components, key=len, reverse=True):
            if detail.startswith((ref + " ", ref + "（")):
                uid, key, _ = components[ref]
                return _gap("pose_comparison_unverified", f"{pcb}:{primary.board[key].line}", uid)
        for key, record in sorted(primary.board.items(), key=lambda pair: -len(pair[0])):
            if detail.startswith(key + " "):
                return _gap("saved_pose_unverified", f"{pcb}:{record.line}", key)
    line = re.search(r"第 (\d+) 行", detail)
    return _gap("saved_or_exported_pose_unverified", f"{pcb}:{line[1]}" if line else pcb)


def _select_retained(snapshot, evidence, result):
    """A missing or stale arm does not discard the other arm or the frame."""
    observation, reference = evidence.retained_observation, evidence.retained_reference
    expected = evidence.binding
    scope = (expected.project_id, expected.revision, snapshot.observed_fingerprint, expected.editor)

    def scoped(value, kind, lane):
        if value is None:
            return None
        if type(value) is kind and type(value.source) is PoseEvidenceSource:
            source = value.source
            if (source.project_id, source.revision, source.native_fingerprint, source.editor) == scope:
                return value
            locus = source.locator
        else:
            locus = snapshot.pcb.relative_path
        result["gaps"].append(_gap(f"{lane}_current_cut_unverified", locus))
        return None

    observation = scoped(observation, RetainedPoseObservation, "pose_observation")
    reference = scoped(reference, RetainedPoseReference, "pose_reference")
    if (observation is not None and reference is not None
            and (observation.source.source_id == reference.source.source_id
                 or observation.source.locator == reference.source.locator)):
        result["gaps"].append(_gap("pose_reference_not_independent", reference.source.locator))
        reference = None
    sources = {
        lane: dict(source_id=item.source.source_id, locator=item.source.locator, sha256=item.source.sha256)
        for lane, item in (("observation", observation), ("reference", reference)) if item is not None
    }
    context = dict(sources=sources, reference_state="BOUND" if reference is not None else "UNVERIFIED")
    return replace(evidence, observations=observation.raw if observation is not None else None,
                   observations_sha256=observation.source.sha256 if observation is not None else None,
                   reference=reference._reference() if reference is not None else None), context


def _exported_pose_index(rows, saved, pcb_ids, locator, gaps):
    """Collect exact, independently comparable rows without forgiving omissions."""
    if type(rows) is not list:
        gaps.append(_gap("pose_observation_shape_or_coverage_unverified", locator))
        return {}
    candidates, seen = {}, set()
    for number, row in enumerate(rows):
        item_location = f"{locator}#/value/poses/{number}"
        try:
            ref = native_poses._text(row.get("ref") if type(row) is dict else None)
        except ValueError:
            gaps.append(_gap("pose_observation_shape_or_coverage_unverified", item_location))
            continue
        uid = saved[ref][0] if ref in saved else pcb_ids.get(ref)
        if ref in seen:
            candidates.pop(ref, None)
            gaps.append(_gap("pose_observation_duplicate_row", item_location, uid))
            continue
        seen.add(ref)
        if ref not in saved:
            gaps.append(_gap("pose_observation_extra_row", item_location, uid))
            continue
        if ref not in pcb_ids:
            gaps.append(_gap("pose_observation_netlist_identity_unverified", item_location, uid))
            continue
        try:
            if set(row) not in (native_poses._FIELDS, native_poses._FIELDS | {"object_id"}):
                raise ValueError
            native_poses._pose(row, "layer", "angle")
            if "object_id" in row:
                native_poses._text(row["object_id"])
        except _ERRORS:
            gaps.append(_gap("pose_observation_shape_or_coverage_unverified", item_location, uid))
            continue
        candidates[ref] = row
    for ref in sorted(saved.keys() - seen):
        gaps.append(_gap("pose_observation_shape_or_coverage_unverified", locator, saved[ref][0]))
    for ref in sorted(pcb_ids.keys() - saved.keys() - seen):
        gaps.append(_gap("pose_observation_extra_netlist_identity", locator, pcb_ids[ref]))
    return candidates


def _mismatch(result, lane, locator, uid):
    result["pose_check"]["state"] = "MISMATCH"
    if lane == "observation":
        result["pose_check"]["observation_state"] = "MISMATCH"
    result["gaps"].append(_gap(f"pose_{lane}_mismatch", locator, uid))


def _check_retained_rows(result, evidence, saved, pcb, components, primary, pcb_source, export_rows):
    """Reuse both comparators on the proven identity of one original row at a time."""
    pcb_ids = {part.ref: uid for uid, part in pcb.items()}
    loc = evidence.retained_observation.source.locator
    prior = len(result["gaps"])
    observed = _exported_pose_index(export_rows, saved, pcb_ids, loc, result["gaps"])
    matches = {}

    def at(ref):
        uid, key, _ = components[ref]
        return f"{pcb_source}:{primary.board[key].line}", uid

    for ref, row in sorted(observed.items()):
        locator, uid = at(ref)
        evidence_uid = pcb_ids[ref]
        try:
            checked, = native_poses._checked_poses({ref: saved[ref]}, [row], {evidence_uid: pcb[evidence_uid]})
            matches[ref] = dict(checked, locator=locator)
        except ValueError:
            _mismatch(result, "observation", locator, uid)
        except ArithmeticError:
            result["gaps"].append(_gap("saved_or_exported_pose_unverified", locator, uid))
    if len(matches) == len(saved) and len(result["gaps"]) == prior:
        result["pose_check"]["observation_state"] = "MATCH"

    ref = evidence.reference
    if type(ref) is not PoseReference:
        result["gaps"].append(_gap("independent_pose_lock_reference_missing", pcb_source))
        return
    claim_loc = evidence.retained_reference.source.locator
    side_rows = {item["ref"]: item for item in ref.sides["items"]}
    for name in sorted(saved.keys() - ref.expected.keys()):
        result["gaps"].append(_gap("pose_reference_coverage_unverified", claim_loc, saved[name][0]))
    for name in sorted(ref.expected.keys() - saved.keys()):
        result["gaps"].append(_gap("pose_reference_extra_row", claim_loc, side_rows[name]["object_id"]))
    for name in sorted(matches.keys() & ref.expected.keys()):
        locator, uid = at(name)
        sides = dict(ref.sides, items=[side_rows[name]])
        expected = {name: ref.expected[name]}
        locks = {name: ref.locks[name]} if name in ref.locks else {}
        row = {key: value for key, value in matches[name].items() if key != "locator"}
        try:
            mechanical.readback([row], expected, locks, sides=sides)
        except ValueError:
            _mismatch(result, "reference", locator, uid)
        except ArithmeticError:
            result["gaps"].append(_gap("pose_reference_comparison_unverified", locator, uid))
    if len(result["gaps"]) == prior and len(matches) == len(saved):
        result["pose_check"] = dict(state="MATCH", observation_state="MATCH", coordinates="native_top/mil/deg",
                                    items=[matches[name] for name in sorted(matches)])


def _check_poses(result, snapshot, evidence, artifacts, *, retained=False):
    pcb_source = artifacts[1].location
    original = evidence.observations
    if type(original) is not bytes or not evidence.observations_sha256:
        result["gaps"].append(_gap("independent_pose_observation_missing", pcb_source))
        return
    if sha256(original).hexdigest() != evidence.observations_sha256:
        result["gaps"].append(_gap("independent_pose_observation_digest_mismatch", pcb_source))
        return
    # native_poses.read_poses uses this manifest digest for its separate
    # export seal. Every original entering it was independently hash-bound.
    fingerprint = project.digest({item.location: item.sha256 for item in artifacts})
    primary, components = None, {}
    try:
        _, pcb, seal = nets.decode(original)
        if (not seal or seal["schema"] != 1 or type(seal["schema"]) is not int
                or seal["fingerprint"] != fingerprint or seal["editor"] != evidence.binding.editor):
            result["gaps"].append(_gap("pose_observation_cut_or_editor_mismatch", pcb_source))
            return
        # Use the same saved document/pose rules as read_poses, but do not
        # reopen a directory or broaden the original capture's read set.
        primary = native_poses._read_saved(artifacts[1].raw, snapshot.pcb.document_id)
        records = primary.project(poses=True)
        native_poses._layers(records)
        components = native_poses._saved_components(records)
        saved = native_poses._saved_poses(components)
        pcb_ids = {part.ref: uid for uid, part in pcb.items()}
        # No tolerances or field normalization added to the existing reader.
        raw = json.loads(original, parse_float=Decimal, object_pairs_hook=nets.unique_object)
        export_rows = raw["value"].get("poses")
        if retained:
            _check_retained_rows(result, evidence, saved, pcb, components, primary, pcb_source, export_rows)
            return
        changed = [ref for ref, (uid, _, _) in components.items() if pcb_ids.get(ref) != uid]
        if changed:
            for ref in changed:
                uid, key, _ = components[ref]
                result["gaps"].append(_gap("pose_identity_or_coverage_mismatch",
                                           f"{pcb_source}:{primary.board[key].line}", uid))
            return
        rows = native_poses._checked_poses(saved, export_rows, pcb)
        result["pose_check"]["observation_state"] = "MATCH"
        if type(evidence.reference) is not PoseReference:
            result["gaps"].append(_gap("independent_pose_lock_reference_missing", pcb_source))
            return
        ref = evidence.reference
        if type(ref.sides) is not dict:
            result["gaps"].append(_gap("independent_pose_side_reference_missing", pcb_source))
            return
        mechanical.readback(rows, ref.expected, ref.locks, sides=ref.sides)
        result["pose_check"] = dict(
            state="MATCH", observation_state="MATCH", coordinates="native_top/mil/deg",
            items=[dict(row, locator=f"{pcb_source}:{primary.board[components[row['ref']][1]].line}")
                   for row in rows])
    except (KeyError, TypeError, ValueError, AttributeError, ArithmeticError, RecursionError) as exc:
        result["gaps"].append(_pose_locator(pcb_source, primary, components, exc))


def read_geometry(snapshot, *, evidence: GeometryEvidence | None = None) -> dict:
    """Consume only the common service's explicit, immutable native byte cut."""
    result = dict(state="UNVERIFIED", observed_fingerprint=snapshot.observed_fingerprint,
                  frame=_lane(), outline=_lane(), layers=_lane(), thickness=_lane(),
                  file_placements=_lane(), pose_check=dict(_lane(), observation_state="UNVERIFIED"),
                  adapter_state="UNVERIFIED", gaps=[])
    if type(evidence) is not GeometryEvidence:
        result["gaps"].append(_gap("independent_geometry_frame_binding_missing", snapshot.pcb.relative_path))
        return result
    artifacts = _read_artifacts(snapshot, evidence.binding)
    if artifacts is None:
        result["gaps"].append(_gap("independent_geometry_binding_mismatch", snapshot.pcb.relative_path))
        return result
    expected = evidence.binding
    observation = adapters.read(jlc_adapter.CompositeJLC(expected, artifacts[1:]), artifacts[0],
                                jlc_adapter.GEOMETRY, project_id=expected.project_id,
                                revision=expected.revision)
    result["adapter_state"] = observation.status
    _project_geometry(result, observation)
    # A self-consistent original cannot widen the reader's editor profile.
    # Keep narrow pose checking for a supported but incomplete geometry view.
    retained = evidence.retained_observation is not None or evidence.retained_reference is not None
    first_pose_gap = len(result["gaps"])
    if observation.status in ("READ", "UNKNOWN"):
        if retained:
            selected, context = _select_retained(snapshot, evidence, result)
            _check_poses(result, snapshot, selected, artifacts, retained=True)
            result["pose_check"].update(context)
        else:
            _check_poses(result, snapshot, evidence, artifacts)
    elif retained:
        result["gaps"].append(_gap("pose_editor_or_geometry_profile_unverified", snapshot.pcb.relative_path))
    if retained:
        result["pose_check"]["issues"] = [
            dict(gap, state="MISMATCH" if gap["code"] in ("pose_observation_mismatch", "pose_reference_mismatch")
                 else "UNVERIFIED")
            for gap in result["gaps"][first_pose_gap:]
        ]
    if any(result[key]["state"] == "OBSERVED" for key in ("outline", "layers", "file_placements")):
        result["state"] = "SCOPED_OBSERVATION"
    return result
