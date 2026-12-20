"""Scoped geometry from the existing offline file capture, never a board verdict."""

from dataclasses import dataclass, field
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


@dataclass(frozen=True)
class GeometryEvidence:
    """Supplied by the host, not created from the candidate under review."""

    binding: jlc_adapter.Binding
    observations: bytes | None = field(default=None, repr=False)
    observations_sha256: str | None = None
    reference: PoseReference | None = None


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


def _check_poses(result, snapshot, evidence, artifacts):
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
        changed = [ref for ref, (uid, _, _) in components.items() if pcb_ids.get(ref) != uid]
        if changed:
            for ref in changed:
                uid, key, _ = components[ref]
                result["gaps"].append(_gap("pose_identity_or_coverage_mismatch",
                                           f"{pcb_source}:{primary.board[key].line}", uid))
            return
        # No tolerances or field normalization added to the existing reader.
        raw = json.loads(original, parse_float=Decimal, object_pairs_hook=nets.unique_object)
        rows = native_poses._checked_poses(saved, raw["value"]["poses"], pcb)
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
    if observation.status in ("READ", "UNKNOWN"):
        _check_poses(result, snapshot, evidence, artifacts)
    if any(result[key]["state"] == "OBSERVED" for key in ("outline", "layers", "file_placements")):
        result["state"] = "SCOPED_OBSERVATION"
    return result
