"""Compare two already-admitted static PCB geometry observations, not layouts to write."""
from collections import Counter

from . import adapters, jlc_adapter


_INVALID = (KeyError, TypeError, ValueError, AttributeError, ArithmeticError, RecursionError)
_UNVERIFIED = ["unobserved_stack_materials_and_dielectric", "physical_layer_identity_and_net_content",
               "real_editor_reopen_and_measurement", "impedance_and_manufacturing", "write_authority"]


class _Unknown(ValueError):
    def __init__(self, code, *, locator=None, upstream_reason=None):
        self.issue = {"code": code}
        if type(locator) is str and locator:
            self.issue["locator"] = locator
        if type(upstream_reason) is str and upstream_reason:
            self.issue["upstream_reason"] = upstream_reason


def _original(row):
    src = row.source
    return {"kind": src.kind, "native_id": src.native_id, "locator": src.locator}


def _cycle(points):
    """Keep edge order, disregard only a closed ring's start and traversal."""
    i = points.index(min(points))  # the admitted rectangle has four unique corners
    forward = points[i:] + points[:i]
    return min(forward, (forward[0], *reversed(forward[1:])))


def _thicknesses(values):
    if type(values) is not tuple or any(type(row) is not adapters.Thickness for row in values):
        raise ValueError
    result = {row.layer: row for row in values}
    if len(result) != len(values) or any(row.nm <= 0 for row in values):
        raise ValueError
    return result


def _read(observation):
    if (type(observation) is not adapters.Observation or type(observation.artifact) is not adapters.Artifact
            or type(observation.profile) is not adapters.Profile or type(observation.scope) is not adapters.Scope):
        raise _Unknown("invalid_observation")
    try:
        adapters._text(observation.project_id, observation.revision)
    except _INVALID:
        raise _Unknown("missing_version_or_project") from None
    if (type(observation.gaps) is not tuple or any(type(g) is not adapters.Gap for g in observation.gaps)
            or type(observation.opaque) is not tuple or any(type(g) is not adapters.Opaque for g in observation.opaque)):
        raise _Unknown("unknown_observation_coverage")
    if observation.status in ("STALE", "ERROR"):
        raise _Unknown("stale_or_invalid_capture", locator=observation.artifact.location)
    blocking = next((item for item in observation.opaque if item.affects(observation.scope)), None)
    if blocking is not None or observation.gaps:
        gap = blocking if blocking is not None else observation.gaps[0]
        raise _Unknown("incomplete_static_geometry", locator=gap.locator, upstream_reason=gap.reason)
    if (observation.status != "READ" or type(observation.reason) is not tuple or observation.reason
            or observation.scope != jlc_adapter.GEOMETRY or observation.action != "read"
            or observation.profile not in (jlc_adapter.StaticJLC.profile, jlc_adapter.CompositeJLC.profile)
            or observation.capability_evidence != observation.profile.evidence_for(observation.action, observation.scope)):
        # Observation.layers alone carries no role/source semantics for other adapters.
        raise _Unknown("unverified_geometry_profile_or_scope")
    if (type(observation.frame) is not adapters.Frame or type(observation.rounding_error_nm) is not int
            or observation.rounding_error_nm != 0 or type(observation.related) is not tuple
            or any(type(a) is not adapters.Artifact for a in observation.related)
            or type(observation.records) is not tuple or any(type(r) is not adapters.RecordSource for r in observation.records)):
        raise _Unknown("incomplete_exact_projection", locator=observation.artifact.location)

    # Reuse the admitted reader on retained, in-memory native originals, not
    # a new interpretation of layer IDs, PCB versus library, or outline units.
    evidence = jlc_adapter._Evidence()
    try:
        all_originals = (observation.artifact, *observation.related)
        if len({a.location for a in all_originals}) != len(all_originals):
            raise ValueError
        native = jlc_adapter._index(observation.artifact, observation.related, evidence, read_pad_nets=False,
                 composite=observation.profile == jlc_adapter.CompositeJLC.profile)
        if (native is None or evidence.gaps or any(item.affects(observation.scope) for item in evidence.opaque)
                or Counter(evidence.records) != Counter(observation.records)):
            raise ValueError
        board_id, pcb, _ = native
    except _INVALID:
        why = evidence.gaps[0] if evidence.gaps else None
        raise _Unknown("unverified_native_scope_or_sources", locator=why.locator if why else observation.artifact.location,
                       upstream_reason=why.reason if why else None) from None

    stack = _checked_stack(observation, pcb, evidence)
    outline = _checked_outline(observation, pcb, stack["roles"])
    return {"board_id": board_id, "revision": observation.revision,
            "entry_sha256": observation.artifact.sha256,
            "related_sha256": [item.sha256 for item in observation.related],
            "stack": stack, "outline": outline}


def _checked_stack(observation, pcb, evidence):
    roles = None
    try:
        roles, layer_map, thicknesses = jlc_adapter._stack(pcb, evidence)
        if evidence.gaps or adapters._layers(observation.layers) != layer_map:
            raise ValueError
        typed = _thicknesses(observation.thicknesses)
        if typed != _thicknesses(thicknesses):
            raise ValueError
        layer_records, physical_records = ({str(jlc_adapter._tuple_id(row, 1)[0]): row for row in pcb[kind]}
                                           for kind in ("LAYER", "LAYER_PHYS"))
        rows = []
        missing = []
        for native, slot in layer_map:
            thickness = typed.get(native)
            physical = _original(physical_records[native])
            rows.append({"physical_index": slot, "native_layer": native, "role": roles[int(native)],
                         "thickness_nm": thickness.nm if thickness is not None else None,
                         "layer_source": _original(layer_records[native]), "physical_source": physical})
            if thickness is None:
                missing.append({"code": "missing_layer_thickness", "physical_index": slot, "source": physical})
        return {"roles": roles, "rows": rows, "issues": missing}
    except _INVALID:
        locators = [_original(row) for kind in ("LAYER", "LAYER_PHYS") for row in pcb[kind]]
        details = {"code": "unverified_layer_mapping_or_thickness_source", "sources": locators}
        return {"roles": roles, "rows": [], "issues": [details]}


def _checked_outline(observation, pcb, roles):
    original = [_original(row) for row in pcb["POLY"]]
    try:
        if roles is None:
            # The board outline has a layer role too. Don't guess a board
            # frame where the original layer map could not be established.
            raise ValueError
        row, = pcb["POLY"]
        evidence = jlc_adapter._Evidence()
        native = jlc_adapter._outline(row, roles, observation.frame, evidence)
        parsed = adapters._outline(observation.frame, native)
        if (evidence.gaps or not parsed.rectangular or type(observation.outline) is not adapters.Outline
                or parsed != observation.outline or parsed.holes_nm):
            raise ValueError
        return {"outline_nm": _cycle(parsed.outer_nm), "source": original[0]}
    except _INVALID:
        return {"issue": {"code": "unverified_single_linear_outline", "sources": original}}


def _layer_key(row):
    return row["role"], row["thickness_nm"]


def _layer_delta(first, last):
    a, b = first["rows"], last["rows"]
    issues = [{"side": side, **issue} for side, group in (("before", first), ("after", last)) for issue in group["issues"]]
    result = {"status": "UNKNOWN", "numeric_status": "UNKNOWN", "physical_order_status": "UNKNOWN",
              "before": a, "after": b, "changes": [], "issues": issues}
    if not (a and b):
        return result
    for slot in range(max(len(a), len(b))):
        old, new = a[slot] if slot < len(a) else None, b[slot] if slot < len(b) else None
        if old is None or new is None:
            fields = ["physical_layer_added" if old is None else "physical_layer_removed"]
        else:
            fields = ["role"] if old["role"] != new["role"] else []
            if (old["thickness_nm"] is not None and new["thickness_nm"] is not None
                    and old["thickness_nm"] != new["thickness_nm"]):
                fields.append("thickness_nm")
        if fields:
            result["changes"].append({"physical_index": slot, "fields": fields, "before": old, "after": new})
    if result["changes"]:
        result["numeric_status"] = "CHANGED"
    if issues:
        return result  # per-slot changes can be known without full equivalence

    # The numeric projection is the ordered sequence of reported role and
    # exact nm thickness. It is not a persistent layer-to-layer mapping.
    old_values, new_values = tuple(map(_layer_key, a)), tuple(map(_layer_key, b))
    old_counts, new_counts = Counter(old_values), Counter(new_values)
    homogeneous = sorted(key for key in old_counts.keys() | new_counts.keys()
                         if max(old_counts[key], new_counts[key]) > 1)
    if homogeneous:
        old_ids = {row["native_layer"]: row for row in a}
        new_ids = {row["native_layer"]: row for row in b}
        moved = [{"before": old_ids[uid], "after": new_ids[uid]} for uid in sorted(old_ids.keys() & new_ids.keys())
                 if _layer_key(old_ids[uid]) == _layer_key(new_ids[uid]) in homogeneous
                 and old_ids[uid]["physical_index"] != new_ids[uid]["physical_index"]]
        # Group the respective originals without choosing a correspondence.
        # Common label movements are diagnostic only; absence of common labels
        # (or keeping the old ones) cannot prove the order of the group.
        result["issues"].append({"code": "ambiguous_layer_order_vs_relabel", "sources": moved,
                                 "groups": [{"role": role, "thickness_nm": thickness,
                                             "before": [row for row in a if _layer_key(row) == (role, thickness)],
                                             "after": [row for row in b if _layer_key(row) == (role, thickness)]}
                                            for role, thickness in homogeneous]})
    elif old_counts == new_counts:
        # Only a unique, unchanged set of descriptors gives a correspondence
        # for this comparison. This is the order of those distinguishable
        # descriptors, not a claim about material or permanent native IDs.
        result["physical_order_status"] = "MATCH" if old_values == new_values else "CHANGED"
    else:
        result["issues"].append({"code": "physical_order_correspondence_unproved"})

    if result["changes"]:
        result["status"] = "CHANGED"
        return result
    result["numeric_status"] = "MATCH"
    result["native_layer_labels_changed"] = any(x["native_layer"] != y["native_layer"] for x, y in zip(a, b))
    if result["physical_order_status"] == "MATCH":
        result["status"] = "MATCH"
    return result


def _outline_delta(first, last):
    issues = [{"side": side, **row["issue"]} for side, row in (("before", first), ("after", last)) if "issue" in row]
    return {"status": "UNKNOWN" if issues else "MATCH" if first["outline_nm"] == last["outline_nm"] else "CHANGED",
            "before": first, "after": last, "issues": issues}


def compare(before: adapters.Observation, after: adapters.Observation) -> dict:
    """Compare admitted, same-board ordered roles/thicknesses and canonical outline.

    Separates exact role/thickness numbers from the order of distinguishable
    physical descriptors. Identical descriptors do not establish which layer
    went where, even when the same native IDs are present in both captures.
    Uses absolute canonical nm, ignoring only the traversal and start of a
    known rectangle. No board registration, signing, stack design, general
    outline recovery, editor access or impedance calculation is performed.
    """
    result = {"status": "UNKNOWN", "scope": "static_board_stack_and_outline_delta", "unverified": list(_UNVERIFIED),
              "stack": {"status": "UNKNOWN", "numeric_status": "UNKNOWN", "physical_order_status": "UNKNOWN"},
              "outline": {"status": "UNKNOWN"}, "issues": []}
    captures = {}
    for side, supplied in (("before", before), ("after", after)):
        try:
            captures[side] = _read(supplied)
        except _Unknown as blocker:
            result["issues"].append({"side": side, **blocker.issue})
    if result["issues"]:
        return result
    a, b = captures["before"], captures["after"]
    if before.project_id != after.project_id or a["board_id"] != b["board_id"]:
        result["issues"].append({"code": "project_or_board_identity_mismatch"})
        return result
    # Preserve each capture's revision and bytes separately. A caller's reused
    # revision label is not evidence of equality and does not hide an actual delta.
    stack, outline = _layer_delta(a["stack"], b["stack"]), _outline_delta(a["outline"], b["outline"])
    states = {stack["status"], outline["status"]}
    result.update(status="UNKNOWN" if "UNKNOWN" in states else "CHANGED" if "CHANGED" in states else "MATCH",
                  project_id=before.project_id, board_id=a["board_id"], stack=stack, outline=outline,
                  captures={side: {key: capture[key] for key in ("revision", "entry_sha256", "related_sha256")}
                            for side, capture in captures.items()})
    return result
