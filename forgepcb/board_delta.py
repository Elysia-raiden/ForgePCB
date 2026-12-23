"""Compare two already-admitted static PCB geometry observations, not layouts to write."""
from collections import Counter
from dataclasses import dataclass
from decimal import Decimal
from hashlib import sha256

from . import adapters, frame_audit, jlc_adapter, original_index, source_locator


_INVALID = (KeyError, TypeError, ValueError, AttributeError, ArithmeticError, RecursionError)
_UNVERIFIED = ["absolute_layer_thickness", "unobserved_stack_materials_and_dielectric", "physical_layer_identity_and_net_content",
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
    if len(result) != len(values) or any(not row.valid_record() for row in values):
        raise ValueError
    return result


def _read(observation, *, strict_document_scope=False):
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

    board_id, pcb, evidence = _native_scope(observation, strict_document_scope=strict_document_scope)
    stack = _checked_stack(observation, pcb, evidence)
    outline = _checked_outline(observation, pcb, stack["roles"])
    return {"board_id": board_id, "revision": observation.revision,
            "entry_sha256": observation.artifact.sha256,
            "related_sha256": [item.sha256 for item in observation.related],
            "stack": stack, "outline": outline, "_pcb": pcb}


def _native_scope(observation, *, strict_document_scope=False):
    # Reuse the admitted reader on retained, in-memory native originals, not
    # a new interpretation of layer IDs, PCB versus library, or outline units.
    evidence = jlc_adapter._Evidence()
    try:
        all_originals = (observation.artifact, *observation.related)
        if len({a.location for a in all_originals}) != len(all_originals):
            raise ValueError
        native = jlc_adapter._index(observation.artifact, observation.related, evidence, read_pad_nets=False,
                 composite=strict_document_scope or observation.profile == jlc_adapter.CompositeJLC.profile)
        if (native is None or evidence.gaps or any(item.affects(observation.scope) for item in evidence.opaque)
                or Counter(evidence.records) != Counter(observation.records)):
            raise ValueError
        board_id, pcb, _ = native
    except _INVALID:
        why = evidence.gaps[0] if evidence.gaps else None
        raise _Unknown("unverified_native_scope_or_sources", locator=why.locator if why else observation.artifact.location,
                       upstream_reason=why.reason if why else None) from None

    return board_id, pcb, evidence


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
                         "native_thickness_value": thickness.source.value if thickness is not None else None,
                         "thickness_nm": None,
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


def _literal(row):
    value = row["native_thickness_value"]
    return Decimal(value) if value is not None else None


def _layer_key(row):
    return row["role"], _literal(row)


def _layer_delta(first, last):
    a, b = first["rows"], last["rows"]
    issues = [{"side": side, **issue} for side, group in (("before", first), ("after", last)) for issue in group["issues"]]
    result = {"status": "UNKNOWN", "numeric_status": "UNKNOWN", "physical_order_status": "UNKNOWN",
              "thickness_basis": "saved_number_only", "absolute_thickness_status": "UNKNOWN",
              "before": a, "after": b, "changes": [], "issues": issues}
    if not (a and b):
        return result
    for slot in range(max(len(a), len(b))):
        old, new = a[slot] if slot < len(a) else None, b[slot] if slot < len(b) else None
        if old is None or new is None:
            fields = ["physical_layer_added" if old is None else "physical_layer_removed"]
        else:
            fields = ["role"] if old["role"] != new["role"] else []
            x, y = _literal(old), _literal(new)
            if x is not None and y is not None and x != y:
                fields.append("native_thickness_value")
        if fields:
            result["changes"].append({"physical_index": slot, "fields": fields, "before": old, "after": new})
    if result["changes"]:
        result["numeric_status"] = "CHANGED"
    if issues:
        return result  # per-slot changes can be known without full equivalence

    # The numeric projection is the ordered sequence of reported role and
    # saved numbers. It is not an absolute thickness or persistent layer identity.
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
                                 "groups": [{"role": role, "thickness_nm": None,
                                             "native_thickness_value": str(thickness),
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


def _report(scope):
    return {"status": "UNKNOWN", "scope": scope, "unverified": list(_UNVERIFIED),
            "stack": {"status": "UNKNOWN", "numeric_status": "UNKNOWN", "physical_order_status": "UNKNOWN"},
            "outline": {"status": "UNKNOWN"}, "issues": []}


def compare(before: adapters.Observation, after: adapters.Observation) -> dict:
    """Compare admitted, same-board ordered roles/thicknesses and canonical outline.

    Separates roles and saved numbers from the order of distinguishable
    physical descriptors. Identical descriptors do not establish which layer
    went where, even when the same native IDs are present in both captures.
    Only the outline uses canonical nm, ignoring the traversal and start of a
    known rectangle. No board registration, signing, stack design, general
    outline recovery, editor access or impedance calculation is performed.
    """
    result = _report("static_board_stack_and_outline_delta")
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


@dataclass(frozen=True)
class SourceReview:
    """Caller-reviewed canonical frame and authority to inspect retained originals.

    binding/frame_scope and whole_read must come from the independently
    authorized source, not be made from the Observation under test. whole_read
    is the current scope for local inspection of the supplied complete bytes;
    manifest/grants are the separate current permission for releasing line
    evidence. This object does not issue, extend or authenticate either.
    """
    binding: jlc_adapter.Binding
    frame_scope: str
    whole_read: tuple[source_locator.Entry, ...]
    manifest: source_locator.Manifest | None = None
    grants: dict[str, original_index.OriginalGrant] | None = None


def _admit_originals(observation, review):
    if (type(review) is not SourceReview or type(review.binding) is not jlc_adapter.Binding
            or type(review.frame_scope) is not str or not review.frame_scope.strip()
            or type(observation) is not adapters.Observation or type(observation.related) is not tuple):
        raise _Unknown("independent_source_review_required")
    binding = review.binding
    if (observation.project_id, observation.revision) != (binding.project_id, binding.revision):
        raise _Unknown("review_version_mismatch")
    if observation.frame != binding.frame:
        raise _Unknown("review_frame_mismatch")
    if (type(review.whole_read) is not tuple
            or any(type(row) is not source_locator.Entry for row in review.whole_read)):
        raise _Unknown("original_read_not_authorized")
    approved = {row.location: row.binding for row in review.whole_read}
    expected = dict(binding.hashes)
    artifacts = (observation.artifact, *observation.related)
    if any(type(item) is not adapters.Artifact for item in artifacts):
        raise _Unknown("unbound_originals")
    labels = {item.location for item in artifacts}
    if (len(approved) != len(review.whole_read) or labels != approved.keys()
            or len({b.artifact_id for b in approved.values()}) != len(approved)
            or any((b.project_id, b.revision, b.sha256) !=
                   (binding.project_id, binding.revision, expected.get(label))
                   for label, b in approved.items())):
        raise _Unknown("original_read_not_authorized")
    if (len(labels) != len(artifacts) or labels != expected.keys()
            or any(item.sha256 != expected[item.location] for item in artifacts)):
        raise _Unknown("original_digest_or_scope_mismatch")
    return approved


def _physical_only_gap(row, roles, outline_layer, physical_rows):
    # Only the formats whose independence from the outline is known here:
    # a nonpositive numeric thickness on a real copper layer, or a plain
    # orphan physical descriptor with no declared layer. An unknown payload,
    # conflicting order, or an outline-layer claim is not a local witness.
    layer, = jlc_adapter._tuple_id(row, 1)
    body = row.body
    z = body["zIndex"]
    if (type(layer) is not int or layer == outline_layer or type(z) is not int
            or type(body.get("layerId", layer)) is not int or body.get("layerId", layer) != layer
            or body.keys() - {"layerId", "zIndex", "thickness"}
            or any(other is not row and other.body.get("zIndex") == z for other in physical_rows)):
        return False
    # Match the format precision check only, without certifying a physical unit.
    thickness = (adapters._integer(jlc_adapter._quantity(body["thickness"], "0.1mm").exact("length"))
                 if "thickness" in body else None)
    if layer not in roles:
        return thickness is None or thickness > 0
    return roles[layer] in ("TOP", "BOTTOM", "SIGNAL", "PLANE") and thickness is not None and thickness <= 0


def _admitted_local_outline(observation, raw):
    if (raw != observation or raw.status != "UNKNOWN" or
            raw.reason != ("incomplete_view", "native_evidence_gaps", "unsupported_native_objects")):
        raise _Unknown("unproven_local_outline")
    board_id, pcb, _ = _native_scope(observation, strict_document_scope=True)
    evidence = jlc_adapter._Evidence()
    try:
        roles, _, _ = jlc_adapter._stack(pcb, evidence)
        edge, = pcb["POLY"]
        physical = pcb["LAYER_PHYS"]
        live = {(row.source.locator, row.source.native_id): row for row in physical}
        blocking_opaque = tuple(row for row in observation.opaque if row.affects(observation.scope))
        if (not observation.gaps or Counter(observation.gaps) != Counter(evidence.gaps)
                or Counter(blocking_opaque) != Counter(evidence.opaque)
                or len(live) != len(physical)):
            raise ValueError
        for gap in observation.gaps:
            row = live.get((gap.locator, gap.native_id))
            if (gap.reason != "invalid_layer" or row is None
                    or not _physical_only_gap(row, roles, edge.body["layerId"], physical)):
                raise ValueError
        outline = _checked_outline(observation, pcb, roles)
        if "issue" in outline:
            raise ValueError
        # Use A01's exact numerical outline predicate, not a rewritten
        # observation with the missing global layer coverage marked READ.
        frame_audit._outline(observation.frame, observation.outline)
    except _INVALID:
        raise _Unknown("unproven_local_outline") from None
    return {"board_id": board_id, "revision": observation.revision, "_pcb": pcb, "outline": outline,
            "stack": {"rows": [], "issues": [{"code": "isolated_physical_stack_gap",
                                             "upstream_reason": "invalid_layer"}]}}


def _admitted_capture(observation, review):
    approved = _admit_originals(observation, review)
    numeric = frame_audit.audit(observation)
    numerical_gap = numeric["status"] != "MATCH"
    if numerical_gap:
        reason = numeric.get("issue", {}).get("code")
        if observation.status != "UNKNOWN" or reason != "unsupported_observed_influence":
            raise _Unknown("unverified_coordinate_projection", upstream_reason=reason)
    if observation.profile == jlc_adapter.StaticJLC.profile:
        Reader = jlc_adapter.StaticJLC
    elif observation.profile == jlc_adapter.CompositeJLC.profile:
        Reader = jlc_adapter.CompositeJLC
    else:
        raise _Unknown("unverified_geometry_profile_or_scope")
    raw = adapters.read(Reader(review.binding, observation.related), observation.artifact,
                        jlc_adapter.GEOMETRY, project_id=review.binding.project_id,
                        revision=review.binding.revision)
    if numerical_gap:
        return _admitted_local_outline(observation, raw), approved
    # The frame audit checks numerics, not whether an original line really
    # bears a particular stable UID. Require the actual adapter replay to
    # produce each matching native placement, not merely the same poses.
    origin_ids = [p.source.locator for p in observation.placements]
    if (raw.status != "READ" or len(set(origin_ids)) != len(origin_ids)
            or raw.outline != observation.outline
            or Counter(raw.placements) != Counter(observation.placements)
            or Counter(raw.records) != Counter(observation.records)):
        raise _Unknown("unproven_native_record_ownership")
    return _read(observation, strict_document_scope=True), approved


def _scrub(value):
    if isinstance(value, dict):
        # Strict output never reuses the old nominal source stubs, even as
        # a fallback when releasing a verified line was not authorized.
        legacy = {"locator", "source", "sources", "layer_source", "physical_source"}
        return {k: _scrub(v) for k, v in value.items() if k not in legacy}
    if isinstance(value, list):
        return [_scrub(v) for v in value]
    return value


def _line_proof(observation, capture, approved, review, source, fields, usage):
    # Only a live PCB row from _read is eligible, never a label on a bare
    # Observation/diagnostic. Explicit fields are independently distinguishable
    # within the same line (e.g. /zIndex and /thickness on a LAYER_PHYS).
    rows = [row for row in capture["_pcb"][source["kind"]] if _original(row) == source]
    if len(rows) != 1 or any(key not in rows[0].body for key in fields):
        return {"status": "UNKNOWN", "reason": "unproved_original_subobject"}
    original = rows[0].source
    line = source_locator.locate(observation, original, manifest=review.manifest, grants=review.grants,
                                 include_bytes=False)
    if line.location is None:
        return {"status": "UNKNOWN", "reason": line.gap}
    own = approved.get(original.locator.rpartition(":")[0])
    if line.location.binding != own:
        return {"status": "UNKNOWN", "reason": "original_artifact_binding_mismatch"}
    grant = review.grants[own.artifact_id]
    # A bulk comparison must not multiply a single current grant's budget by
    # sending separate single-line lookups. Distinct verified subkeys of one
    # line can share its one authorized disclosure.
    translated = line.location.first_line
    used_lines = usage.setdefault(grant, {})
    if (translated not in used_lines and
            (len(used_lines) >= grant.max_lines or sum(used_lines.values()) + line.location.length > grant.max_bytes)):
        return {"status": "UNKNOWN", "reason": "response_budget"}
    used_lines[translated] = line.location.length
    return {"status": "BOUND", "artifact_id_sha256": sha256(own.artifact_id.encode("utf-8", "surrogatepass")).hexdigest(),
            "artifact_sha256": own.sha256, "revision": own.revision, "line": line.location.first_line,
            "fragment_sha256": line.location.fragment_sha256, "domain": "PCB",
            "kind": original.kind, "native_id": original.native_id,
            "subkeys": ["/" + key for key in fields]}


def _changed_sources(outline, stack, prove):
    all_proofs = []
    if outline["status"] == "CHANGED":
        outline["evidence"] = {}
        for side in ("before", "after"):
            # The rectangle's authoring path is one field. Do not invent
            # separately stored corner rows for a parametric R rectangle.
            line = prove(side, outline[side]["source"], ("path",))
            outline["evidence"][side] = line
            all_proofs.append(line)
    for change in stack["changes"]:
        change["evidence"] = {}
        for side in ("before", "after"):
            row = change[side]
            if row is None:
                change["evidence"][side] = {"status": "NOT_APPLICABLE"}
                continue
            bits = []
            fields = change["fields"]
            physical = ["zIndex"]  # locates the row participating in ordered depth
            if "native_thickness_value" in fields or (any(f.startswith("physical_layer_") for f in fields)
                                                      and row["native_thickness_value"] is not None):
                physical.append("thickness")
            bits.append(prove(side, row["physical_source"], tuple(physical)))
            if "role" in fields or any(f.startswith("physical_layer_") for f in fields):
                bits.append(prove(side, row["layer_source"], ("layerType",)))
            change["evidence"][side] = bits
            all_proofs.extend(bits)
    return ("NOT_APPLICABLE" if not all_proofs else
            "BOUND" if all(p["status"] == "BOUND" for p in all_proofs) else "UNKNOWN")


def compare_with_sources(before: adapters.Observation, after: adapters.Observation, *,
                         before_review: SourceReview | None, after_review: SourceReview | None) -> dict:
    """A06: compare reviewed frames and release only the granted original evidence.

    The default compare() reports saved layer numbers, not a source/permission
    assertion. Here the exact whole-original read authority must precede
    parsing/hashing; no path is opened. A separately confirmed physical-
    stack-only gap leaves stack UNKNOWN without discarding an independently
    verified rectangle. An independently reviewed frame_scope
    names the common canonical coordinate domain, not a fit inferred from
    matching numbers. Equality of layer descriptors is not durable layer
    identity. A denied line or an unknown field does not erase an independently
    established numerical difference. The result never includes original bytes
    or source path labels, and never authorizes release outside the grants.
    """
    report = _report("static_board_stack_outline_original_evidence")
    report.update(evidence_status="UNKNOWN", write_authorized=False)
    inputs = {"before": (before, before_review), "after": (after, after_review)}
    captures = {}
    for side, (observation, review) in inputs.items():
        try:
            captures[side] = _admitted_capture(observation, review)
        except _Unknown as issue:
            report["issues"].append({"side": side, **_scrub(issue.issue)})
        except _INVALID:
            report["issues"].append({"side": side, "code": "unverified_source_or_projection"})
    if report["issues"]:
        return report
    a, b = (captures[side][0] for side in inputs)
    if before.project_id != after.project_id or a["board_id"] != b["board_id"]:
        report["issues"].append({"code": "project_or_board_identity_mismatch"})
        return report
    if before_review.frame_scope != after_review.frame_scope:
        report["issues"].append({"code": "canonical_frame_scope_mismatch"})
        return report

    usage = {}

    def prove(side, source, fields):
        observation, review = inputs[side]
        capture, authorized = captures[side]
        return _line_proof(observation, capture, authorized, review, source, fields, usage)

    outline, stack = _outline_delta(a["outline"], b["outline"]), _layer_delta(a["stack"], b["stack"])
    evidence_status = _changed_sources(outline, stack, prove)
    changed = outline["status"] == "CHANGED" or stack["numeric_status"] == "CHANGED"
    status = "CHANGED" if changed else "MATCH" if stack["status"] == outline["status"] == "MATCH" else "UNKNOWN"
    report.update(status=status, evidence_status=evidence_status, project_id=before.project_id,
                  board_id=a["board_id"], stack=_scrub(stack), outline=_scrub(outline),
                  captures={side: {"revision": captures[side][0]["revision"]} for side in inputs})
    return report
