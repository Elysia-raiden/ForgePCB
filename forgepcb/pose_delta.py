"""Q58-A02: compare independently identified placements, not whole-board fit."""

from collections import Counter, defaultdict
from dataclasses import dataclass

from . import adapters, board_delta, frame_audit, jlc_adapter


@dataclass(frozen=True)
class Scope:
    """Current disclosure scope and the independently reviewed common datum."""

    project_id: str
    board_id: str
    frame_scope: str
    objects: tuple[str, ...]


@dataclass(frozen=True)
class InstanceLink:
    """One per-version review of the stable instance's two native keys.

    native_id is the active COMPONENT's embedded UID used by geometry;
    component_key is the live native row key. Neither a display ref nor an
    equal pose establishes this binding. The caller independently reviews
    cross-version correspondence of object_id, including reviewed rekeys.
    """

    object_id: str
    native_id: str
    component_key: str
    instance: tuple[str, ...] = ()  # the supported saved PCB projection is flat


@dataclass(frozen=True)
class VersionReview:
    # SourceReview independently anchors the entire in-memory originals,
    # declared native-to-canonical frame, whole read and optional row grant.
    source: board_delta.SourceReview
    board_id: str
    instances: tuple[InstanceLink, ...]


_NOT_COVERED = ("unmapped_or_unauthorized_instances", "undeclared_frame_registration", "generation_reuse",
                "unverified_native_formats", "stackup_thickness", "whole_board_outline",
                "schematic_or_electrical_equivalence",
                "placement_fit_and_assembly", "editor_reopen_and_manufacturing", "write_authority")
_ERRORS = (ArithmeticError, AttributeError, KeyError, RecursionError, TypeError, ValueError)
_MAX_LINEAR_VERTICES = 128
_PLACEMENT_ROLES = {"TOP": "front", "BOTTOM": "back"}
_COPPER_ROLES = {*_PLACEMENT_ROLES, "SIGNAL", "PLANE"}
_PROOF_KEYS = ("status", "reason", "artifact_id_sha256", "artifact_sha256", "revision", "line", "fragment_sha256",
               "domain", "kind", "subkeys")


def _key(value):
    return type(value) is str and bool(value) and value.strip() == value


def _scope(scope):
    return (type(scope) is Scope and all(map(_key, (scope.project_id, scope.board_id, scope.frame_scope)))
            and type(scope.objects) is tuple and scope.objects and all(map(_key, scope.objects))
            and len(set(scope.objects)) == len(scope.objects))


def _links(review, scope):
    if (type(review.instances) is not tuple
            or any(type(link) is not InstanceLink
                   or not all(map(_key, (link.object_id, link.native_id, link.component_key)))
                   or type(link.instance) is not tuple or not all(map(_key, link.instance))
                   or link.object_id not in scope.objects for link in review.instances)):
        return None, ()
    own = Counter(x.object_id for x in review.instances)
    native = Counter((x.instance, x.native_id) for x in review.instances)
    component = Counter(x.component_key for x in review.instances)
    return ({x.object_id: x for x in review.instances
             if own[x.object_id] == native[x.instance, x.native_id] == component[x.component_key] == 1},
            {x.object_id for x in review.instances})


def _exact_local_placements(observation, native_layers):
    # UNKNOWN observations intentionally omit whole-view error bounds. A01
    # checks forward and inverse exactness per placement instead. The native
    # layer order must independently put each component on its exact side.
    if (observation.rounding_error_nm is not None or observation.rounding_error_mdeg is not None
            or native_layers != adapters._layers(observation.layers)):
        raise board_delta._Unknown("local_placement_frame_or_layers_unproved")
    frame_audit._placements(observation.frame, dict(native_layers), observation.placements)


def _local_stack_placements(observation, capture):
    # A06 has already replayed the original UNKNOWN observation and proved
    # the actual thickness/descriptor gaps were isolated from the outline.
    if capture["stack"]["issues"] != [{"code": "isolated_physical_stack_gap",
                                      "upstream_reason": "invalid_layer"}]:
        raise board_delta._Unknown("local_placement_frame_or_layers_unproved")
    _, layers, _ = jlc_adapter._stack(capture["_pcb"], jlc_adapter._Evidence())
    _exact_local_placements(observation, layers)


def _linear_outline_claim(observation):
    # A hint for which verifier to run, never enough to admit a row.
    if observation.status != "UNKNOWN" or type(observation.gaps) is not tuple:
        return False
    if any(type(gap) is not adapters.Gap for gap in observation.gaps):
        return False
    reasons = Counter(gap.reason for gap in observation.gaps)
    return reasons["non_rectangular_outline"] == 1 and reasons.keys() <= {
        "non_rectangular_outline", "invalid_layer",
    }


def _simple_linear_ring(ring):
    # Only a bounded, fully decoded line ring can be isolated here. The
    # existing frame predicate already rejects repeated vertices/zero area.
    # Check exactly for backtracking and intersections; do not fit a box.
    if not 3 <= len(ring) <= _MAX_LINEAR_VERTICES:
        return False

    def side(a, b, c):
        return (b[0] - a[0]) * (c[1] - a[1]) - (b[1] - a[1]) * (c[0] - a[0])

    segments = tuple(zip(ring, (*ring[1:], ring[0])))
    for i, (a, b) in enumerate(segments):
        c = segments[(i + 1) % len(segments)][1]
        if side(a, b, c) == 0 and sum((q - p) * (r - q) for p, q, r in zip(a, b, c)) < 0:
            return False
        for j in range(i + 2, len(segments)):
            if i == 0 and j == len(segments) - 1:
                continue
            c, d = segments[j]
            if (all(max(min(a[k], b[k]), min(c[k], d[k])) <= min(max(a[k], b[k]), max(c[k], d[k]))
                    for k in (0, 1))
                    and side(a, b, c) * side(a, b, d) <= 0
                    and side(c, d, a) * side(c, d, b) <= 0):
                return False
    return True


def _isolated_orphan_layers(stack_evidence, pcb, roles, outline_layer):
    if not stack_evidence.gaps:
        return not stack_evidence.opaque
    physical = pcb["LAYER_PHYS"]
    live = {row.source.native_id: row for row in physical}
    if len(live) != len(physical):
        return False

    # Each reproduced gap must belong to a distinct live descriptor. Reuse
    # A06's shape/identity/z checks against ALL physical rows: even another
    # orphan must not compete for the same order or introduce a second key
    # for a diagnosed layer. Only undeclared layers can be independent of
    # every actually resolved placement role (and the outline role).
    lines, layers = set(), set()
    for gap in stack_evidence.gaps:
        row = live.get(gap.native_id)
        if (gap.reason != "invalid_layer" or row is None
                or row.source.locator != gap.locator or gap.locator in lines):
            return False
        layer, = jlc_adapter._tuple_id(row, 1)
        if (layer in roles or layer in layers
                or not board_delta._physical_only_gap(row, roles, outline_layer, physical)):
            return False
        lines.add(gap.locator)
        layers.add(layer)
    return True


def _admit_linear_outline_gap(observation, source):
    authorized = board_delta._admit_originals(observation, source)
    if observation.scope != jlc_adapter.GEOMETRY or observation.action != "read":
        raise board_delta._Unknown("unproved_isolated_linear_outline")
    if observation.profile == jlc_adapter.StaticJLC.profile:
        reader = jlc_adapter.StaticJLC
    elif observation.profile == jlc_adapter.CompositeJLC.profile:
        reader = jlc_adapter.CompositeJLC
    else:
        raise board_delta._Unknown("unverified_geometry_profile_or_scope")

    numeric = frame_audit.audit(observation)
    raw = adapters.read(reader(source.binding, observation.related), observation.artifact, jlc_adapter.GEOMETRY,
                        project_id=source.binding.project_id, revision=source.binding.revision)
    if (raw != observation or numeric["status"] != "UNKNOWN"
            or numeric.get("issue", {}).get("code") != "unsupported_observed_influence"):
        raise board_delta._Unknown("unproved_isolated_linear_outline")

    board_id, pcb, _ = board_delta._native_scope(observation, strict_document_scope=True)
    stack_evidence = jlc_adapter._Evidence()
    roles, layers, _ = jlc_adapter._stack(pcb, stack_evidence)
    edge, = pcb["POLY"]
    body = edge.body
    path = body["path"]
    if (body.get("polyType") != "BOARD_OUTLINE" or body.get("netName") not in (None, "")
            or body.get("partitionId") not in (None, "")
            or body.keys() - {"layerId", "polyType", "path", "netName", "partitionId"}
            or type(path) is not list or not 9 <= len(path) <= 2 * (_MAX_LINEAR_VERTICES + 1) + 1
            or len(path) % 2 != 1 or path[2] != "L"):
        raise board_delta._Unknown("unproved_isolated_linear_outline")

    evidence = jlc_adapter._Evidence()
    parsed = jlc_adapter._outline(edge, roles, observation.frame, evidence)
    outline = adapters._outline(observation.frame, parsed)
    if (outline != observation.outline or outline.rectangular or outline.holes_nm
            or not _simple_linear_ring(outline.outer_nm)
            or not _isolated_orphan_layers(stack_evidence, pcb, roles, body["layerId"])
            or Counter((*evidence.gaps, *stack_evidence.gaps)) != Counter(observation.gaps)
            or Counter((*evidence.opaque, *stack_evidence.opaque)) != Counter(
                o for o in observation.opaque if o.affects(observation.scope))):
        raise board_delta._Unknown("unproved_isolated_linear_outline")
    frame_audit._outline(observation.frame, outline)
    _exact_local_placements(observation, layers)
    return {"board_id": board_id, "_pcb": pcb}, authorized


def _placement_layers(pcb, observation):
    # The existing native parser settles exact raw keys/tickets inside this
    # authorized PCB. Different live keys can nevertheless decode to the
    # same numeric layer; the adapter's dict-based projection may overwrite
    # one. Prove the relevant original declarations before taking a pose.
    def claims(kind):
        by_layer = defaultdict(list)
        for row in pcb[kind]:
            layer, = jlc_adapter._tuple_id(row, 1)
            if type(layer) is not int:
                raise ValueError
            by_layer[layer].append(row)
        return by_layer

    declared, physical = claims("LAYER"), claims("LAYER_PHYS")
    edge, = pcb["POLY"]
    edge_layer = edge.body["layerId"]
    copper = {layer for layer, rows in declared.items()
              if any(row.body["layerType"] in _COPPER_ROLES for row in rows)}
    order, roles = {}, {}
    for layer in copper | {edge_layer}:
        role_row, = declared[layer]
        body = role_row.body
        declared_id = body.get("layerId", layer)
        if type(declared_id) is not int or declared_id != layer or body["use"] is not True:
            raise ValueError
        role = body["layerType"]
        if layer == edge_layer:
            if role not in ("OUTLINE", "BOARD_OUTLINE"):
                raise ValueError
            continue
        physical_row, = physical[layer]
        body = physical_row.body
        physical_id, z = body.get("layerId", layer), body["zIndex"]
        if type(physical_id) is not int or physical_id != layer or type(z) is not int or z in order:
            raise ValueError
        order[z], roles[layer] = layer, role

    layers = [order[z] for z in sorted(order)]
    actual = tuple((str(layer), pos) for pos, layer in enumerate(layers))
    if (len(layers) < 2 or roles[layers[0]] != "TOP" or roles[layers[-1]] != "BOTTOM"
            or any(roles[layer] not in ("SIGNAL", "PLANE") for layer in layers[1:-1])
            or actual != adapters._layers(observation.layers)):
        raise ValueError
    return {layer: (pos, roles[layer]) for pos, layer in enumerate(layers)}


def _admit(observation, review, scope):
    if (type(review) is not VersionReview or type(review.source) is not board_delta.SourceReview
            or type(review.source.binding) is not jlc_adapter.Binding):
        return None, "independent_original_and_frame_review_required"
    source = review.source
    if (source.binding.project_id, review.board_id, source.frame_scope) != (
            scope.project_id, scope.board_id, scope.frame_scope):
        return None, "project_board_or_canonical_frame_scope_mismatch"
    if type(observation) is not adapters.Observation or observation.status not in ("READ", "UNKNOWN"):
        return None, "unadmitted_geometry_observation"
    try:
        # A06 checks authorization first, runs the actual frame_audit.audit,
        # and re-reads the retained original. Its narrower outline proof
        # does not promote an UNKNOWN observation to READ.
        if _linear_outline_claim(observation):
            capture, authorized = _admit_linear_outline_gap(observation, source)
        else:
            capture, authorized = board_delta._admitted_capture(observation, source)
            if observation.status == "UNKNOWN":
                _local_stack_placements(observation, capture)
        if capture["board_id"] != scope.board_id:
            return None, "native_pcb_identity_mismatch"
        pcb = capture["_pcb"]
        try:
            layers = _placement_layers(pcb, observation)
        except _ERRORS:
            return None, "native_placement_layer_claims_unproved"
        # Use true live rows from the checked PCB document only. GEOMETRY
        # does not carry lifecycle tombstones through its public projection;
        # ask the same parser on the single already admitted PCB original.
        labels = {row.source.locator.rpartition(":")[0] for row in pcb["COMPONENT"]}
        if len(labels) != 1 or not labels <= authorized.keys():
            return None, "native_pcb_instance_hosts_unproved"
        original, = [a for a in observation.related if a.location in labels]
        evidence = jlc_adapter._Evidence()
        key, _, deletions, _ = jlc_adapter._records(original, evidence, read_pad_nets=False, composite=True)
        if key != ("PCB", scope.board_id) or evidence.gaps:
            return None, "native_pcb_lifecycle_unproved"
        records = {row.source.locator: row for row in pcb["COMPONENT"]}
        origins = defaultdict(dict)
        attrs = jlc_adapter._attrs(pcb, evidence, origins=origins)
        if evidence.gaps:
            return None, "native_pcb_instance_hosts_unproved"
        placements = {}
        for placement in observation.placements:
            native = placement.source
            row = records[native.locator]
            component = row.source.native_id
            if jlc_adapter._uid(row, attrs[component]) != native.native_id:
                return None, "native_pcb_instance_hosts_unproved"
            layer = row.body["layerId"]
            if type(layer) is not int or layer not in layers:
                return None, "native_placement_layer_claims_unproved"
            rank, role = layers[layer]
            face = _PLACEMENT_ROLES.get(role)
            if (face is None or (native.layer, native.board_face, placement.physical_layer, placement.pose.face)
                    != (str(layer), face, rank, face)):
                return None, "native_placement_layer_claims_unproved"
            placements[native.instance, native.native_id] = (placement.pose, row, origins.get(component, {}))
        return (capture, authorized, placements, deletions), None
    except board_delta._Unknown as issue:
        return None, issue.issue["code"]  # never relay labels, raw data, or upstream free-text diagnostics
    except _ERRORS:
        return None, "native_original_or_projection_unproved"


def _get(admitted, link):
    _, _, placements, deletions = admitted
    item = placements.get((link.instance, link.native_id))
    if item is None or item[1].source.native_id != link.component_key:
        return None, "reviewed_instance_not_bound_to_live_pcb_row"
    if link.component_key in deletions:
        return None, "component_generation_unproved"
    return item, None


def _display(row, origins):
    attribute = origins.get("Designator")
    if attribute is not None:
        value = attribute.body["value"]
        return (value, attribute, ("parentId", "key", "value")) if _key(value) else None
    value = row.body.get("attrs", {}).get("Designator")
    return (value, row, ("attrs",)) if _key(value) else None


def _line(observation, admitted, review, row, fields, budget):
    capture, authorized, _, _ = admitted
    try:
        proof = board_delta._line_proof(observation, capture, authorized, review.source,
                                       board_delta._original(row), fields, budget)
        return {key: proof[key] for key in _PROOF_KEYS if key in proof}
    except _ERRORS:
        return {"status": "UNKNOWN", "reason": "original_line_proof_unavailable"}


def _pose(pose):
    return dict(x_nm=pose.x_nm, y_nm=pose.y_nm, angle_mdeg=pose.angle_mdeg, face=pose.face)


def _movement(first, last):
    fields = [key for key in ("x_nm", "y_nm", "angle_mdeg", "face") if getattr(first, key) != getattr(last, key)]
    signed = (last.angle_mdeg - first.angle_mdeg) % 360000
    return fields, min(signed, 360000 - signed)


def _frame(observation):
    frame = observation.frame
    return frame.origin_nm, frame.x_basis, frame.y_basis


def compare(before: adapters.Observation, after: adapters.Observation, *,
            scope: Scope, before_review: VersionReview, after_review: VersionReview) -> dict:
    """Compare exact canonical position/angle/physical side per authorized instance.

    Frame-basis change and PCB display-ref change are separate from motion.
    MATCH means only that the checked canonical placement numbers match.
    Independent source/identity review is a caller input, not an assertion
    manufactured here from the candidate, and not a signature. Unsupported
    or ambiguous identities never participate in nearest-position matching.
    """
    result = dict(status="UNKNOWN", basis_status="UNKNOWN", observation_view_status="UNKNOWN",
                  instances=[], issues=[], not_covered=list(_NOT_COVERED), write_authorized=False)
    if not _scope(scope):
        result["issues"].append({"code": "current_instance_and_datum_scope_required"})
        return result
    versions = {"before": (before, before_review), "after": (after, after_review)}
    admitted, links, declared = {}, {}, {}
    for side, (observation, review) in versions.items():
        if type(review) is not VersionReview:
            result["issues"].append({"side": side, "code": "independent_original_and_frame_review_required"})
            continue
        links[side], declared[side] = _links(review, scope)
        if links[side] is None:
            result["issues"].append({"side": side, "code": "unscoped_or_invalid_instance_review"})
            continue
        admitted[side], gap = _admit(observation, review, scope)
        if gap is not None:
            result["issues"].append({"side": side, "code": gap})
    if result["issues"]:
        return result
    if before.revision == after.revision:
        result["issues"].append({"code": "distinct_reviewed_revisions_required"})
        return result
    result["basis_status"] = "MATCH" if _frame(before) == _frame(after) else "CHANGED"
    result["observation_view_status"] = "MATCH" if before.frame.observed_face == after.frame.observed_face else "CHANGED"
    budget = {}
    for object_id in sorted(scope.objects):
        row = {"object_id": object_id, "status": "UNKNOWN", "display_ref_status": "UNKNOWN"}
        result["instances"].append(row)
        instances, issues = {}, []
        for side in versions:
            link = links[side].get(object_id)
            if link is None:
                reason = "ambiguous_instance_review" if object_id in declared[side] else "missing_instance_review"
            else:
                instances[side], reason = _get(admitted[side], link)
            if reason is not None:
                issues.append({"side": side, "code": reason})
        if issues:
            row["issues"] = issues
            continue
        old_link, new_link = links["before"][object_id], links["after"][object_id]
        a = old_link.instance, old_link.native_id
        b = new_link.instance, new_link.native_id
        if a != b and (a in admitted["after"][2] or b in admitted["before"][2]):
            # A still-live competing UID cannot establish reviewed continuity
            # merely by swapping association. Do not infer its actual owner.
            row["issues"] = [{"code": "competing_live_native_identity"}]
            continue
        first, old_row, old_attrs = instances["before"]
        last, new_row, new_attrs = instances["after"]
        fields, circular = _movement(first, last)
        row.update(status="CHANGED" if fields else "MATCH", fields=fields,
                   before=_pose(first), after=_pose(last), angle_distance_mdeg=circular)
        row["evidence"] = {}
        for side, (_, source_row, _) in instances.items():
            observation, review = versions[side]
            row["evidence"][side] = _line(observation, admitted[side], review, source_row,
                                          ("x", "y", "angle", "layerId"), budget)
        a_ref, b_ref = _display(old_row, old_attrs), _display(new_row, new_attrs)
        if a_ref is not None and b_ref is not None:
            row["display_ref_status"] = "MATCH" if a_ref[0] == b_ref[0] else "CHANGED"
            if row["display_ref_status"] == "CHANGED":
                display = {}
                for side, (_, original, keys) in zip(versions, (a_ref, b_ref)):
                    observation, review = versions[side]
                    proof = _line(observation, admitted[side], review, original, keys, budget)
                    if keys == ("attrs",) and proof["status"] == "BOUND":
                        proof["subkeys"] = ["/attrs/Designator"]
                    display[side] = proof
                row["display_ref_evidence"] = display
    statuses = {row["status"] for row in result["instances"]}
    result["status"] = "CHANGED" if "CHANGED" in statuses else "MATCH" if statuses == {"MATCH"} else "UNKNOWN"
    return result
