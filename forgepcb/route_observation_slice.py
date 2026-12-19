"""Z06/Z16: two read-only encodings of the same authorized routing observations.

Not a router, a source-file reader, a connectivity model or a send API.
Coordinates retain the signed normalized axes of the actual Trace; the
topological representation is ordered within each observed path, not an
assertion that intersecting paths, pins, reference layers or holes conduct.
"""
from dataclasses import asdict, dataclass, replace
import json

from . import context_budget as budget, window_witness as window
from .copper_paths import CopperModel, Node, Via
from .event_native import PhysicalStack, Trace
from .nets import unique_object
from .project import canonical, digest
from .source_checks import Source


_AXES = ("readback-x", "readback-y")
_UNIT = "nm"


@dataclass(frozen=True)
class Slice:
    status: str  # LOSSY / UNKNOWN (this producer cannot establish drill position/diameter)
    trace_fidelity: str = "UNKNOWN"  # EXACT means selected Trace values, not the board.
    coordinates: str | None = None
    topology: str | None = None
    losses: tuple[str, ...] = ()


@dataclass(frozen=True)
class Reconstruction:
    status: str  # LOSSY / UNKNOWN
    same_authorized_projection: bool = False
    trace_fidelity: str = "UNKNOWN"
    losses: tuple[str, ...] = ()


@dataclass(frozen=True, repr=False)
class HoleEvidence:
    """Independent scoped capture pin with assigned data classification; not a grant."""

    source: Source
    classification: str


def hole_scope(selected: window.Window, access: window.Access) -> budget.Scope:
    """Control-side scope for a separately authorized normalized-hole request.

    No whole-board fingerprint. It binds this exact authorized window, not an
    old permission. It must be used with independent *current* R10c grants.
    """
    if (type(selected) is not window.Window or type(access) is not window.Access
            or selected.scope != access.scope or access.scope.domain != "native"):
        raise ValueError("a current native window is required")
    allowed = set(selected.selected)
    facts = sorted((p.object_id, p.sha256) for p in access.facts if p.object_id in allowed)
    traces = sorted((p.object_id, p.trace_sha256) for p in access.traces if p.object_id in allowed)
    stamp = digest(["forgepcb.route-slice-hole-scope/1", asdict(selected.scope), sorted(allowed), facts, traces])
    scope = selected.scope
    return budget.Scope(scope.project_id, scope.revision, stamp, scope.task_id)


def hole_fingerprint(scope: budget.Scope, via: Via, classification: str) -> str:
    """Pin a typed observation already held by the trusted controller."""
    if (type(scope) is not budget.Scope or type(via) is not Via
            or type(classification) is not str or classification not in budget.SENSITIVITY):
        raise ValueError("a classified typed via observation is required")
    return digest(["forgepcb.route-slice-hole/1", asdict(scope), classification, asdict(via)])


def hole_contact_fingerprint(scope: budget.Scope, node: Node) -> str:
    """Pin one independently acquired current copper contact-node record."""
    if type(scope) is not budget.Scope or type(node) is not Node:
        raise ValueError("a typed copper node is required")
    return digest(["forgepcb.route-slice-hole-contact/1", asdict(scope), asdict(node)])


def _copper_order(fact, stack, permit):
    """Verify the actual order and layer classes against existing window facts."""
    if (type(stack) is not PhysicalStack or type(permit) is not window.FactPermit
            or not permit.complete_dependencies):
        return None
    head = fact("stackup")
    if (head is None or head.depends_on is None
            or set(head.depends_on) != set(permit.dependencies)):
        return None
    # R04a's stackup Fact pins precisely the ordered layer IDs; the individual
    # Layer facts pin material/class separately. No values from a submitted
    # stack are consulted until every required Fact is currently authorized.
    verified = {key: fact(key) for key in head.depends_on}
    if any(current is None for current in verified.values()):
        return None
    order = tuple(layer.layer_id for layer in stack.layers)
    ids = tuple("layer/" + layer for layer in order)
    if set(verified) != {"solder-mask", *ids} or head.value_ref != digest(order):
        return None
    for key, layer in zip(ids, stack.layers, strict=True):
        if verified[key].value_ref != digest(asdict(layer)):
            return None
    return tuple(layer.layer_id for layer in stack.layers if layer.kind == "copper")


def _approved_contacts(scope, via, subjects, fact, copper_layers, contact_nodes, contact_pins):
    """Validate only the currently authorized contact projection with CopperModel."""
    contacts = tuple(c for c in via.contacts if c.node_id in subjects)
    if (not contacts or type(contact_nodes) is not dict or type(contact_pins) is not dict
            or via.start_layer not in copper_layers or via.end_layer not in copper_layers):
        return None
    approved = {}
    for contact in contacts:
        key = contact.node_id
        pin = contact_pins.get(key)
        if type(pin) is not Source or pin.revision != scope.revision:
            return None
        node = contact_nodes.get(key)
        if (type(node) is not Node or node.node_id != key or pin.sha256 != hole_contact_fingerprint(scope, node)
                or "layer/" + node.layer not in subjects or fact("layer/" + node.layer) is None):
            return None
        approved[key] = node
    try:
        # Do not attach the full candidate Via's hidden contacts. CopperModel
        # still validates the projected span and each exact authorized node.
        CopperModel(copper_layers, tuple(approved.values()), (), (replace(via, contacts=contacts),), False,
                    "authorized route-slice witness")
    except (TypeError, ValueError):
        return None
    return tuple(sorted((c.node_id, c.touches_barrel if approved[c.node_id].actual is True else None)
                        for c in contacts))


def _origin(kind, key, revision):
    # Provenance terminates at the approved typed record. Raw Source references,
    # paths, whole-file hashes and the controller's binding are not displayed.
    return dict(kind=kind, object_id=key, revision=revision)


def _holes(scope, fact, *, vias, pins, request, grant, token_count, stack, stack_permit,
           contact_nodes, contact_pins):
    if (type(vias) is not dict or type(pins) is not dict or type(request) is not budget.Request
            or type(grant) is not budget.Grant or request.scope != scope or grant.scope != scope
            or type(request.target) is not budget.Target or request.target != grant.target
            or request.target.role != "design"):
        return None
    try:
        ids = budget._set(request.facts)
        subjects = budget._set(request.objects)
        if not ids <= budget._set(grant.facts) or not subjects <= budget._set(grant.objects):
            return None
        classes = budget._set(grant.classifications)
    except (TypeError, ValueError):
        return None
    copper_layers = _copper_order(fact, stack, stack_permit)
    if copper_layers is None:
        return None
    rows, fragments = [], []
    for key in sorted(ids):
        pin = pins.get(key)
        if (key not in subjects or type(pin) is not HoleEvidence or type(pin.source) is not Source
                or type(pin.classification) is not str or pin.classification not in classes
                or pin.classification not in budget.SENSITIVITY
                or pin.source.revision != scope.revision
                or (request.target.channel == "external_model" and pin.classification != "public")):
            return None
        via = vias.get(key)
        if (type(via) is not Via or via.via_id != key or via.start_layer == via.end_layer
                or pin.source.sha256 != hole_fingerprint(scope, via, pin.classification)):
            return None
        span = (via.start_layer, via.end_layer)
        layers = tuple("layer/" + layer for layer in span)
        if any(layer not in subjects or fact(layer) is None for layer in layers):
            return None
        nodes = _approved_contacts(scope, via, subjects, fact, copper_layers, contact_nodes, contact_pins)
        if nodes is None:
            return None
        row = dict(hole=key, spans=list(span), plated=via.plated, declared_contacts=nodes,
                   contact_coverage="unverified", center_nm=None, drill_nm=None,
                   origin=_origin("typed_via", key, scope.revision))
        actual_objects = tuple(sorted({key, *layers, *(node for node, _ in nodes)}))
        text = canonical(row)
        # Admission concerns this approved projection, not the whole capture
        # or raw source. The assessment is never a return value or a send.
        projection = Source("normalized hole observation", scope.revision, digest(row))
        fragments.append(budget.Fragment(key, scope, actual_objects, "fact", pin.classification, projection,
                                         key, text, True, "partial"))
        rows.append(row)
    result = budget.assess(request, grant, tuple(fragments), token_count=token_count, limit=len(rows))
    return rows if result.admitted is True and result.next_cursor is None else None


def _packet(revision, kind, rows, holes, losses):
    return canonical(dict(schema="forgepcb.route-observation-slice/1", representation=kind,
                          revision=revision, coordinate_unit=_UNIT, axes=_AXES, paths=rows, holes=holes,
                          losses=losses, connectivity="UNVERIFIED"))


def project(snapshot, selected: window.Window, *, current_access: window.Access | None,
            traces: dict[str, Trace] | None = None, vias: dict[str, Via] | None = None,
            hole_pins: dict[str, HoleEvidence] | None = None, hole_request: budget.Request | None = None,
            hole_grant: budget.Grant | None = None, token_count=None,
            hole_stack: PhysicalStack | None = None, hole_nodes: dict[str, Node] | None = None,
            hole_node_pins: dict[str, Source] | None = None) -> Slice:
    """Project authorized exact records, not the raw artifact.

    The trusted caller holds one live window and, optionally, independent
    exact hole/contact evidence under a separately approved current R10c
    request. The already scoped native window must independently authorize
    the true stackup and its required layer facts; an isolated Via claim is
    not layer-order or contact evidence. Both permissions must be current for the call, serialized by their
    controller; there is no cross-service publication fence here. The
    local hole meter has R10c's no-side-effect contract. This is not a
    combined packet admission or an additional read, dispatch or route right.
    """
    if (type(selected) is not window.Window or type(current_access) is not window.Access
            or selected.scope != current_access.scope or selected.scope.domain != "native"
            or type(traces) is not dict or not current_access.target.physical
            or not set(current_access.target.physical) <= set(selected.selected)):
        return Slice("UNKNOWN")
    # The consumer verifier is authoritative for current scope, physical
    # record binding and omissions; its private report is not passed onward.
    witness = window.check(snapshot, selected, current_access=current_access, traces=traces)
    if witness.status == "BLOCKED":
        return Slice("UNKNOWN")
    permit = {p.object_id: p for p in current_access.facts}
    physical = {p.object_id: p for p in current_access.traces}
    visible = frozenset(selected.selected)
    losses, trace_losses = set(), set()
    if witness.gaps or witness.omissions:
        losses.add("window_coverage_unverified")

    def fact(key):
        if key not in visible or key not in permit:
            return None
        row = window._at(snapshot, key)
        return row if row is not None and window.fact_fingerprint(row) == permit[key].sha256 else None

    coords, graph = [], []
    for key in sorted(current_access.target.physical):
        approved = physical.get(key)
        row = traces.get(key) if approved is not None and fact(key) is not None else None
        if (type(row) is not Trace or "copper/" + row.copper_id != key
                or window.trace_fingerprint(row) != approved.trace_sha256
                or approved.fact_sha256 != permit[key].sha256
                or fact("layer/" + row.layer_id) is None):
            trace_losses.add("trace_unverified")
            continue

        # A name or relation outside this window is not available for the
        # presentation, even if it was available inside the upstream witness.
        ends = tuple((e.component_id, e.pin) for e in sorted(approved.endpoints)
                     if fact("placement/" + e.component_id) is not None and e in (row.terminals or ()))
        refs = tuple(l for l in sorted(approved.reference_layers)
                     if fact("layer/" + l) is not None and l in (row.reference_layers or ()))
        endpoints_complete = bool(approved.complete_endpoints and row.terminals is not None
                                  and ends == tuple((e.component_id, e.pin) for e in row.terminals))
        references_complete = bool(approved.complete_references and row.reference_layers is not None
                                   and refs == row.reference_layers)
        if not endpoints_complete:
            trace_losses.add("terminal_coverage_unverified")
        if not references_complete:
            trace_losses.add("reference_coverage_unverified")
        net = row.net_id if fact("net/" + row.net_id) is not None else None
        if net is None:
            trace_losses.add("net_unverified")

        detail = dict(id=key, net=net, on_layer=row.layer_id, width_nm=row.width_nm,
                      terminal_observations=ends, terminal_coverage="complete" if endpoints_complete else "partial",
                      reference_layers=refs, reference_coverage="complete" if references_complete else "partial",
                      origin=_origin("normalized_trace", key, selected.scope.revision))
        coords.append(detail | {"points": row.vertices_nm})
        # Chain steps encode path incidence/direction in the same measured
        # axes; no cross-path node unification is performed.
        steps = tuple((u-x, v-y) for (x, y), (u, v) in zip(row.vertices_nm, row.vertices_nm[1:]))
        graph.append(detail | {"anchor": row.vertices_nm[0], "steps": steps})

    if not coords:
        return Slice("UNKNOWN")
    holes = None
    if hole_request is not None:
        holes = _holes(hole_scope(selected, current_access), fact, vias=vias, pins=hole_pins,
                       request=hole_request, grant=hole_grant, token_count=token_count,
                       stack=hole_stack, stack_permit=permit.get("stackup"),
                       contact_nodes=hole_nodes, contact_pins=hole_node_pins)
    losses.update(trace_losses)
    losses.add("hole_inventory_unverified")
    if holes:
        losses.update(("hole_center_unverified", "hole_drill_unverified"))
    # No route producer in this contract proves original saved-file axes or
    # via inventory. EXACT describes only the selected normalized Trace rows.
    revision, lost = selected.scope.revision, tuple(sorted(losses))
    return Slice("LOSSY", "LOSSY" if trace_losses else "EXACT",
                 _packet(revision, "coordinates", coords, holes, lost),
                 _packet(revision, "topology", graph, holes, lost), lost)


def _pair(point):
    if type(point) is not list or len(point) != 2 or any(type(n) is not int for n in point):
        raise ValueError("invalid coordinate pair")
    return point


def _restore(text, representation):
    body = json.loads(text, object_pairs_hook=unique_object)
    if (type(body) is not dict or body.pop("representation") != representation
            or body["coordinate_unit"] != _UNIT or body["axes"] != list(_AXES)
            or type(body["paths"]) is not list or not body["paths"]):
        raise ValueError("frame or representation not verified")
    for path in body["paths"]:
        if representation == "topology":
            if "points" in path or type(path["steps"]) is not list or not path["steps"]:
                raise ValueError("ambiguous path")
            points = [_pair(path.pop("anchor"))]
            for step in path.pop("steps"):
                x, y = points[-1]
                dx, dy = _pair(step)
                points.append([x + dx, y + dy])
            path["points"] = points
        else:
            if type(path["points"]) is not list or len(path["points"]) < 2:
                raise ValueError("incomplete path")
            for point in path["points"]:
                _pair(point)
    return canonical(body)


def verify(projected: Slice, *, coordinates: str, topology: str) -> Reconstruction:
    """Check round-trip from the already issued local projection, not a grant.

    Missing/changed axes, units, coordinates, layer, width, reference,
    provenance or other fields cannot pass merely because both inputs agree.
    No original is reread, and nothing about the differing field is exposed.
    """
    if (type(projected) is not Slice or projected.status != "LOSSY"
            or not all(type(text) is str for text in
                       (projected.coordinates, projected.topology, coordinates, topology))):
        return Reconstruction("UNKNOWN")
    try:
        trusted = _restore(projected.coordinates, "coordinates")
        if not (trusted == _restore(projected.topology, "topology")
                == _restore(coordinates, "coordinates") == _restore(topology, "topology")):
            raise ValueError("projection mismatch")
    except (AttributeError, KeyError, TypeError, ValueError, OverflowError, RecursionError):
        return Reconstruction("LOSSY", False, "LOSSY", ("representation_unverified",))
    return Reconstruction("LOSSY", True, projected.trace_fidelity, projected.losses)
