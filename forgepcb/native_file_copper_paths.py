"""Same-save bare copper contact evidence, not connectivity by net label."""

from copy import deepcopy
from dataclasses import asdict, dataclass, field
from fractions import Fraction
from itertools import combinations
import json

from . import board, build_routing, clearance, copper_paths, native_poses, native_pour, pcb_preflight as stage
from .native_file_clearance_check import _Distance, _Sources, _ZERO, _gap, _q
from .native_file_endpoints import _matched_file_cut
from .native_files import NativeFile, NativeFileIdentity, NativeFileSnapshot


_SCOPE = "saved_two_face_bare_copper_paths_only"
_MAX_SURFACES = 256
_MAX_MATERIAL_REMOVALS = 256
_LAYERS = ("1", "2")
_OUTLINE_LAYER_ID = '["LAYER",11]'
_FRAME_FIELDS = frozenset(("layerId", "polyType", "netName", "path", "partitionId", "groupId", "locked", "zIndex"))
_ROUTE_FIELDS = {
    "LINE": (("startX", "startY", "endX", "endY"), ("width",)),
    "VIA": (("centerX", "centerY"), ("holeDiameter", "viaDiameter")),
}

# Pad geometry is handled separately. Only the existing explicit unholed
# template vocabulary can rule out an unmodelled drill/slot declaration.
_PAD_FIELDS = frozenset(("num", "centerX", "centerY", "layerId", "padAngle", "hole", "specialPad",
                        "defaultPad", "partitionId", "netName", "unusedInnerLayers", "groupId",
                        "mirror", "isMirror", "locked", "zIndex"))


def _id(*parts):
    return json.dumps(parts, separators=(",", ":"), ensure_ascii=False)


def pad_node_id(pad_net_id: str) -> str:
    """Use the unrenamed saved PAD_NET row key, not a display label or alias."""
    tag, *parts = board.decode(pad_net_id)
    if tag != "PAD_NET" or len(parts) != 3:
        raise ValueError("a saved PAD_NET key is required")
    if any(type(part) is not str or not part for part in parts) or board.normalized(pad_net_id) != pad_net_id:
        raise ValueError("a canonical literal saved PAD_NET key is required")
    return _id("pad", pad_net_id)


@dataclass(frozen=True)
class _Surface:
    node_id: str
    kind: str
    copper: clearance.Copper
    location: stage._At
    related: tuple[stage._At, ...] = ()
    label: str | None = None
    name_witness: stage._At | None = None
    inner: Fraction | None = None

    def report(self):
        return dict(node_id=self.node_id, kind=self.kind, native_layer=self.copper.layer,
                    saved_net_label=self.label, net_label_source=asdict(self.name_witness) if self.name_witness else None,
                    source=asdict(self.location), related=[asdict(at) for at in self.related])


@dataclass(frozen=True)
class _Contact:
    edge_id: str
    first: _Surface
    second: _Surface
    relation: str
    source_ref: str
    measure: dict
    material_interruptions: tuple[stage._At, ...] = ()
    frame_source: stage._At | None = None
    frame_withheld_nodes: tuple[str, ...] = ()

    @property
    def touches(self):
        if self.relation == "SEPARATED":
            return False
        return True if (self.relation == "OVERLAP" and not self.material_interruptions
                        and not self.frame_withheld_nodes) else None

    def public(self):
        a, b = self.first, self.second
        same_name = (None if not a.label or not b.label else a.label == b.label)
        return dict(edge=("contact", self.edge_id), edge_id=self.edge_id,
                    nodes=(a.node_id, b.node_id), native_layer=a.copper.layer,
                    relation=self.relation, source_ref=self.source_ref, measure=deepcopy(self.measure),
                    touches=self.touches,
                    drill_interruptions=[asdict(row) for row in self.material_interruptions if row.kind == "VIA"],
                    material_interruptions=[asdict(row) for row in self.material_interruptions],
                    frame_source=asdict(self.frame_source) if self.frame_source else None,
                    frame_withheld_nodes=self.frame_withheld_nodes,
                    saved_net_labels=(a.label, b.label), unlike_saved_labels=same_name is False,
                    labels_witnessed=(a.name_witness is not None, b.name_witness is not None),
                    sources=[asdict(a.location), asdict(b.location)],
                    related=[asdict(row) for row in (*a.related, *b.related)])


@dataclass(frozen=True)
class CopperCapture:
    model: copper_paths.CopperModel | None
    report: dict
    _contacts: tuple[_Contact, ...] = field(default=(), repr=False)
    _surfaces: tuple[_Surface, ...] = field(default=(), repr=False)


def _issue(code, reason, at=stage._At(), *, blocks=True, related=()):
    return dict(state="UNKNOWN", input="copper_contacts", code=code, reason=reason,
                location=asdict(at), related=[asdict(row) for row in related], blocks_coverage=blocks)


def _caught(error):
    return dict(error.issue, state="UNKNOWN", input="copper_contacts", blocks_coverage=True,
                related=error.issue.get("related", []))


def _number(raw):
    return _q(str(build_routing._number(raw)))


def _frame_lifecycle(sources, key, layer_key):
    # The same native reader already checked framing and replayed tickets.
    # Rejected historical kind/subtype changes or tombstones on just these
    # two identities are not repaired by borrowing a later row's meaning.
    origins, pcb = sources.origins, sources.pcb
    selected = {key: "POLY", layer_key: "LAYER"}
    relevant = [at for at in origins.lines.values()
                if at.document == pcb and at.domain == "PCB" and at.object_id in selected]
    raw_lines = sources.raw.split(b"\n")
    for at in relevant:
        try:
            if at.kind != selected[at.object_id]:
                raise ValueError
            payload = raw_lines[at.line - 1].rstrip(b"\r").partition(b"||")[2]
            if payload == b"|":
                raise ValueError
            old = native_poses._object(payload.removesuffix(b"|"))
            if (old.get("polyType") != "BOARD_OUTLINE" if at.kind == "POLY"
                    else old.get("layerType") not in build_routing._OUTLINE):
                raise ValueError
        except stage._NATIVE_ERRORS:
            return at
    return None


def _saved_frame(sources, issues):
    records, origins, pcb = sources.records, sources.origins, sources.pcb
    outlines = sorted((key, body) for key, body in records["POLY"].items()
                      if body.get("polyType") == "BOARD_OUTLINE")
    locators = tuple(origins.on(pcb, key) for key, _ in outlines)
    at = locators[0] if len(locators) == 1 else origins.on(pcb)
    related = locators if len(locators) != 1 else ()
    source = locators[0] if len(locators) == 1 else None
    bounds = None
    try:
        (key, frame), = outlines
        layer_at = origins.on(pcb, _OUTLINE_LAYER_ID)
        if layer_at.line is not None and layer_at.object_id == _OUTLINE_LAYER_ID:
            related = (layer_at,)
        if (at.line is None or (at.kind, at.object_id) != ("POLY", key)
                or layer_at.line is None or layer_at.kind != "LAYER"
                or layer_at.object_id != _OUTLINE_LAYER_ID):
            raise ValueError
        previous = _frame_lifecycle(sources, key, _OUTLINE_LAYER_ID)
        if previous:
            related += (previous,)
            raise ValueError
        stage._check_records({"LAYER": records["LAYER"], "POLY": {key: frame}}, {}, origins, pcb)
        group = frame.get("groupId")
        if (frame.keys() - _FRAME_FIELDS or frame.get("partitionId") not in (None, "")
                or (group not in (None, "", "0") and not (type(group) is int and group == 0))
                or ("locked" in frame and type(frame["locked"]) is not bool)):
            raise ValueError
        if frame.get("zIndex") is not None:
            _number(frame["zIndex"])
        # Existing native rectangle decoder; no guessed default origin,
        # no independent outline/clearance consumer and no clamped geometry.
        bounds = native_pour._rect([frame["path"]])
    except stage._NATIVE_ERRORS:
        issues.append(_issue("SAVED_COPPER_BOARD_FRAME_UNVERIFIED",
                             "没有可唯一定位到当前保存层与原行的受支持矩形外框，不能确认原语铜留存",
                             at, related=related))
    return bounds, source, dict(state="SUPPORTED" if bounds else "UNKNOWN",
                                bounds_mil=tuple(map(str, bounds)) if bounds else None,
                                source=asdict(source) if source else None,
                                related=[asdict(row) for row in related])


def _surface_frame_position(surface, bounds, source, issues):
    if bounds is None:
        return "UNKNOWN"
    x, y = zip(*surface.copper.vertices)
    radius = surface.copper.radius
    # Exact support envelope for a native rectangle, straight round
    # capsule or face annulus. If it crosses, geometry alone cannot prove
    # where the remaining material is joined; no clipping decision here.
    left, low, right, high = min(x)-radius, min(y)-radius, max(x)+radius, max(y)+radius
    l, b, r, t = bounds
    if l <= left <= right <= r and b <= low <= high <= t:
        return "WITHIN"
    outside = right < l or r < left or high < b or t < low
    code = "SAVED_COPPER_PROJECTION_OUTSIDE_FRAME" if outside else "SAVED_COPPER_PROJECTION_NOT_CONTAINED"
    issues.append(_issue(code, "原语投影未完整留在保存矩形外框内；不推断裁切后的导通或断开",
                         surface.location, related=(source, *surface.related)))
    return "PROJECTION_OUTSIDE" if outside else "PROJECTION_NOT_CONTAINED"


def _pad_shapes(sources, libraries, blocked, issues):
    records, origins, pcb = sources.records, sources.origins, sources.pcb
    rows, missing = [], []
    try:
        stage._associations(records, libraries, origins, pcb, None, captured=rows, missing=missing)
    except stage._Unknown as error:
        issues.append(_caught(error))
        return (), None
    for owner, _, local, footprint in missing:
        issues.append(_issue("SAVED_PAD_NET_MISSING", "已声明的局部铜焊盘缺原 PAD_NET",
                             origins.on(pcb, owner), related=(origins.on(footprint, local),)))
    shapes = []
    for owner, pin, local, key, footprint, label in rows:
        loc = origins.on(pcb, key)
        referenced = (origins.on(pcb, owner), origins.on(footprint, local))
        try:
            if key in blocked:
                continue
            if loc.line is None or any(at.line is None for at in referenced):
                raise ValueError
            layer = records["COMPONENT"][owner]["layerId"]
            # Each pad uses its active template row and the actual owner.
            # An unsupported sibling does not erase this placement.
            library = libraries[footprint]
            local_rows = {k: v for k, v in library.items() if v[0] == "CANVAS"}
            local_rows[local] = library[local]
            source_id, geometry = stage._template(local_rows, layer, footprint, origins)[pin]
            if source_id != local or board.decode(key) != ["PAD_NET", owner, pin, local]:
                raise ValueError
            _, rectangle = stage._placed_rectangle(records["COMPONENT"][owner], geometry)
            x, y, u, v = map(_number, rectangle)
            if not x < u or not y < v:
                raise ValueError
            shape = clearance.Copper(label, layer, key, ((x, y), (u, y), (u, v), (x, v)), Fraction(0))
            shapes.append(_Surface(pad_node_id(key), "pad", shape, loc, referenced, label, loc if label else None))
        except stage._Unknown as error:
            issues.append(_caught(error))
        except stage._NATIVE_ERRORS:
            issues.append(_issue("SAVED_CONTACT_PAD_UNVERIFIED", "焊盘位置、精确尺寸或原始身份未核", loc,
                                 related=referenced))
    return tuple(shapes), len(rows) + len(missing)


def _label_witnesses(sources, pads, blocked):
    origins, pcb = sources.origins, sources.pcb
    names = {row.label: row.name_witness for row in sorted(pads, key=lambda s: s.node_id) if row.name_witness}
    for key, body in sources.records["NET"].items():
        if key not in blocked:
            try:
                name = stage._net_declaration(key, body)
            except stage._NATIVE_ERRORS:
                continue  # A name is not eligibility for a geometric contact.
            if name:
                names[name] = origins.on(pcb, key)
    return names


def _routes(sources, names, blocked, issues):
    records, origins, pcb = sources.records, sources.origins, sources.pcb
    nodes, holes = [], []
    expected = {"line": 0, "via": len(records["VIA"])}
    for kind, (coordinate_fields, size_fields) in _ROUTE_FIELDS.items():
        for key, row in records[kind].items():
            if kind == "LINE" and row.get("layerId") in (1, 2):
                expected["line"] += 1
            if key in blocked:
                continue
            loc = origins.on(pcb, key)
            try:
                stage._check_records({"LAYER": records["LAYER"], kind: {key: row}}, {}, origins, pcb)
                if not stage._simple_captured_copper_fields(kind, row, coordinate_fields, size_fields):
                    raise ValueError
                # Before excluding nominal silk, make sure no unknown layer
                # override could move that row into the copper inventory.
                if kind == "LINE" and row["layerId"] not in (1, 2):
                    continue
                if loc.line is None or (loc.kind, loc.object_id) != (kind, key):
                    raise ValueError
                coord = tuple(_number(row[field]) for field in coordinate_fields)
                size = tuple(_number(row[field]) for field in size_fields)
                label = row.get("netName")
                label = label if type(label) is str else None
                if kind == "LINE":
                    a, b = coord[:2], coord[2:]
                    if a == b or size[0] <= 0:
                        raise ValueError
                    shape = clearance.Copper(label, row["layerId"], key, (a, b), size[0]/2)
                    nodes.append(_Surface(_id("trace", key), "trace", shape, loc,
                                          label=label, name_witness=names.get(label)))
                else:
                    drill, diameter = size
                    if not 0 < drill < diameter or row["viaType"] != "NORMAL":
                        raise ValueError
                    faces = tuple(_Surface(
                        _id("annulus", key, layer), "annulus",
                        clearance.Copper(label, layer, key, (coord,), diameter/2), loc,
                        label=label, name_witness=names.get(label), inner=drill/2) for layer in (1, 2))
                    holes.append((_id("via", key), faces))
                    nodes.extend(faces)
            except stage._Unknown as error:
                issues.append(_caught(error))
            except stage._NATIVE_ERRORS:
                issues.append(_issue("SAVED_CONTACT_ROUTE_UNVERIFIED", "走线或通孔的精确形状、层或原始作用域未核", loc))
    return tuple(nodes), tuple(holes), expected


def _radial_outer(copper, ring):
    return _gap(copper, ring).compare(_ZERO)


def _contact_measure(a, b):
    """Closed set adjacency has three outcomes; zero gap is not a proved bridge."""
    first, second = a.copper, b.copper
    if a.kind == b.kind == "pad":
        lo, hi = first.vertices[0], first.vertices[2]
        other_lo, other_hi = second.vertices[0], second.vertices[2]
        dx, dy = (min(x, y)-max(u, v) for u, x, v, y in zip(lo, hi, other_lo, other_hi))
        state = "SEPARATED" if min(dx, dy) < 0 else "TANGENT" if min(dx, dy) == 0 else "OVERLAP"
        return state, dict(method="rectangular_interval_overlap_exact", overlap_x_mil=str(dx), overlap_y_mil=str(dy))
    if a.inner is not None and b.inner is not None:
        x, y = first.vertices[0]
        u, v = second.vertices[0]
        distance_square = (x-u)**2 + (y-v)**2
        # Intersections of two radial ranges exist exactly when centers
        # can span both outer radii without falling entirely in either hole.
        thresholds = first.radius + second.radius, a.inner-second.radius, b.inner-first.radius
        outside, in_a_hole, in_b_hole = (_Distance(distance_square, lim).compare(_ZERO) for lim in thresholds)
        if outside > 0 or in_a_hole < 0 or in_b_hole < 0:
            state = "SEPARATED"
        elif not outside or not in_a_hole or not in_b_hole:
            state = "TANGENT"
        else:
            state = "OVERLAP"
        return state, dict(method="annulus_radial_ranges_exact", centers_squared_mil2=str(distance_square),
                           radii_mil=((str(a.inner), str(first.radius)), (str(b.inner), str(second.radius))))
    if a.inner is not None or b.inner is not None:
        ring, other = (a, b) if a.inner is not None else (b, a)
        x, y = ring.copper.vertices[0]
        far = max((x-u)**2 + (y-v)**2 for u, v in other.copper.vertices)
        outer = _gap(other.copper, ring.copper)
        drill = _Distance(far, ring.inner - other.copper.radius)
        out, in_hole = outer.compare(_ZERO), drill.compare(_ZERO)
        state = ("SEPARATED" if out > 0 or in_hole < 0 else
                 "TANGENT" if not out or not in_hole else "OVERLAP")
        return state, dict(method="annulus_and_exact_rectangle_or_capsule", outer=outer.expression(),
                           farthest_minus_inner=drill.expression(), ring_node_id=ring.node_id)
    separation = _gap(first, second)
    order = separation.compare(_ZERO)
    return ("SEPARATED" if order > 0 else "TANGENT" if order == 0 else "OVERLAP",
            dict(method="exact_rectangle_or_capsule_gap", **separation.expression()))


@dataclass(frozen=True)
class _Removal:
    source: stage._At
    center: tuple[Fraction, Fraction] | None = None
    radius: Fraction | None = None

    def public(self):
        # No support for native layer remapping as a conductor. A bounded
        # drill envelope considers both faces, without claiming observed span.
        return dict(source=asdict(self.source), scope="BOTH_FACES_POSSIBLE" if self.center else "UNBOUNDED",
                    center_mil=tuple(map(str, self.center)) if self.center else None,
                    radius_mil=str(self.radius) if self.radius is not None else None)


def _drill(loc, row):
    coords, sizes = _ROUTE_FIELDS["VIA"]
    body = dict(row)
    if "layerIdReplacements" in body:
        mapping = body.pop("layerIdReplacements")
        # Ignore ONLY this syntactically bounded layer-only override for the
        # removal envelope. No arbitrary unknown/coordinate/shape modifier.
        if (type(mapping) is not dict or not mapping or not mapping.keys() <= set(_LAYERS)
                or any(type(layer) is not int or layer not in (1, 2) for layer in mapping.values())):
            raise ValueError
    if (loc.line is None or loc.kind != "VIA" or body.get("viaType") != "NORMAL"
            or not stage._simple_captured_copper_fields("VIA", body, coords, sizes)):
        raise ValueError
    center = tuple(_number(body[k]) for k in coords)
    # A proven drill diameter is independent of an unusable outer
    # copper diameter. The route gate still requires 0 < hole < outer.
    hole = _number(body["holeDiameter"])
    if hole <= 0:
        raise ValueError
    return _Removal(loc, center, hole/2)


def _material_removals(sources, libraries, blocked, admitted_vias, issues):
    # Authoritative replay keeps only live rows. Unknown positive copper can
    # obstruct DISCONNECTED; a plausible cut can additionally obstruct a
    # positive proof. A positive path must survive both independent questions.
    records, origins, pcb = sources.records, sources.origins, sources.pcb
    seen = {}

    def unknown(at):
        if at not in seen:
            seen[at] = _Removal(at)
            issues.append(_issue("SAVED_COPPER_REMOVAL_SCOPE_UNVERIFIED",
                                 "原行不能排除移除铜，且现有原生契约不能定位其作用范围", at))

    for key, body in records["VIA"].items():
        at = origins.on(pcb, key)
        try:
            if key in blocked:
                raise ValueError
            seen[at] = _drill(at, body)
            if at not in admitted_vias:
                issues.append(_issue("SAVED_VIA_DRILL_ENVELOPE_ONLY",
                                     "通孔不能作为导体；有限圆钻孔仍可能移除两面铜", at, blocks=False))
        except stage._NATIVE_ERRORS:
            unknown(at)
    for key, body in records["LINE"].items():
        # Plain straight-stroke vocabulary supplies no removal operation,
        # even if its actual endpoints/width cannot form an admitted stroke.
        if key in blocked or not stage._simple_captured_copper_fields("LINE", body, *_ROUTE_FIELDS["LINE"]):
            unknown(origins.on(pcb, key))

    # The generic native parser preserves other active rows, but does not
    # license interpreting them as additive only. Localize every rejected row
    # using the existing scope gate; no guessed cutout or slot shape grammar.
    for kind, rows in records.items():
        if kind in ("LINE", "VIA", "LAYER"):
            continue
        for key, body in rows.items():
            if kind == "POLY" and body.get("polyType") == "BOARD_OUTLINE":
                continue  # _saved_frame binds all perimeter candidates together.
            try:
                stage._check_records({"LAYER": records["LAYER"], kind: {key: body}}, {}, origins, pcb)
            except stage._NATIVE_ERRORS:
                unknown(origins.on(pcb, key))

    if not libraries:
        unknown(origins.on(pcb))
    for document, rows in libraries.items():
        layers = {key: pair for key, pair in rows.items() if pair[0] == "LAYER"}
        for key, (kind, body) in rows.items():
            try:
                build_routing._check_footprint_records({**layers, key: (kind, body)}, document)
                if (kind == "PAD" and (body.keys() - _PAD_FIELDS or "hole" not in body
                                       or body["hole"] is not None or body.get("specialPad") != [])):
                    raise ValueError
            except stage._NATIVE_ERRORS:
                unknown(origins.on(document, key))
    # Deterministic regardless of PCB/embedded document position.
    return tuple(sorted(seen.values(), key=lambda item: (item.source.document or "", item.source.object_id or "")))


def _interrupted(surface, cuts):
    causes = []
    for cut in cuts:
        if cut.source == surface.location:
            continue  # An admitted annulus accounts for its own verified hole.
        if cut.center is None:
            causes.append(cut.source)
            continue
        drill = clearance.Copper("", surface.copper.layer, cut.source.object_id, (cut.center,), cut.radius)
        radial_void = _Surface("", "drill", drill, cut.source)
        if _contact_measure(surface, radial_void)[0] != "SEPARATED":
            causes.append(cut.source)
    return tuple(causes)


def capture(snapshot: NativeFileSnapshot) -> CopperCapture:
    """Produce an internal exhaustive-or-partial bare graph from retained PCB bytes."""
    # complete covers the candidate inventory and conservative possible
    # graph, not certainty of conduction for each contact. A doubt modelled
    # by a possible edge prohibits absence only when it could connect the pair.
    coverage = dict(complete=False, contacts_fully_confirmed=False, inputs={}, surfaces=0, same_face_pairs=0,
                    cross_face_excluded=0, possible_contacts=0, unknown_via_barrels=0, incompatible_contacts=0,
                    drill_interrupted_surfaces=0, material_interrupted_surfaces=0, frame_limited_surfaces=0)
    report = dict(scope=_SCOPE, observed_fingerprint=None, nodes=[], contacts=[], vias=[], incompatible_contacts=[],
                  coverage=coverage, issues=[], material_removals=[],
                  board_frame=dict(state="UNKNOWN", bounds_mil=None, source=None, related=[]))
    issues = report["issues"]
    try:
        if type(snapshot) is not NativeFileSnapshot or type(snapshot.matched_identity) is not NativeFileIdentity:
            raise ValueError
        rows = (snapshot.entry, *snapshot.pages, snapshot.pcb)
        if (type(snapshot.pages) is not tuple or any(type(r) is not NativeFile or type(r.data) is not bytes for r in rows)
                or snapshot.project_name != snapshot.matched_identity.project_name
                or (snapshot.entry.role, snapshot.pcb.role) != ("ENTRY", "PCB")
                or any(page.role != "SCHEMATIC" for page in snapshot.pages)
                or not _matched_file_cut(snapshot, rows)):
            raise ValueError
    except stage._NATIVE_ERRORS:
        issues.append(_issue("SAVED_COPPER_FILE_CUT_UNVERIFIED", "缺独立固定的同版保存文件清单"))
        return CopperCapture(None, report)
    report["observed_fingerprint"] = snapshot.observed_fingerprint
    try:
        sources = _Sources(snapshot)
    except stage._Unknown as error:
        issues.append(_caught(error))
        return CopperCapture(None, report)
    except stage._NATIVE_ERRORS:
        issues.append(_issue("SAVED_COPPER_SOURCE_UNVERIFIED", "不能核对原生板文档的同版来源",
                             stage._At(snapshot.pcb.relative_path)))
        return CopperCapture(None, report)

    pcb, origins, records = sources.pcb, sources.origins, sources.records
    try:
        native_poses._layers(records)
    except stage._NATIVE_ERRORS:
        related = tuple(origins.on(pcb, key) for kind in ("LAYER", "LAYER_PHYS") for key in records[kind])
        issues.append(_issue("CONTACT_LAYER_SCOPE_UNVERIFIED", "不能证明唯一保存板的原生两面层序",
                             origins.on(pcb), related=related))
        return CopperCapture(None, report)
    bounds, frame_source, report["board_frame"] = _saved_frame(sources, issues)
    blocked = set()
    for check in (origins.net_lifecycle_issues, origins.copper_lifecycle_issues):
        for key, error in check(pcb):
            blocked.add(key)
            issues.append(_caught(error))
    libraries = {}
    try:
        libraries = stage._captured_footprints(sources.raw, pcb, origins)
        remaining = {k: v for k, v in records.items() if k not in ("LINE", "VIA", "NET")}
        stage._check_records(remaining, libraries, origins, pcb)
    except stage._Unknown as error:
        issues.append(_caught(error))
    pads, pad_count = _pad_shapes(sources, libraries, blocked, issues)
    routes, holes, expected = _routes(sources, _label_witnesses(sources, pads, blocked), blocked, issues)
    surfaces = tuple(sorted((*pads, *routes), key=lambda node: node.node_id))
    sizes = {"pad": (pad_count, len(pads)), "line": (expected["line"], sum(s.kind == "trace" for s in routes)),
             "via": (expected["via"], len(holes))}
    coverage["inputs"] = {k: dict(expected=expect, admitted=actual) for k, (expect, actual) in sizes.items()}
    coverage["surfaces"] = len(surfaces)
    if not surfaces or len(surfaces) > _MAX_SURFACES:
        issues.append(_issue("COPPER_CONTACT_SURFACE_LIMIT" if surfaces else "NO_SAVED_COPPER_SURFACES",
                             "原件同面铜接触的可核对象为空或超限", origins.on(pcb)))
        return CopperCapture(None, report)
    positions = {surface.node_id: _surface_frame_position(surface, bounds, frame_source, issues)
                 for surface in surfaces}
    coverage["frame_limited_surfaces"] = sum(value != "WITHIN" for value in positions.values())
    cuts = _material_removals(sources, libraries, blocked, {faces[0].location for _, faces in holes}, issues)
    if len(cuts) > _MAX_MATERIAL_REMOVALS:
        issues.append(_issue("COPPER_MATERIAL_REMOVAL_LIMIT", "可能移除铜的原行过多；未确认路径", origins.on(pcb)))
        return CopperCapture(None, report)
    report["material_removals"] = [cut.public() for cut in cuts]
    interruptions = {surface.node_id: _interrupted(surface, cuts) for surface in surfaces}
    drills = {key: tuple(row for row in rows if row.kind == "VIA") for key, rows in interruptions.items()}
    coverage["drill_interrupted_surfaces"] = sum(bool(rows) for rows in drills.values())
    coverage["material_interrupted_surfaces"] = sum(bool(rows) for rows in interruptions.values())
    for surface in surfaces:
        key = surface.node_id
        if drills[key]:
            issues.append(_issue("SAVED_COPPER_DRILL_INTERRUPTION_UNVERIFIED",
                                 "钻孔可能移除此原语的铜；保存几何重合不证明铜连续", surface.location,
                                 blocks=False, related=drills[key]))
        non_drills = tuple(row for row in interruptions[key] if row.kind != "VIA")
        if non_drills:
            issues.append(_issue("SAVED_COPPER_OTHER_REMOVAL_INTERRUPTION_UNVERIFIED",
                                 "未辨识的移除作用可能进入此原语；保存几何重合不证明铜连续", surface.location,
                                 blocks=False, related=non_drills))
    report["nodes"] = [dict(surface.report(), frame_position=positions[surface.node_id],
                            frame_source=asdict(frame_source) if frame_source else None,
                            drill_interruptions=[asdict(at) for at in drills[surface.node_id]],
                            material_interruptions=[asdict(at) for at in interruptions[surface.node_id]])
                       for surface in surfaces]
    coverage["complete"] = all(wanted == got for wanted, got in sizes.values()) and not any(
        row["blocks_coverage"] for row in issues)
    cut_ref = "native-contact:" + snapshot.observed_fingerprint
    contacts, graph_contacts = [], []
    for a, b in combinations(surfaces, 2):
        if a.copper.layer != b.copper.layer:
            coverage["cross_face_excluded"] += 1
            continue
        coverage["same_face_pairs"] += 1
        relation, measure = _contact_measure(a, b)
        edge_id = _id(a.node_id, b.node_id)
        removals = tuple(dict.fromkeys((*interruptions[a.node_id], *interruptions[b.node_id])))
        frame_withheld = tuple(node.node_id for node in (a, b) if positions[node.node_id] != "WITHIN")
        contact = _Contact(edge_id, a, b, relation, cut_ref + ":pair:" + edge_id, measure,
                           removals if relation != "SEPARATED" else (), frame_source, frame_withheld)
        contacts.append(contact)
        graph_contacts.append(copper_paths.Contact(edge_id, a.node_id, b.node_id, contact.touches, contact.source_ref))
        if contact.touches is None:
            coverage["possible_contacts"] += 1
    report["contacts"] = [contact.public() for contact in contacts]
    tangent = next((contact for contact in contacts if contact.relation == "TANGENT"), None)
    if tangent is not None:
        issues.append(_issue("TANGENT_COPPER_CONDUCTION_UNVERIFIED", "精确相切不证明铜导通",
                             tangent.first.location, blocks=False, related=(tangent.second.location,)))
    report["incompatible_contacts"] = [
        dict(row, code="UNLIKE_SAVED_NET_CONTACT") for row in report["contacts"]
        if row["touches"] is True and row["unlike_saved_labels"]]
    coverage["incompatible_contacts"] = len(report["incompatible_contacts"])
    graph_vias = []
    for via_id, faces in holes:
        via_ref = cut_ref + ":barrel:" + via_id
        graph_vias.append(copper_paths.Via(via_id, "1", "2", None, tuple(
            copper_paths.ViaContact(face.node_id, None, via_ref + ":" + str(face.copper.layer)) for face in faces),
            via_ref))
        report["vias"].append(dict(via_id=via_id, source=asdict(faces[0].location), span=[1, 2],
            plated=None, source_ref=via_ref, faces=[dict(
                node_id=v.node_id, native_layer=v.copper.layer, inner_radius_mil=str(v.inner),
                outer_radius_mil=str(v.copper.radius), touches_barrel=None,
                source=asdict(v.location)) for v in faces]))
        issues.append(_issue("VIA_BARREL_PLATING_AND_INTERFACE_UNVERIFIED",
                             "保存层跨与环形铜可读，但未核孔壁导电及逐面孔壁接触",
                             faces[0].location, blocks=False))
    coverage["unknown_via_barrels"] = len(graph_vias)
    coverage["contacts_fully_confirmed"] = (coverage["complete"] and not coverage["possible_contacts"]
                                             and not graph_vias and not coverage["material_interrupted_surfaces"])
    model = copper_paths.CopperModel(
        _LAYERS, tuple(copper_paths.Node(s.node_id, str(s.copper.layer), s.kind, True,
                                        f"{s.location.path}:{s.location.line}") for s in surfaces),
        tuple(graph_contacts), tuple(graph_vias), coverage["complete"], cut_ref)
    return CopperCapture(model, report, tuple(contacts), surfaces)


def analyze_pair(read: CopperCapture, *, start_pad_net_id: str, end_pad_net_id: str) -> dict:
    """Evaluate only bare paths for two previously independently bound saved PAD_NET keys."""
    result = dict(state="UNKNOWN", evaluated=False, path=None, witness=(), issues=list(read.report["issues"]),
                  coverage=read.report["coverage"], observed_fingerprint=read.report["observed_fingerprint"])
    if read.model is None:
        return result
    try:
        start, end = pad_node_id(start_pad_net_id), pad_node_id(end_pad_net_id)
        output = copper_paths.analyze(read.model, start, end, mode="bare")
    except stage._NATIVE_ERRORS:
        result["issues"].append(_issue("BOUND_PAD_NODES_UNVERIFIED", "两个独立预期端点未映射到不同已核保存焊盘"))
        return result
    bare = dict(output["bare"])
    result.update(state=bare["status"], evaluated=True, path=bare, endpoints=output["endpoints"])
    if bare["status"] != "CONNECTED":
        return result
    # A graph verdict is not a readable route if the bounded enum or source
    # witness mapping could not supply every edge of a confirmed path.
    proven = {row.edge_id: row for row in read._contacts if row.touches is True}
    for _, edges in bare["paths"]:
        if all(kind == "contact" and key in proven for kind, key in edges) and edges:
            result["witness"] = tuple(proven[key].public() for _, key in edges)
            return result
    result.update(state="UNKNOWN", path=dict(bare, status="UNKNOWN", paths=(), paths_complete=False))
    result["issues"].append(_issue("CONFIRMED_PATH_WITNESS_UNVERIFIED", "未能保留一条完整已核路径的逐边原始记录"))
    return result
