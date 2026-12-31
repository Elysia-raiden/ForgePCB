"""Original same-face LINE junctions and directed spans for residual review.

A junction is a retained native end inside a pad or a unique joint of
actual LINE centerlines backed by confirmed copper contact. It is not a
measurement of the outer edge of the conductive overlap.
"""

from dataclasses import asdict, dataclass, field
from fractions import Fraction

from . import native_file_copper_paths as copper
from . import residual_review as review
from .pcb_preflight import _At

_MAX_PIECES = 512
_MAX_ABS_NM = (1 << 53) - 1
_NM_PER_MIL = 25_400
_SCOPE = "retained_same_face_rectilinear_copper_residual_only"


@dataclass(frozen=True)
class _Trace:
    object_id: str
    start: tuple[int, int]
    end: tuple[int, int]
    width_mil: Fraction
    native_layer: int
    net_id: str
    source: _At

    @property
    def axis(self):
        return 0 if self.start[0] != self.end[0] else 1

    def offset(self, point):
        return abs(point[self.axis] - self.start[self.axis])


@dataclass(frozen=True)
class CutPieces:
    project_id: str
    revision: str
    native_fingerprint: str
    native_layer: int
    net_id: str
    source_ref: str
    junctions: tuple[review.Junction, ...]
    pieces: tuple[review.Piece, ...]
    pad_sites: tuple[tuple[str, str], ...]
    scoped_pad_keys: tuple[str, ...]
    report: dict
    _traces: tuple[_Trace, ...] = ()
    _capture: copper.CopperCapture | None = field(default=None, repr=False)


def _issue(code, reason, at=None, related=()):
    return dict(state="UNKNOWN", input="residual_pieces", code=code, reason=reason,
                location=asdict(at) if at is not None else None, related=[asdict(row) for row in related])


def _ref(key):
    return f"{key.path}:L{key.line}:{key.document}:{key.object_id}"


def _junction(layer, point):
    return copper._id("junction", layer, *point)


def _nm(n):
    if type(n) is not Fraction:
        raise ValueError
    v = n * _NM_PER_MIL
    if v.denominator != 1 or abs(v) > _MAX_ABS_NM:
        raise ValueError
    return int(v)


def _xy(point):
    return tuple(map(_nm, point))


def _trace(node):
    p, q = map(_xy, node.copper.vertices)
    if (p[0] == q[0]) == (p[1] == q[1]):
        raise ValueError
    length = abs(q[0] - p[0]) + abs(q[1] - p[1])
    if length > _MAX_ABS_NM:
        raise ValueError
    return _Trace(node.location.object_id, p, q, node.copper.radius * 2, node.copper.layer,
                  node.label, node.location)


def _line_joint(a, b):
    if a.axis == b.axis:
        # Same real straight axis and exactly one common centerline point.
        if a.start[1-a.axis] != b.start[1-b.axis]:
            raise ValueError
        a0, a1 = sorted((a.start[a.axis], a.end[a.axis]))
        b0, b1 = sorted((b.start[b.axis], b.end[b.axis]))
        lo, hi = max(a0, b0), min(a1, b1)
        if lo != hi:
            raise ValueError  # overlap or only contact between stroke envelopes
        return (lo, a.start[1]) if a.axis == 0 else (a.start[0], lo)
    h, v = (a, b) if a.axis == 0 else (b, a)
    point = v.start[0], h.start[1]
    if not (min(h.start[0], h.end[0]) <= point[0] <= max(h.start[0], h.end[0])
            and min(v.start[1], v.end[1]) <= point[1] <= max(v.start[1], v.end[1])
            and (point in (h.start, h.end) or point in (v.start, v.end))):
        raise ValueError  # not a unique supported L/T from actual native axes
    return point


def _pad_joint(pad, trace):
    # Pad rectangle may cover a length of copper. Permit only the unique ACTUAL
    # saved endpoint strictly inside it. Never use a pad center as a mid split.
    lo, hi = pad.copper.vertices[0], pad.copper.vertices[2]
    choices = [pt for pt in (trace.start, trace.end)
               if all(a < Fraction(n, _NM_PER_MIL) < b for a, n, b in zip(lo, pt, hi))]
    if len(choices) != 1:
        raise ValueError
    return choices[0]


def selection(snapshot, *, anchors):
    """Scope from two separately admitted A27 operands, not names or a caller default."""
    from .native_file_expected_terminals import BoundTerminal

    if type(anchors) is not tuple or len(anchors) != 2 or any(type(t) is not BoundTerminal for t in anchors):
        return None
    read = copper.capture(snapshot)
    pads = {s.location.object_id: s for s in read._surfaces if s.kind == "pad"}
    keys = tuple(t.pad_net_source.object_id for t in anchors)
    if keys[0] == keys[1] or any(key not in pads for key in keys):
        return None
    a, b = (pads[k] for k in keys)
    for node, term in zip((a, b), anchors, strict=True):
        if (not node.label or node.label != term.pcb_pad_net
                or asdict(node.location) != asdict(term.pad_net_source)
                or tuple(asdict(at) for at in node.related) !=
                   (asdict(term.component_source), asdict(term.pad_source))):
            return None
    if a.copper.layer != b.copper.layer or a.label != b.label:
        return None
    return a.copper.layer, a.label, keys


def read_pieces(snapshot, *, native_layer: int, net_id: str) -> CutPieces | None:
    """Project geometry only; scope selection is not intent or coverage evidence.

    None means input identity/scope could not be admitted. A returned UNKNOWN
    keeps positioned blockers/known bare contacts separate from a Piece proof.
    """
    if (type(native_layer) is not int or native_layer not in (1, 2)
            or type(net_id) is not str or not net_id.strip()):
        return None
    got = copper.capture(snapshot)
    if not got.report["observed_fingerprint"]:
        return None
    identity = snapshot.matched_identity
    cut_ref = "residual:" + snapshot.observed_fingerprint
    issues = []
    report = dict(state="UNKNOWN", scope=_SCOPE, observed_fingerprint=snapshot.observed_fingerprint,
                  native_layer=native_layer, net_id=net_id, evaluated=False, pieces=[], junctions=[], issues=issues,
                  bare_contact_coverage=got.report["coverage"])
    report["upstream_issues"] = [i for i in got.report["issues"] if i["blocks_coverage"]]

    def result(*, junctions=(), pieces=(), pad_sites=(), pad_keys=(), traces=()):
        return CutPieces(identity.project_id, identity.revision, snapshot.observed_fingerprint, native_layer,
                         net_id, cut_ref, junctions, pieces, pad_sites, pad_keys, report, traces, got)

    if got.model is None or not got.report["coverage"]["complete"]:
        issues.append(_issue("RESIDUAL_NATIVE_INVENTORY_UNVERIFIED",
                             "保存铜、板框、填充或有效原件覆盖不足；不推断未用片段"))
        return result()
    scoped = {node.node_id: node for node in got._surfaces
              if node.copper.layer == native_layer and node.label == net_id and node.kind in ("pad", "trace")}
    if not scoped:
        issues.append(_issue("RESIDUAL_NATIVE_SCOPE_EMPTY", "所选原生层和网名没有可核保存原语"))
        return result()
    traces = {}
    for key, node in scoped.items():
        if not node.name_witness:
            issues.append(_issue("RESIDUAL_NATIVE_NAME_UNWITNESSED", "原始网名未由当前保存端点或声明佐证", node.location))
        if node.kind == "trace":
            try:
                traces[key] = _trace(node)
            except ValueError:
                issues.append(_issue("RESIDUAL_TRACE_SPAN_UNVERIFIED",
                                     "原直线非轴对齐或不能用有界精确整数 nm 表达", node.location))
    if not traces:
        issues.append(_issue("RESIDUAL_NATIVE_TRACE_EMPTY", "没有可核对的保存直线"))
    if issues:
        return result()
    splits = {key: {trace.start, trace.end} for key, trace in traces.items()}
    pad_sites = {}
    refs = {}

    def at(point, *sources):
        refs.setdefault(point, set()).update(sources)

    for trace in traces.values():
        at(trace.start, trace.source)
        at(trace.end, trace.source)

    for pair in got._contacts:
        a, b = pair.first, pair.second
        if pair.relation == "SEPARATED" or not (a.node_id in scoped or b.node_id in scoped):
            continue
        try:
            if pair.touches is not True or a.node_id not in scoped or b.node_id not in scoped:
                raise ValueError
            if a.kind == b.kind == "trace":
                where = _line_joint(traces[a.node_id], traces[b.node_id])
                splits[a.node_id].add(where)
                splits[b.node_id].add(where)
            elif {a.kind, b.kind} == {"pad", "trace"}:
                pad, wire = (a, b) if a.kind == "pad" else (b, a)
                where = _pad_joint(pad, traces[wire.node_id])
                key = pad.location.object_id
                if key in pad_sites and pad_sites[key] != where:
                    raise ValueError
                pad_sites[key] = where
            else:
                raise ValueError  # Pads are anchors, not invented in-pad pieces.
            at(where, a.location, b.location, *a.related, *b.related)
        except ValueError:
            issues.append(_issue("RESIDUAL_JUNCTION_UNVERIFIED",
                                 "接点并非已证唯一的原生端点/轴线交点，或有孔、异网、重合及未支持接触",
                                 a.location, (b.location, *pair.material_interruptions)))
    if issues:
        return result()

    if sum(len(points) - 1 for points in splits.values()) > _MAX_PIECES:
        issues.append(_issue("RESIDUAL_PIECE_LIMIT", "等价分片超过只读核验预算"))
        return result()
    junctions = []
    for point, locators in sorted(refs.items()):
        origins = sorted(locators, key=lambda it: (it.path, it.line, it.object_id))
        key = _junction(native_layer, point)
        junctions.append(review.Junction(key, str(native_layer), ";".join(_ref(x) for x in origins)))
        report["junctions"].append(dict(junction_id=key, native_layer=native_layer, point_nm=point,
                                        sources=[asdict(row) for row in origins]))
    pieces = []
    for key, trace in sorted(traces.items()):
        fixed = sorted(splits[key], key=trace.offset)
        for a, b in zip(fixed, fixed[1:]):
            span = trace.offset(a), trace.offset(b)
            pid = copper._id("piece", trace.object_id, *span)
            item = review.Piece(pid, trace.object_id, trace.net_id, "trace", _junction(native_layer, a),
                                _junction(native_layer, b), True, _ref(trace.source), span)
            pieces.append(item)
            report["pieces"].append(dict(piece_id=pid, object_id=trace.object_id, native_layer=native_layer,
                                         net_id=trace.net_id, original_start_nm=trace.start, original_end_nm=trace.end,
                                         start_nm=a, end_nm=b, span_nm=span, source=asdict(trace.source),
                                         a=item.a, b=item.b, width_mil=str(trace.width_mil)))
    report.update(state="OBSERVED", evaluated=True)
    return result(junctions=tuple(junctions), pieces=tuple(pieces),
                  pad_sites=tuple((key, _junction(native_layer, pt)) for key, pt in sorted(pad_sites.items())),
                  pad_keys=tuple(sorted(node.location.object_id for node in scoped.values() if node.kind == "pad")),
                  traces=tuple(traces.values()))


def _readback(cut, *, mode, variant, terminals, line_intents, side):
    from .native_file_residual_intent import LineIntent, TerminalIntent
    from .native_file_expected_terminals import BoundTerminal

    sites = dict(cut.pad_sites)
    native_pads = {s.location.object_id: s for s in cut._capture._surfaces
                   if s.kind == "pad" and s.location.object_id in cut.scoped_pad_keys}
    terms = {}
    for claimed in terminals:
        if type(claimed) is not TerminalIntent or type(claimed.terminal) is not BoundTerminal or claimed.cut != side:
            raise ValueError
        loc = claimed.terminal.pad_net_source
        key = loc.object_id
        if key not in cut.scoped_pad_keys:
            continue  # actual other layer/net qualifier from the same file
        if (key in terms or key not in sites or claimed.terminal.pcb_pad_net != cut.net_id
                or asdict(loc) != asdict(native_pads[key].location)
                or tuple(asdict(at) for at in native_pads[key].related) !=
                   (asdict(claimed.terminal.component_source), asdict(claimed.terminal.pad_source))):
            raise ValueError
        # A physically present disabled/unknown terminal is not retired and
        # must never make an attached branch a retirement candidate.
        active = True if claimed.purpose in ("ACTIVE", "TESTPOINT") else None
        terms[key] = review.Terminal(key, sites[key], active, claimed.purpose, claimed.source_ref)
    if terms.keys() != set(cut.scoped_pad_keys):
        raise ValueError
    by_wire = {row.object_id: row for row in cut._traces}
    intents = {}
    for claimed in line_intents:
        if type(claimed) is not LineIntent:
            raise ValueError
        if claimed.cut != side or claimed.object_id not in by_wire:
            continue
        key = claimed.object_id
        if key in intents or asdict(claimed.source) != asdict(by_wire[key].source):
            raise ValueError
        locks = ("native_line_locked",) if claimed.locked is True else ()
        intents[key] = review.Intent(key, claimed.effective_retain, claimed.purpose.lower(),
                                     claimed.source_ref, locks)
    # No intent is invented for unregistered lines. Readback/diagnose retain
    # them as unknown rather than confusing missing data with no protection.
    # The pre-cap native inventory accepted only existing no-fill vocabulary;
    # an active possibly filled/cutout record makes its coverage incomplete.
    return review.Readback(cut.project_id, cut.revision, mode, variant, cut.source_ref, cut.junctions,
                           cut.pieces, tuple(terms.values()), tuple(intents.values()), True, True)


def _unique_parent_tree(pieces, retired_site, limit):
    adj = {}
    for p in pieces:
        adj.setdefault(p.a, []).append((p.b, p.piece_id))
        adj.setdefault(p.b, []).append((p.a, p.piece_id))
    found = {retired_site: (None, None)}
    queue = [retired_site]
    walked = 0
    for node in queue:
        for other, edge in adj.get(node, ()):
            walked += 1
            if walked > limit:
                return None
            if edge == found[node][1]:
                continue
            if other in found:
                return None  # no guessed path through a parallel path or cycle
            found[other] = node, edge
            queue.append(other)
    return found


def _toward_retired(tree, attachment):
    if attachment not in tree:
        return ()
    route = []
    while True:
        attachment, edge = tree[attachment]
        if edge is None:
            return tuple(route)
        route.append(edge)


def _trace_key(row):
    return (row.object_id, row.source.path, row.source.document, row.native_layer, row.net_id,
            row.start, row.end, row.width_mil)


def _review_span(cut, piece, attachment):
    """Bound a review-only slice strictly beyond attached copper envelopes.

    A unique centerline joint is not the last conductive point. Project each
    confirmed attaching peer's entire saved support on the original LINE
    axis. A full-peer envelope can be conservative, but is never shrunk by
    guessing contact position or by calculating an unproved native clip.
    """
    solid, = (row for row in cut._traces if row.object_id == piece["object_id"])
    direction = 1 if solid.end[solid.axis] > solid.start[solid.axis] else -1
    attach_at_start = attachment == piece["a"]
    if not attach_at_start and attachment != piece["b"]:
        raise ValueError
    start, end = piece["span_nm"]
    original_boundary = start if attach_at_start else end
    bound = Fraction(original_boundary)
    contacts = []
    for event in cut._capture._contacts:
        a, b = event.first, event.second
        if b.location == solid.source:
            a, b = b, a
        if a.location != solid.source or event.relation == "SEPARATED":
            continue
        if event.touches is not True:
            raise ValueError
        if b.kind == "trace":
            point = _line_joint(solid, _trace(b))
        elif b.kind == "pad":
            point = _pad_joint(b, solid)
        else:
            raise ValueError
        extents = [p[solid.axis] for p in b.copper.vertices]
        projected = sorted(direction * (x * _NM_PER_MIL - solid.start[solid.axis])
                           for x in (min(extents) - b.copper.radius, max(extents) + b.copper.radius))
        if projected[1] < start or projected[0] > end:
            continue
        if _junction(solid.native_layer, point) != attachment:
            raise ValueError  # no clean review range if other contact meets this slice
        from_peer = projected[1] if attach_at_start else projected[0]
        bound = max(bound, from_peer) if attach_at_start else min(bound, from_peer)
        contacts.append(dict(edge_id=event.edge_id, source=asdict(b.location),
                             related=[asdict(row) for row in b.related],
                             projected_envelope_nm=tuple(map(str, projected))))
    if not contacts or bound.denominator != 1:
        raise ValueError
    review_span = (int(bound), end) if attach_at_start else (start, int(bound))
    if not start <= review_span[0] < review_span[1] <= end or review_span == (start, end):
        raise ValueError
    return review_span, dict(method="outward_saved_peer_envelope_on_original_line_axis",
                              strictly_beyond_nm=int(bound), excluded_bound="start" if attach_at_start else "end",
                              attached_peer_sources=contacts)


def analyze(parent, current, *, operands, native_layer: int, net_id: str,
            anchor_pad_net_ids: tuple[str, str], walk_limit=4096) -> dict:
    """Diagnose one independently verified version comparison; no cleanup grant."""
    result = dict(state="UNKNOWN", scope=_SCOPE, evaluated=False, intent_complete=False, pieces_complete=False,
                  main_path="UNKNOWN", candidates=[], observations=[], issues=[],
                  write_authorized=False, release_authorized=False)
    issues = result["issues"]
    try:
        from .native_file_residual_intent import BoundResidualIntent, RetirementIntent
    except ImportError:
        BoundResidualIntent = None
    if BoundResidualIntent is None or type(operands) is not BoundResidualIntent:
        issues.append(_issue("RESIDUAL_TERMINAL_INTENT_UNVERIFIED", "未收到已独立验明的版本端点和意图"))
        return result
    if (type(anchor_pad_net_ids) is not tuple or len(anchor_pad_net_ids) != 2
            or anchor_pad_net_ids[0] == anchor_pad_net_ids[1]
            or any(type(key) is not str for key in anchor_pad_net_ids)
            or type(walk_limit) is not int or not 1 <= walk_limit <= 65536):
        issues.append(_issue("RESIDUAL_ANCHORS_OR_BUDGET_UNVERIFIED", "需要两独立已核不同主路线端点和有限预算"))
        return result
    old = read_pieces(parent, native_layer=native_layer, net_id=net_id)
    new = read_pieces(current, native_layer=native_layer, net_id=net_id)
    if (old is None or new is None or old.project_id != new.project_id or old.project_id != operands.project_id
            or old.revision == new.revision or old.native_fingerprint == new.native_fingerprint
            or (old.native_fingerprint, new.native_fingerprint) !=
               (operands.parent_fingerprint, operands.current_fingerprint)
            or (old.revision, new.revision) != (operands.parent_revision, operands.current_revision)):
        issues.append(_issue("RESIDUAL_VERSION_SCOPE_UNVERIFIED", "保留的父版、现版与独立端点证据未同批对齐"))
        return result
    result.update(parent=old.report, current=new.report)
    for side, cut in (("parent", old), ("current", new)):
        issues.extend(dict(row, version=side) for row in (*cut.report["issues"], *cut.report["upstream_issues"]))
    # Bare path remains a separate actual native positive even if span/intent
    # fails. The independently chosen anchors must be current retained keys.
    active_keys = {t.terminal.pad_net_source.object_id for t in operands.current if t.purpose == "ACTIVE"}
    if not all(key in active_keys for key in anchor_pad_net_ids):
        issues.append(_issue("RESIDUAL_ACTIVE_ANCHORS_UNVERIFIED", "选定主路端点不是两个已核当前活动端点"))
        return result
    main = copper.analyze_pair(new._capture, start_pad_net_id=anchor_pad_net_ids[0],
                               end_pad_net_id=anchor_pad_net_ids[1])
    result["main_path"] = main["state"]
    if old.report["state"] != "OBSERVED" or new.report["state"] != "OBSERVED":
        return result

    try:
        before = _readback(old, mode=operands.mode, variant=operands.variant, terminals=operands.parent,
                           line_intents=operands.lines, side="parent")
        after = _readback(new, mode=operands.mode, variant=operands.variant, terminals=operands.current,
                          line_intents=operands.lines, side="current")
        previous_terms = {t.terminal_id: t for t in before.terminals}
        current_terms = {t.terminal_id: t for t in after.terminals}
        if not all(key in previous_terms and key in current_terms
                   and previous_terms[key].active is True and current_terms[key].active is True
                   and previous_terms[key].junction_id == current_terms[key].junction_id for key in anchor_pad_net_ids):
            raise ValueError
        comparison = review.diagnose(review.Scope(old.project_id, operands.mode, before.fingerprint,
                                                   after.fingerprint, after.source_ref, walk_limit), before, after)
    except (ValueError, TypeError, KeyError, AttributeError):
        issues.append(_issue("RESIDUAL_READBACK_BINDING_INCOMPLETE",
                             "已核端点、原始直线意图或父子切点未能形成完整且可复核的 Readback"))
        return result
    result.update(evaluated=True, pieces_complete=True,
                  intent_complete=comparison["coverage_complete"])
    if main["state"] != "CONNECTED" or not comparison["coverage_complete"]:
        issue = _issue("RESIDUAL_REVIEW_COVERAGE_UNVERIFIED", "主路、有效端点意图或拓扑检索未形成完整证据")
        # The saved pair may be disconnected with valid geometry. Locate the
        # two already bound current PAD_NET endpoints, not the break position.
        # Preserve the original generic issue when either location is absent.
        if main["state"] == "DISCONNECTED":
            from .native_file_expected_terminals import BoundTerminal, TerminalLocator
            locations = []
            for key in anchor_pad_net_ids:
                matches = [t.terminal.pad_net_source for t in operands.current
                           if t.cut == "current" and t.purpose == "ACTIVE"
                           and type(t.terminal) is BoundTerminal
                           and type(t.terminal.pad_net_source) is TerminalLocator
                           and t.terminal.pad_net_source.object_id == key]
                if len(matches) != 1:
                    break
                loc = matches[0]
                if (type(loc) is not TerminalLocator or type(loc.line) is not int or loc.line <= 0
                        or loc.path != current.pcb.relative_path or loc.domain != "PCB"
                        or loc.document != current.pcb.document_id or loc.kind != "PAD_NET"):
                    break
                locations.append(loc)
            if len(locations) == 2:
                issue.update(location=asdict(locations[0]), related=[asdict(locations[1])],
                             version="current", cause="saved_pair_disconnected")
        issues.append(issue)
        return result
    result["state"] = "OBSERVED"
    result["observations"] = [row for row in comparison["observations"] if row["state"] in ("ACTIVE_PATH", "RETAINED")]
    retired = [t for t in operands.retired
               if t.terminal.pad_net_source.object_id in previous_terms and not t.protects and t.purpose == "ACTIVE"]
    if not retired:
        return result
    if (len(retired) != 1 or type(operands.retirement) is not RetirementIntent
            or operands.retirement.terminal != retired[0]):
        issues.append(_issue("RESIDUAL_RETIREMENT_SCOPE_UNVERIFIED", "第一断点只接受一个确证移除的活动端点"))
        result["state"] = "UNKNOWN"
        return result
    retired_key = retired[0].terminal.pad_net_source.object_id
    if retired_key in current_terms or retired_key not in comparison["removed_terminal_ids"]:
        issues.append(_issue("RESIDUAL_RETIRED_PAD_STILL_PRESENT", "原终端尚在当前物理接点，不能解释为移除"))
        result["state"] = "UNKNOWN"
        return result
    old_routes = _unique_parent_tree(before.pieces, previous_terms[retired_key].junction_id, walk_limit)
    pa, pb = (previous_terms[key].junction_id for key in anchor_pad_net_ids)
    ca, cb = (current_terms[key].junction_id for key in anchor_pad_net_ids)
    current_routes = _unique_parent_tree(after.pieces, cb, walk_limit)
    primary = _toward_retired(current_routes, ca) if current_routes is not None else ()
    if old_routes is None or pa not in old_routes or pb not in old_routes or not primary:
        issues.append(_issue("RESIDUAL_ROUTE_NOT_UNIQUE",
                             "父版移除端或当前选定两端的路径不唯一、不完整，或超出有限搜索预算"))
        result["state"] = "UNKNOWN"
        return result
    primary_sites = {site for p in after.pieces if p.piece_id in primary for site in (p.a, p.b)}
    old_rows = {item["piece_id"]: item for item in old.report["pieces"]}
    new_rows = {item["piece_id"]: item for item in new.report["pieces"]}
    old_traces = {row.object_id: _trace_key(row) for row in old._traces}
    new_traces = {row.object_id: _trace_key(row) for row in new._traces}
    for row in comparison["observations"]:
        if row["state"] not in ("DEAD_SEGMENT", "PARTIAL_BRANCH") or len(row["effective_contacts"]) != 1:
            continue
        pid, key = row["piece_id"], row["object_id"]
        attach, layer, ref = row["effective_contacts"][0]
        ancestors = _toward_retired(old_routes, attach)
        if attach not in primary_sites or not any(old_rows[edge]["object_id"] == key for edge in ancestors):
            continue
        if (pid not in ancestors or old_traces[key] != new_traces[key]
                or (old_rows[pid]["a"], old_rows[pid]["b"]) != (new_rows[pid]["a"], new_rows[pid]["b"])):
            trace = next(item for item in new._traces if item.object_id == key)
            issues.append(_issue("RESIDUAL_PARENT_ORIGINAL_SPAN_CHANGED",
                                 "父版到移除端的原线与当前作用域或实际区间不同；不转用旧片段证据", trace.source))
            result["state"] = "UNKNOWN"
            continue
        try:
            inspect_span, bound = _review_span(new, new_rows[pid], attach)
        except ValueError:
            trace = next(item for item in new._traces if item.object_id == key)
            issues.append(_issue("RESIDUAL_REVIEW_INTERVAL_UNVERIFIED",
                                 "已定位拓扑接点，但不能证明避开全部已知附着铜的精确整数 nm 复核区间",
                                 trace.source))
            result["state"] = "UNKNOWN"
            continue
        result["candidates"].append(dict(state="REVIEW_ONLY", classification=row["state"], object_id=key,
            piece_id=pid, span_nm=inspect_span, length_nm=inspect_span[1]-inspect_span[0], native_layer=int(layer),
            native_piece_span_nm=row["span_nm"], contact_bound=bound,
            attachment=dict(junction_id=attach, source_ref=ref), retired_pad_net_id=retired_key,
            retired_source=asdict(retired[0].terminal.pad_net_source),
            retirement_source_ref=operands.retirement.source_ref, intent_source_ref=row["intent_ref"],
            parent_piece=old_rows[pid], current_piece=new_rows[pid],
            parent_route_to_retired=tuple(old_rows[p] for p in ancestors)))
    return result
