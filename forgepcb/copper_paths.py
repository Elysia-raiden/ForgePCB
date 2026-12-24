"""只读分析已规范化的触点、孔壁、装配和参考面证据，不推断几何接触。

裸板、已装配直流导电、条件通道分别计算。逻辑网名不加入任何图。
通道连通只表明拓扑可达，不是延迟、阻抗、回流品质或实板证明。
"""
from collections import defaultdict
from dataclasses import dataclass


def _names(*values):
    if any(type(v) is not str or not v.strip() for v in values):
        raise ValueError("标识及证据引用必须是非空字符串")


def _states(*values):
    if any(v is not None and type(v) is not bool for v in values):
        raise ValueError("证据状态必须是 true、false 或 unknown")


def _index(items, cls, key):
    if type(items) is not tuple or any(type(item) is not cls for item in items):
        raise ValueError(f"需要 {cls.__name__} 元组")
    mapping = {key(item): item for item in items}
    if len(mapping) != len(items):
        raise ValueError("重复身份")
    return mapping


@dataclass(frozen=True)
class Node:
    node_id: str
    layer: str
    kind: str
    actual: bool | None
    source_ref: str

    def __post_init__(self):
        _names(self.node_id, self.layer, self.source_ref)
        _states(self.actual)
        if self.kind not in ("pad", "trace", "plane", "annulus"):
            raise ValueError("铜对象类型未知")


@dataclass(frozen=True)
class Contact:
    contact_id: str
    a: str
    b: str
    touches: bool | None
    source_ref: str

    def __post_init__(self):
        _names(self.contact_id, self.a, self.b, self.source_ref)
        _states(self.touches)
        if self.a == self.b:
            raise ValueError("触点不能自连")


@dataclass(frozen=True)
class ViaContact:
    node_id: str
    touches_barrel: bool | None
    source_ref: str

    def __post_init__(self):
        _names(self.node_id, self.source_ref)
        _states(self.touches_barrel)


@dataclass(frozen=True)
class Via:
    via_id: str
    start_layer: str
    end_layer: str
    plated: bool | None
    contacts: tuple[ViaContact, ...]
    source_ref: str

    def __post_init__(self):
        _names(self.via_id, self.start_layer, self.end_layer, self.source_ref)
        _states(self.plated)
        _index(self.contacts, ViaContact, lambda c: c.node_id)


@dataclass(frozen=True)
class CopperModel:
    layers: tuple[str, ...]
    nodes: tuple[Node, ...]
    contacts: tuple[Contact, ...]
    vias: tuple[Via, ...]
    complete: bool
    source_ref: str

    def __post_init__(self):
        if type(self.layers) is not tuple or not self.layers or len(set(self.layers)) != len(self.layers):
            raise ValueError("层序须为非空、无重复元组")
        _names(*self.layers, self.source_ref)
        if type(self.complete) is not bool:
            raise ValueError("须明确铜覆盖是否完整")
        nodes = _index(self.nodes, Node, lambda n: n.node_id)
        if not nodes or any(n.layer not in self.layers for n in nodes.values()):
            raise ValueError("缺铜对象或对象所在层未知")
        for c in _index(self.contacts, Contact, lambda c: c.contact_id).values():
            if c.a not in nodes or c.b not in nodes or nodes[c.a].layer != nodes[c.b].layer:
                raise ValueError("直接触点须是已声明的同层对象")
        layers = {lay: i for i, lay in enumerate(self.layers)}
        for v in _index(self.vias, Via, lambda v: v.via_id).values():
            if (v.via_id in nodes or v.start_layer not in layers or v.end_layer not in layers
                    or layers[v.start_layer] >= layers[v.end_layer]):
                raise ValueError("孔壁身份冲突或层跨无效")
            for c in v.contacts:
                if c.node_id not in nodes or not (layers[v.start_layer] <= layers[nodes[c.node_id].layer]
                                                 <= layers[v.end_layer]):
                    raise ValueError("孔壁触点超出声明层跨")


@dataclass(frozen=True)
class ModeLink:
    mode: str
    closed: bool | None
    source_ref: str

    def __post_init__(self):
        _names(self.mode, self.source_ref)
        _states(self.closed)


@dataclass(frozen=True)
class DeviceLink:
    link_id: str
    a: str
    b: str
    kind: str
    expected_fit: bool | None
    observed_fit: bool | None
    modes: tuple[ModeLink, ...]
    source_ref: str

    def __post_init__(self):
        _names(self.link_id, self.a, self.b, self.source_ref)
        _states(self.expected_fit, self.observed_fit)
        if self.a == self.b or self.kind not in ("jumper", "switch", "capacitor"):
            raise ValueError("需要双端装配元件及已支持的条件")
        _index(self.modes, ModeLink, lambda m: m.mode)
        if self.kind == "jumper" and self.modes:
            raise ValueError("跳线只能以实际装配态决定导通")


@dataclass(frozen=True)
class Assembly:
    variant: str
    links: tuple[DeviceLink, ...]
    complete: bool
    source_ref: str

    def __post_init__(self):
        _names(self.variant, self.source_ref)
        if type(self.complete) is not bool:
            raise ValueError("须明确装配覆盖是否完整")
        _index(self.links, DeviceLink, lambda l: l.link_id)


@dataclass(frozen=True)
class Reference:
    """独立事实描述信号边覆盖及实际参考片段间是否存在铜路径。"""
    edge: tuple[str, ...]
    plane_start: str
    plane_end: str
    covered: bool | None
    source_ref: str
    copper_source_ref: str

    def __post_init__(self):
        if type(self.edge) is not tuple or len(self.edge) not in (2, 3):
            raise ValueError("参考证据需绑定一条信号边")
        _names(*self.edge, self.plane_start, self.plane_end, self.source_ref, self.copper_source_ref)
        _states(self.covered)


@dataclass(frozen=True)
class _Edge:
    key: tuple[str, ...]
    a: str
    b: str
    confirmed: bool
    source_refs: tuple[str, ...]


def _usable(node):
    # outline/缺实铺不是可证明的实铜，也不能证明没有实铺。
    return node.actual is True


def _edges(model, assembly, mode):
    nodes = {n.node_id: n for n in model.nodes}
    bare = []
    for c in model.contacts:
        if c.touches is not False:
            bare.append(_Edge(("contact", c.contact_id), c.a, c.b,
                              c.touches is True and _usable(nodes[c.a]) and _usable(nodes[c.b]),
                              (c.source_ref,)))
    for v in model.vias:
        if v.plated is False:
            continue
        for c in v.contacts:
            if c.touches_barrel is not False:
                bare.append(_Edge(("barrel", v.via_id, c.node_id), c.node_id, v.via_id,
                                  v.plated is True and c.touches_barrel is True and _usable(nodes[c.node_id]),
                                  (v.source_ref, c.source_ref)))
    dc, channel, mismatches, unknown_fit = list(bare), list(bare), [], []
    if assembly is not None:
        for link in sorted(assembly.links, key=lambda l: l.link_id):
            if any(k not in nodes or nodes[k].kind != "pad" for k in (link.a, link.b)):
                raise ValueError("装配链接要求两个原生焊盘身份")
            if link.observed_fit is None:
                unknown_fit.append(dict(link_id=link.link_id, source_ref=link.source_ref))
            if (link.expected_fit is not None and link.observed_fit is not None
                    and link.expected_fit != link.observed_fit):
                mismatches.append(dict(link_id=link.link_id, expected_fit=link.expected_fit,
                                       observed_fit=link.observed_fit, source_ref=link.source_ref))
            declared = next((m for m in link.modes if m.mode == mode), None)
            closed = True if link.kind == "jumper" else declared.closed if declared else None
            if link.observed_fit is False or closed is False:
                continue
            edge = _Edge(("device", link.link_id), link.a, link.b,
                         link.observed_fit is True and closed is True
                         and _usable(nodes[link.a]) and _usable(nodes[link.b]),
                         (link.source_ref, declared.source_ref) if declared else (link.source_ref,))
            channel.append(edge)
            if link.kind != "capacitor":
                dc.append(edge)
    return bare, dc, channel, mismatches, unknown_fit


def _graph(edges, confirmed_only):
    rows = defaultdict(list)
    for e in sorted(edges, key=lambda e: e.key):
        if not confirmed_only or e.confirmed:
            rows[e.a].append((e.b, e.key))
            rows[e.b].append((e.a, e.key))
    return rows


def _connected(graph, start):
    seen, edge_ids, pending = {start}, set(), [start]
    while pending:
        for end, key in graph.get(pending.pop(), ()):
            edge_ids.add(key)
            if end not in seen:
                seen.add(end)
                pending.append(end)
    return seen, edge_ids


def _paths(graph, start, end, limit):
    """有界的简单路径枚举。耗尽时只返回已见路径，不宣称不存在其他分支。"""
    found, vertices, edges, visited = [], [start], [], {start}
    stack = [iter(graph.get(start, ()))]
    work = 0
    while stack:
        next_hop = next(stack[-1], None)
        if next_hop is None:
            stack.pop()
            visited.remove(vertices.pop())
            if edges:
                edges.pop()
            continue
        if work >= limit:
            return tuple(found), False
        work += 1
        v, key = next_hop
        if v == end:
            found.append((tuple((*vertices, v)), tuple((*edges, key))))
        elif v not in visited:
            vertices.append(v)
            visited.add(v)
            edges.append(key)
            stack.append(iter(graph.get(v, ())))
    return tuple(found), True


def _network(edges, start, end, complete, limit):
    known = _graph(edges, True)
    maybe = _graph(edges, False)
    reachable, connected_edges = _connected(known, start)
    possible, possible_edges = _connected(maybe, start)
    if end not in reachable:
        status = "UNKNOWN" if end in possible or not complete else "DISCONNECTED"
        paths, path_complete = (), status == "DISCONNECTED"
    else:
        status = "CONNECTED"
        paths, exhausted = _paths(known, start, end, limit)
        path_complete = exhausted and complete and possible_edges == connected_edges
    used = {e for _, row in paths for e in row}
    return dict(status=status, paths=paths, paths_complete=path_complete,
                component_edges=tuple(sorted(connected_edges)),
                possible_only_edges=tuple(sorted(possible_edges - connected_edges)),
                outside_channel_edges=tuple(sorted(connected_edges - used))
                if path_complete and status == "CONNECTED" else ())


def _reference(model, bare, channel, input_rows, complete):
    nodes = {n.node_id: n for n in model.nodes}
    by_edge = _index(input_rows, Reference, lambda r: r.edge)
    for row in by_edge.values():
        if any(n not in nodes or nodes[n].kind != "plane" for n in (row.plane_start, row.plane_end)):
            raise ValueError("参考证据必须指向两个已标识平面片段")
    rows = []
    used = {key for _, path in channel["paths"] for key in path if key[0] != "device"}
    returns = [edge for edge in bare if edge.key not in used]
    confirmed, possible = _graph(returns, True), _graph(returns, False)
    for key in sorted(used):
        ref = by_edge.get(key)
        if ref is None:
            rows.append(dict(edge=key, status="UNKNOWN", reason="missing_reference_evidence"))
            continue
        a, b = ref.plane_start, ref.plane_end
        if ref.copper_source_ref != model.source_ref:
            status, reason = "UNKNOWN", "stale_reference_evidence"
        elif ref.source_ref == model.source_ref:
            status, reason = "UNKNOWN", "independent_reference_missing"
        elif ref.covered is False:
            status, reason = "GAP", "observed_coverage_gap"
        elif not _usable(nodes[a]) or not _usable(nodes[b]):
            status, reason = "UNKNOWN", "plane_fill_unverified"
        elif ref.covered is None:
            status, reason = "UNKNOWN", "coverage_unknown"
        elif b in _connected(confirmed, a)[0]:
            status, reason = "COVERED", "verified_coverage_and_plane_path"
        elif complete and b not in _connected(possible, a)[0]:
            status, reason = "GAP", "reference_plane_disconnected"
        else:
            status, reason = "UNKNOWN", "plane_path_unknown"
        row = dict(edge=key, status=status, reason=reason, source_ref=ref.source_ref)
        if reason in ("reference_plane_disconnected", "plane_path_unknown"):
            row.update(plane_start=a, plane_end=b)
        rows.append(row)
    if any(r["status"] == "GAP" for r in rows):
        status = "GAP"
    elif rows and channel["paths_complete"] and all(r["status"] == "COVERED" for r in rows):
        status = "COVERED"
    else:
        status = "UNKNOWN"
    return dict(status=status, edges=tuple(rows))


def analyze(model: CopperModel, start: str, end: str, *, mode: str,
            assembly: Assembly | None = None, references: tuple[Reference, ...] = (),
            logical_nets: tuple[tuple[str, str], ...] = (), walk_limit=4096):
    """返回可复核的多路径、非通道分支和独立参考疑点，不作清理或性能结论。

    complete 只在上游声明读回覆盖完整且不存在未核实铜对象时成立。
    walk_limit 限每张图的路径枚举步骤，不影响已验证连通性的判定。
    """
    _names(start, end, mode)
    nodes = {n.node_id: n for n in model.nodes}
    if start == end or start not in nodes or end not in nodes:
        raise ValueError("需给出两个不同的已定位端点")
    if type(walk_limit) is not int or not 1 <= walk_limit <= 16384:
        raise ValueError("路径扫描上限无效")
    if type(logical_nets) is not tuple:
        raise ValueError("逻辑网身份应为元组")
    labels = {}
    for pair in logical_nets:
        if type(pair) is not tuple or len(pair) != 2:
            raise ValueError("逻辑网身份必须绑定端点")
        _names(*pair)
        node, label = pair
        if node in labels or node not in nodes:
            raise ValueError("逻辑网端点未知或重复")
        labels[node] = label
    bare, dc, channel, mismatches, unknown_fit = _edges(model, assembly, mode)
    complete = model.complete and all(_usable(n) for n in model.nodes)
    fitted_complete = complete and assembly is not None and assembly.complete
    views = {name: _network(edges, start, end, full, walk_limit)
             for name, edges, full in (("bare", bare, complete),
                                       ("assembled_dc", dc, fitted_complete),
                                       ("conditional_channel", channel, fitted_complete))}
    return dict(mode=mode, endpoints=(start, end), logical_nets=(labels.get(start), labels.get(end)),
                copper_source=model.source_ref, assembly_variant=assembly.variant if assembly else None,
                assembly_source=assembly.source_ref if assembly else None,
                assembly_mismatches=tuple(mismatches), assembly_unknown=tuple(unknown_fit), **views,
                edge_sources=tuple(dict(edge=e.key, source_refs=e.source_refs, confirmed=e.confirmed)
                                   for e in sorted(channel, key=lambda e: e.key)),
                reference=_reference(model, bare, views["conditional_channel"], references, complete),
                si_pi="UNKNOWN")
