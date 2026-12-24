"""R08a：已切分的原生铜事实与独立保留声明的只读诊断。

输入不是板文件，不按网名/坐标猜接触。不生成可执行修改或删除建议。
仅说明指定工况和证据覆盖内的结构用途；其它工况不作放行判断。
"""
from collections import defaultdict
from dataclasses import asdict, dataclass

from .project import digest


def _text(*values):
    if any(type(v) is not str or not v.strip() for v in values):
        raise ValueError("标识和证据引用必须是非空字符串")


def _index(items, cls, key):
    if type(items) is not tuple or any(type(v) is not cls for v in items):
        raise ValueError(f"需要 {cls.__name__} 元组")
    result = {key(v): v for v in items}
    if len(result) != len(items):
        raise ValueError("重复对象标识")
    return dict(sorted(result.items()))


def _state(value):
    if value is not None and type(value) is not bool:
        raise ValueError("仅接受明确肯定、否定或未知")


@dataclass(frozen=True)
class Junction:
    junction_id: str
    layer: str
    source_ref: str

    def __post_init__(self):
        _text(self.junction_id, self.layer, self.source_ref)


@dataclass(frozen=True)
class Piece:
    """分片端点须来自实际接触；trace 的长度区间沿同一原生图元定位。"""
    piece_id: str
    object_id: str
    net_id: str
    kind: str
    a: str
    b: str
    contact: bool | None
    source_ref: str
    span_nm: tuple[int, int] | None = None

    def __post_init__(self):
        _text(self.piece_id, self.object_id, self.net_id, self.a, self.b, self.source_ref)
        _state(self.contact)
        if self.a == self.b or self.kind not in ("trace", "via", "plane"):
            raise ValueError("必须是有两个不同接点的导线、已规范化孔壁或平面片段")
        if self.kind == "trace":
            s = self.span_nm
            if (type(s) is not tuple or len(s) != 2 or any(type(v) is not int for v in s)
                    or not 0 <= s[0] < s[1]):
                raise ValueError("直线分片须有非空整数 nm 区间")
        elif self.span_nm is not None:
            raise ValueError("孔与铜岛不支持线段修剪范围")


@dataclass(frozen=True)
class Terminal:
    terminal_id: str
    junction_id: str
    active: bool | None
    role: str
    source_ref: str

    def __post_init__(self):
        _text(self.terminal_id, self.junction_id, self.role, self.source_ref)
        _state(self.active)


@dataclass(frozen=True)
class Intent:
    object_id: str
    retain: bool | None
    role: str
    source_ref: str
    locks: tuple[str, ...] = ()
    return_scope: tuple[str, ...] = ()

    def __post_init__(self):
        _text(self.object_id, self.role, self.source_ref)
        _state(self.retain)
        for values in (self.locks, self.return_scope):
            if type(values) is not tuple or len(set(values)) != len(values):
                raise ValueError("保护和回流作用域须为去重元组")
            _text(*values)
        object.__setattr__(self, "locks", tuple(sorted(self.locks)))
        object.__setattr__(self, "return_scope", tuple(sorted(self.return_scope)))

    @property
    def protected(self):
        return bool(self.retain or self.locks or self.return_scope
                    or self.role in ("testpoint", "antenna", "tuning", "reserved", "fixed_stub", "return", "thermal"))


@dataclass(frozen=True)
class Overlap:
    """独立提取器证实两段全重合，端点相同本身不构成证据。"""
    pieces: tuple[str, str]
    source_ref: str

    def __post_init__(self):
        if type(self.pieces) is not tuple or len(self.pieces) != 2 or self.pieces[0] == self.pieces[1]:
            raise ValueError("重合证据需两个不同分片")
        _text(*self.pieces, self.source_ref)
        object.__setattr__(self, "pieces", tuple(sorted(self.pieces)))


@dataclass(frozen=True)
class Readback:
    project_id: str
    revision: str
    mode: str
    variant: str
    source_ref: str
    junctions: tuple[Junction, ...]
    pieces: tuple[Piece, ...]
    terminals: tuple[Terminal, ...]
    intents: tuple[Intent, ...]
    complete: bool
    fill_verified: bool
    overlaps: tuple[Overlap, ...] = ()

    def __post_init__(self):
        _text(self.project_id, self.revision, self.mode, self.variant, self.source_ref)
        if type(self.complete) is not bool or type(self.fill_verified) is not bool:
            raise ValueError("需明确分片覆盖与实际填充状态")
        junctions = _index(self.junctions, Junction, lambda v: v.junction_id)
        pieces = _index(self.pieces, Piece, lambda v: v.piece_id)
        terms = _index(self.terminals, Terminal, lambda v: v.terminal_id)
        intents = _index(self.intents, Intent, lambda v: v.object_id)
        by_object = defaultdict(list)
        for p in pieces.values():
            if p.a not in junctions or p.b not in junctions:
                raise ValueError("分片引用未知接点")
            same_layer = junctions[p.a].layer == junctions[p.b].layer
            if same_layer == (p.kind == "via"):
                raise ValueError("只有规范化孔壁可跨层")
            by_object[p.object_id].append(p)
        if any(t.junction_id not in junctions for t in terms.values()):
            raise ValueError("有效端点须定位到接点")
        if not intents.keys() <= by_object.keys():
            raise ValueError("意图对象不是当前原生对象")
        for rows in by_object.values():
            if len({(p.net_id, p.kind) for p in rows}) != 1:
                raise ValueError("同一原生对象的网络及种类应一致")
            if rows[0].kind == "trace":
                ordered = sorted(rows, key=lambda p: p.span_nm)
                if ordered[0].span_nm[0] != 0 or any(
                        p.span_nm[1] != q.span_nm[0] or p.b != q.a
                        for p, q in zip(ordered, ordered[1:])):
                    raise ValueError("原生直线应按有效接触连续切分")
        overlaps = _index(self.overlaps, Overlap, lambda v: v.pieces)
        for a, b in overlaps:
            if a not in pieces or b not in pieces:
                raise ValueError("重合证据必须匹配当前分片")
            l, r = pieces[a], pieces[b]
            if (l.kind != "trace" or r.kind != "trace" or l.net_id != r.net_id or l.object_id == r.object_id
                    or {l.a, l.b} != {r.a, r.b}
                    or l.span_nm[1] - l.span_nm[0] != r.span_nm[1] - r.span_nm[0]):
                raise ValueError("重合证据不能跨网络、接点或支持域")
        # Existing continuity checks prove one start followed by distinct positive offsets.
        # Check only endpoints of that ordered trace, not connectivity across objects.
        for rows in by_object.values():
            if rows[0].kind == "trace":
                ends = {p.b for p in rows}
                if len(ends) != len(rows) or next(
                        p.a for p in rows if p.span_nm[0] == 0) in ends:
                    raise ValueError("同一原生直线不能在不同长度位置重复接点")
        for name, table in (("junctions", junctions), ("pieces", pieces), ("terminals", terms),
                            ("intents", intents), ("overlaps", overlaps)):
            object.__setattr__(self, name, tuple(table.values()))

    @property
    def fingerprint(self):
        return digest(asdict(self))


@dataclass(frozen=True)
class Scope:
    project_id: str
    mode: str
    parent_hash: str
    current_hash: str
    readback_ref: str
    walk_limit: int = 4096

    def __post_init__(self):
        _text(self.project_id, self.mode, self.parent_hash, self.current_hash, self.readback_ref)
        if type(self.walk_limit) is not int or not 1 <= self.walk_limit <= 65536:
            raise ValueError("拓扑诊断预算不在允许范围")


class _Topology:
    def __init__(self, readback, limit):
        self.intent = {i.object_id: i for i in readback.intents}
        self.active = {t.junction_id for t in readback.terminals if t.active is True}
        self.uncertain = {t.junction_id for t in readback.terminals if t.active is None}
        self.known, self.possible = defaultdict(list), defaultdict(list)
        self.pieces = {p.piece_id: p for p in readback.pieces}
        nets = defaultdict(set)
        for p in readback.pieces:
            intention = self.intent.get(p.object_id)
            if intention and intention.protected:
                self.active.update((p.a, p.b))  # 保留对象的供给路径亦参与有效用途
            if p.contact is None or intention is None or (not intention.protected and intention.retain is None):
                self.uncertain.update((p.a, p.b))
            for j, k in ((p.a, p.b), (p.b, p.a)):
                if p.contact is not False:
                    self.possible[j].append((k, p.piece_id))
                    nets[j].add(p.net_id)
                if p.contact is True:
                    self.known[j].append((k, p.piece_id))
        # 异网共享接点需要独立复核，不把可能的短接当作合法用途或残留。
        self.uncertain.update(j for j, ids in nets.items() if len(ids) > 1)
        self.uncertain = self._propagate_unknown()
        self.core = set()
        self.exhausted = not self._path_union(limit)
        self.boundary = self.active | {j for key in self.core
                                       for j in (self.pieces[key].a, self.pieces[key].b)}
        self.complete = readback.complete and readback.fill_verified and not self.exhausted
        self._attachment_cache = {}

    def _propagate_unknown(self):
        seen, stack = set(self.uncertain), list(self.uncertain)
        while stack:
            for j, _ in self.possible.get(stack.pop(), ()):
                if j not in seen:
                    seen.add(j)
                    stack.append(j)
        return seen

    def _path_union(self, limit):
        """迭代扫描有效端点间简单路径。有预算缺口时只保留已经证实的通路。"""
        work = 0
        for start in sorted(self.active):
            visited, vertices, edges = {start}, [start], []
            stack = [iter(self.known.get(start, ()))]
            while stack:
                hop = next(stack[-1], None)
                if hop is None:
                    stack.pop()
                    visited.remove(vertices.pop())
                    if edges:
                        edges.pop()
                    continue
                work += 1
                if work > limit:
                    return False
                end, key = hop
                if end in visited:
                    continue
                if end in self.active:
                    self.core.update((*edges, key))
                # 还需核对经过此端点的更长路径，以免遗漏多入口或共享部分。
                visited.add(end)
                vertices.append(end)
                edges.append(key)
                stack.append(iter(self.known.get(end, ())))
        return True

    def attachments(self, piece):
        """从结构外支路走到首个有效接触即停，不穿过有效干线混合其他支路。"""
        for site in (piece.a, piece.b):
            if site in self._attachment_cache:
                return self._attachment_cache[site]
        seen, hits, pending = {piece.a, piece.b}, set(), [piece.a, piece.b]
        while pending:
            site = pending.pop()
            if site in self.boundary:
                hits.add(site)
                continue
            for j, key in self.known.get(site, ()):
                if key not in self.core and j not in seen:
                    seen.add(j)
                    pending.append(j)
        result = tuple(sorted(hits))
        self._attachment_cache.update((site, result) for site in seen - self.boundary)
        return result


def _object_index(readback):
    objects = defaultdict(list)
    for p in readback.pieces:
        objects[p.object_id].append(p)
    return objects


def diagnose(scope: Scope, parent: Readback, current: Readback):
    """父版只解释沿革，候选证据只描述所填工况；返回诊断，不授予清理权。"""
    if (scope.project_id != parent.project_id or scope.project_id != current.project_id
            or scope.mode != parent.mode or scope.mode != current.mode
            or scope.parent_hash != parent.fingerprint or scope.current_hash != current.fingerprint
            or scope.readback_ref != current.source_ref or parent.source_ref == current.source_ref
            or parent.revision == current.revision):
        raise ValueError("父版、工程、工况或新鲜原生读回不匹配")
    old, new = _Topology(parent, scope.walk_limit), _Topology(current, scope.walk_limit)
    old_objects, new_objects = _object_index(parent), _object_index(current)
    junctions = {j.junction_id: j for j in current.junctions}
    old_t = {t.terminal_id: t for t in parent.terminals}
    new_t = {t.terminal_id: t for t in current.terminals}
    removed = tuple(sorted(old_t.keys() - new_t.keys()))
    added = tuple(sorted(new_t.keys() - old_t.keys()))
    changed = tuple(sorted(k for k in old_t.keys() & new_t.keys() if
                           (old_t[k].junction_id, old_t[k].role, old_t[k].active)
                           != (new_t[k].junction_id, new_t[k].role, new_t[k].active)))
    old_junctions = {j.junction_id: j for j in parent.junctions}
    terminal_deltas = []
    for key in sorted(old_t.keys() & new_t.keys()):
        old_term, new_term = old_t[key], new_t[key]
        old_junction, new_junction = (old_junctions[old_term.junction_id],
                                      junctions[new_term.junction_id])
        if ((old_term.junction_id, old_junction.layer, old_term.role, old_term.active)
                != (new_term.junction_id, new_junction.layer, new_term.role, new_term.active)):
            terminal_deltas.append(dict(
                terminal_id=key,
                before=dict(junction_id=old_term.junction_id, layer=old_junction.layer,
                            role=old_term.role, active=old_term.active,
                            terminal_source_ref=old_term.source_ref,
                            junction_source_ref=old_junction.source_ref),
                after=dict(junction_id=new_term.junction_id, layer=new_junction.layer,
                           role=new_term.role, active=new_term.active,
                           terminal_source_ref=new_term.source_ref,
                           junction_source_ref=new_junction.source_ref)))
    rows, overlap_refs = [], defaultdict(list)
    for proof in current.overlaps:
        a, b = proof.pieces
        overlap_refs[a].append((b, proof.source_ref))
        overlap_refs[b].append((a, proof.source_ref))
    for uid, pieces in sorted(new_objects.items()):
        intention = new.intent.get(uid)
        previous = old_objects.get(uid, ())
        previous_core = any(p.piece_id in old.core for p in previous)
        core_pieces = {p.piece_id for p in pieces if p.piece_id in new.core}
        for p in pieces:
            hits = ()
            if intention and intention.protected:
                state, reason = "RETAINED", "documented_intent_lock_or_return"
            elif p.a in new.uncertain or p.b in new.uncertain or p.contact is not True:
                state, reason = "AMBIGUOUS", "uncertain_contact_role_or_net"
            elif overlap_refs.get(p.piece_id) and new.complete:
                state, reason = "OVERLAP_REVIEW", "independently_observed_overlap_not_removal_proof"
            elif p.piece_id in core_pieces:
                state, reason = "ACTIVE_PATH", "confirmed_endpoint_path"
            elif not new.complete or not old.complete:
                state, reason = "AMBIGUOUS", "incomplete_fill_contact_or_path_budget"
            else:
                hits = new.attachments(p)
                if len(hits) > 1:
                    state, reason = "AMBIGUOUS", "multiple_live_contacts"
                elif p.kind == "via":
                    state, reason = "VIA_REVIEW", "no_confirmed_effective_endpoint_path"
                elif p.kind == "plane" and not hits:
                    state, reason = "PLANE_ISLAND", "no_confirmed_contact_to_active_copper"
                elif p.kind == "plane":
                    state, reason = "AMBIGUOUS", "plane_attached_check_return_geometry"
                elif core_pieces and hits:
                    state, reason = "PARTIAL_BRANCH", "native_object_has_active_slices"
                elif core_pieces:
                    state, reason = "AMBIGUOUS", "mixed_use_object_without_verified_last_contact"
                elif hits:
                    state, reason = "DEAD_SEGMENT", "single_live_attachment_without_terminal"
                else:
                    state, reason = "ISOLATED_SEGMENT", "no_live_attachment"
            old_certainty = not any(p.a in old.uncertain or p.b in old.uncertain for p in previous)
            rows.append(dict(object_id=uid, piece_id=p.piece_id, net_id=p.net_id, kind=p.kind, state=state,
                             reason=reason, parent_object_on_path=(previous_core if old.complete and old_certainty else None),
                             parent_net_ids=tuple(sorted({old_piece.net_id for old_piece in previous})),
                             overlap_evidence=tuple(overlap_refs.get(p.piece_id, ())),
                             span_nm=p.span_nm, length_nm=p.span_nm[1] - p.span_nm[0] if p.span_nm else None,
                             effective_contacts=tuple((k, junctions[k].layer, junctions[k].source_ref) for k in hits),
                             contact_refs=(p.source_ref, junctions[p.a].source_ref, junctions[p.b].source_ref),
                             intent_ref=intention.source_ref if intention else None,
                             role=intention.role if intention else None,
                             locks=intention.locks if intention else (),
                             return_scope=intention.return_scope if intention else ()))
    report = dict(parent_hash=parent.fingerprint, current_hash=current.fingerprint, mode=current.mode,
                parent_variant=parent.variant, current_variant=current.variant, readback_ref=current.source_ref,
                coverage_complete=old.complete and new.complete and not old.uncertain and not new.uncertain,
                removed_terminal_ids=removed, changed_terminal_ids=changed,
                added_terminal_ids=added,
                removed_object_ids=tuple(sorted(old_objects.keys() - new_objects.keys())),
                observations=tuple(rows), recheck=("endpoints", "non_target_copper", "clearance",
                                                     "return_paths", "assembly", "constraints"),
                write_authorized=False, release_authorized=False)
    if terminal_deltas:
        report["terminal_deltas"] = tuple(terminal_deltas)
    return report
