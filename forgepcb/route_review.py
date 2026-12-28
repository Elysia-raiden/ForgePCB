"""R07：比较明确提交的合成走线/铺铜候选，不选路、不下发、不放行。

几何包络用于核对作用域，不是实际铜或净距证明。候选票与独立保存重开
证据分开；真实铜、参考面和最差用端由受信任的上游提取或检查。
"""
from dataclasses import asdict, dataclass

from .copper_paths import Assembly, CopperModel, Reference, analyze
from .placement_review import Rect
from .project import digest


def _names(*values):
    if any(type(v) is not str or not v.strip() for v in values):
        raise ValueError("标识和来源必须是非空字符串")


def _ids(values):
    if type(values) is not tuple or len(set(values)) != len(values):
        raise ValueError("范围须为身份不重复的元组")
    _names(*values)


def _index(values, cls, key):
    if type(values) is not tuple or any(type(v) is not cls for v in values):
        raise ValueError(f"需要 {cls.__name__} 元组")
    table = {key(v): v for v in values}
    if len(table) != len(values):
        raise ValueError("重复身份或重复证据")
    return dict(sorted(table.items()))


@dataclass(frozen=True)
class Shape:
    object_id: str
    net: str
    kind: str
    layers: tuple[str, ...]
    envelope: Rect
    geometry_ref: str
    via_type: str = ""

    def __post_init__(self):
        _names(self.object_id, self.net, self.geometry_ref)
        _ids(self.layers)
        if not self.layers or type(self.envelope) is not Rect or self.kind not in ("trace", "via", "pour", "protected"):
            raise ValueError("需要几何种类、包络和占用层")
        if self.kind == "via":
            _names(self.via_type)
            if len(self.layers) < 2:
                raise ValueError("过孔须声明完整跨层范围")
        elif self.via_type != "" or (self.kind != "protected" and len(self.layers) != 1):
            raise ValueError("非过孔不得声明孔型或多层铜")


@dataclass(frozen=True)
class Native:
    project_id: str
    revision: str
    coordinate_ref: str
    stackup_ref: str
    shapes: tuple[Shape, ...]
    complete: bool

    def __post_init__(self):
        _names(self.project_id, self.revision, self.coordinate_ref, self.stackup_ref)
        table = _index(self.shapes, Shape, lambda s: s.object_id)
        if type(self.complete) is not bool or not table:
            raise ValueError("需要明确读回覆盖及非空对象")
        object.__setattr__(self, "shapes", tuple(table.values()))

    @property
    def fingerprint(self):
        return digest(asdict(self))


@dataclass(frozen=True)
class Edit:
    object_id: str
    before: Shape | None
    after: Shape | None

    def __post_init__(self):
        _names(self.object_id)
        if self.before == self.after or any(type(s) is not Shape or s.object_id != self.object_id
                                          for s in (self.before, self.after) if s is not None):
            raise ValueError("变动须绑定同一稳定对象及明确前后值")


@dataclass(frozen=True)
class Proposal:
    candidate_id: str
    parent_hash: str
    planner_ref: str
    route_reason: str
    side_effects: str
    edits: tuple[Edit, ...]
    length_nm: int
    via_count: int

    def __post_init__(self):
        _names(self.candidate_id, self.parent_hash, self.planner_ref, self.route_reason, self.side_effects)
        if not _index(self.edits, Edit, lambda e: e.object_id):
            raise ValueError("不受理无变化提案")
        if any(type(n) is not int or n < 0 for n in (self.length_nm, self.via_count)):
            raise ValueError("软代价格式无效")


@dataclass(frozen=True)
class Channel:
    channel_id: str
    mode: str
    start: str
    end: str

    def __post_init__(self):
        _names(self.channel_id, self.mode, self.start, self.end)
        if self.start == self.end:
            raise ValueError("通道端点必须不同")

    @property
    def key(self):
        return self.channel_id, self.mode


_GUARDS = ("neighbor_capacity", "return_continuity", "power_margin_uv", "geometry_rules")


@dataclass(frozen=True)
class Guard:
    """固定最小值。除几何规则外，任何已知退化都单独阻断，不能被总分掩盖。"""
    kind: str
    subject: str
    mode: str
    floor: int

    def __post_init__(self):
        _names(self.kind, self.subject, self.mode)
        if (self.kind not in _GUARDS or type(self.floor) is not int or self.floor < 0
                or (self.kind in ("return_continuity", "geometry_rules") and self.floor != 1)
                or (self.kind == "neighbor_capacity" and self.floor < 1)):
            raise ValueError("必检类别或整数门槛无效")

    @property
    def key(self):
        return self.kind, self.subject, self.mode


@dataclass(frozen=True)
class Policy:
    parent_hash: str
    cohort_ref: str
    window: Rect
    editable_ids: tuple[str, ...]
    protected_ids: tuple[str, ...]
    nets: tuple[str, ...]
    layers: tuple[str, ...]
    via_types: tuple[str, ...]
    channels: tuple[Channel, ...]
    guards: tuple[Guard, ...]
    coverage_complete: bool

    def __post_init__(self):
        _names(self.parent_hash, self.cohort_ref)
        for values in (self.editable_ids, self.protected_ids, self.nets, self.layers, self.via_types):
            _ids(values)
        if (type(self.window) is not Rect or set(self.editable_ids) & set(self.protected_ids)
                or type(self.coverage_complete) is not bool):
            raise ValueError("作用域或覆盖声明无效")
        _index(self.channels, Channel, lambda c: c.key)
        _index(self.guards, Guard, lambda g: g.key)


@dataclass(frozen=True)
class Measurement:
    key: tuple[str, str, str]
    native_hash: str
    fill_ref: str
    value: int | None
    evidence_ref: str

    def __post_init__(self):
        if type(self.key) is not tuple or len(self.key) != 3 or self.key[0] not in _GUARDS:
            raise ValueError("需要规范核对键")
        _names(*self.key, self.native_hash, self.fill_ref, self.evidence_ref)
        if self.value is not None and (type(self.value) is not int
                or (self.key[0] in ("return_continuity", "geometry_rules") and self.value not in (0, 1))
                or (self.key[0] == "neighbor_capacity" and self.value < 0)):
            raise ValueError("观测值的类型或量纲不合规")


@dataclass(frozen=True)
class Readback:
    native_hash: str
    source_ref: str
    fill_ref: str
    filled: bool
    copper: CopperModel
    assembly: Assembly
    references: tuple[Reference, ...]
    measurements: tuple[Measurement, ...]

    def __post_init__(self):
        _names(self.native_hash, self.source_ref, self.fill_ref)
        if (type(self.filled) is not bool or type(self.copper) is not CopperModel
                or type(self.assembly) is not Assembly):
            raise ValueError("需要独立读回、实铜及装配证据")
        _index(self.references, Reference, lambda r: r.edge)
        _index(self.measurements, Measurement, lambda m: m.key)


@dataclass(frozen=True)
class Trial:
    proposal: Proposal
    status: str
    trial_ref: str
    native: Native | None = None
    readback: Readback | None = None

    def __post_init__(self):
        _names(self.trial_ref)
        if self.status not in ("READ_BACK", "NO_PATH_IN_WINDOW", "BUDGET_EXHAUSTED", "UNKNOWN"):
            raise ValueError("试探状态未知")
        if self.status == "READ_BACK":
            if type(self.native) is not Native or type(self.readback) is not Readback:
                raise ValueError("读回候选须提供独立前后比对资料")
        elif self.native is not None or self.readback is not None:
            raise ValueError("未完成试探不得伪装为读回")


def _issue(reason, *, subject=None, state="FAIL"):
    return dict(reason=reason, subject=subject, state=state)


def _contains(scope, bounds):
    return (scope.x0 <= bounds.x0 <= bounds.x1 <= scope.x1
            and scope.y0 <= bounds.y0 <= bounds.y1 <= scope.y1)


def _scope(policy, before, proposal, candidate, layer_order):
    issues = []
    old = {s.object_id: s for s in before.shapes}
    changes = {e.object_id: e for e in proposal.edits}
    for uid in sorted(set(policy.protected_ids) - old.keys()):
        issues.append(_issue("protected_identity_not_read_back", subject=uid, state="UNKNOWN"))
    for uid, edit in sorted(changes.items()):
        if uid not in policy.editable_ids or uid in policy.protected_ids:
            issues.append(_issue("object_outside_write_scope", subject=uid))
        if edit.before != old.get(uid):
            issues.append(_issue("planned_before_mismatch", subject=uid))
        for shape in (edit.before, edit.after):
            if shape is None:
                continue
            if shape.kind == "protected":
                issues.append(_issue("locked_object", subject=uid))
            if not _contains(policy.window, shape.envelope):
                issues.append(_issue("outside_window", subject=uid))
            if shape.net not in policy.nets or not set(shape.layers) <= set(policy.layers):
                issues.append(_issue("net_or_layer_not_allowed", subject=uid))
            if shape.kind == "via":
                if shape.via_type not in policy.via_types:
                    issues.append(_issue("via_type_not_allowed", subject=uid))
                if layer_order is None or not set(shape.layers) <= set(layer_order):
                    issues.append(_issue("via_span_unverified", subject=uid, state="UNKNOWN"))
                else:
                    positions = sorted(layer_order.index(layer) for layer in shape.layers)
                    if positions != list(range(positions[0], positions[-1] + 1)):
                        issues.append(_issue("via_span_skips_layer", subject=uid))
    if candidate is not None:
        new = {s.object_id: s for s in candidate.shapes}
        for uid in sorted(old.keys() | new.keys() | changes.keys()):
            planned = changes[uid].after if uid in changes else old.get(uid)
            if new.get(uid) != planned:
                issues.append(_issue("unexpected_native_delta", subject=uid))
    return issues


def _bound(native, readback, proposal):
    if readback is None or readback.native_hash != native.fingerprint:
        return "readback_snapshot_mismatch"
    if readback.source_ref == proposal.planner_ref or readback.fill_ref == proposal.planner_ref:
        return "independent_readback_missing"
    if not (native.complete and readback.filled and readback.copper.complete
            and all(n.actual is True for n in readback.copper.nodes)
            and readback.fill_ref == readback.copper.source_ref and readback.assembly.complete):
        return "actual_fill_or_coverage_missing"
    return ""


def _protected_copper_gaps(policy, native, parent, candidate):
    """Retain exact protected identities the parent actually linked to copper.

    Node and native-object spaces are not generally interchangeable. Only an
    exact parent identity with matching primitive kind and layer establishes a
    continuity obligation here; never guess mappings from envelopes or counts.
    """
    shapes = {shape.object_id: shape for shape in native.shapes}
    before_nodes, after_nodes = ({n.node_id: n for n in book.copper.nodes}
                                 for book in (parent, candidate))
    before_vias, after_vias = ({v.via_id: v for v in book.copper.vias}
                               for book in (parent, candidate))
    gaps = []
    for uid in sorted(policy.protected_ids):
        shape = shapes.get(uid)
        if shape is None:
            continue
        kind = {"trace": "trace", "pour": "plane"}.get(shape.kind)
        if kind is not None:
            original, observed = before_nodes.get(uid), after_nodes.get(uid)
            if original is None or original.kind != kind or original.layer not in shape.layers:
                continue
            matched = observed is not None and (observed.kind, observed.layer) == (
                original.kind, original.layer)
        elif shape.kind == "via":
            original, observed = before_vias.get(uid), after_vias.get(uid)
            if (original is None or original.start_layer not in shape.layers
                    or original.end_layer not in shape.layers):
                continue
            matched = observed is not None and (observed.start_layer, observed.end_layer, observed.plated) == (
                original.start_layer, original.end_layer, original.plated)
        else:
            continue
        if not matched:
            gaps.append(_issue("protected_copper_identity_unverified", subject=uid, state="UNKNOWN"))
    return gaps


def _read_channel(book, channel, assembly_evidence=None, covered_reference_sources=None,
                  consumed_device_sources=None, consumed_copper_sources=None):
    nodes = {n.node_id for n in book.copper.nodes}
    if not {channel.start, channel.end} <= nodes:
        return dict(topology="UNKNOWN", reference="UNKNOWN", paths=(), gaps=(),
                    paths_complete=False, outside_channel_edges=())
    result = analyze(book.copper, channel.start, channel.end, mode=channel.mode,
                     assembly=book.assembly, references=book.references)
    if assembly_evidence is not None and not assembly_evidence:
        assembly_evidence.append(dict(assembly_mismatches=result["assembly_mismatches"],
                                      assembly_unknown=result["assembly_unknown"]))
    if covered_reference_sources is not None:
        covered_reference_sources.extend((r["edge"], r["source_ref"])
                                         for r in result["reference"]["edges"]
                                         if r["status"] == "COVERED")
    if consumed_device_sources is not None or consumed_copper_sources is not None:
        used = {edge for _, path in result["conditional_channel"]["paths"] for edge in path}
        for row in result["edge_sources"]:
            edge = row["edge"]
            if row["confirmed"] is not True or edge not in used:
                continue
            if edge[0] == "device" and consumed_device_sources is not None:
                consumed_device_sources.append((edge, row["source_refs"]))
            elif edge[0] in ("contact", "barrel") and consumed_copper_sources is not None:
                consumed_copper_sources.append((edge, row["source_refs"]))
    return dict(topology=result["conditional_channel"]["status"],
                reference=result["reference"]["status"], paths=result["conditional_channel"]["paths"],
                gaps=tuple(r for r in result["reference"]["edges"] if r["status"] != "COVERED"),
                paths_complete=result["conditional_channel"]["paths_complete"],
                outside_channel_edges=result["conditional_channel"]["outside_channel_edges"])


def _measurement(book, key, proposal):
    row = next((m for m in book.measurements if m.key == key), None)
    if (row is None or row.native_hash != book.native_hash or row.fill_ref != book.fill_ref
            or row.evidence_ref == proposal.planner_ref):
        return None
    return row


def _review(policy, before, base_book, trial):
    plan, after = trial.proposal, trial.native
    layer_order = base_book.copper.layers if base_book is not None else None
    issues = _scope(policy, before, plan, after, layer_order)
    if plan.parent_hash != before.fingerprint:
        issues.append(_issue("proposal_parent_drift"))
    if not policy.coverage_complete or not policy.channels or {g.kind for g in policy.guards} != set(_GUARDS):
        issues.append(_issue("cohort_or_guard_manifest_incomplete", state="UNKNOWN"))
    rows, guards = [], []
    before_assembly, after_assembly = [], []
    reference_hits, device_hits, copper_hits = [], [], []
    if trial.status != "READ_BACK":
        issues.append(_issue(trial.status.lower(), subject=trial.trial_ref, state="UNKNOWN"))
    elif ((after.project_id, after.coordinate_ref, after.stackup_ref)
          != (before.project_id, before.coordinate_ref, before.stackup_ref)
          or after.revision == before.revision):
        issues.append(_issue("project_coordinate_stackup_or_revision_mismatch"))
    else:
        new_book = trial.readback
        for label, native, book in (("parent", before, base_book), ("candidate", after, new_book)):
            gap = _bound(native, book, plan)
            if gap:
                issues.append(_issue(gap, subject=label, state="UNKNOWN"))
        if not any(i["reason"] in ("readback_snapshot_mismatch", "independent_readback_missing",
                                  "actual_fill_or_coverage_missing") for i in issues):
            issues.extend(_protected_copper_gaps(policy, before, base_book, new_book))
            if base_book.fill_ref == new_book.fill_ref:
                issues.append(_issue("candidate_fill_not_fresh", state="UNKNOWN"))
            if base_book.copper.layers != new_book.copper.layers:
                issues.append(_issue("actual_layer_order_drift"))
            if base_book.assembly != new_book.assembly:
                issues.append(_issue("assembly_or_mode_drift"))
            for ch in _index(policy.channels, Channel, lambda c: c.key).values():
                pre_refs, post_refs, pre_devices, post_devices = [], [], [], []
                pre_copper, post_copper = [], []
                pre = _read_channel(base_book, ch, before_assembly, pre_refs, pre_devices, pre_copper)
                post = _read_channel(new_book, ch, after_assembly, post_refs, post_devices, post_copper)
                for side, refs in (("before", pre_refs), ("after", post_refs)):
                    reference_hits.extend((ch.key, side, edge) for edge, source in refs
                                          if source == plan.planner_ref)
                for side, devices in (("before", pre_devices), ("after", post_devices)):
                    hits = {edge for edge, sources in devices
                            if plan.planner_ref in sources}
                    device_hits.extend((ch.key, side, edge) for edge in sorted(hits))
                for side, copper in (("before", pre_copper), ("after", post_copper)):
                    hits = {edge for edge, sources in copper if plan.planner_ref in sources}
                    copper_hits.extend((ch.key, side, edge) for edge in sorted(hits))
                rows.append(dict(channel=ch.key, endpoints=(ch.start, ch.end), before=pre, after=post))
                for kind, passing, failing in (("topology", "CONNECTED", "DISCONNECTED"),
                                                ("reference", "COVERED", "GAP")):
                    if post[kind] != passing:
                        issues.append(_issue(kind + "_not_preserved", subject=ch.key,
                                             state="FAIL" if post[kind] == failing else "UNKNOWN"))
                if pre["topology"] == "UNKNOWN" or (pre["topology"] == "CONNECTED" and pre["reference"] == "UNKNOWN"):
                    issues.append(_issue("parent_channel_evidence_missing", subject=ch.key, state="UNKNOWN"))
            for g in _index(policy.guards, Guard, lambda g: g.key).values():
                pre, post = (_measurement(book, g.key, plan) for book in (base_book, new_book))
                a, b = (m.value if m else None for m in (pre, post))
                guards.append(dict(key=g.key, floor=g.floor, before=a, after=b,
                                   before_evidence=pre.evidence_ref if pre else None,
                                   after_evidence=post.evidence_ref if post else None))
                if b is not None and (b < g.floor or (a is not None and b < a and g.kind != "geometry_rules")):
                    issues.append(_issue("guard_violation_or_regression", subject=g.key))
                elif a is None or b is None:
                    issues.append(_issue("guard_evidence_missing", subject=g.key, state="UNKNOWN"))
    if not issues and trial.status == "READ_BACK":
        missing_layers = {edit.object_id for edit in plan.edits
                          for shape, book in ((edit.before, base_book), (edit.after, new_book))
                          if shape is not None and shape.kind in ("trace", "pour")
                          and shape.layers[0] not in book.copper.layers}
        for uid in sorted(missing_layers):
            issues.append(_issue("edited_layer_unverified", subject=uid, state="UNKNOWN"))
    if not issues and trial.status == "READ_BACK":
        issues.extend(_issue("independent_reference_missing", subject=hit, state="UNKNOWN")
                      for hit in reference_hits)
    if not issues and trial.status == "READ_BACK":
        issues.extend(_issue("independent_device_evidence_missing", subject=hit, state="UNKNOWN")
                      for hit in device_hits)
    if not issues and trial.status == "READ_BACK":
        issues.extend(_issue("independent_copper_evidence_missing", subject=hit, state="UNKNOWN")
                      for hit in copper_hits)
    state = ("REJECTED" if any(row["state"] == "FAIL" for row in issues)
             else "UNKNOWN" if issues else "READY_FOR_REVIEW")
    power = [row for row in guards if row["key"][0] == "power_margin_uv"]
    worst = {}
    for side in ("before", "after"):
        if power and all(row[side] is not None for row in power):
            low = min(power, key=lambda row: (row[side], row["key"]))
            worst[side] = dict(subject=low["key"][1], mode=low["key"][2], margin_uv=low[side])
        else:
            worst[side] = None
    report = dict(candidate_id=plan.candidate_id, state=state, trial_ref=trial.trial_ref,
                revision=after.revision if after else None, channels=tuple(rows), guards=tuple(guards),
                limiting_power=worst,
                soft_metrics=dict(length_nm=plan.length_nm, via_count=plan.via_count),
                issues=tuple(issues))
    # The upstream facts concern the entire side, not a particular channel.
    # An absent capture means no analysis completed, unlike an empty tuple.
    if any(side and any(side[0].values()) for side in (before_assembly, after_assembly)):
        report["assembly_evidence"] = dict(before=before_assembly[0] if before_assembly else None,
                                           after=after_assembly[0] if after_assembly else None)
    return report


def compare(policy: Policy, parent: Native, parent_evidence: Readback, candidates: tuple[Trial, ...]):
    """按候选 ID 返回，不排名、不自动重试；任何结果都不授予写入或发布权。"""
    if policy.parent_hash != parent.fingerprint:
        raise ValueError("作用域/覆盖清单须绑定同一父版")
    trials = _index(candidates, Trial, lambda t: t.proposal.candidate_id)
    return dict(parent_hash=parent.fingerprint, cohort_ref=policy.cohort_ref,
                trials=tuple(_review(policy, parent, parent_evidence, t) for t in trials.values()),
                selected=None, write_authorized=False, release_authorized=False)
