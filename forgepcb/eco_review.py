"""R08b 合成演练：尾段裁减的精确授权、隔离预览、独立读回和回退。

不构造 EDA 操作、补丁或文件，不执行真实 ECO。一次性状态只在当前实例
内有效；持久单写与冷恢复由 R04b 另行承担。
"""
from dataclasses import asdict, dataclass, replace

from .project import digest
from .residual_review import Readback as Residual, Scope, diagnose
from .route_review import Native, Policy, Proposal, Readback as RouteEvidence, Trial, compare


def _text(*values):
    if any(type(v) is not str or not v.strip() for v in values):
        raise ValueError("标识与证据引用必须是非空字符串")


def _refs(values):
    if type(values) is not tuple:
        raise ValueError("证据索引必须是元组")
    table = {}
    for row in values:
        if type(row) is not tuple or len(row) != 2:
            raise ValueError("证据定位须有身份及摘要")
        key, ref = row
        _text(key, ref)
        if key in table:
            raise ValueError("证据索引存在重复身份")
        table[key] = ref
    return tuple(sorted(table.items()))


@dataclass(frozen=True)
class Frame:
    native: Native
    residual: Residual
    piece_geometry: tuple[tuple[str, str], ...]
    pin_contracts: tuple[tuple[str, str], ...]

    def __post_init__(self):
        """摘要来自独立归一化器；不能用长度或显示编号代替几何/针义。"""
        if ((self.native.project_id, self.native.revision) != (self.residual.project_id, self.residual.revision)
                or not self.native.complete or not self.residual.complete):
            raise ValueError("需要同工程同版本的完整读回")
        geometry, pins = _refs(self.piece_geometry), _refs(self.pin_contracts)
        if ({k for k, _ in geometry} != {p.piece_id for p in self.residual.pieces}
                or {k for k, _ in pins} != {p.terminal_id for p in self.residual.terminals}):
            raise ValueError("几何及针义摘要必须完整覆盖对应身份")
        shapes = {s.object_id: s for s in self.native.shapes}
        layers = {j.junction_id: j.layer for j in self.residual.junctions}
        for p in self.residual.pieces:
            s = shapes.get(p.object_id)
            if (s is None or (s.net, s.kind) != (p.net_id, p.kind)
                    or not {layers[p.a], layers[p.b]} <= set(s.layers)):
                raise ValueError("原生对象清单与分片映射不一致")
        object.__setattr__(self, "piece_geometry", geometry)
        object.__setattr__(self, "pin_contracts", pins)

    @property
    def fingerprint(self):
        return digest(asdict(self))


@dataclass(frozen=True)
class Slice:
    object_id: str
    piece_id: str
    span_nm: tuple[int, int]

    def __post_init__(self):
        _text(self.object_id, self.piece_id)
        s = self.span_nm
        if (type(s) is not tuple or len(s) != 2 or any(type(v) is not int for v in s)
                or not 0 <= s[0] < s[1]):
            raise ValueError("批准范围必须是明确的非空整数区间")


@dataclass(frozen=True)
class Plan:
    operation_id: str
    candidate_revision: str
    diagnosis_hash: str
    policy_hash: str
    slices: tuple[Slice, ...]
    route: Proposal

    def __post_init__(self):
        _text(self.operation_id, self.candidate_revision, self.diagnosis_hash, self.policy_hash)
        if (type(self.slices) is not tuple or not self.slices or any(type(s) is not Slice for s in self.slices)
                or len({s.piece_id for s in self.slices}) != len(self.slices)):
            raise ValueError("需指定互不重复的精确分片")
        object.__setattr__(self, "slices", tuple(sorted(self.slices, key=lambda s: (s.object_id, s.span_nm))))

    @property
    def fingerprint(self):
        return digest(asdict(self))


@dataclass(frozen=True)
class Live:
    """上游在每次签发或签收前独立观测，不从预览制造现场证据。"""
    frame_hash: str
    scene_ref: str
    generation: int

    def __post_init__(self):
        _text(self.frame_hash, self.scene_ref)
        if type(self.generation) is not int or self.generation < 1:
            raise ValueError("代次须为正整数")


@dataclass(frozen=True)
class Approval:
    plan_hash: str
    live: Live
    approval_ref: str

    def __post_init__(self):
        _text(self.plan_hash, self.approval_ref)


def _inside(inner, outer):
    return (outer.x0 <= inner.x0 <= inner.x1 <= outer.x1
            and outer.y0 <= inner.y0 <= inner.y1 <= outer.y1)


def _preflight(base, plan, policy, diagnosis):
    if (not diagnosis["coverage_complete"] or plan.diagnosis_hash != digest(diagnosis)
            or plan.policy_hash != digest(asdict(policy)) or policy.parent_hash != base.native.fingerprint
            or plan.route.parent_hash != base.native.fingerprint or not policy.coverage_complete
            or plan.candidate_revision == base.native.revision):
        raise ValueError("诊断覆盖、父版或策略/计划绑定不符")
    verified_endpoints = {j for ch in policy.channels if ch.mode == base.residual.mode for j in (ch.start, ch.end)}
    if not {t.junction_id for t in base.residual.terminals if t.active is True} <= verified_endpoints:
        raise ValueError("全组重验清单遗漏有效端点")
    rows = {p["piece_id"]: p for p in diagnosis["observations"]}
    pieces = {p.piece_id: p for p in base.residual.pieces}
    target = {s.piece_id for s in plan.slices}
    if target == pieces.keys():
        raise ValueError("禁止把整板替换伪装为有限修剪")
    targets = {}
    for s in plan.slices:
        p, row = pieces.get(s.piece_id), rows.get(s.piece_id)
        if (p is None or (p.object_id, p.span_nm, p.kind) != (s.object_id, s.span_nm, "trace")
                or row["state"] not in ("PARTIAL_BRANCH", "DEAD_SEGMENT")
                or len(row["effective_contacts"]) != 1 or row["locks"] or row["return_scope"]):
            raise ValueError("分片并非可复核的非关键已知残枝")
        targets.setdefault(s.object_id, []).append(p)
    edits = {e.object_id: e for e in plan.route.edits}
    if set(edits) != set(targets) or not set(targets) <= set(policy.editable_ids) or set(targets) & set(policy.protected_ids):
        raise ValueError("候选差异、授权范围和目标不一致")
    shapes = {s.object_id: s for s in base.native.shapes}
    touch = {j for p in pieces.values() if p.piece_id in target for j in (p.a, p.b)}
    keep_at = {j for uid in target for j, _, _ in rows[uid]["effective_contacts"]}
    attached_elsewhere = {j for p in pieces.values() if p.piece_id not in target for j in (p.a, p.b)}
    attached_elsewhere.update(t.junction_id for t in base.residual.terminals)
    if (touch & attached_elsewhere) - keep_at:
        raise ValueError("裁减范围尚有未授权对象或端点接入")
    for uid, removed in sorted(targets.items()):
        edit, original = edits[uid], shapes[uid]
        all_pieces = sorted((p for p in pieces.values() if p.object_id == uid), key=lambda p: p.span_nm)
        trimmed = sorted(removed, key=lambda p: p.span_nm)
        if trimmed != all_pieces[-len(trimmed):]:
            raise ValueError("只允许已证实的连续末端片段")
        if (edit.before != original or original.net not in policy.nets
                or not set(original.layers) <= set(policy.layers) or not _inside(original.envelope, policy.window)):
            raise ValueError("父版几何或区域、网络、层范围不符")
        if len(trimmed) == len(all_pieces):
            if edit.after is not None:
                raise ValueError("整条无头线只可演练其精确缺席，不得替换或移位")
            del shapes[uid]
        else:
            a = edit.after
            last_live = all_pieces[-len(trimmed) - 1].b
            own_contacts = {j for p in trimmed for j, _, _ in rows[p.piece_id]["effective_contacts"]}
            if (a is None or own_contacts != {last_live}
                    or (a.net, a.layers, a.kind, a.via_type)
                    != (original.net, original.layers, original.kind, original.via_type)
                    or not _inside(a.envelope, original.envelope)):
                raise ValueError("部分残枝必须在最后有效接点保留原图元身份和范围")
            shapes[uid] = a
    return replace(base.native, revision=plan.candidate_revision, shapes=tuple(shapes.values()))


def _piece_value(p):
    return p.object_id, p.net_id, p.kind, p.a, p.b, p.contact, p.span_nm


def _terminal_values(frame):
    return {(t.terminal_id, t.junction_id, t.active, t.role) for t in frame.residual.terminals}


def _readback_gaps(base, after, expected, plan, effect):
    issues = []
    if after.native != expected:
        issues.append("unexpected_native_delta")
    old, new = base.residual, after.residual
    if (new.source_ref in (old.source_ref, plan.route.planner_ref) or not new.fill_verified
            or (old.mode, old.variant) != (new.mode, new.variant)):
        issues.append("stale_or_incomplete_independent_readback")
    targets = {s.piece_id for s in plan.slices}
    retained = {p.piece_id: _piece_value(p) for p in old.pieces if p.piece_id not in targets}
    if retained != {p.piece_id: _piece_value(p) for p in new.pieces}:
        issues.append("unexpected_copper_slice_delta")
    if {k: v for k, v in base.piece_geometry if k not in targets} != dict(after.piece_geometry):
        issues.append("kept_geometry_changed")
    if _terminal_values(base) != _terminal_values(after) or base.pin_contracts != after.pin_contracts:
        issues.append("terminal_or_pin_contract_changed")
    expected_intent = {i.object_id: i for i in old.intents if i.object_id in {p.object_id for p in new.pieces}}
    if expected_intent != {i.object_id: i for i in new.intents}:
        issues.append("retention_contract_changed")
    old_j = {j.junction_id: j.layer for j in old.junctions}
    new_j = {j.junction_id: j.layer for j in new.junctions}
    allowed_absent = {j for p in old.pieces if p.piece_id in targets for j in (p.a, p.b)}
    allowed_absent -= {j for p in old.pieces if p.piece_id not in targets for j in (p.a, p.b)}
    allowed_absent -= {t.junction_id for t in old.terminals}
    if any(old_j.get(k) != v for k, v in new_j.items()) or set(old_j) - set(new_j) - allowed_absent:
        issues.append("unapproved_junction_delta")
    if effect.source_ref in (plan.route.planner_ref, new.source_ref):
        issues.append("routing_check_not_separate")
    return issues


class DryRun:
    """一次性内存演练。任何提交失败、丢失读回或代次漂移都丢弃预览。"""

    def __init__(self, older: Residual, base: Frame, policy: Policy, before_routes: RouteEvidence, expected: Live):
        if expected.frame_hash != base.fingerprint:
            raise ValueError("现场锚点不属于合法基线")
        self._base, self._policy, self._before_routes, self._live = base, policy, before_routes, expected
        current = base.residual
        scope = Scope(current.project_id, current.mode, older.fingerprint, current.fingerprint, current.source_ref)
        self._diagnosis = diagnose(scope, older, current)
        self._state = "NEW"
        self._plan = None
        self._tentative = None
        self._late = []

    @property
    def diagnosis_hash(self):
        return digest(self._diagnosis)

    @property
    def active_native(self):
        # 隔离预览永远不接管合法父版。
        return self._base.native

    @property
    def late_receipts(self):
        return tuple(self._late)

    def _end(self, state, reasons, route_report=None):
        self._state = state
        result = dict(state=state, reasons=tuple(reasons), route_report=route_report,
                            base_hash=self._base.native.fingerprint, active_hash=self.active_native.fingerprint,
                            candidate_hash=self._tentative.fingerprint if self._tentative else None,
                            write_authorized=False, release_authorized=False)
        self._tentative = None
        return result

    def stage(self, plan: Plan, approval: Approval, observed: Live):
        if self._state != "NEW":
            raise ValueError("本次演练已开始或结束，禁止重复派发")
        if (approval.plan_hash != plan.fingerprint or approval.live != self._live
                or observed != self._live or approval.approval_ref == plan.route.planner_ref):
            return self._end("REJECTED", ("approval_or_live_drift",))
        try:
            self._tentative = _preflight(self._base, plan, self._policy, self._diagnosis)
        except ValueError as exc:
            return self._end("REJECTED", (str(exc),))
        self._plan, self._state = plan, "AWAITING_READBACK"
        return dict(state=self._state, operation_id=plan.operation_id, candidate_hash=self._tentative.fingerprint,
                    revision=self._tentative.revision, scoped_observations=tuple(asdict(s) for s in plan.slices),
                    write_authorized=False, release_authorized=False)

    def settle(self, observed: Live, frame: Frame | None, routes: RouteEvidence | None):
        if self._state != "AWAITING_READBACK":
            self._late.append((observed, frame.residual.source_ref if isinstance(frame, Frame) else None,
                               routes.source_ref if isinstance(routes, RouteEvidence) else None))
            return dict(state="LATE_ARCHIVED", reason="no_pending_trial", write_authorized=False,
                        release_authorized=False)
        if observed != self._live or type(frame) is not Frame or type(routes) is not RouteEvidence:
            return self._end("ROLLED_BACK", ("live_drift_or_readback_missing",))
        plan = self._plan
        try:
            issues = _readback_gaps(self._base, frame, self._tentative, plan, routes)
            if routes.source_ref == self._before_routes.source_ref:
                issues.append("routing_check_not_fresh")
            route = compare(self._policy, self._base.native, self._before_routes,
                            (Trial(plan.route, "READ_BACK", frame.residual.source_ref, frame.native, routes),))
            row, = route["trials"]
            if row["state"] != "READY_FOR_REVIEW" or row["issues"]:
                issues.append("route_reverification_not_ready")
        except ValueError:
            return self._end("ROLLED_BACK", ("invalid_independent_evidence",))
        except Exception:
            self._end("ROLLED_BACK", ("review_internal_error",))
            raise
        if issues:
            return self._end("ROLLED_BACK", issues, route)
        return self._end("VERIFIED_DRY_RUN", (), route)
