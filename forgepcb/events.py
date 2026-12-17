"""只读快照与已提交事件。稳定 ID 由上游核实，不由位号、顺序或原生文件名推断。

输入为完整快照而非补丁。调用方负责预检、提供已核实事实及当前任务代次。
从规范化对象接入见 event_inputs.record_commit。
本模块不实施变更、不持久化、不调度检查，也不修改问题或签发放行结论。
"""
from collections import defaultdict
from dataclasses import asdict, dataclass
from hashlib import sha256
import json

from .nets import unique_object
from .project import canonical, digest
from .receipts import CheckResult, assess_evidence


def _ids(values):
    if not isinstance(values, tuple) or any(not isinstance(v, str) or not v.strip() for v in values):
        raise ValueError("标识及事实引用必须是非空字符串元组")
    return values


def _unique(values):
    if len(set(_ids(values))) != len(values):
        raise ValueError("重复对象")
    return tuple(sorted(values))


@dataclass(frozen=True)
class Fact:
    """value_ref 是规范化内容的版本引用。依赖未声明为 None，明确无依赖为 ()。"""
    object_id: str
    value_ref: str
    depends_on: tuple[str, ...] | None = None

    def __post_init__(self):
        _ids((self.object_id, self.value_ref))
        if self.depends_on is not None:
            object.__setattr__(self, "depends_on", _unique(self.depends_on))

    @property
    def ref(self):
        return self.object_id, self.value_ref, self.depends_on


@dataclass(frozen=True)
class Snapshot:
    project_id: str
    revision: str
    snapshot_kind: str
    facts: tuple[Fact, ...]

    def __post_init__(self):
        _ids((self.project_id, self.revision))
        if self.snapshot_kind not in ("logical", "native"):
            raise ValueError("仅支持逻辑或原生读回快照")
        if not isinstance(self.facts, tuple) or not self.facts or not all(
                isinstance(f, Fact) for f in self.facts):
            raise ValueError("需要非空完整事实元组")
        index = self.index()
        if len(index) != len(self.facts):
            raise ValueError("快照存在重复身份")
        object.__setattr__(self, "facts", tuple(index[k] for k in sorted(index)))

    def index(self):
        return {f.object_id: f for f in self.facts}

    @property
    def fingerprint(self):
        return digest([self.project_id, self.snapshot_kind, self.revision,
                       [f.ref for f in self.facts]])

    @property
    def complete(self):
        objects = self.index()
        return all(f.depends_on is not None and all(k in objects for k in f.depends_on)
                   for f in self.facts)


def _closure(seeds, edges):
    seen = set(seeds)
    pending = list(seen)
    while pending:
        for key in edges.get(pending.pop(), ()):
            if key not in seen:
                seen.add(key)
                pending.append(key)
    return tuple(sorted(seen))


@dataclass(frozen=True)
class Impact:
    changed_ids: tuple[str, ...]
    observe_ids: tuple[str, ...]
    outside_whitelist: tuple[str, ...]
    full_recheck: bool


def impact(before: Snapshot, after: Snapshot, *, whitelist=()):
    """变更可来自外部。仅核对预设白名单；观察集不是许可，也不能代替锁检查。"""
    if before.project_id != after.project_id or before.snapshot_kind != after.snapshot_kind:
        raise ValueError("不得跨工程或快照域比较")
    a, b = before.index(), after.index()
    objects = a.keys() | b.keys()
    changed = {k for k in objects if a.get(k) != b.get(k)}
    full = not (before.complete and after.complete)
    consumers = defaultdict(set)
    if not full:
        for snapshot in (before, after):
            for fact in snapshot.facts:
                for source in fact.depends_on:
                    consumers[source].add(fact.object_id)
    observed = tuple(sorted(objects)) if full else _closure(changed, consumers)
    return Impact(tuple(sorted(changed)), observed, tuple(sorted(changed - set(_unique(whitelist)))), full)


@dataclass(frozen=True)
class EngineeringEvent:
    """一次已提交的变化；记录的是完整前后事实，不接受自报的变化清单。"""
    event_id: str
    operation_id: str
    sequence: int
    cause_id: str
    before: Snapshot
    after: Snapshot
    parent_event_id: str | None = None

    def __post_init__(self):
        _ids((self.event_id, self.operation_id, self.cause_id))
        if self.parent_event_id is not None:
            _ids((self.parent_event_id,))
        if type(self.sequence) is not int or self.sequence < 1:
            raise ValueError("事件序号应为正整数")
        if type(self.before) is not Snapshot or type(self.after) is not Snapshot:
            raise ValueError("事件需要完整的前后快照")
        if self.before.revision == self.after.revision or not impact(self.before, self.after).changed_ids:
            raise ValueError("提交需有新版本及实际变化")

    def dumps(self):
        """独立事件包含前后快照；record 是可重算的审计索引，不是变化输入。"""
        return canonical(dict(format="forgepcb.event/1", record=self.record(),
                              before=asdict(self.before), after=asdict(self.after)))

    @classmethod
    def loads(cls, payload, *, expected):
        """expected 是由可信渠道独立提供的规范 UTF-8 文本 SHA-256。"""
        doc = _verified_json(payload, expected)
        try:
            event = _decode_event(doc["record"], _snapshot(doc["before"]), _snapshot(doc["after"]))
        except (KeyError, TypeError) as exc:
            raise ValueError("事件格式错误") from exc
        if event.dumps() != payload:
            raise ValueError("非规范事件或审计索引与事实不符")
        return event

    def record(self):
        ids = impact(self.before, self.after).changed_ids
        a, b = self.before.index(), self.after.index()
        kind = "logic_committed" if self.after.snapshot_kind == "logical" else "native_readback"
        return dict(event_id=self.event_id, parent_event_id=self.parent_event_id,
                    project_id=self.after.project_id, parent_revision=self.before.revision,
                    revision=self.after.revision, operation_id=self.operation_id,
                    sequence=self.sequence, kind=kind, snapshot_kind=self.after.snapshot_kind,
                    changed_ids=ids, before_refs=tuple(a[k].ref for k in ids if k in a),
                    after_refs=tuple(b[k].ref for k in ids if k in b), cause_id=self.cause_id,
                    parent_hash=self.before.fingerprint, snapshot_hash=self.after.fingerprint)


@dataclass(frozen=True)
class Binding:
    """scope 包括模式。工艺、模型、规则等实际依赖须经 roots 可达。"""
    snapshot: Snapshot
    check_id: str
    scope: str
    checker_version: str
    roots: tuple[str, ...]
    generation: int

    def __post_init__(self):
        _ids((self.check_id, self.scope, self.checker_version))
        object.__setattr__(self, "roots", _unique(self.roots))
        if not self.roots or type(self.generation) is not int or self.generation < 1:
            raise ValueError("检查需要依赖根和有效代次")

    @property
    def dependency_digest(self):
        objects = self.snapshot.index()
        if not self.snapshot.complete or not set(self.roots) <= objects.keys():
            return None
        edges = {k: f.depends_on for k, f in objects.items()}
        ids = _closure(self.roots, edges)
        return digest([self.snapshot.project_id, self.snapshot.snapshot_kind, self.check_id,
                       self.scope, self.checker_version, self.roots, [objects[k].ref for k in ids]])


@dataclass(frozen=True)
class Decision:
    """签收判据，不更改原始 CheckResult。REFERENCE 仍需当前代次另建引用回执。"""
    state: str
    reason: str
    binding: Binding
    result: CheckResult


def _verified_json(payload, expected):
    # 不从不可信的记录里取检查点。只接受规范表示，由重建后逐字比较封闭字段和类型。
    if (type(payload) is not str or type(expected) is not str
            or sha256(payload.encode("utf-8")).hexdigest() != expected):
        raise ValueError("独立检查点不匹配")
    try:
        return json.loads(payload, object_pairs_hook=unique_object)
    except RecursionError as exc:
        raise ValueError("记录嵌套过深") from exc


def _snapshot(doc):
    facts = tuple(Fact(row["object_id"], row["value_ref"],
                       None if row["depends_on"] is None else tuple(row["depends_on"]))
                  for row in doc["facts"])
    return Snapshot(doc["project_id"], doc["revision"], doc["snapshot_kind"], facts)


def _decode_event(row, before, after):
    return EngineeringEvent(row["event_id"], row["operation_id"], row["sequence"],
                            row["cause_id"], before, after, row["parent_event_id"])


class EventLog:
    """项目内共用事件序号，父快照按域追踪。缺号后停止签收，以完整历史重新构建。"""

    def __init__(self, *initial: Snapshot):
        self._heads = {s.snapshot_kind: s for s in initial}
        if len(self._heads) != len(initial) or len({s.project_id for s in initial}) != 1:
            raise ValueError("需提供同一工程、每域唯一的初始快照")
        self._initial = tuple(self._heads[k] for k in sorted(self._heads))
        self._events = {}
        self._operations = set()
        self._revisions = {(s.snapshot_kind, s.revision) for s in initial}
        self._gap = False
        self._accepted = []  # 本次重放中已签收的原始判据，不接受外部自报状态

    def head(self, snapshot_kind):
        return self._heads[snapshot_kind]

    @property
    def events(self):
        return tuple(self._events.values())

    def dumps(self):
        """仅导出事件历史。白名单、签收、任务代次或写权都不随重放恢复。"""
        if self._gap:
            raise ValueError("缺号后不得生成检查点")
        return canonical(dict(format="forgepcb.event-log/1",
                              initial=[asdict(s) for s in self._initial],
                              events=[dict(record=e.record(), after=asdict(e.after))
                                      for e in self.events]))

    @property
    def checkpoint(self):
        """单独保管此摘要；摘要本身不鉴别来源。"""
        return sha256(self.dumps().encode("utf-8")).hexdigest()

    @classmethod
    def loads(cls, payload, *, expected):
        """从可信检查点重放，任何不一致都不交付部分状态。后续事件仍走 append。"""
        doc = _verified_json(payload, expected)
        try:
            log = cls(*(_snapshot(s) for s in doc["initial"]))
            for item in doc["events"]:
                after = _snapshot(item["after"])
                event = _decode_event(item["record"], log.head(after.snapshot_kind), after)
                log.append(event)
        except (KeyError, TypeError) as exc:
            raise ValueError("事件历史格式错误") from exc
        if log.dumps() != payload:
            raise ValueError("非规范事件历史或审计索引与事实不符")
        return log

    def append(self, event: EngineeringEvent, *, whitelist=()):
        """返回一次失效范围，精确重发不重复触发。拒绝混版、分叉及改写历史。"""
        if self._gap:
            raise ValueError("缺号后须全量对账重放")
        if type(event) is not EngineeringEvent:
            raise ValueError("只接受已提交事件")
        previous = self._events.get(event.event_id)
        if previous is not None:
            if previous == event:
                return None
            raise ValueError("事件 ID 冲突")
        domain = event.after.snapshot_kind
        if domain not in self._heads or self.head(domain).project_id != event.after.project_id:
            raise ValueError("工程或快照域未知")
        if event.sequence > len(self._events) + 1:
            self._gap = True
            raise ValueError("序号缺口，须全量对账重放")
        if (event.sequence != len(self._events) + 1
                or event.parent_event_id != next(reversed(self._events), None)
                or event.before != self.head(domain)):
            raise ValueError("事件序号、父事件或父快照不符")
        key = domain, event.after.revision
        if event.operation_id in self._operations or key in self._revisions:
            raise ValueError("操作或版本重复")
        delta = impact(event.before, event.after, whitelist=whitelist)
        self._events[event.event_id] = event
        self._operations.add(event.operation_id)
        self._revisions.add(key)
        self._heads[domain] = event.after
        return delta

    def receive(self, sent: Binding, current: Binding, result: CheckResult, *,
                applicable: bool, cancelled: bool):
        """签收只确认归属，不确认覆盖或工程结论；旧版及晚到结果只能归档。"""
        reason = None
        if self._gap:
            reason = "sequence_gap"
        elif cancelled is not False or applicable is not True:
            reason = "cancelled_or_inapplicable"
        elif self._heads.get(current.snapshot.snapshot_kind) != current.snapshot:
            reason = "parent_drift"
        elif sent.generation != current.generation:
            reason = "generation_changed"
        elif sent != current or result.revision != sent.snapshot.revision:
            reason = "snapshot_or_request_changed"
        elif result.key != (sent.check_id, sent.scope) or result.input_hash != sent.dependency_digest:
            reason = "dependency_mismatch"
        elif assess_evidence(result).validity == "STALE":
            reason = "stale_result"
        if reason:
            return Decision("STALE", reason, sent, result)
        decision = Decision("CURRENT", "exact_binding", sent, result)
        self._accepted.append(decision)
        return decision

    def reference(self, accepted: Decision, current: Binding, *, applicable: bool, cancelled: bool):
        """仅引用已签收的有效结论，保留原覆盖；中间有相关变更仍须复验。"""
        old, result = accepted.binding, accepted.result
        if (self._gap or applicable is not True or cancelled is not False
                or self._heads.get(current.snapshot.snapshot_kind) != current.snapshot):
            return Decision("STALE", "not_current", current, result)
        if (accepted not in self._accepted or old.generation >= current.generation
                or old.dependency_digest is None
                or result.input_hash != old.dependency_digest
                or old.dependency_digest != current.dependency_digest
                or assess_evidence(result).effective_verdict not in ("PASS", "FAIL")):
            return Decision("STALE", "not_reusable", current, result)
        # 同域沿已验证的父链回溯；根本身或任一上游变化都在观察集内。
        cursor = current.snapshot
        for event in reversed(self._events.values()):
            if event.after != cursor:
                continue
            if set(current.roots).intersection(impact(event.before, cursor).observe_ids):
                return Decision("STALE", "dependency_changed", current, result)
            cursor = event.before
            if cursor == old.snapshot:
                return Decision("REFERENCE", "unchanged_dependencies", current, result)
        return Decision("STALE", "missing_ancestor", current, result)
