"""P02-IMPACT-TRACE：已核 EngineeringEvent 的只读复查依据投影。

以独立保管的 EngineeringEvent.dumps() UTF-8 SHA-256 核对事件，前后快照
必须逐事实为同一对。可信检查点和展示权限来自调用方，不在这里签发。
影响集只取 events.impact（前后依赖图并集；缺口则要求全量复查）。
默认以可公示的变更为源；可指定其中一组源以说明某一条依据，不改变影响集。
仅给一个确定性见证，不是任意路径查询、旧版/新版电路证明、写权限或检查放行。
"""
from collections import defaultdict, deque
from dataclasses import dataclass
from hashlib import sha256
import re

from . import events


@dataclass(frozen=True)
class Locator:
    """对应已核 Snapshot.revision 中的稳定对象键；边记录在消费方事实中。"""
    side: str
    revision: str
    object_id: str


@dataclass(frozen=True)
class GapWitness:
    kind: str
    location: Locator


@dataclass(frozen=True)
class Edge:
    source_id: str
    consumer_id: str
    evidence: tuple[Locator, ...]


@dataclass(frozen=True)
class Witness:
    source_id: str
    temporal_support: str
    edges: tuple[Edge, ...]


@dataclass(frozen=True)
class Target:
    object_id: str
    outcome: str
    presence: str
    locations: tuple[Locator, ...]
    basis: str
    witness: Witness | None = None


@dataclass(frozen=True)
class Trace:
    """计数范围仅限本次获准目标，不公布其他对象/节点数量。

    limit 截断目标行，edge_limit 是本次所有完整见证共用的边条数限额。
    不足以给出整条见证时只给目标判定及截断状态，不泄露路径长度。
    """
    full_recheck: bool
    requested: int
    affected: int
    omitted_targets: int
    witness_truncated: bool
    rows: tuple[Target, ...]
    visible_gap: GapWitness | None = None


def _ids(values):
    if (type(values) is not tuple or any(type(v) is not str or not v.strip() for v in values)
            or len(set(values)) != len(values)):
        raise ValueError("需要明确且不重复的稳定身份元组")
    return set(values)


def _location(side, revisions, key):
    return Locator(side, revisions[side], key)


def _visible_gap(indexes, revisions, visible):
    for side, facts in indexes.items():
        for key in sorted(visible & facts.keys()):
            deps = facts[key].depends_on
            if deps is None:
                return GapWitness("unknown_dependencies", _location(side, revisions, key))
            if any(p not in facts for p in deps):
                # 缺失节点的名字及数量也可能不属于展示许可。
                return GapWitness("missing_dependency_fact", _location(side, revisions, key))
    return None


def _witness_index(indexes, visible, roots, targets):
    """只给投影中的一条解释；影响判定完全不看这个（可能被裁剪的）图。"""
    consumers = defaultdict(dict)
    for side, facts in indexes.items():
        for dependent in visible & facts.keys():
            for dependency in facts[dependent].depends_on:
                if dependency in visible:
                    consumers[dependency].setdefault(dependent, []).append(side)
    depth = dict.fromkeys(roots, 0)
    predecessor = {}
    pending = deque(sorted(roots))
    remaining = targets - roots
    while pending and remaining:
        source = pending.popleft()
        for dependent, sides in sorted(consumers.get(source, {}).items()):
            if dependent not in depth:
                depth[dependent] = depth[source] + 1
                predecessor[dependent] = source, sides
                remaining.discard(dependent)
                pending.append(dependent)
    return depth, predecessor


def _witness(key, predecessor, revisions):
    edges = []
    shared = {"before", "after"}
    while key in predecessor:
        src, sides = predecessor[key]
        shared.intersection_update(sides)
        edges.append(Edge(src, key, tuple(_location(side, revisions, key) for side in sides)))
        key = src
    if not shared:
        temporal = "merged_only"
    elif len(shared) == 2:
        temporal = "both"
    else:
        temporal = next(iter(shared)) + "_only"
    return Witness(key, temporal, tuple(reversed(edges)))


def explain(event: events.EngineeringEvent, before: events.Snapshot, after: events.Snapshot, *,
            trusted_event_sha256: str, targets: tuple[str, ...], visible_ids: tuple[str, ...],
            limit: int, edge_limit: int, sources: tuple[str, ...] | None = None) -> Trace:
    """输出调用方已授权的目标、依据及定位。

    visible_ids 是上游已授权的投影，不因目标或依赖而扩大。若传 sources，
    只从这组可披露的已变更源选见证；不存在可披露完整链仍照原影响集复查。
    行序先受影响、再其他，同组按稳定 ID；见证取可披露图中按稳定顺序找到的
    最短解释，只说明该见证本身在哪张图上成立；merged_only 不声称同时存在。
    """
    if (type(event) is not events.EngineeringEvent or type(before) is not events.Snapshot
            or type(after) is not events.Snapshot or event.before != before or event.after != after):
        raise ValueError("事件与已核前后快照不符")
    if (type(trusted_event_sha256) is not str or re.fullmatch(r"[0-9a-f]{64}", trusted_event_sha256) is None
            or sha256(event.dumps().encode("utf-8")).hexdigest() != trusted_event_sha256):
        raise ValueError("独立事件检查点不匹配")
    if any(type(n) is not int or n < 0 for n in (limit, edge_limit)):
        raise ValueError("限额须为非负整数")
    wanted, visible = _ids(targets), _ids(visible_ids)
    roots = None if sources is None else _ids(sources)
    if not wanted <= visible or (roots is not None and not roots <= visible):
        raise ValueError("请求目标或源超出调用方授权范围")

    delta = events.impact(before, after)
    observed = set(delta.observe_ids)
    affected = wanted & observed
    changed = set(delta.changed_ids)
    if roots is None:
        roots = changed & visible
    elif not roots <= changed:
        raise ValueError("见证源必须是该事件的已变更对象")
    revisions = {"before": before.revision, "after": after.revision}
    indexes = {"before": before.index(), "after": after.index()}
    budget = edge_limit
    suppressed = False
    rows = []
    ordered = sorted(affected) + sorted(wanted - affected)
    selected = ordered[:limit]
    depth, predecessor = {}, {}
    gap = _visible_gap(indexes, revisions, visible) if delta.full_recheck else None
    witnesses = (set(selected) & affected) - changed
    if not delta.full_recheck and roots and witnesses:
        depth, predecessor = _witness_index(indexes, visible & observed, roots, witnesses)
    for key in selected:
        locations = tuple(_location(side, revisions, key) for side, index in indexes.items() if key in index)
        witness = None
        if not locations:
            presence, outcome, basis = "absent", "not_in_event", "object_not_in_either_snapshot"
        else:
            presence = ("retained" if len(locations) == 2 else
                        "deleted" if locations[0].side == "before" else "added")
            if key in changed:
                outcome, basis = "changed", "fact_changed"
            elif key not in affected:
                outcome, basis = "not_affected", "no_dependency_on_this_change"
            elif delta.full_recheck:
                outcome, basis = "full_recheck", "incomplete_dependency_evidence"
            else:
                outcome = "dependency_recheck"
                if key not in depth:
                    basis = "no_disclosable_witness"
                elif depth[key] > budget:
                    basis = "witness_budget_exceeded"
                    suppressed = True
                else:
                    witness = _witness(key, predecessor, revisions)
                    budget -= len(witness.edges)
                    basis = "merged_impact_witness"
        rows.append(Target(key, outcome, presence, locations, basis, witness))
    return Trace(delta.full_recheck, len(wanted), len(affected), len(wanted) - len(rows),
                 suppressed, tuple(rows), gap)
