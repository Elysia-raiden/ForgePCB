"""Z04/Z05：按已核影响见证跳到前版或后版的指定原行。

边依据在消费方事实中，不回填另一侧，不把合并见证改写成同版结论。
调用方分别提供独立物件—原件映射及当次图和原行许可。这里只组合实际
impact_trace 和 source_locator，不跟随路径、不解读原件、不扩大权限。
"""
from dataclasses import dataclass, field
import re

from . import adapters, events, impact_trace, original_index, source_locator


_RECORDS = (adapters.RecordSource, adapters.Gap, adapters.Opaque)
_SIDES = ("before", "after")
_HASH = re.compile(r"[0-9a-f]{64}")


def _label(value):
    return type(value) is str and bool(value.strip())


def _sha(value):
    return type(value) is str and bool(_HASH.fullmatch(value))


def _ids(values):
    return type(values) is tuple and all(_label(value) for value in values) and len(set(values)) == len(values)


def _locator(value):
    return (type(value) is impact_trace.Locator and type(value.side) is str and value.side in _SIDES
            and _label(value.revision) and _label(value.object_id))


@dataclass(frozen=True, repr=False)
class OriginPermit:
    """现行许可独立钉到这一侧快照、对象映射、确切原行票据及原件许可。"""
    locator: impact_trace.Locator
    snapshot_hash: str
    scope: adapters.Scope
    action: str
    record: adapters.RecordSource | adapters.Gap | adapters.Opaque
    grant: original_index.OriginalGrant

    def __post_init__(self):
        if (not _locator(self.locator) or not _sha(self.snapshot_hash) or type(self.scope) is not adapters.Scope
                or type(self.action) is not str or self.action not in ("read", "readback")
                or type(self.record) not in _RECORDS
                or type(self.grant) is not original_index.OriginalGrant
                or self.grant.binding.revision != self.locator.revision):
            raise ValueError("原行许可需要精确前后版、观察范围及现行工件绑定")


@dataclass(frozen=True, repr=False)
class Access:
    """可信控制端当次提供，并独立保存事件 SHA；缺许可不能由请求或见证补充。"""
    event_sha256: str
    visible_ids: tuple[str, ...]
    target_ids: tuple[str, ...]
    origins: tuple[OriginPermit, ...]
    edge_limit: int = 40

    def __post_init__(self):
        if (not _sha(self.event_sha256) or not _ids(self.visible_ids) or not _ids(self.target_ids)
                or not set(self.target_ids) <= set(self.visible_ids)
                or type(self.origins) is not tuple or any(type(p) is not OriginPermit for p in self.origins)
                or len({p.locator for p in self.origins}) != len(self.origins)
                or any(p.locator.object_id not in self.visible_ids for p in self.origins)
                or type(self.edge_limit) is not int or self.edge_limit < 0):
            raise ValueError("图/原行许可和限额需要明确")


@dataclass(frozen=True, repr=False)
class SourceMap:
    """可信上游独立核对的稳定物件—原行关系，不从位号、显示名、记录名推断。"""
    locator: impact_trace.Locator
    snapshot_hash: str
    binding: original_index.OriginalBinding
    record: adapters.RecordSource | adapters.Gap | adapters.Opaque
    observation: adapters.Observation
    manifest: source_locator.Manifest


@dataclass(frozen=True)
class Query:
    target_id: str
    side: str
    edge_from: str | None = None
    edge_to: str | None = None
    witness_source: str | None = None

    def __post_init__(self):
        if (not _label(self.target_id) or type(self.side) is not str or self.side not in _SIDES
                or ((self.edge_from is None) != (self.edge_to is None))
                or any(value is not None and not _label(value)
                       for value in (self.edge_from, self.edge_to, self.witness_source))
                or (self.witness_source is not None and self.edge_from is None)):
            raise ValueError("跳转须指定目标和一侧，边查询须给出真实边两端")


@dataclass(frozen=True)
class Line:
    """定位只公开已许可的稳定工件键、版本与源行，不外发路径或整件摘要。"""
    side: str
    revision: str
    artifact_id: str
    line: int
    fragment_sha256: str


@dataclass(frozen=True)
class Jump:
    status: str
    reason: str
    location: Line | None = None
    content: bytes | None = field(default=None, repr=False)
    temporal_support: str | None = None


_UNAVAILABLE = Jump("UNKNOWN", "source_unavailable")


def _belongs(query, trace, locator):
    if len(trace.rows) != 1:
        return False, None
    target = trace.rows[0]
    if query.edge_from is None:
        return locator in target.locations, None
    witness = target.witness
    if witness is not None and any(
            (edge.source_id, edge.consumer_id) == (query.edge_from, query.edge_to) and locator in edge.evidence
            for edge in witness.edges):
        return True, witness.temporal_support
    return False, None


def _mapped(candidate, permit):
    return (type(candidate) is SourceMap and type(candidate.locator) is impact_trace.Locator
            and candidate.locator == permit.locator and _sha(candidate.snapshot_hash)
            and candidate.snapshot_hash == permit.snapshot_hash
            and type(candidate.binding) is original_index.OriginalBinding and candidate.binding == permit.grant.binding
            and type(candidate.record) is type(permit.record) and candidate.record == permit.record
            and type(candidate.manifest) is source_locator.Manifest and type(candidate.observation) is adapters.Observation
            and candidate.observation.scope == permit.scope and candidate.observation.action == permit.action
            and (candidate.observation.project_id, candidate.observation.revision) ==
            (candidate.binding.project_id, candidate.binding.revision))


def jump(event: events.EngineeringEvent, before: events.Snapshot, after: events.Snapshot, *, query: Query,
         current_access: Access | None, sources: tuple[SourceMap, ...], include_bytes: bool = False,
         limits: original_index.IndexLimits = original_index.IndexLimits()) -> Jump:
    """找目标本身的来源，或确切选定见证中一条边在指定侧的消费方原行。

    merged_only 只说明这条见证由不同侧的实边拼成；返回的定位不证明存在
    同时成立的路径。没有可公示见证时不猜路径；缺依据与无权限同样无输出。
    默认只交付定位及摘要，内容需显式申请且现行 OriginalGrant 允许。
    """
    if (type(event) is not events.EngineeringEvent or type(before) is not events.Snapshot
            or type(after) is not events.Snapshot or type(query) is not Query or type(sources) is not tuple
            or type(include_bytes) is not bool or type(current_access) is not Access
            or query.target_id not in current_access.target_ids):
        return _UNAVAILABLE
    if any(key is not None and key not in current_access.visible_ids
           for key in (query.edge_from, query.edge_to, query.witness_source)):
        return _UNAVAILABLE
    snapshot = before if query.side == "before" else after
    locator = impact_trace.Locator(query.side, snapshot.revision, query.edge_to or query.target_id)
    permit = next((value for value in current_access.origins if value.locator == locator), None)
    if permit is None or (include_bytes and permit.grant.allow_bytes is not True):
        return _UNAVAILABLE
    try:
        if (permit.snapshot_hash != snapshot.fingerprint
                or (permit.grant.binding.project_id, permit.grant.binding.revision) !=
                (snapshot.project_id, snapshot.revision)):
            return _UNAVAILABLE
        trace = impact_trace.explain(event, before, after, trusted_event_sha256=current_access.event_sha256,
                                     targets=(query.target_id,), visible_ids=current_access.visible_ids,
                                     limit=1, edge_limit=current_access.edge_limit,
                                     sources=None if query.witness_source is None else (query.witness_source,))
        eligible, temporal = _belongs(query, trace, locator)
        if not eligible:
            return _UNAVAILABLE
        matches = tuple(item for item in sources if _mapped(item, permit))
        if len(matches) != 1:
            return _UNAVAILABLE
        mapped = matches[0]
        observed = mapped.observation
        if (type(observed.profile) is not adapters.Profile
                or not observed.capability_evidence
                or observed.profile.evidence_for(permit.action, permit.scope) != observed.capability_evidence):
            return _UNAVAILABLE
        result = source_locator.locate(observed, mapped.record, manifest=mapped.manifest,
                                       grants={permit.grant.binding.artifact_id: permit.grant},
                                       include_bytes=include_bytes, limits=limits)
        if (result.gap is not None or result.location is None or result.location.binding != permit.grant.binding
                or result.location.first_line != result.location.last_line
                or (include_bytes and type(result.content) is not bytes)):
            return _UNAVAILABLE
        line = Line(query.side, snapshot.revision, permit.grant.binding.artifact_id,
                    result.location.first_line, result.location.fragment_sha256)
        return Jump("LOCATED", "edge_source" if query.edge_from is not None else "target_source", line,
                    result.content if include_bytes else None, temporal)
    except (AttributeError, KeyError, TypeError, ValueError, RecursionError, OverflowError, OSError):
        return _UNAVAILABLE  # 异常细节可能是未授权的位置、ID 或原件信息，不返回。
