"""Z04/Z05：用真实影响见证准备同版原件片段，不按裸行号读取或外发。"""

from dataclasses import dataclass, field

from . import adapters, context_budget, events, fragment_delivery
from . import impact_sources, impact_trace, original_index, source_locator


@dataclass(frozen=True, repr=False)
class CurrentAuthorization:
    """可信控制端同一次授权读取的图/原行许可及可选的精确片段许可。"""

    impact: impact_sources.Access
    fragment: fragment_delivery.CurrentPermission | None = None


@dataclass(frozen=True)
class Result:
    """PREPARED 只准备片段，不是发送许可；失败不附带图或原件细节。"""

    status: str
    payload: str | None = field(default=None, repr=False)
    temporal_support: str | None = None


_UNKNOWN = Result("UNKNOWN")


def _origin(access, locator):
    return next((p for p in access.origins if p.locator == locator), None)


def _same_scope(current, reference, locator, target_id):
    return (type(current) is impact_sources.Access and target_id in current.target_ids
            and current.event_sha256 == reference.event_sha256 and current.edge_limit == reference.edge_limit
            and frozenset(current.visible_ids) == frozenset(reference.visible_ids)
            and _origin(current, locator) == _origin(reference, locator))


def _exact_source(sources, permit, line, limits):
    # Use the same mapping selection as the successful jump; do not interpret
    # locator strings or the redacted display line as an input to the index.
    matched = tuple(item for item in sources if impact_sources._mapped(item, permit))
    if len(matched) != 1:
        return None
    mapped = matched[0]
    found = source_locator.locate(mapped.observation, mapped.record, manifest=mapped.manifest,
                                 grants={permit.grant.binding.artifact_id: permit.grant},
                                 include_bytes=False, limits=limits)
    site = found.location
    if (found.gap is not None or found.content is not None or type(site) is not original_index.OriginalLocation
            or site.binding != permit.grant.binding or site.binding.artifact_id != line.artifact_id
            or site.binding.revision != line.revision or site.first_line != site.last_line
            or site.first_line != line.line or site.fragment_sha256 != line.fragment_sha256):
        return None
    labels = tuple(entry.location for entry in mapped.manifest.entries if entry.binding == site.binding)
    if len(labels) != 1:
        return None
    originals = tuple(item for item in (mapped.observation.artifact, *mapped.observation.related)
                      if type(item) is adapters.Artifact and item.location == labels[0])
    return (originals[0], site) if len(originals) == 1 else None


def prepare(event: events.EngineeringEvent, before: events.Snapshot, after: events.Snapshot, *,
            query: impact_sources.Query, sources: tuple[impact_sources.SourceMap, ...],
            request: context_budget.Request, current_authorization, token_count=None,
            limits: original_index.IndexLimits = original_index.IndexLimits()) -> Result:
    """准备目标原行或已核见证的一条真实边所在侧的精确片段。

    可信 current_authorization(scope, target, query, site) 须从同一授权快照
    或串行读取边界取得本次的 CurrentAuthorization。site=None 时只询问当期图
    和原行定位许可；精确定位后必须同时核对该许可及确切片段、原件字节和接收目标许可。
    不接受拼接不同时间的两份许可、裸行号、先前成功或现有整件作为依据。
    token_count 只用于受信纯本地计量。返回前最后一次授权读取也验证两层；
    本桥不签发或缓存权限，不承诺检测未观测的撤回，不替代实际发送前的串行复核。
    """
    if (type(event) is not events.EngineeringEvent or type(before) is not events.Snapshot
            or type(after) is not events.Snapshot or type(query) is not impact_sources.Query
            or type(sources) is not tuple or type(request) is not context_budget.Request
            or type(request.scope) is not context_budget.Scope or type(request.target) is not context_budget.Target
            or not callable(current_authorization) or type(limits) is not original_index.IndexLimits):
        return _UNKNOWN
    snapshot = before if query.side == "before" else after
    if (request.scope.project, request.scope.revision, request.scope.fingerprint) != (
            snapshot.project_id, snapshot.revision, snapshot.fingerprint):
        return _UNKNOWN

    def read_authorization(site):
        try:
            current = current_authorization(request.scope, request.target, query, site)
        except Exception:
            return None
        return current if type(current) is CurrentAuthorization else None

    initial = read_authorization(None)
    if initial is None or type(initial.impact) is not impact_sources.Access:
        return _UNKNOWN
    access = initial.impact
    chosen = impact_sources.jump(event, before, after, query=query, sources=sources, current_access=access,
                                 include_bytes=False, limits=limits)
    line = chosen.location
    if (chosen.status != "LOCATED" or type(line) is not impact_sources.Line or chosen.content is not None
            or (line.side, line.revision) != (query.side, snapshot.revision)):
        return _UNKNOWN
    locator = impact_trace.Locator(line.side, line.revision, query.edge_to or query.target_id)
    permit = _origin(access, locator)
    if permit is None:
        return _UNKNOWN
    current = read_authorization(None)
    if current is None or not _same_scope(current.impact, access, locator, query.target_id):
        return _UNKNOWN
    try:
        exact = _exact_source(sources, permit, line, limits)
    except (AttributeError, KeyError, TypeError, ValueError, RecursionError, OverflowError, OSError):
        return _UNKNOWN
    if exact is None:
        return _UNKNOWN
    artifact, location = exact
    sealed = None
    lost = False

    def resolve(scope, target, site):
        nonlocal sealed, lost
        if lost or (scope, target, site) != (request.scope, request.target, location):
            lost = True
            return None
        current = read_authorization(site)
        if (current is None or not _same_scope(current.impact, access, locator, query.target_id)
                or type(current.fragment) is not fragment_delivery.CurrentPermission
                or (sealed is not None and current.fragment != sealed)):
            lost = True
            return None
        sealed = current.fragment
        return sealed

    def count(target, payload):
        if resolve(request.scope, target, location) is None:
            raise ValueError("现行见证或片段许可已变化")
        return token_count(target, payload)

    assessment = fragment_delivery.prepare(artifact, location, request, current_authorization=resolve,
                                           token_count=count if callable(token_count) else None, limits=limits)
    if (not assessment.admitted or assessment.payload is None
            or resolve(request.scope, request.target, location) is None):
        return _UNKNOWN
    return Result("PREPARED", assessment.payload, chosen.temporal_support)
