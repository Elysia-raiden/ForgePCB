"""Z07/Y03：把可信的可见事件变化与有效待办组合为短接续页。

不从全库待办摘要反推对象权限。对象受限时，可信调用者须另提供独立核过的
完整对象级队列投影，且其请求、证据、角色与结果都确属声明的范围。普通全
工程队列不是这种证据；不尝试清洗混合回执，也不接管调度或主持人上下文。
"""
from dataclasses import asdict, dataclass

from . import event_delta, events, finding_digest
from .project import digest
from .receipts import CheckResult, SEVERITY
from .verification_queue import VerificationQueue


_MAX_PAGE = 64
_PENDING_BATCH = 64


@dataclass(frozen=True, repr=False)
class Access:
    """可信控制端独立给出的当次读取投影、真实尾针与当前工程任务代次。"""
    events: event_delta.Access
    checkpoint: str
    generation: int

    def __post_init__(self):
        if (type(self.events) is not event_delta.Access or not event_delta._sha(self.checkpoint)
                or type(self.generation) is not int or self.generation < 1):
            raise ValueError("接续授权须绑定当前窗口、独立尾针及任务代次")


@dataclass(frozen=True, repr=False)
class FindingScope:
    """可信上游确认该实际队列是完整、隔离的对象级待办入口，而非全队列分页。

    anchor 独立钉住这份队列的精确范围。scope 只用于证明结合，不授权另读资料。
    未接入可核对象级投影时不提供此证据；不能把全库队列或过滤过的结果当成它。
    """
    access: Access
    queue: VerificationQueue
    anchor: event_delta.Anchor


@dataclass(frozen=True)
class Row:
    category: str
    objects: tuple[str, ...]
    state: str
    severity: str = ""
    finding_id: str = ""


@dataclass(frozen=True)
class Query:
    """仅可见数据的下一查询，不含全局版本、序号或权限。"""
    view: str
    offset: int
    limit: int


@dataclass(frozen=True)
class Page:
    status: str  # READ / NO_CHANGE / UNAVAILABLE / REOPEN
    reason: str
    rows: tuple[Row, ...] = ()
    omitted: int | None = None  # 明确仅为本页之后的可见项；不可交付时未知。
    next_query: Query | None = None
    complete_view: str | None = None  # 可见投影指纹，不是消费证明或权限。


def _scope_matches(scope, current, log):
    if (type(scope) is not FindingScope or scope.access != current
            or type(scope.queue) is not VerificationQueue or type(scope.anchor) is not event_delta.Anchor):
        return False
    queue = scope.queue
    snapshot = queue.snapshot
    allowed = set(current.events.object_ids)
    domain = current.events.window.through.domain
    head = log.head(domain)
    if (queue.generation != current.generation or event_delta.Anchor.of(snapshot) != scope.anchor
            or scope.anchor.key[:3] != current.events.window.through.key[:3]
            or not snapshot.complete or not snapshot.index().keys() <= allowed
            or snapshot.facts != tuple(f for f in head.facts if f.object_id in allowed)):
        return False
    # 核输入，而不是在 C03 已按全库合并/计数后猜一个可见子集。此校验也
    # 不能从合法根推断回执级权限；隔离完整性仍需独立 FindingScope 证明。
    timeline, admitted, latest, history, _, gap = finding_digest._capture(queue)
    if gap:
        return False

    # 队列早期签收也须归属于真实 EventLog 的对象投影，不能把别的同名历史
    # 装入一个与当前头相同的队列后，冒充等待复核的历史发现。
    revisions = {head.revision: snapshot.facts}
    for event in log.events:
        if event.after.snapshot_kind == domain:
            for state in (event.before, event.after):
                revisions[state.revision] = tuple(f for f in state.facts if f.object_id in allowed)

    def confined(state):
        return ((state.project_id, state.snapshot_kind) == scope.anchor.key[:2]
                and state.complete and state.facts == revisions.get(state.revision))

    def job_confined(job):
        binding = job.request.binding
        return confined(binding.snapshot) and set(binding.roots) <= allowed

    return (all(confined(value) for value in timeline if type(value) is events.Snapshot)
            and all(job_confined(job) for job in (*latest, *(j for j, _ in history)))
            and all(job_confined(job) and type(result) is CheckResult
                    and all(set(finding.objects) <= allowed for finding in result.findings)
                    for job, result in admitted))


def _finding_rows(scope, access):
    queue = scope.queue
    cursor = None
    rows = []
    allowed = set(access.events.object_ids)
    while True:
        page = finding_digest.page(queue, snapshot=queue.snapshot, generation=access.generation,
                                   cursor=cursor, limit=_PENDING_BATCH)
        if page.state != "CURRENT":
            return None
        for item in page.items:
            # C03 全局序号、回执、检查标签、原始原因和用量从不进入可见摘要。
            owners = item.objects or item.origin.roots
            if not owners or not set(owners) <= allowed:
                return None
            rows.append(Row(item.category, owners, item.state, item.severity, item.finding_id))
        cursor = page.next_cursor
        if cursor is None:
            return sorted(rows, key=lambda row: (SEVERITY.index(row.severity) if row.severity else len(SEVERITY),
                                                row.objects, row.category, row.state, row.finding_id))


def _changes(log, current):
    # C01 自身核原始 EventLog 和权限。公开行只保留对象和变化类型；
    # 原生 ID、显示修订及父序号可受隐藏事件影响，不能给出。
    count_bound = max(1, len(log.events) * len(current.events.object_ids))
    page = event_delta.read(log, current.events.window, current_access=current.events,
                            trusted_checkpoint=current.checkpoint, limit=count_bound)
    if page.status != "READ" or page.complete_through != current.events.window.through:
        return None
    return [Row("change", (row.object_id,), row.kind) for row in page.changes]


def _visible_digest(rows):
    return digest(["forgepcb.resume-visible/1", [asdict(row) for row in rows]])


def read(log: events.EventLog, window: event_delta.Window, *, current: Access | None,
         finding_scope: FindingScope | None = None, limit: int = 12, query: Query | None = None,
         known_view: str | None = None, prior_access: Access | None = None) -> Page:
    """按当前精确版本、工程代次及请求权返回可公开的页；不返回私有绑定。

    续页或请求去重时，prior_access 须由可信控制端从原查询独立保留；不能从
    客户端的 query/known_view 重建权限，不能拿当前授权冒充原查询绑定。
    query 与 known_view 互斥；已核同投影可不重发，已读并不等于已处理。
    调用者负责串行访问两份真实输入，不在本次读取中推进旧视图。
    """
    if (type(log) is not events.EventLog or type(window) is not event_delta.Window
            or type(limit) is not int or not 1 <= limit <= _MAX_PAGE):
        raise ValueError("需真实事件日志、版本窗口和有界页限")
    if type(current) is not Access or current.events.window != window:
        return Page("UNAVAILABLE", "not_authorized")
    continuation = query is not None or known_view is not None
    if continuation and (type(prior_access) is not Access or current != prior_access
                         or (query is not None and known_view is not None)
                         or (known_view is not None and not event_delta._sha(known_view))):
        return Page("REOPEN", "query_not_current")
    if query is not None and (type(query) is not Query or not event_delta._sha(query.view)
                              or type(query.limit) is not int or query.limit != limit
                              or type(query.offset) is not int or query.offset < limit or query.offset % limit):
        return Page("REOPEN", "query_not_current")
    # 无独立对象级待办证据时，不查全局结果、不要先返事件计数/片段。
    has_scope = bool(current.events.object_ids)
    if not has_scope:
        # 确知许可内没有对象，不让全局断档或队列状态变成空范围的侧信号。
        if query is not None:
            return Page("REOPEN", "query_not_current")
        return Page("NO_CHANGE", "no_visible_change", omitted=0, complete_view=_visible_digest(()))
    if type(finding_scope) is not FindingScope or finding_scope.access != current:
        return Page("UNAVAILABLE", "scoped_finding_evidence_required")
    try:
        if not _scope_matches(finding_scope, current, log):
            return Page("UNAVAILABLE", "scoped_finding_evidence_required")
        changes = _changes(log, current)
        if changes is None:
            return Page("UNAVAILABLE", "history_unverified")
        pending = _finding_rows(finding_scope, current)
        if pending is None:
            return Page("UNAVAILABLE", "scoped_finding_evidence_required")
        if log.checkpoint != current.checkpoint:
            return Page("UNAVAILABLE", "history_unverified")
    except (AttributeError, KeyError, IndexError, TypeError, ValueError):
        return Page("UNAVAILABLE", "projection_unverified")

    rows = pending + changes
    visible = _visible_digest(rows)
    if query is not None and (query.view != visible or query.offset >= len(rows)):
        return Page("REOPEN", "query_not_current")
    if not rows or known_view == visible:
        return Page("NO_CHANGE", "no_visible_change", omitted=0, complete_view=visible)
    start = 0 if query is None else query.offset
    end = min(len(rows), start + limit)
    omitted = len(rows) - end
    return Page("READ", "scoped_projection", tuple(rows[start:end]), omitted,
                Query(visible, end, limit) if omitted else None, None if omitted else visible)
