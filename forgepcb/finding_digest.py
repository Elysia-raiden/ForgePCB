"""Q43-C03：按稳定对象显示真实队列的检查待办；不另存问题或批准变更。

同一问题身份仍由 receipts.Finding 给出，复用 ReceiptLog 的范围级生命周期。
仅在本次只读投影中用原签收请求核实复验适用范围；从不修改签收或队列。
问题通知按实际签收与核实后的开放范围投影；不把归档、工具错误、
覆盖或纯 PASS 当成已复验的设计结论。
"""
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, replace

from .events import Snapshot
from .project import digest
from .receipts import CheckResult, ReceiptLog, SEVERITY, assess_evidence
from .verification_queue import VerificationQueue


@dataclass(frozen=True)
class Origin:
    check: tuple[str, str]
    job_id: str
    revision: str
    generation: int
    state: str
    sequence: int
    roots: tuple[str, ...]


@dataclass(frozen=True)
class Notice:
    event: str
    origin: Origin
    severity: str = ""


@dataclass(frozen=True)
class Item:
    category: str
    state: str
    reason: str
    # 只为真实 Finding 填稳定对象；作业根并不等于违规对象。
    objects: tuple[str, ...]
    origin: Origin
    finding_id: str = ""
    severity: str = ""
    evidence: tuple[str, ...] = ()
    checks: tuple[tuple[str, str], ...] = ()
    scope_origins: tuple[Origin, ...] = ()
    notices: tuple[Notice, ...] = ()


@dataclass(frozen=True)
class Cursor:
    binding: str
    offset: int


@dataclass(frozen=True)
class Page:
    """严重级计数按整个视图，omitted 包括本页之前及之后所有未显示项。"""
    state: str
    reason: str
    items: tuple[Item, ...] = ()
    severity_totals: tuple[tuple[str, int], ...] = ()
    category_totals: tuple[tuple[str, int], ...] = ()
    omitted_severity: tuple[tuple[str, int], ...] = ()
    omitted: int = 0
    next_cursor: Cursor | None = None


def _capture(queue):
    """既有队列没有公开枚举签收回执的接口。把只读兼容点收在此处。

    队列合约由外围串行访问。签收映射的插入顺序对应 timeline 中的实际回执；
    不以作业 ID、创建顺序或回执相等猜测签收先后。
    """
    timeline = tuple(queue._timeline)
    admitted = tuple((queue.get(job_id), result) for job_id, result in queue._receipts.items())
    latest = tuple(queue.latest(key) for key in sorted(queue._latest))
    history = tuple((queue.get(job_id), reason) for job_id, reason, _ in queue.archive)
    return timeline, admitted, latest, history, queue.notifications, queue._gap


def _origin(job, sequence=0):
    req = job.request
    binding = req.binding
    return Origin(req.key, job.job_id, binding.snapshot.revision,
                  binding.generation, job.state, sequence, binding.roots)


def _assessment(job, result):
    return assess_evidence(result, revision=job.request.binding.snapshot.revision,
                           key=job.request.key, input_hash=job.request.input_hash)


def _existing_feedback(snapshot, generation, timeline, admitted, latest):
    keys = {job.request.key for job in latest}
    feeds, sources, original = {}, {}, {}
    # 仅为本次投影索引现有 ReceiptLog 仍开放的各范围严重级；
    # 同一 Finding 的展示生命周期不借用只按显示范围生成的旧通知。
    open_severity, notices = defaultdict(dict), defaultdict(dict)
    previous = timeline[0]
    previous_generation = 0
    accepted = iter(admitted)
    for entry in timeline[1:]:
        if type(entry) is Snapshot:
            if (entry.project_id, entry.snapshot_kind) != (snapshot.project_id, snapshot.snapshot_kind):
                raise ValueError("签收历史混域")
            previous = entry
            continue
        pair = next(accepted, None)
        if pair is None:
            raise ValueError("签收回执缺作业")
        job, result = pair
        req = job.request
        assessment = _assessment(job, result)
        if (type(entry) is not CheckResult or entry is not result or job.state not in ("DONE", "REFERENCED")
                or req.binding.snapshot != previous
                or not previous_generation <= req.binding.generation <= generation
                or req.applicability != "APPLICABLE" or req.wait_reason or req.key not in keys
                or assessment.validity == "STALE"):
            raise ValueError("签收归属不一致")
        previous_generation = req.binding.generation
        # 同名 check/scope 可被合法重新声明到另一对象根。分别复用同一
        # ReceiptLog 生命周期，不让一次无关阶段的观察覆写旧范围的开放项。
        scope = req.key, req.binding.roots
        if scope not in feeds:
            feeds[scope] = ReceiptLog(previous.revision, (req.key,)), {}
        feed, sequence_map = feeds[scope]
        if feed.revision != previous.revision:
            feed.revise(previous.revision)
        seq = len(sources) + 1
        observed = {f.finding_id for f in result.findings}
        before = {fid: min(open_severity[fid].values(), default=None) for fid in observed}
        # 不改原件。只有本范围原始签收且有效通过的逐项复验可移除开放项。
        can_recheck = job.state == "DONE" and assessment.effective_verdict == "PASS"
        projected = result if can_recheck or not result.rechecked else replace(result, rechecked=())
        sequence_map[feed.record(projected)] = seq
        for fid in set(projected.rechecked):
            active = open_severity.get(fid)
            if active and fid not in feed._active:
                active.pop(scope, None)
                if not active:
                    del open_severity[fid]
        for fid in observed:
            _, worst, _ = feed._worst(fid)
            level = SEVERITY.index(worst.severity)
            open_severity[fid][scope] = level
            if before[fid] is None:
                event = "reopened" if notices[fid] else "open"
            elif level < before[fid]:
                event = "escalated"
            else:
                continue
            notices[fid][event, worst.severity] = Notice(event, _origin(job, seq), worst.severity)
        sources[seq] = job, result
        original[job.job_id] = (seq, result)
    if previous != snapshot or next(accepted, None) is not None:
        raise ValueError("签收历史不齐套")
    return feeds, sources, original, notices


def _error_notices(notifications, sources):
    by_error = {}
    for n in notifications:
        seq = n.get("sequence")
        if n.get("event") != "tool_error" or seq not in sources:
            continue
        job, result = sources[seq]
        if result.execution == "ERROR" and n.get("check") == job.request.key:
            by_error[seq] = Notice("tool_error", _origin(job, seq))
    return by_error


def _current(job, snapshot, generation):
    return job.request.binding.snapshot == snapshot and job.request.binding.generation == generation


def _same_context(a, b):
    x, y = a.request, b.request
    return (x.binding == y.binding and x.input_hash == y.input_hash
            and x.runtime_epoch == y.runtime_epoch and y.applicability == "APPLICABLE")


def _issues(feeds, sources, latest, notices, snapshot, generation):
    current = {job.request.key: job for job in latest if _current(job, snapshot, generation)}
    claims = defaultdict(list)
    # 复用各 ReceiptLog 的开放项。一条多对象问题由其稳定对象集及
    # Finding ID 归属；按对象合并时保留各独立作业的具体范围。
    for scope in sorted(feeds):
        feed, sequence_map = feeds[scope]
        for fid in feed._active:
            result, item, seq = feed._worst(fid)
            claims[fid].append((result, item, sequence_map[seq]))
    items = []
    for fid, group in claims.items():
        result, item, seq = min(group, key=lambda r: (r[1].order(), -r[2]))
        job = sources[seq][0]
        active = current.get(result.key)
        # 不能用另一范围较轻的新证据把这里展示的旧严重违规装成当前版失败。
        verified = active is not None and _same_context(job, active)
        origins = tuple(_origin(sources[n][0], n) for _, _, n in group)
        items.append(Item("design_failure", "open" if verified else "pending_recheck",
                          "confirmed_violation" if verified else "requires_current_recheck",
                          item.objects, _origin(job, seq), fid, item.severity,
                          result.evidence, tuple(sorted({r.key for r, _, _ in group})), origins,
                          tuple(sorted(notices[fid].values(), key=lambda n: n.origin.sequence))))
    return items


def _attention(latest, history, original, by_error, snapshot, generation):
    archived = {}
    for job, reason in history:
        archived[job.job_id] = reason
    items = []
    for job in latest:
        req = job.request
        saved = original.get(job.job_id)
        if not _current(job, snapshot, generation):
            kind, reason = "stale", "version_or_generation_changed"
        elif req.applicability == "NOT_APPLICABLE":
            # 不推定旧问题已经关闭；此处仅不为明确不适用的请求制造新的待办。
            continue
        elif saved is None:
            kind, reason = ("stale", archived[job.job_id]) if job.job_id in archived else (
                "coverage_gap", job.reason or "no_current_receipt")
        else:
            seq, receipt = saved
            assessment = _assessment(job, receipt)
            if assessment.validity == "STALE":
                kind, reason = "stale", assessment.reason
            elif receipt.execution == "ERROR":
                kind, reason = "execution_error", assessment.reason
            elif assessment.coverage != "COMPLETE" or assessment.effective_verdict not in ("PASS", "FAIL"):
                kind, reason = "coverage_gap", (
                    "coverage_incomplete" if assessment.coverage == "INCOMPLETE" else assessment.reason)
            else:
                continue
        seq = saved[0] if saved else 0
        items.append(Item(kind, "needs_review", reason, (), _origin(job, seq),
                          checks=(req.key,), notices=(by_error[seq],) if kind == "execution_error"
                          and seq in by_error else ()))
    return items


def _order(item):
    level = SEVERITY.index(item.severity) if item.severity else len(SEVERITY)
    return level, item.objects, item.category, item.origin.check, item.finding_id


def _tally(values, keys):
    counts = Counter(values)
    return tuple((k, counts[k]) for k in keys)


def page(queue: VerificationQueue, *, snapshot: Snapshot, generation: int,
         limit: int = 20, cursor: Cursor | None = None) -> Page:
    """返回当前快照/代次的只读页；全量严重级和省略量在切页前计算。

    CURRENT 只表示视图绑定吻合，不是 PASS、处置、写入或冻结批准。
    非同一项目/域/快照/代次、缺号或证据无法归属时返回无部分数据的 UNKNOWN。
    """
    if (type(queue) is not VerificationQueue or type(snapshot) is not Snapshot
            or type(generation) is not int or generation < 1 or type(limit) is not int or limit < 1):
        raise ValueError("需要真实队列、当前快照/代次及正整数页限")
    if queue.snapshot != snapshot or queue.generation != generation:
        return Page("UNKNOWN", "snapshot_or_generation_mismatch")
    timeline, admitted, latest, history, notifications, gap = _capture(queue)
    if gap:
        return Page("UNKNOWN", "sequence_gap")
    try:
        feeds, sources, original, notes = _existing_feedback(snapshot, generation, timeline, admitted, latest)
        errors = _error_notices(notifications, sources)
        issues = _issues(feeds, sources, latest, notes, snapshot, generation)
        attention = _attention(latest, history, original, errors, snapshot, generation)
    except (KeyError, IndexError, ValueError):
        return Page("UNKNOWN", "receipt_evidence_mismatch")

    ordered = sorted((*issues, *attention), key=_order)
    binding = digest(["forgepcb.finding-digest/1", snapshot.fingerprint, generation, limit,
                      [asdict(item) for item in ordered]])
    start = 0
    if cursor is not None:
        if (type(cursor) is not Cursor or cursor.binding != binding or type(cursor.offset) is not int
                or not 0 < cursor.offset < len(ordered) or cursor.offset % limit):
            return Page("UNKNOWN", "stale_cursor")
        start = cursor.offset
    end = min(start + limit, len(ordered))
    visible = ordered[start:end]
    return Page("CURRENT", "observation_only", tuple(visible),
                _tally((i.severity for i in issues), SEVERITY),
                _tally((i.category for i in ordered), ("design_failure", "execution_error", "coverage_gap", "stale")),
                _tally((i.severity for i in ordered[:start] + ordered[end:]), SEVERITY),
                len(ordered) - len(visible), Cursor(binding, end) if end < len(ordered) else None)
