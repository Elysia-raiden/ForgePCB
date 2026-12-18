"""X04/Z07：冷恢复时验证可续取的已提交窗口，不恢复写者或任务执行许可。"""
from dataclasses import asdict, dataclass
import sqlite3

from . import event_delta, events, finding_digest, recovery_brief, resume_digest
from .project import digest
from .transaction_inputs import TaskPackage
from .transactions import Journal, Workspace


@dataclass(frozen=True, repr=False)
class Findings:
    """可信上游把隔离待办绑定到发起任务的已核 Workspace。

    catalog_sha256 独立固定本作用域获准的完整规则目录（含例外及未实际领取
    的规则）；不接受从页、已执行条目或全项目未授权目录反推。缺此证据时，
    当次获准的页仍可读，但不能为规则流签发新的私有接续绑定。
    """
    origin: str
    scope: resume_digest.FindingScope
    catalog_sha256: str | None = None


@dataclass(frozen=True, repr=False)
class Access:
    """可信控制端一次性取得的两项现行读取决定及独立恢复证据。

    known_parent 是断线前独立保留的起点，不接受页签/当前日志自证。
    changes 的窗口终点是本次独立授权的确切恢复父版；checkpoint 来自可信
    已提交事件历史。recovery 的 Workspace 尾针与 context 均须独立取得；
    findings 须是本次任务的获准隔离投影，不能从客户端或全库领取。
    """
    recovery: recovery_brief.ReadAccess
    context: recovery_brief.CurrentContext
    changes: resume_digest.Access
    known_parent: event_delta.Anchor
    findings: Findings | None = None


@dataclass(frozen=True, repr=False)
class PriorRead:
    """控制端随原查询私下保留的绑定，不能从客户端游标或新许可重建。

    可跨连接但须核真实旧任务、已恢复尾针、获准规则流及其绑定的实际队列
    现场，还有原先实际交付的页位置。旧式未绑定现场的凭据不能续用。
    不是公开游标、消费回执或权限。
    """
    origin: str
    changes: resume_digest.Access
    workspace_pin: str | None = None
    task_sha256: str | None = None
    rule_stream_sha256: str | None = None
    query: resume_digest.Query | None = None
    known_view: str | None = None


@dataclass(frozen=True)
class Result:
    state: str  # READ / NO_CHANGE / REBUILD / UNAVAILABLE
    reason: str
    # NONE 仅表示当次授权恢复未见未决操作，不证明之前的写入结果。
    pending_effect: str | None = None
    page: resume_digest.Page | None = None


_UNAVAILABLE = Result("UNAVAILABLE", "current_scope_unavailable")
_REBUILD = Result("REBUILD", "rebuild_read_window")
_QUERY = Result("REBUILD", "query_not_current")
_INVALID = (OSError, sqlite3.Error, AttributeError, IndexError, KeyError, TypeError,
            ValueError, OverflowError, RecursionError)
# 原恢复读口还说明写前准备。正常未决写、模型与任务阻塞不是已提交历史的证明，
# 也不妨碍查看经独立绑定的历史。只容许已知与读取无涉的诊断。
_NOT_READ_BLOCKERS = frozenset(("pending_write_effect_unknown", "pending_previous_generation",
                               "model_unverified", "model_drift", "task_blocked",
                               "task_references_only", "prior_history_missing"))


def _authorization(lookup):
    if not callable(lookup):
        return None
    try:
        result = lookup()
    except Exception:
        # 控制端失败也不把其异常文本或私有调用范围交给请求人。
        return None
    return result if type(result) is Access else None


def _bound(access, store, window):
    if (type(access) is not Access or type(store) not in (Workspace, Journal)
            or type(window) is not event_delta.Window
            or type(access.recovery) is not recovery_brief.ReadAccess
            or type(access.context) is not recovery_brief.CurrentContext
            or type(access.changes) is not resume_digest.Access
            or type(access.known_parent) is not event_delta.Anchor):
        return False
    recovery = access.recovery
    parent = window.through
    return (recovery.store is store
            and recovery.project_id == access.context.project_id == parent.project_id
            and access.known_parent == window.since and access.changes.events.window == window
            and parent.domain in recovery.domains
            and {"parents", "generation", "actions"} <= set(recovery.sections)
            and (type(store) is Journal
                 or (recovery.workspace_pin is not None and recovery.workspace_pin == access.context.workspace_pin)))


def _queue_scene(queue, generation):
    # VerificationQueue.barrier uses this binding, and the supported scene
    # replacement (refresh_generation) advances generation monotonically.
    # The already-authorized isolated queue is the source, not a caller
    # label or a receipt. No public accessor exists at the pinned revision.
    # This is not an independent observation of an external live system.
    scene = getattr(queue, "_scene_ref", None)
    observed_generation = getattr(queue, "generation", None)
    if (type(observed_generation) is not int or observed_generation != generation
            or type(scene) is not str or not scene.strip()):
        return None
    return scene, observed_generation


@dataclass(frozen=True, repr=False)
class _QueueRead:
    # This call's seal covers the actual isolated queue state. It isn't a
    # token or a persisted/transferable identity.
    observed: str
    rule_stream_sha256: str | None


@dataclass(frozen=True, repr=False)
class _Prepared:
    result: Result
    durable: tuple
    log: events.EventLog
    queue: _QueueRead | None


class _SceneUnavailable(ValueError):
    pass


def _queue_read(proof, access, log):
    scope = proof.scope
    if not resume_digest._scope_matches(scope, access.changes, log):
        return None
    queue = scope.queue
    scene = _queue_scene(queue, access.changes.generation)
    if scene is None:
        raise _SceneUnavailable("actual scoped queue scene unavailable")
    timeline, admitted, latest, archive, notices, gap = finding_digest._capture(queue)
    if gap or _queue_scene(queue, access.changes.generation) != scene:
        raise _SceneUnavailable("actual scoped queue scene changed")

    def rule_input(job):
        spec = job.request
        return (asdict(spec.binding), spec.rule_input_hash, spec.input_hash, spec.applicability,
                spec.missing, spec.runtime_epoch, spec.runtime_gaps)

    rule_stream = None
    if event_delta._sha(proof.catalog_sha256):
        # Keep the existing cold-resume contract. Independent catalog
        # covers rules with no jobs; the consumed rule inputs keep true scope.
        rule_stream = digest(["forgepcb.resume-rule-stream/2", scene, proof.catalog_sha256, scope.anchor.key,
                              [entry.fingerprint for entry in timeline if type(entry) is events.Snapshot],
                              [(rule_input(job), receipt.input_hash) for job, receipt in admitted],
                              [rule_input(job) for job in latest],
                              [rule_input(job) for job, _ in archive]])

    # Within one call, an equal visible page, catalog stamp, queue reference
    # or rule input digest cannot stand in for the same signed stream.
    # This seal is never returned or persisted, even with a private prior.
    observed = digest(["forgepcb.resume-observation/1", scene, proof.catalog_sha256, scope.anchor.key,
                       [asdict(entry) for entry in timeline],
                       [(asdict(job), asdict(receipt)) for job, receipt in admitted],
                       [asdict(job) for job in latest],
                       [(asdict(job), why) for job, why in archive], notices])
    return _QueueRead(observed, rule_stream)


def _task_identity(restored, access, store):
    task = restored["task"]
    if (type(task) is not TaskPackage or task.project_id != access.context.project_id
            or task.generation != access.changes.generation
            or restored["origin"] != store.origin or restored["pin"] != access.recovery.workspace_pin
            or restored["checkpoint"] != access.changes.checkpoint):
        return None
    return digest(["forgepcb.resume-task/1", asdict(task)])


def _durable(restored, access, store, through):
    task = _task_identity(restored, access, store)
    if task is None or event_delta.Anchor.of(restored["inputs"][through.domain].snapshot()) != through:
        return None
    runtime = restored["blockers"][len(restored["task"].blockers):]
    if any(item != "readback_required" for item in runtime):
        return None
    # The verified Workspace tail binds event history and the pending
    # writer; also compare live recovery facts, which can change off-tail.
    return (task, restored["pin"], restored["checkpoint"], runtime,
            restored["active_operation"], restored["active_copy"])


def _prior_matches(prior, store, access, query, known_view):
    return (type(store) is Workspace and type(prior) is PriorRead
            and prior.origin == store.origin and prior.changes == access.changes
            and event_delta._sha(prior.workspace_pin) and prior.workspace_pin == access.recovery.workspace_pin
            and event_delta._sha(prior.task_sha256) and event_delta._sha(prior.rule_stream_sha256)
            and ((type(query) is resume_digest.Query and prior.query == query
                  and prior.known_view is None and known_view is None)
                 or (query is None and prior.query is None and event_delta._sha(known_view)
                     and prior.known_view == known_view)))


def _prepare(store, access, window, *, limit, query, known_view, prior):
    if access.context.generation != access.changes.generation:
        return _REBUILD
    continuation = query is not None or known_view is not None
    if continuation and not _prior_matches(prior, store, access, query, known_view):
        return _QUERY

    brief = recovery_brief.read(store, access=access.recovery, current=access.context)
    through = window.through
    wanted = recovery_brief.Parent(through.domain, through.revision, through.fingerprint)
    if (brief.generation != access.changes.generation or brief.parents is None or wanted not in brief.parents
            or any(reason not in _NOT_READ_BLOCKERS and reason != "parent_drift" for reason in brief.reasons)):
        return _REBUILD
    pending = None if brief.pending is None else "UNKNOWN" if brief.pending else "NONE"
    if "parent_drift" in brief.reasons:
        return Result("REBUILD", "rebuild_read_window", pending)
    if type(store) is Journal:
        # 旧引用日志即使有有效父版和任务，也不提供该变更快照的完整祖先链。
        return Result("REBUILD", "rebuild_read_window", pending)

    # 公开 Brief 刻意不暴露全域日志或尾针。借同一已授权恢复实例再次验同一
    # 独立尾针，从事务实际绑定的事件原件重放；不用光靠同项目、同序号或头。
    restored = store.recover(expected=access.recovery.workspace_pin)
    if ("parent_drift" in restored["blockers"][len(restored["task"].blockers):]
            or restored["checkpoint"] != access.changes.checkpoint):
        return Result("REBUILD", "rebuild_read_window", pending)
    log = events.EventLog.loads(restored["event_log"], expected=access.changes.checkpoint)
    if event_delta.Anchor.of(log.head(through.domain)) != through:
        return _REBUILD
    scope = proof = None
    if access.changes.events.object_ids:
        proof = access.findings
        if (type(proof) is not Findings or proof.origin != store.origin
                or type(proof.scope) is not resume_digest.FindingScope or proof.scope.access != access.changes):
            return _QUERY if continuation else Result("UNAVAILABLE", "visible_projection_unverified", pending)
        scope = proof.scope
    else:
        # 下游在空权限有意不读全局状态；本卡仍须证明调用者明示的已知父版
        # 真在已授权窗口内。只核两个指定版本，不取队列、对象或序号计数。
        link = event_delta.read(log, window, current_access=access.changes.events,
                                trusted_checkpoint=access.changes.checkpoint, limit=1)
        if link.status != "READ" or link.complete_through != through:
            return Result("REBUILD", "rebuild_read_window", pending)
    durable = _durable(restored, access, store, through)
    if durable is None:
        return _REBUILD
    if continuation and durable[0] != prior.task_sha256:
        return _QUERY
    observed = None
    if proof is not None:
        try:
            observed = _queue_read(proof, access, log)
        except _SceneUnavailable:
            return _QUERY if continuation else _REBUILD
        if observed is None:
            return _QUERY if continuation else Result("UNAVAILABLE", "visible_projection_unverified", pending)
    if continuation and (observed is None or observed.rule_stream_sha256 != prior.rule_stream_sha256):
        return _QUERY

    page = resume_digest.read(log, window, current=access.changes, finding_scope=scope,
                              limit=limit, query=query, known_view=known_view,
                              prior_access=prior.changes if continuation else None)
    if page.status == "REOPEN":
        return _QUERY
    if page.status not in ("READ", "NO_CHANGE"):
        if page.reason == "history_unverified":
            return Result("REBUILD", "rebuild_read_window", pending)
        return Result("UNAVAILABLE", "visible_projection_unverified", pending)
    return _Prepared(Result(page.status, "committed_read_only", pending, page), durable, log, observed)


def _pending_matches(store, access, window, pending):
    # A no-page failure can still disclose authorized pending state. It,
    # too, must be a current observation after the final authorization.
    if type(store) is Workspace:
        current = store.recover(expected=access.recovery.workspace_pin)
        if _task_identity(current, access, store) is None:
            return False
        head = current["inputs"][window.through.domain].snapshot()
    else:
        current = store.recover()
        if current["task"] is None or current["task"].generation != access.context.generation:
            return False
        head = current["head"]
    effect = "UNKNOWN" if current["active_operation"] is not None else "NONE"
    return event_delta.Anchor.of(head) == window.through and effect == pending


def _final_fence(store, access, window, prepared):
    # All checks below run after the last authorization read. Bracket the
    # actual SQLite readback so queue changes during it cannot escape by
    # keeping the same Access object and visible page.
    observed = prepared.queue
    if observed is not None and _queue_read(access.findings, access, prepared.log) != observed:
        return _QUERY
    current = store.recover(expected=access.recovery.workspace_pin)
    if _durable(current, access, store, window.through) != prepared.durable:
        return _REBUILD
    if observed is not None and _queue_read(access.findings, access, prepared.log) != observed:
        return _QUERY
    return None


def read(store: Workspace | Journal | None, window: event_delta.Window, *, current_authorization,
         limit: int = 12,
         query: resume_digest.Query | None = None, known_view: str | None = None,
         prior: PriorRead | None = None, retain_prior=None) -> Result:
    """仅交付同一可信授权下的恢复状态和可见接续页。

    控制端应串行读取存储和队列，每次由同一个可信决定取得两项当前授权，并
    将 prior 与原查询独立绑定。retain_prior 是可信控制端可选的私有保留
    通道，只接收本次真实成功且已经绑定的页凭据。它不是公共结果字段，
    不允许只给旧游标或当前许可索要凭据；调用方不得暴露或据此签发权限。
    缺独立规则目录时不签发续读凭据；已授权的单次读取仍需核对实际绑定。
    空对象范围不取队列，仍须核独立 Workspace 尾针。先核末次联合决定，再
    核该次实际读回与原准备页一致，不保证后续无外部变化或分布式原子性。
    不会写日志、队列或预算。
    """
    access = _authorization(current_authorization)
    if not _bound(access, store, window):
        return _UNAVAILABLE
    try:
        prepared = _prepare(store, access, window, limit=limit, query=query, known_view=known_view, prior=prior)
    except _INVALID:
        prepared = _REBUILD
    if _authorization(current_authorization) != access:
        return _UNAVAILABLE
    try:
        if type(prepared) is Result:
            pending = prepared.pending_effect
            return prepared if pending is None or _pending_matches(store, access, window, pending) else _REBUILD
        refusal = _final_fence(store, access, window, prepared)
        if refusal is not None:
            return refusal
    except _INVALID:
        return _REBUILD

    page = prepared.result.page
    if (callable(retain_prior) and prepared.queue is not None
            and prepared.queue.rule_stream_sha256 is not None
            and (page.next_query is not None or page.complete_view is not None)):
        try:
            task, pin = prepared.durable[:2]
            retain_prior(PriorRead(store.origin, access.changes, pin, task, prepared.queue.rule_stream_sha256,
                                   page.next_query, page.complete_view))
        except Exception:
            return _UNAVAILABLE
    return prepared.result
