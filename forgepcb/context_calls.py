"""R10c 受控入口：dispatch 单次调用，blind_review 分源双盲与 R04a 机械证据对照。

仅向显式注入的本地替身交付一个字符串，无网络、自动选模、重试或替代通道。
控制端提供可信的最新 Binding、EventLog、已签收 Decision、原件切片/分类、完整派生链、
独立固定的 Permit 及实际适配器身份。摘要约束这些输入，不认证签名、原件真实性、
适配器是否共用后台或文本语义。调用方须串行发布工程版本及撤权；预算池可并发共享。
"""
from dataclasses import asdict, dataclass
import sqlite3
from typing import Callable

from .context_budget import (
    Assessment, Fragment, Grant, Request, Review, REVIEWS, Scope, Target,
    _hex, _label, _number, _originals, _set, assess, reconcile,
)
from .context_ledger import Ledger
from .events import Binding, Decision, EventLog
from .project import digest


def manifest(fragments):
    """仅在授权侧对获准的最小片段计算，原件版本、定位、内容、级别全部入摘要。"""
    return digest([asdict(f) for f in sorted(fragments, key=lambda f: f.fact_id)])


@dataclass(frozen=True)
class Permit:
    grant: Grant
    manifest_hash: str
    lineage: tuple[str, ...] = ()  # 盲读必须声明，包括本来源及其上游派生身份

    def __post_init__(self):
        if type(self.grant) is not Grant or not _hex(self.manifest_hash):
            raise ValueError("授权未固定原件片段")
        _set(self.lineage, empty=self.grant.target.role not in REVIEWS)


@dataclass(frozen=True)
class Reply:
    """本地替身适配器的记录，非模型自报身份。未实测金额保持 None。"""
    input_hash: str  # 适配器从独立配置的 scope、实际 target 和收到的 payload 重算
    evidence_ref: str
    assertion_digest: str
    cost_micros: int | None = None


@dataclass(frozen=True)
class Port:
    target: Target
    send: Callable[[str], Reply]
    token_count: Callable | None = None  # 本地、纯函数，不调用服务


@dataclass(frozen=True)
class Call:
    operation: str
    request: Request
    permit: Permit
    fragments: tuple[Fragment, ...]
    port: Port
    limit: int = 5
    cursor: tuple[str, int] | None = None


@dataclass(frozen=True)
class Outcome:
    state: str  # DENIED / UNCERTAIN / RETURNED
    reason: str
    page: Assessment | None = None
    reply: Reply | None = None


def _current(log, current):
    if type(log) is not EventLog or type(current) is not Binding:
        return False
    try:
        log.checkpoint  # 序号缺口时，即便 head 看似相同也禁止使用。
        return (log.head(current.snapshot.snapshot_kind) == current.snapshot
                and current.dependency_digest is not None)
    except (KeyError, ValueError):
        return False


def _prepare(current, ledger, call, role):
    if (type(call) is not Call or type(call.request) is not Request
            or type(call.permit) is not Permit or type(call.port) is not Port):
        raise ValueError("缺调用绑定")
    _label(call.operation)
    req, grant, port = call.request, call.permit.grant, call.port
    if (type(ledger) is not Ledger or req.scope != Scope.for_binding(current)
            or ledger.budget.project != req.scope.project or type(port.target) is not Target
            or port.target != req.target or not callable(port.send) or req.target.role != role
            or not _set(req.objects) <= set(current.roots)
            or type(call.fragments) is not tuple or any(type(f) is not Fragment for f in call.fragments)):
        raise ValueError("版本、对象或实际接收端不匹配")
    ids = _set(req.facts)
    selected = tuple(f for f in call.fragments if f.fact_id in ids)
    if manifest(selected) != call.permit.manifest_hash:
        raise ValueError("片段与已授权原件不符")
    if role in REVIEWS and (ids != _set(grant.facts) or set(req.objects) != set(current.roots)
                            or {o for f in selected for o in f.objects} != set(current.roots)):
        raise ValueError("复核覆盖缺失")
    page = assess(req, grant, selected, token_count=port.token_count, limit=call.limit, cursor=call.cursor)
    if not page.admitted:
        raise ValueError(page.reason)
    record = dict(operation=digest(call.operation), role=role, target_hash=digest(asdict(port.target)),
                  page_hash=page.page_hash, input_hash=page.input_hash, policy_hash=digest(asdict(call.permit)),
                  wire_bytes=len(page.payload.encode("utf-8")), input_tokens=page.input_tokens,
                  upper_bound=req.cost_upper_micros)
    return page, record


def _send(ledger, call, page, row):
    # 仅此处跨越替身边界。先预留，再发送；不把错误正文带回，也不自动重试。
    reply = None
    measured = None
    try:
        value = call.port.send(page.payload)
        if type(value) is Reply and _number(value.cost_micros):
            measured = value.cost_micros
        if (type(value) is Reply and value.input_hash == page.input_hash
                and _hex(value.assertion_digest)):
            _label(value.evidence_ref)
            if value.cost_micros is None or _number(value.cost_micros):
                reply = value
    except Exception:
        pass
    try:
        ledger._finish(row["operation"], measured,
                       digest(asdict(reply)) if reply else None)
    except (sqlite3.Error, ValueError, OverflowError):
        return Outcome("UNCERTAIN", "结算异常，保留预占")
    if reply is None or (reply.cost_micros is not None and reply.cost_micros > row["upper_bound"]):
        return Outcome("UNCERTAIN", "未获有效回执或上界失效")
    return Outcome("RETURNED", "替身已返回", page, reply)


def dispatch(log, current, ledger, call):
    """每次续页重新检查身份、授权与版本，拒绝时不交付载荷。"""
    if not _current(log, current):
        return Outcome("DENIED", "版本无效")
    try:
        role = call.request.target.role
        if role in REVIEWS:
            return Outcome("DENIED", "独立复核须通过双盲入口")
        page, row = _prepare(current, ledger, call, role)
        if not _current(log, current):
            return Outcome("DENIED", "版本已变化")
        ledger._reserve([row])
    except (AttributeError, TypeError, ValueError, OverflowError, sqlite3.Error):
        return Outcome("DENIED", "授权、计量、去重或预算预留未通过")
    return _send(ledger, call, page, row)


class _Shared(ValueError):
    pass


def _review_pair(current, ledger, proposer, document, native):
    if type(proposer) is not Target or proposer.role != "design":
        raise ValueError("缺提案身份")
    dp, dr = _prepare(current, ledger, document, "document_review")
    np, nr = _prepare(current, ledger, native, "native_review")
    parties = (proposer, dp.target, np.target)
    if (len({p.actor for p in parties}) != 3 or len({p.engine for p in parties}) != 3
            or document.port.send == native.port.send
            or set(document.permit.lineage) & set(native.permit.lineage)
            or any(a & b for a, b in zip(_originals(dp), _originals(np)))):
        raise _Shared("共享身份、派生链或原件")
    return (dp, dr), (np, nr)


def blind_review(log, current, ledger, *, proposer, document, native, mechanical=None):
    """先固定两份互不可见的载荷并整批预留。仅当前代次有效的机械反例可直接否决。"""
    if not _current(log, current):
        return dict(verdict="UNKNOWN", review="missing_or_shared", mechanical="UNKNOWN",
                    review_inputs=(), review_evidence=(), mechanical_evidence=(), status="stale")
    scope = Scope.for_binding(current)

    def report(status, doc=None, net=None):
        proof = mechanical
        if not _current(log, current):
            status, doc, net, proof = "stale", None, None, None
        # R04a 只在本次重放中保留签收；暂无公开成员查询口。只读、按对象身份
        # 核对，避免把伪造的 CURRENT 或恢复前的旧签收升级为当前证据。
        if (type(proof) is not Decision or proof.binding != current
                or not any(proof is d for d in getattr(log, "_accepted", ()))):
            proof = None
        result = reconcile(scope, proposer=proposer, document=doc, native=net, mechanical=proof)
        return dict(result, status=status)

    if document is None or native is None:
        return report("missing")
    try:
        pair = _review_pair(current, ledger, proposer, document, native)
        if not _current(log, current):
            return report("stale")
        ledger._reserve([row for _, row in pair])
    except _Shared:
        return report("shared")
    except (AttributeError, TypeError, ValueError, OverflowError, sqlite3.Error):
        return report("denied")
    receipts = []
    for call, (page, row) in zip((document, native), pair):
        if not _current(log, current):
            return report("stale")
        outcome = _send(ledger, call, page, row)
        if not outcome.reply:
            return report("uncertain", *receipts)
        target, reply = page.target, outcome.reply
        receipts.append((page, Review(page.input_hash, target.actor, target.engine, target.version,
                                      reply.assertion_digest, reply.evidence_ref)))
    return report("returned", *receipts)
