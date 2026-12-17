"""R10c 只读投影与调用预检；不读取来源、发起调用、验证授权签名或累计扣费。

实际本地替身调用与跨请求预算见 context_calls、context_ledger。
边界、来源分类、实际身份和预算上界由可信调用方提供。结果中的 payload 是唯一可交付
的输入，不要把本地拒绝原因或任何未分类的提示词拼到外发请求。
"""
from collections import Counter
from dataclasses import asdict, dataclass
import json
import re

from .events import Binding, Decision
from .project import canonical, digest
from .receipts import SEVERITY, assess_evidence
from .source_checks import Source


ROLES = {
    "design": (("local_model", "external_model"), ("task", "fact", "change", "rule", "check", "experience")),
    "api": (("external_api",), ("query",)),
    "parser": (("local_parser",), ("document", "native")),
    "document_review": (("local_model", "external_model"), ("document",)),
    "native_review": (("local_model", "external_model"), ("native",)),
}
REVIEWS = ("document_review", "native_review")
MODEL = ("local_model", "external_model")
SENSITIVITY = ("public", "internal", "private")
ORDER = ("task", "check", "fact", "change", "rule", "experience", "query", "document", "native")


def _label(*values):
    if any(type(v) is not str or not v.strip() or v != v.strip() for v in values):
        raise ValueError("缺少规范标识")


def _set(values, empty=False):
    if type(values) is not tuple or (not values and not empty):
        raise ValueError("范围需显式列出")
    _label(*values)
    if len(set(values)) != len(values):
        raise ValueError("范围包含重复标识")
    return frozenset(values)


def _number(value, least=0):
    return type(value) is int and value >= least


def _hex(value):
    return type(value) is str and bool(re.fullmatch(r"[0-9a-f]{64}", value))


@dataclass(frozen=True)
class Target:
    """角色即固定用途；engine 为实际服务或本地实现，actor 是独立运行身份。"""
    role: str
    channel: str
    actor: str
    engine: str
    version: str

    def __post_init__(self):
        _label(self.role, self.channel, self.actor, self.engine, self.version)
        if any(v.upper() == "UNKNOWN" for v in (self.actor, self.engine, self.version)):
            raise ValueError("实际身份和实现版本必须明确")
        if self.role not in ROLES or self.channel not in ROLES[self.role][0]:
            raise ValueError("角色与通道不匹配")


@dataclass(frozen=True)
class Scope:
    project: str
    revision: str
    fingerprint: str
    selector: str
    binding_hash: str | None = None

    @classmethod
    def for_binding(cls, binding):
        """绑定 R04a 的工程、域、快照、检查器、依赖根及代次。"""
        if type(binding) is not Binding or not _hex(binding.dependency_digest):
            raise ValueError("缺完整检查依赖")
        snap = binding.snapshot
        return cls(snap.project_id, snap.revision, snap.fingerprint, binding.scope,
                   digest(asdict(binding)))

    def __post_init__(self):
        _label(self.project, self.revision, self.selector)
        if not _hex(self.fingerprint) or (self.binding_hash is not None and not _hex(self.binding_hash)):
            raise ValueError("缺少有效输入快照摘要")


@dataclass(frozen=True)
class Grant:
    """从本地已确认授权传入，不从任务/素材内容推导；只准固定范围和接收方。"""
    scope: Scope
    target: Target
    objects: tuple[str, ...]
    facts: tuple[str, ...]
    classifications: tuple[str, ...]
    max_bytes: int | None = None
    max_cost_micros: int | None = None
    max_input_tokens: int | None = None


@dataclass(frozen=True)
class Request:
    scope: Scope
    target: Target
    objects: tuple[str, ...]
    facts: tuple[str, ...]
    required: tuple[str, ...]
    available: bool = False
    cost_upper_micros: int | None = None


@dataclass(frozen=True)
class Fragment:
    """上游已切分、分类的最小片段，分类覆盖来源定位和正文；不接受二进制或整工程。

    coverage 为 complete / partial / missing。经验始终为建议；源版本是否仍适用由调用
    方明确标记，未声明的来源、布尔标记或当前快照不被信任。
    """
    fact_id: str
    scope: Scope
    objects: tuple[str, ...]
    kind: str
    classification: str  # 包括片段 ID、对象 ID、定位与正文
    source: Source | None
    locator: str
    text: str
    current: bool | None = None
    coverage: str = "missing"
    verdict: str = "UNKNOWN"
    severity: str | None = None
    margin: int | None = None
    unit: str = ""

    def view(self):
        verdict = ("UNKNOWN" if self.coverage != "complete" and self.verdict == "PASS"
                   else self.verdict)
        return dict(id=self.fact_id, objects=sorted(self.objects), kind=self.kind,
                    source=asdict(self.source), locator=self.locator, text=self.text,
                    coverage=self.coverage, verdict=verdict, severity=self.severity,
                    margin=self.margin, unit=self.unit,
                    authority="advisory" if self.kind == "experience" else "evidence")


@dataclass(frozen=True)
class Assessment:
    """admitted=False 时，payload=None；不会选择替代通道或模型。"""
    admitted: bool
    reason: str
    payload: str | None = None
    input_hash: str | None = None
    next_cursor: tuple[str, int] | None = None
    scope: Scope | None = None
    target: Target | None = None
    source_hashes: tuple[str, ...] = ()
    input_tokens: int | None = None
    page_hash: str | None = None


def _valid(fragment):
    return (type(fragment.source) is Source and type(fragment.locator) is str
            and bool(fragment.locator.strip()) and type(fragment.text) is str and bool(fragment.text.strip())
            and fragment.coverage in ("complete", "partial", "missing")
            and fragment.verdict in ("PASS", "FAIL", "UNKNOWN")
            and (fragment.coverage != "missing" or fragment.verdict == "UNKNOWN")
            and fragment.severity in (None, *SEVERITY)
            and (fragment.margin is None or (type(fragment.margin) is int
                 and type(fragment.unit) is str and bool(fragment.unit.strip())))
            and type(fragment.unit) is str
            and (fragment.kind == "check" or (fragment.verdict == "UNKNOWN"
                 and fragment.severity is None and fragment.margin is None)))


def _rank(fragment):
    severity = fragment.severity
    return (ORDER.index(fragment.kind), SEVERITY.index(severity) if severity else len(SEVERITY),
            fragment.margin is None, fragment.unit, fragment.margin, fragment.fact_id)


def assess(request, grant, fragments, *, token_count=None, limit=5, cursor=None):
    """按授权范围首屏投影，先统计再截断。成功仅是预检，不是复核或工程通过。

    token_count(target, payload) 是实际模型版本的无副作用计数器，须覆盖发送包装开销。
    max_bytes 是 JSON 线上 UTF-8 体积上限，不作 token 换算。cost_upper_micros 是单次
    调用含输出的费用上界，未知则禁止；不由本模块伪造价格或执行扣费。
    """
    def deny(reason):
        return Assessment(False, reason)

    if (type(request) is not Request or type(grant) is not Grant or type(request.scope) is not Scope
            or type(request.target) is not Target or request.scope != grant.scope or request.target != grant.target):
        return deny("未授权此用途、版本或接收方")
    if request.available is not True:
        return deny("指定能力不可用")
    if not _number(limit, 1) or not _number(grant.max_bytes, 1) or not _number(grant.max_cost_micros):
        return deny("未设置有效预算")
    if not _number(request.cost_upper_micros) or request.cost_upper_micros > grant.max_cost_micros:
        return deny("缺费用上界或超预算")
    if request.target.channel in MODEL and (not callable(token_count)
                                            or not _number(grant.max_input_tokens, 1)):
        return deny("缺实际模型的输入计量")
    try:
        objects, ids = _set(request.objects), _set(request.facts)
        required = _set(request.required, empty=True)
        classes = _set(grant.classifications)
        if (not objects <= _set(grant.objects) or not ids <= _set(grant.facts)
                or not required <= ids or not classes <= set(SENSITIVITY)):
            return deny("范围不在授权内")
    except ValueError:
        return deny("缺少明确的对象、资料或敏感级权限")

    role, channel = request.target.role, request.target.channel
    if role in REVIEWS and (not required or required != ids):
        return deny("独立复核须显式声明全部必需原始片段")
    kinds = ROLES[role][1]
    external = channel.startswith("external_")
    indexed = {}
    for f in fragments:
        if type(f) is not Fragment or type(f.fact_id) is not str:
            return deny("片段类型无效")
        if f.fact_id not in ids:
            continue
        try:
            in_scope = _set(f.objects) <= objects
        except ValueError:
            in_scope = False
        if (not in_scope or f.kind not in kinds or f.classification not in classes
                or (external and f.classification != "public")):
            return deny("片段超出角色、对象或出域范围")
        if f.fact_id in indexed:
            return deny("同一片段有冲突版本")
        if f.scope != request.scope or f.current is not True or not _valid(f):
            return deny("片段过期或来源不可核查，需重评")
        indexed[f.fact_id] = f
    if ids != indexed.keys():
        return deny("所选片段缺失，需补证")
    if role in REVIEWS and any(f.coverage != "complete" for f in indexed.values()):
        return deny("独立复核缺必需来源覆盖")

    ordered = sorted(indexed.values(), key=_rank)
    totals = Counter(f.severity for f in ordered)
    worst = {}
    for f in ordered:
        if f.margin is not None:
            worst[f.unit] = min(f.margin, worst.get(f.unit, f.margin))
    first_blocking = next((f for f in ordered if f.severity == "blocking"), None)
    # 最小上下文不允许在续页绕开当下授权；内容变动也使游标作废。
    snapshot = digest([asdict(request), asdict(grant), limit, [asdict(f) for f in ordered]])
    offset = 0
    if cursor is not None:
        if (type(cursor) is not tuple or len(cursor) != 2 or cursor[0] != snapshot
                or not _number(cursor[1], 1) or cursor[1] >= len(ordered) or cursor[1] % limit):
            return deny("游标不属于当前版本、选择器或内容")
        offset = cursor[1]
    end = min(offset + limit, len(ordered))
    body = dict(role=role, scope=asdict(request.scope),
                coverage=dict(
                    verdict=("FAIL" if any(f.verdict == "FAIL" for f in ordered) else "UNKNOWN"),
                    incomplete=sum(f.coverage != "complete" or
                                   (f.kind == "check" and f.verdict == "UNKNOWN") for f in ordered),
                    totals={s: totals[s] for s in SEVERITY}, worst_margin_by_unit=worst,
                    critical_ref=dict(id=first_blocking.fact_id, locator=first_blocking.locator,
                                      sha256=first_blocking.source.sha256) if first_blocking else None,
                    omitted=len(ordered)-end,
                    omitted_range=[end+1, len(ordered)] if end < len(ordered) else None),
                fragments=[f.view() for f in ordered[offset:end]])
    if role == "design":
        # 即便首条 blocking 已在第一页，仍能直达后续被截断的严重项。
        hidden = Counter(f.severity for f in ordered[end:])
        entry = next((dict(page=i // limit + 1, id=f.fact_id, locator=f.locator,
                           sha256=f.source.sha256, severity=f.severity)
                      for i, f in enumerate(ordered[end:], end)
                      if f.severity in ("blocking", "important")), None)
        body["page"] = dict(number=offset // limit + 1, total=len(ordered),
                            shown=[offset + 1, end], omitted_totals={s: hidden[s] for s in SEVERITY},
                            next_severe=entry)
    if role in REVIEWS and not required <= {f.fact_id for f in ordered[offset:end]}:
        return deny("关键复核片段不可截断")
    # 本地用途及可信项目身份不与外部服务共享；scope 仅作本地授权和输入绑定。
    if role != "design":
        # 盲读、解析与查询都不附带本地选择器、预期判据或空余量等旁路字段。
        keys = (("text",) if role == "api" else
                ("id", "objects", "kind", "source", "locator", "text", "coverage"))
        body = dict(role=role, fragments=[{k: row[k] for k in keys} for row in body["fragments"]])
    elif external:
        del body["scope"]
    payload = canonical(body)
    if len(payload.encode("utf-8")) > grant.max_bytes:
        return deny("超载荷预算，缩小授权内选择器后重试")
    counted = None
    if channel in MODEL:
        try:
            counted = token_count(request.target, payload)
        except Exception:
            return deny("实际模型的输入计量失败")
        if not _number(counted, 1) or counted > grant.max_input_tokens:
            return deny("实际模型输入未计量或超预算")
    fingerprint = digest([asdict(request.scope), asdict(request.target), payload])
    return Assessment(True, "范围与预算有效", payload, fingerprint,
                      (snapshot, end) if end < len(ordered) else None,
                      request.scope, request.target,
                      tuple(sorted({f.source.sha256 for f in ordered[offset:end]})), counted, snapshot)


@dataclass(frozen=True)
class Review:
    """可信适配器记录的实际复核回执；不是模型对自身独立性的声明。"""
    input_hash: str
    actor: str
    engine: str
    version: str
    assertion_digest: str
    evidence_ref: str


def _originals(admission):
    """复查回执与实际投影一致；不信任另行传入的摘要列表。"""
    try:
        if admission.input_hash != digest([asdict(admission.scope), asdict(admission.target),
                                            admission.payload]):
            return None
        body = json.loads(admission.payload)
        rows = body["fragments"]
        if (body["role"] != admission.target.role or not rows
                or any(f["kind"] not in ROLES[body["role"]][1] or f["coverage"] != "complete"
                       for f in rows)):
            return None
        sources = [Source(**f["source"]) for f in rows]
        hashes = {s.sha256 for s in sources}
        if tuple(sorted(hashes)) == admission.source_hashes:
            return {s.reference for s in sources}, hashes
    except (TypeError, KeyError, ValueError):
        pass
    return None


def reconcile(scope, *, proposer, document, native, mechanical=None):
    """将独立复核回执与预检身份和本轮输入绑定。矛盾退查来源，不作多数票。

    document / native 为 (Assessment, Review) 或 None。mechanical 只接收 R04a
    事件层已签收的机械结果，且工程、版本、快照及检查范围须与本轮一致。
    """
    def seen(result_call, role):
        if type(result_call) is not tuple or len(result_call) != 2:
            return None
        admission, result = result_call
        if (type(admission) is not Assessment or type(result) is not Review or admission.admitted is not True
                or admission.scope != scope or type(proposer) is not Target or proposer.role != "design"):
            return None
        target = admission.target
        if (not isinstance(target, Target) or target.role != role
                or result.input_hash != admission.input_hash
                or not _hex(result.input_hash) or not _hex(result.assertion_digest)
                or (result.actor, result.engine, result.version) != (target.actor, target.engine, target.version)
                or result.actor == proposer.actor or result.engine == proposer.engine
                or type(result.evidence_ref) is not str or not result.evidence_ref.strip()):
            return None
        return result if _originals(admission) else None

    d = seen(document, "document_review")
    n = seen(native, "native_review")
    independent = bool(d and n and d.actor != n.actor and d.engine != n.engine
                       and d.evidence_ref != n.evidence_ref
                       and all(not a & b for a, b in zip(_originals(document[0]), _originals(native[0]))))
    review = ("missing_or_shared" if not independent else
              "conflict" if d.assertion_digest != n.assertion_digest else "agree")
    m = "UNKNOWN"
    mechanical_evidence = ()
    if isinstance(mechanical, Decision) and mechanical.state == "CURRENT":
        binding, result = mechanical.binding, mechanical.result
        snapshot = binding.snapshot
        if ((snapshot.project_id, snapshot.revision, snapshot.fingerprint, binding.scope)
                == (scope.project, scope.revision, scope.fingerprint, scope.selector)
                and (scope.binding_hash is None or scope.binding_hash == digest(asdict(binding)))
                and _hex(binding.dependency_digest)):
            assessment = assess_evidence(result, revision=scope.revision,
                                         key=(binding.check_id, binding.scope),
                                         input_hash=binding.dependency_digest)
            if assessment.effective_verdict in ("PASS", "FAIL"):
                m = assessment.effective_verdict
                mechanical_evidence = result.evidence
    verdict = "FAIL" if m == "FAIL" else "PASS" if m == "PASS" and review == "agree" else "UNKNOWN"
    return dict(verdict=verdict, review=review, mechanical=m,
                review_inputs=tuple(r.input_hash for r in (d,n) if r),
                review_evidence=tuple(r.evidence_ref for r in (d,n) if r),
                mechanical_evidence=mechanical_evidence)
