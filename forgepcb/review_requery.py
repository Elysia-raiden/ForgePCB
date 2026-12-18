"""Y08：为已授权的单侧盲审做有限补证预检，只交类别与用量，不送原件。"""
from dataclasses import asdict, dataclass

from . import context_budget as budget, review_gaps
from .project import digest


@dataclass(frozen=True, repr=False)
class FragmentPin:
    """可信控制端独立批准的本侧片段，摘要包含完整来源、分类、对象和正文。"""
    fact_id: str
    sha256: str


def fragment_fingerprint(fragment):
    """由可信控制端在批准实际本侧片段时固定，不从待验数据签发许可。"""
    if type(fragment) is not budget.Fragment:
        raise ValueError("需要已归属的原件片段")
    return digest(["forgepcb.review-requery/fragment:1", asdict(fragment)])


@dataclass(frozen=True, repr=False)
class Delivery:
    """本侧本次可预检的精确输入和出域预算，未调用也未预留。"""
    request: budget.Request
    grant: budget.Grant
    pins: tuple[FragmentPin, ...]
    limit: int = 5


@dataclass(frozen=True, repr=False)
class Access:
    """同一次实时授权决定同时投影盲审诊断及（可选）本侧资料许可。"""
    diagnostic: review_gaps.Access
    proposer: budget.Target
    delivery: Delivery | None = None


@dataclass(frozen=True)
class Quantity:
    fragments: int
    bytes: int
    input_tokens: int


@dataclass(frozen=True)
class Result:
    state: str  # NO_VISIBLE_GAP / NEEDS_EVIDENCE / PREPARED / UNAVAILABLE
    categories: tuple[str, ...] = ()
    deliverable: Quantity | None = None
    omission_reason: str | None = None


_UNAVAILABLE = Result("UNAVAILABLE", omission_reason="current_scope_unavailable")
_NEED = "obtain_current_bound_review"
_OMISSION = {
    "超载荷预算，缩小授权内选择器后重试": "byte_limit",
    "实际模型输入未计量或超预算": "token_limit_or_unverified",
    "缺费用上界或超预算": "cost_limit_or_unverified",
    "缺实际模型的输入计量": "meter_unavailable",
    "实际模型的输入计量失败": "meter_unavailable",
    "未设置有效预算": "budget_unavailable",
    "关键复核片段不可截断": "complete_input_required",
    "独立复核缺必需来源覆盖": "complete_input_required",
    "指定能力不可用": "target_unavailable",
}


def _lookup(current_authorization, scope, target):
    try:
        access = current_authorization(scope, target)
    except Exception:
        return None
    return access if type(access) is Access else None


def _own_scope(access, scope, target):
    if type(access) is not Access or type(access.diagnostic) is not review_gaps.Access:
        return False
    grant = access.diagnostic
    return (grant.recipient == target and type(access.proposer) is budget.Target and access.proposer.role == "design"
            and not grant.compare and grant.mechanical_checkpoint is None
            and len(grant.sides) == 1 and grant.sides[0].target == target
            and budget.Scope.for_binding(grant.binding) == scope)


def _selection(plan, scope, target, binding):
    if (type(plan) is not Delivery or type(plan.request) is not budget.Request or type(plan.grant) is not budget.Grant
            or (plan.request.scope, plan.request.target) != (scope, target)
            or (plan.grant.scope, plan.grant.target) != (scope, target)
            or type(plan.pins) is not tuple or any(type(pin) is not FragmentPin or not budget._hex(pin.sha256)
                                                     for pin in plan.pins)):
        return None
    try:
        request = plan.request
        objects, facts = budget._set(request.objects), budget._set(request.facts)
        pinned = budget._set(tuple(pin.fact_id for pin in plan.pins))
        classifications = budget._set(plan.grant.classifications)
        if (not objects <= budget._set(plan.grant.objects) & set(binding.roots)
                or not pinned == facts == budget._set(request.required)
                or facts != budget._set(plan.grant.facts) or not classifications <= set(budget.SENSITIVITY)):
            return None
    except ValueError:
        return None
    return objects, classifications


def _fragments(plan, fragments, objects, classifications):
    if type(fragments) is not dict:
        return None
    request = plan.request
    selected = []
    for pin in plan.pins:
        # Read exclusively by a currently authorized key, not by scanning
        # the other side's values, classifying them or weighting their size.
        fragment = fragments.get(pin.fact_id)
        if (type(fragment) is not budget.Fragment or fragment.fact_id != pin.fact_id
                or fragment.scope != request.scope or fragment.kind not in budget.ROLES[request.target.role][1]
                or fragment.classification not in classifications
                or (request.target.channel.startswith("external_") and fragment.classification != "public")):
            return None
        try:
            if not budget._set(fragment.objects) <= objects or fragment_fingerprint(fragment) != pin.sha256:
                return None
        except (TypeError, ValueError, RecursionError, OverflowError):
            return None
        selected.append(fragment)
    return tuple(selected)


def _measure(access, scope, target, fragments, token_count, still_current):
    plan = access.delivery
    binding = access.diagnostic.binding
    # Same actual actor or implementation cannot review this proposal in a
    # blind role. A different role label or model version is not independence.
    # Leave the unobserved peer, derivation and original comparison to R10c's
    # jointly authorized entry point; never consult that peer in this bridge.
    if target.actor == access.proposer.actor or target.engine == access.proposer.engine:
        return Result("NEEDS_EVIDENCE", (_NEED,), omission_reason="current_delivery_scope_unavailable")
    chosen = _selection(plan, scope, target, binding)
    if chosen is None:
        return Result("NEEDS_EVIDENCE", (_NEED,), omission_reason="current_delivery_scope_unavailable")
    # R10c's blind _prepare requires both the request and the selected
    # fragments to cover exactly the Binding roots. Its general assess()
    # only validates the authorized projection, not this rooted coverage.
    roots = set(binding.roots)
    if chosen[0] != roots:
        return Result("NEEDS_EVIDENCE", (_NEED,), omission_reason="complete_input_required")
    if not still_current():
        return _UNAVAILABLE
    items = _fragments(plan, fragments, *chosen)
    if items is None:
        return Result("NEEDS_EVIDENCE", (_NEED,), omission_reason="bound_side_input_unavailable")
    if {root for item in items for root in item.objects} != roots:
        return Result("NEEDS_EVIDENCE", (_NEED,), omission_reason="complete_input_required")
    if not still_current():
        return _UNAVAILABLE
    revoked = False

    def meter(actual_target, payload):
        nonlocal revoked
        if not still_current():
            revoked = True
            raise ValueError("current side permission changed")
        return token_count(actual_target, payload)

    try:
        screened = budget.assess(plan.request, plan.grant, items,
                                 token_count=meter if callable(token_count) else None, limit=plan.limit)
        if revoked:
            return _UNAVAILABLE
        if (type(screened) is budget.Assessment and screened.admitted is True
                and screened.scope == scope and screened.target == target
                and type(screened.payload) is str and screened.next_cursor is None
                and type(screened.input_tokens) is int and screened.input_tokens > 0):
            # The blind role requires the exact whole set; R10c cannot admit
            # a partial projection here. Deliver only the measured quantities.
            return Result("PREPARED", (_NEED,), Quantity(len(items), len(screened.payload.encode("utf-8")),
                                                         screened.input_tokens))
        reason = (_OMISSION.get(screened.reason, "input_not_admissible")
                  if type(screened) is budget.Assessment and screened.admitted is False
                  else "projection_unverified")
    except (TypeError, ValueError, AttributeError, KeyError, RecursionError, OverflowError):
        reason = "projection_unverified"
    return Result("NEEDS_EVIDENCE", (_NEED,), omission_reason=reason)


def prepare(scope: budget.Scope, target: budget.Target, *, current_authorization, document=None,
            native=None, fragments=None, token_count=None) -> Result:
    """只向指定盲审接收端投影本侧缺口，按真实 R10c 给出可交付量。

    授权查询须可信并同时返回两种当前许可；计量须是实际目标的纯本地计量，
    不是模型调用。控制端串行化版本与授权，交回前再次校验。PREPARED 只证明
    当期本侧完整输入可计量，不证明双盲配对、派生链分离或累计额度。未接触对侧
    数据，不交回载荷、用量上限或摘要，不执行、申请、预留或认可任何调用。
    """
    if type(scope) is not budget.Scope or type(target) is not budget.Target or target.role not in budget.REVIEWS:
        return _UNAVAILABLE
    access = _lookup(current_authorization, scope, target)
    if not _own_scope(access, scope, target):
        return _UNAVAILABLE

    report = review_gaps.read(scope, recipient=target, access=access.diagnostic, proposer=access.proposer,
                              document=document if target.role == "document_review" else None,
                              native=native if target.role == "native_review" else None)
    refreshed = _lookup(current_authorization, scope, target)
    if (not _own_scope(refreshed, scope, target) or refreshed.diagnostic != access.diagnostic
            or refreshed.proposer != access.proposer or type(report) is not review_gaps.Report):
        return _UNAVAILABLE
    if report.state == "NO_VISIBLE_GAP" and not report.gaps:
        return Result("NO_VISIBLE_GAP")
    # Never convert a comparison or mechanical report into a side-channel
    # instruction, even if a wider report reached this bridge accidentally.
    if report.state != "GAPS" or report.gaps != (
            review_gaps.Gap(target.role, "bound_review_unavailable", _NEED),):
        return _UNAVAILABLE
    def still_current():
        return _lookup(current_authorization, scope, target) == refreshed

    result = _measure(refreshed, scope, target, fragments, token_count, still_current)
    return result if still_current() else _UNAVAILABLE
