"""Y08：从真实双盲复核取得最小补证提示，不执行检查或替代裁决。

可信控制端每次提供当前 Binding、明确接收端及获准诊断的准确已受理输入。
这种许可只够投影固定类别，不能取原件、回执、度量或另一侧载荷。适配器及
原件派生链的真实性仍由可信上游确认；本模块不签发权限、不调用模型。
"""
from dataclasses import dataclass

from . import context_budget as budget
from .events import Binding, Decision, EventLog


_DOC, _NATIVE = budget.REVIEWS


@dataclass(frozen=True, repr=False)
class SideAccess:
    """批准这一目标和输入的诊断；派生链由授权侧独立核实，不取自复核回包。"""
    target: budget.Target
    input_hash: str
    lineage: tuple[str, ...] | None = None

    def __post_init__(self):
        if (type(self.target) is not budget.Target or self.target.role not in budget.REVIEWS
                or not budget._hex(self.input_hash)):
            raise ValueError("须固定复核证据的实际目标与输入")
        chain = self.lineage
        if chain is not None and (type(chain) is not tuple or not chain
                                  or any(type(key) is not str or not key.strip() for key in chain)
                                  or len(set(chain)) != len(chain)):
            raise ValueError("派生链须由可信上游完整给出")


@dataclass(frozen=True, repr=False)
class Access:
    """本次最小诊断授权。比较权与本侧诊断权分别声明，机械授权另固定尾针。"""
    binding: Binding
    recipient: budget.Target
    sides: tuple[SideAccess, ...]
    compare: bool = False
    mechanical_checkpoint: str | None = None

    def __post_init__(self):
        budget.Scope.for_binding(self.binding)
        if (type(self.recipient) is not budget.Target or self.recipient.role not in ("design", *budget.REVIEWS)
                or type(self.sides) is not tuple or any(type(side) is not SideAccess for side in self.sides)
                or type(self.compare) is not bool
                or (self.mechanical_checkpoint is not None and not budget._hex(self.mechanical_checkpoint))):
            raise ValueError("需要确切的现行诊断接收方和范围")
        roles = {side.target.role for side in self.sides}
        if len(roles) != len(self.sides) or (self.compare and roles != set(budget.REVIEWS)):
            raise ValueError("联合诊断须明确授权两侧输入")
        if self.recipient.role in budget.REVIEWS and (
                roles - {self.recipient.role} or self.compare or self.mechanical_checkpoint is not None):
            raise ValueError("盲审接收方仅可获本侧补证提示")


@dataclass(frozen=True, repr=False)
class ReviewInput:
    """真实预检及复核回执；本输入不声明自身的独立性。"""
    assessment: budget.Assessment
    review: budget.Review


@dataclass(frozen=True, repr=False)
class MechanicalInput:
    """实际在此 EventLog 实例中签收的 Decision；重放历史不会重建签收。"""
    log: EventLog
    decision: Decision


@dataclass(frozen=True)
class Gap:
    category: str
    reason: str
    next_evidence: str


@dataclass(frozen=True)
class Report:
    state: str  # UNAVAILABLE / GAPS / NO_VISIBLE_GAP；均不是工程通过或交付许可。
    gaps: tuple[Gap, ...] = ()


def _reconcile(scope, proposer, *, document=None, native=None, mechanical=None):
    try:
        return budget.reconcile(scope, proposer=proposer, document=document, native=native, mechanical=mechanical)
    except (AttributeError, KeyError, TypeError, ValueError, RecursionError, OverflowError):
        # 错误可能含原件路径、输入摘要或文本，不能沿此通道转发。
        return None


def _visible(scope, proposer, proof, permission):
    if (type(proof) is not ReviewInput or type(proof.assessment) is not budget.Assessment
            or type(proof.review) is not budget.Review or type(proof.assessment.scope) is not budget.Scope
            or type(proof.assessment.target) is not budget.Target or not budget._hex(proof.assessment.input_hash)
            or proof.assessment.scope != scope or proof.assessment.target != permission.target
            or proof.assessment.input_hash != permission.input_hash):
        return False
    # 一侧单独交给同一 reconcile 核实。缺席、撤权或重包不同输入不借另一侧补猜。
    pair = (proof.assessment, proof.review)
    verdict = _reconcile(scope, proposer, document=pair if permission.target.role == _DOC else None,
                         native=pair if permission.target.role == _NATIVE else None)
    return verdict is not None and bool(verdict["review_inputs"])


def _mechanical(access, proof):
    if (type(proof) is not MechanicalInput or type(proof.log) is not EventLog
            or type(proof.decision) is not Decision or proof.decision.binding != access.binding):
        return None
    try:
        if (proof.log.checkpoint == access.mechanical_checkpoint
                and proof.log.head(access.binding.snapshot.snapshot_kind) == access.binding.snapshot
                and any(item is proof.decision for item in proof.log._accepted)):
            return proof.decision
    except (KeyError, TypeError, ValueError):
        pass
    return None


def _comparison(document, native, outcome, lineage):
    if outcome is None:
        return (Gap("independence", "comparison_unavailable", "verify_independently_bound_reviews"),)
    gaps = []
    if outcome["review"] == "missing_or_shared":
        d, n = document.review, native.review
        if d.actor == n.actor or d.engine == n.engine:
            gaps.append(Gap("independence", "shared_reviewer", "obtain_separate_review_implementations"))
        if d.evidence_ref == n.evidence_ref:
            gaps.append(Gap("independence", "shared_receipt", "obtain_independent_review_receipts"))
        try:
            originals = budget._originals(document.assessment), budget._originals(native.assessment)
        except (AttributeError, KeyError, TypeError, ValueError, RecursionError):
            originals = None, None
        if all(originals) and any(a & b for a, b in zip(*originals)):
            gaps.append(Gap("independence", "shared_original", "obtain_independent_originals"))
        if not gaps:
            gaps.append(Gap("independence", "comparison_unavailable", "verify_independently_bound_reviews"))
    a, b = lineage[_DOC], lineage[_NATIVE]
    if a is not None and b is not None and set(a).intersection(b):
        gaps.append(Gap("independence", "shared_lineage", "obtain_independent_derivation_chains"))
    if gaps:
        return tuple(gaps)
    if a is None or b is None:
        return (Gap("independence", "lineage_unverified", "verify_original_derivation_chains"),)
    if outcome["review"] == "conflict":
        return (Gap("comparison", "independent_readings_conflict", "recheck_document_and_native_separately"),)
    return ()


def read(scope: budget.Scope, *, recipient: budget.Target, access: Access | None, proposer: budget.Target,
         document: ReviewInput | None = None, native: ReviewInput | None = None,
         mechanical: MechanicalInput | None = None) -> Report:
    """输出授权内最小补证类别；没有权限时不读取或解析任何候选回执。"""
    if (type(access) is not Access or type(recipient) is not budget.Target or access.recipient != recipient
            or type(scope) is not budget.Scope
            or budget.Scope.for_binding(access.binding) != scope
            or type(proposer) is not budget.Target or proposer.role != "design"
            or (not access.sides and access.mechanical_checkpoint is None)):
        return Report("UNAVAILABLE", (Gap("scope", "diagnostic_access_unavailable", "obtain_current_diagnostic_scope"),))

    qualified = set()
    gaps = []
    for permission in sorted(access.sides, key=lambda side: side.target.role):
        side = permission.target.role
        proof = document if side == _DOC else native
        if _visible(scope, proposer, proof, permission):
            qualified.add(side)
        else:
            gaps.append(Gap(side, "bound_review_unavailable", "obtain_current_bound_review"))
    use_mechanical = access.mechanical_checkpoint is not None
    proof = _mechanical(access, mechanical) if use_mechanical else None
    joint = access.compare and qualified == set(budget.REVIEWS)
    if joint or use_mechanical:
        merged = _reconcile(scope, proposer,
                            document=(document.assessment, document.review) if joint else None,
                            native=(native.assessment, native.review) if joint else None, mechanical=proof)
        if use_mechanical:
            m = (_reconcile(scope, proposer, mechanical=proof)
                 if merged is None and joint and proof is not None else merged)
            state = m["mechanical"] if m is not None else "UNKNOWN"
            if state == "FAIL":
                gaps.insert(0, Gap("mechanical", "mechanical_counterevidence", "review_design_against_mechanical_check"))
            elif state != "PASS":
                gaps.append(Gap("mechanical", "mechanical_evidence_unavailable", "obtain_current_mechanical_check"))
        if joint:
            gaps.extend(_comparison(document, native, merged, {s.target.role: s.lineage for s in access.sides}))
    return Report("GAPS" if gaps else "NO_VISIBLE_GAP", tuple(gaps))
