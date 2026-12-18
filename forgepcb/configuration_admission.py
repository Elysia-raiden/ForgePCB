"""P01/Z02 草案只读预检：并列资源、边界和真实检查计划，不接执行队列。

可信控制端独立登记每案的范围、规则和实际签收的回执。核对摘要只是消费
现有登记，不签发证据。候选归属标签不参与判定；候选之间不共享回执或预算。
"""
from collections import defaultdict
from dataclasses import asdict, dataclass
import re

from . import check_plan, configuration_compare as comparison, rules
from .check_plan_delta import PlanInput
from .project import canonical, digest
from .receipts import CheckResult


def _text(value):
    return type(value) is str and bool(value.strip()) and value == value.strip()


def _sha(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _typed(rows, kind):
    return type(rows) is tuple and all(type(row) is kind for row in rows)


@dataclass(frozen=True, order=True)
class Slot:
    candidate_id: str
    mode: str
    domain: str

    def __post_init__(self):
        if not all(map(_text, (self.candidate_id, self.mode, self.domain))) or self.domain not in rules.DOMAINS:
            raise ValueError("需要明确候选标识、工况和规则域")


@dataclass(frozen=True)
class RuleBinding:
    """可信登记；候选不得从自己提交的内容建立或重签。

    receipt_sha256s 为该案该代真实签收的原回执摘要，None 表示仅做
    PRECHECK，空元组表示做 STAGE_FULL 但没有已登记回执。
    """
    slot: Slot
    project_id: str
    revision: str
    generation: int
    requirements_sha256: str
    catalog_sha256: str
    plan_sha256: str
    receipt_sha256s: tuple[str, ...] | None = None

    def __post_init__(self):
        ids = self.requirements_sha256, self.catalog_sha256, self.plan_sha256
        values = self.receipt_sha256s
        if (type(self.slot) is not Slot or not all(map(_text, (self.project_id, self.revision)))
                or type(self.generation) is not int or self.generation < 1
                or not all(map(_sha, ids))
                or (values is not None and (type(values) is not tuple or not all(map(_sha, values))
                                            or len(set(values)) != len(values)))):
            raise ValueError("候选规则范围、目录或回执登记无效")


@dataclass(frozen=True)
class Observation:
    """待核的现行投影及回执，与独立登记经不同信任边界提供。"""
    slot: Slot
    source: PlanInput

    def __post_init__(self):
        if type(self.slot) is not Slot or type(self.source) is not PlanInput:
            raise ValueError("需要明确范围和原始 PlanInput")


def _table(rows, cls):
    if not _typed(rows, cls):
        raise ValueError("需要规范的规则、例外和执行设置")
    return sorted((asdict(row) for row in rows), key=canonical)


def plan_fingerprint(source: PlanInput):
    """控制端保存的完整 View、实际目录输入和执行设置摘要；不含回执。"""
    if type(source) is not PlanInput or type(source.budget) is not check_plan.DispatchBudget:
        raise ValueError("需要规范检查计划输入")
    return digest(["configuration-admission/plan:1", asdict(source.view), source.expected_catalog_hash,
                   source.generation, _table(source.catalog, rules.Rule),
                   _table(source.exceptions, rules.ExceptionGrant),
                   _table(source.preferences, check_plan.ExecutionPreference),
                   _table(source.triggered, check_plan.ActivationKey), asdict(source.budget)])


def receipt_fingerprint(receipt: CheckResult):
    """原回执摘要本身不证明由哪一案、哪一代签收。该关系只来自 RuleBinding。"""
    if type(receipt) is not CheckResult:
        raise ValueError("需要原始检查回执")
    return digest(["configuration-admission/receipt:1", asdict(receipt)])


def _receipts(observed, expected):
    if expected is None:
        return None, observed is None
    if not _typed(observed, CheckResult):
        return (), False
    approved = set(expected)
    hashed = [(receipt_fingerprint(row), row) for row in observed]
    seen = {sha for sha, _ in hashed}
    # Preserve duplicates for the real stage to classify as ambiguous. Never
    # let an unbound extra entry discard a separately registered adverse result.
    return (tuple(row for sha, row in hashed if sha in approved),
            seen == approved and len(hashed) == len(seen))


def _plan(candidate, binding, observations, authority):
    slot = binding.slot
    result = dict(mode=slot.mode, domain=slot.domain, generation=binding.generation, plan=None)

    def unknown(reason):
        return result | dict(state="UNKNOWN", reason=reason)

    if (binding.project_id, binding.revision) != (authority.project_id, authority.revision):
        return unknown("registry_boundary_mismatch")
    if binding.requirements_sha256 != candidate["requirements_sha256"]:
        return unknown("candidate_binding_mismatch")
    if not observations:
        return unknown("plan_observation_missing")
    if len(observations) != 1:
        return unknown("ambiguous_plan_observation")
    source = observations[0]
    facts = source.view.facts
    if ((facts.project_id, facts.revision, source.view.mode, facts.snapshot_kind) !=
            (binding.project_id, binding.revision, slot.mode, slot.domain)):
        return unknown("plan_scope_mismatch")
    if source.generation != binding.generation:
        return unknown("plan_generation_mismatch")
    if source.expected_catalog_hash != binding.catalog_sha256:
        return unknown("catalog_binding_mismatch")
    try:
        if plan_fingerprint(source) != binding.plan_sha256:
            return unknown("plan_fingerprint_mismatch")
        receipts, receipt_scope_ok = _receipts(source.receipts, binding.receipt_sha256s)
        plan = check_plan.project(source.view, source.catalog, expected_catalog_hash=binding.catalog_sha256,
                                  generation=binding.generation, preferences=source.preferences,
                                  triggered=source.triggered, budget=source.budget,
                                  exceptions=source.exceptions, receipts=receipts)
    except (TypeError, ValueError, RecursionError):
        return unknown("plan_projection_unverified")
    # The planner's own exclusions remain visible. An explicitly stale
    # preference or out-of-scope trigger must not count as a current setting.
    context = (facts.fingerprint, binding.catalog_sha256, slot.mode, binding.generation)
    stale_trigger = any((key.snapshot_hash, key.catalog_hash, key.mode, key.generation) != context
                        for key in plan["unused_triggers"])
    reason = ("receipt_scope_unverified" if not receipt_scope_ok else
              "execution_scope_unverified" if plan["unmatched_preferences"] or stale_trigger else None)
    return result | dict(plan=plan, state="OBSERVED" if reason is None else "UNKNOWN", reason=reason)


def _review_state(candidate, coverage):
    plans = [row["plan"] for row in coverage if row["plan"] is not None]
    if candidate["status"] == "BLOCKED" or any(
            plan["upstream_status"] == "FAIL" or any(
                gap["hard"] and gap["reason"] == "receipt_fail" for gap in plan["coverage_gaps"])
            for plan in plans):
        return "BLOCKED"
    if candidate["status"] == "UNKNOWN" or not coverage or any(row["state"] == "UNKNOWN" for row in coverage):
        return "UNKNOWN"
    if candidate["status"] == "PENDING_CONFIRMATION" or any(
            plan["upstream_gate"] not in ("READY", "NOT_REQUESTED") for plan in plans):
        return "PENDING"
    return "REVIEWABLE_IN_SCOPE"


def review(limits, library, candidates, observations, *, authority, rule_bindings, resource_budget=10000):
    """返回草案观察；即使已有范围内证据，也不选择、确认、派发或预留。

    工况取真实配置比较的覆盖并集，每个工况再按可信登记列出规则域。
    没有被登记的域不在审阅范围内；缺整工况、未核回执均明示。计划内
    的 Request 是 check_plan 的候选描述符，不是队列作业或执行许可。
    """
    if not _typed(observations, Observation) or not _typed(rule_bindings, RuleBinding):
        raise ValueError("需要独立候选范围登记和待核计划")
    if len({row.slot for row in rule_bindings}) != len(rule_bindings):
        raise ValueError("同一候选、工况、规则域登记重复")
    registry = defaultdict(list)
    for item in sorted(rule_bindings, key=lambda binding: binding.slot):
        registry[item.slot.candidate_id, item.slot.mode].append(item)
    observed = defaultdict(list)
    for observation in observations:
        observed[observation.slot].append(observation.source)

    compared = comparison.compare(limits, library, candidates, authority=authority, budget=resource_budget)
    output = []
    for candidate in compared["candidates"]:
        coverage = []
        for case in candidate["boundary_by_mode"]:
            mode = case["mode"]
            matched = registry[candidate["candidate_id"], mode]
            reason = ("required_mode_not_in_candidate" if case["reason"] == "required_mode_not_in_candidate"
                      else "rule_scope_not_registered" if not matched else None)
            if reason:
                coverage.append(dict(mode=mode, domain=None, generation=None, state="UNKNOWN",
                                     reason=reason, plan=None))
            else:
                coverage.extend(_plan(candidate, binding, observed.get(binding.slot, ()), authority)
                                for binding in matched)
        if not coverage:
            coverage.append(dict(mode=None, domain=None, generation=None, state="UNKNOWN",
                                 reason="candidate_modes_not_observed", plan=None))
        sheets = tuple(coverage)
        output.append(candidate | dict(verification_by_mode=sheets, review_state=_review_state(candidate, sheets)))
    return compared | dict(candidates=tuple(output), authorizes_confirmation=False, authorizes_dispatch=False)
