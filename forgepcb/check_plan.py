"""Z01 的只读检查计划。义务、执行配置和已有证据互不替代。

可信调用方提供工程投影、规则/例外及独立固定的目录摘要；客户端设置
只能选择执行方式。返回的 Request 是候选描述符，不授权领取、调用、
预留或写工程。真实队列、运行条件和账本仍各自裁决。
"""
from collections import defaultdict
from dataclasses import dataclass

from . import rules as rule_engine, verification_queue
from .project import digest
from .receipts import assess_evidence


def _number(value, least=0):
    return type(value) is int and value >= least


def _text(*values):
    return all(type(value) is str and value.strip() for value in values)


@dataclass(frozen=True, order=True)
class ActivationKey:
    snapshot_hash: str
    catalog_hash: str
    mode: str
    generation: int
    check_id: str
    scope: str
    activation_hash: str

    def __post_init__(self):
        if (not _text(self.snapshot_hash, self.catalog_hash, self.mode, self.check_id,
                      self.scope, self.activation_hash) or not _number(self.generation, 1)):
            raise ValueError("需要精确的检查激活绑定")


def activation_key(compiled, activation, *, generation):
    """调用方用已验编译结果声明精确偏好；计划会从权威输入独立重算。"""
    return ActivationKey(compiled["snapshot_hash"], compiled["catalog_hash"], compiled["mode"],
                         generation, activation["check_id"], activation["scope"], digest(activation))


@dataclass(frozen=True)
class ExecutionPreference:
    target: ActivationKey
    execution: str
    owner: str = ""
    priority: int = 0
    budget_micros: int = 0
    estimate_micros: int | None = None

    def __post_init__(self):
        if (type(self.target) is not ActivationKey or type(self.execution) is not str
                or self.execution not in ("AUTO", "MANUAL", "DISABLED") or type(self.owner) is not str
                or (self.execution != "DISABLED" and not self.owner.strip())
                or not _number(self.priority) or not _number(self.budget_micros)
                or (self.estimate_micros is not None and not _number(self.estimate_micros))):
            raise ValueError("执行偏好需要精确绑定、模式及非负预算")


@dataclass(frozen=True)
class DispatchBudget:
    """本次候选的调用数量与估计上界，不代表已预留或实际账单。"""
    max_calls: int = 0
    max_cost_micros: int = 0

    def __post_init__(self):
        if not (_number(self.max_calls) and _number(self.max_cost_micros)):
            raise ValueError("候选预算需要非负整数")


def _selection(preferences, triggered):
    if (type(preferences) is not tuple or any(type(p) is not ExecutionPreference for p in preferences)
            or type(triggered) is not tuple or any(type(key) is not ActivationKey for key in triggered)):
        raise ValueError("需要显式的执行偏好和手动触发元组")
    by_target, triggers = {p.target: p for p in preferences}, set(triggered)
    if len(by_target) != len(preferences) or len(triggers) != len(triggered):
        raise ValueError("同一激活的执行偏好或手动触发重复")
    return by_target, triggers


def project(view, catalog, *, expected_catalog_hash, generation, preferences=(), triggered=(),
            budget=DispatchBudget(), exceptions=(), receipts=None, _minimum_first=frozenset(),
            _execution_waits=None):
    """receipts=None 投影 PRECHECK；显式 CheckResult 元组使用 STAGE_FULL。

    expected_catalog_hash 由可信规则来源独立给出（含实际例外），不是客户端
    偏好表的一部分。证据覆盖遵循 stage_full 和公共回执判据。
    手动触发以同一个精确激活键声明，不提升 DISABLED，也不继承旧代次。
    共享预算先分给可执行但未覆盖的必检；同级保留显式优先级。
    """
    if type(view) is not rule_engine.View or not _number(generation, 1) or type(budget) is not DispatchBudget:
        raise ValueError("需要当前规则投影、代次及明确预算")
    by_target, triggers = _selection(preferences, triggered)
    if receipts is None:
        compiled = rule_engine.precheck(view, catalog, exceptions=exceptions)
    else:
        compiled = rule_engine.stage_full(view, catalog, exceptions=exceptions, receipts=receipts)
    if not _text(expected_catalog_hash) or compiled["catalog_hash"] != expected_catalog_hash:
        raise ValueError("当前规则和例外与独立固定的目录不符")

    rows = {activation_key(compiled, row, generation=generation): row for row in compiled["activations"]}
    if (type(_minimum_first) is not frozenset or not _minimum_first <= rows.keys()
            or any(not rows[key]["hard"] for key in _minimum_first)):
        raise ValueError("最低检查必须精确绑定本代必检项")
    waits = {} if _execution_waits is None else _execution_waits
    if (type(waits) is not dict or not waits.keys() <= rows.keys()
            or any(not _text(reason) for reason in waits.values())):
        raise ValueError("执行待办必须精确绑定本代检查项")
    stage_gaps = {(gap["check_id"], gap["scope"]): gap["reason"] for gap in compiled.get("gaps", ())}
    # stage_full 不为可选项出缺口。沿用同版、同键、同输入的唯一性边界；
    # 结论的时效和覆盖仍交给 stage_full 使用的公共回执判据。
    current_receipts = defaultdict(list)
    if receipts is not None:
        for receipt in receipts:
            if receipt.revision == compiled["revision"]:
                current_receipts[(receipt.key, receipt.input_hash)].append(receipt)

    def covered(row):
        key = row["check_id"], row["scope"]
        if row["hard"]:
            return key not in stage_gaps
        current = current_receipts[key, row["input_hash"]]
        return len(current) == 1 and assess_evidence(
            current[0], revision=compiled["revision"], key=key, input_hash=row["input_hash"]
        ).effective_verdict == "PASS"

    obligations, gaps, manual_pending, excluded, ready = [], [], [], [], []

    for target, row in rows.items():
        preference = by_target.get(target)
        execution = None if preference is None else preference.execution
        applicable, missing = row["applicability"], tuple(row["missing"])
        item = dict(target=target, rule_id=row["rule_id"], rule_version=row["version"],
                    source=row["source"], object_id=row["object_id"], fragment_id=row["fragment_id"],
                    domain=row["domain"], needed_by=row["needed_by"], hard=row["hard"],
                    applicability=applicable, execution=execution, input_hash=row["input_hash"], missing=missing)

        if applicable != "NOT_APPLICABLE":
            unknown = ("applicability_undetermined" if applicable == "UNDETERMINED"
                       else "waiting_for_inputs" if missing else None)
            if row["hard"]:
                obligations.append(item)
                why = stage_gaps.get((target.check_id, target.scope)) if receipts is not None else "not_verified"
                if why is not None:
                    gaps.append(item | dict(reason=why, input_gap=unknown))
            elif unknown:
                gaps.append(item | dict(reason=unknown, input_gap=unknown))

        if applicable == "NOT_APPLICABLE":
            reason = row["reason"]
        elif applicable == "UNDETERMINED":
            reason = "applicability_undetermined"
        elif missing or row["input_hash"] is None or row["execution"] != "READY":
            reason = "waiting_for_inputs"
        elif preference is None:
            reason = "no_execution_preference"
        elif execution == "DISABLED":
            reason = "disabled"
        elif execution == "MANUAL" and target not in triggers:
            manual_pending.append(item | dict(reason="manual_trigger_required"))
            continue
        else:
            has_coverage = receipts is not None and covered(row)
            if execution == "AUTO" and has_coverage:
                reason = "already_covered"
            else:
                tier = 0 if row["hard"] and not has_coverage else 1
                ready.append((tier, preference, target, row, item))
                continue
        excluded.append(item | dict(reason=reason))

    auto, manual = [], []
    estimated = 0
    # 只在预算投影中分组，不改写交给真实队列的优先级或工程门禁。
    for _, preference, target, row, item in sorted(
            ready, key=lambda entry: (entry[0], entry[2] not in _minimum_first,
                                      -entry[1].priority, entry[2].check_id, entry[2].scope)):
        estimate = preference.estimate_micros
        if estimate is None:
            reason = "missing_estimate"
        elif estimate > preference.budget_micros:
            reason = "over_per_check_budget"
        elif target in waits:
            reason = waits[target]
        elif len(auto) + len(manual) >= budget.max_calls:
            reason = "over_call_budget"
        elif estimated + estimate > budget.max_cost_micros:
            reason = "over_cost_budget"
        else:
            request = verification_queue.from_activation(
                view.facts, generation, compiled, row, owner=preference.owner, priority=preference.priority,
                budget_micros=preference.budget_micros, estimate_micros=estimate)
            if not request.wait_reason:
                (auto if preference.execution == "AUTO" else manual).append(request)
                estimated += estimate
                continue
            reason = request.wait_reason
        excluded.append(item | dict(reason=reason))

    return dict(
        upstream_entry=compiled["entry"], upstream_status=compiled["status"],
        upstream_gate=compiled.get("gate"), issues=tuple(compiled["issues"]),
        obligations=tuple(obligations), auto_candidates=tuple(auto), manual_candidates=tuple(manual),
        manual_pending=tuple(manual_pending), exclusions=tuple(excluded), coverage_gaps=tuple(gaps),
        unmatched_preferences=tuple(sorted(by_target.keys() - rows.keys())),
        unused_triggers=tuple(sorted(key for key in triggers
                                     if key not in rows or key not in by_target
                                     or by_target[key].execution != "MANUAL")),
        budget=dict(max_calls=budget.max_calls, max_cost_micros=budget.max_cost_micros,
                    candidate_calls=len(auto) + len(manual), candidate_estimate_micros=estimated),
    )
