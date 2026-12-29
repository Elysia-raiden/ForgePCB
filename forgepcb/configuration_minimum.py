"""EI03: 同版逻辑工程的最低检查覆盖与草稿计划。无确认、派发或签收。

调用方提供当前可信任务及独立固定的最低要求原件引用。原件列明该版必须
适用的规则及对象片段，不读取草稿自报的适用集，也不从全部硬规则反推。
仅支持直接的逻辑域计划；与已确认配置共用执行控制校验，不继承确认历史。
"""
from . import circuit_evidence, configuration_verification as plans, rule_inputs, rules
from .configuration_workflow import (
    _basis, _keys, _pin, _source_index, _strict_object, _text, evaluate,
)
from .source_checks import Source
from .transaction_inputs import decode, input_digest


REFERENCE = "forgepcb.configuration-minimum"
FORMAT = REFERENCE + "/1"
_FIELDS = ("format", "project_id", "generation", "mode", "domain", "revision",
           "logical_sha256", "policy", "rules", "scopes")
_SCOPE = ("rule_id", "object_id", "fragment_id")
_INVALID = (AttributeError, KeyError, IndexError, TypeError, ValueError, RecursionError)


def _original(sources, reference):
    (source, raw), = [pair for pair in sources.values() if pair[0].reference == reference]
    return source, _strict_object(raw)


def _bound(doc, task, policy):
    return (doc["domain"] == "logical" and doc["project_id"] == task.project_id
            and doc["mode"] == task.mode and type(doc["generation"]) is int
            and doc["generation"] == task.generation and _basis(_pin(doc["policy"])) == policy)


def _key(row):
    return tuple(row[field] for field in _SCOPE)


def _compile(logical, doc):
    if type(doc["rules"]) is not list or not doc["rules"]:
        raise ValueError("缺少规则")
    catalog = tuple(decode(rules.Rule, item) for item in doc["rules"])
    if any(rule.domain != "logical" or (rule.validator == circuit_evidence.CHECK_ID
           and rule.validator_version != circuit_evidence.VERSION) for rule in catalog):
        raise ValueError("不支持的规则域或验证器版本")
    view = rule_inputs.project(logical, rules=catalog)
    return catalog, view, rules.precheck(view, catalog)


def _minimum(doc, logical):
    items = doc["scopes"]
    if (type(items) is not list or not items
            or any(not _keys(item, _SCOPE) or not all(map(_text, item.values())) for item in items)):
        raise ValueError("需要明确的最低检查对象和片段")
    required, _, plan = _compile(logical, doc)
    expected = {_key(item) for item in items}
    if (len(expected) != len(items) or any(not rule.hard for rule in required)
            or {key[0] for key in expected} != {rule.rule_id for rule in required}):
        raise ValueError("最低检查范围不完整或重复")
    return required, plan, expected


def precheck(task, logical, draft, *, expected_minimum: Source):
    """COVERED 只表示最低规则存在且未被停用，不表示检查已经运行或通过。"""
    return _assess(task, logical, draft, expected_minimum)[0]


def preview_plan(task, logical, draft, *, expected_minimum: Source):
    """只读草稿：无计划与已规划但零候选分开。不得作为已确认计划消费。"""
    minimum, inputs = _assess(task, logical, draft, expected_minimum)
    report = dict(status="UNKNOWN", minimum=minimum, gate="BLOCKED", projection=None,
                  runtime_accounting="NOT_READ", authorizes_dispatch=False,
                  authorizes_engineering_release=False)
    if inputs is None:
        return report | dict(status=minimum["status"], reason="minimum_not_covered")
    original, checks, view, catalog, compiled = inputs
    try:
        controls = plans._controls(original, checks)
    except _INVALID:
        controls = None
    if controls is None:
        return report | dict(reason="planning_controls_invalid")
    try:
        projection = plans._project(logical, view, catalog, compiled, task.generation, checks, controls)
    except _INVALID:
        return report | dict(reason="planning_inputs_unverified")
    return report | dict(status="PREVIEWED", projection=projection, reason=None)


def _assess(task, logical, draft, expected_minimum):
    result = dict(status="UNKNOWN", gate="BLOCKED", binding=None, obligations=[],
                  conflicts=[], gaps=[], authorizes_dispatch=False, authorizes_engineering_release=False)
    gaps, conflicts = result["gaps"], result["conflicts"]

    def gap(reason, **where):
        gaps.append(dict(reason=reason, **where))

    def finish(inputs=None):
        result["status"] = "CONFLICT" if conflicts else "UNKNOWN" if gaps else "COVERED"
        return result, inputs if result["status"] == "COVERED" else None

    def problems(compiled, role):
        for issue in compiled["issues"]:
            if issue["blocking"] and not issue.get("pending"):
                conflicts.append(dict(reason="rule_conflict", role=role, issue=issue))
        if compiled["status"] != "COMPILED":
            gap("rules_not_compiled", role=role, state=compiled["status"])

    try:
        preview = evaluate(task, logical, draft)
        if preview["status"] != "READY":
            if preview["status"] == "CONFLICT":
                conflicts.extend(dict(reason="configuration_conflict", issue=i) for i in preview["conflicts"])
            gap("configuration_not_ready")
            return finish()
        task.check({"logical": logical})
        if task.blockers:
            gap("task_blocked")
        sources = _source_index(task)
        policy = preview["configuration"]["policy"]
        checks = preview["configuration"]["checks"]
        source, minimum = _original(sources, REFERENCE)
        logical_hash = input_digest(logical)
        if (type(expected_minimum) is not Source or source != expected_minimum
                or not _keys(minimum, _FIELDS) or minimum["format"] != FORMAT
                or not _bound(minimum, task, policy) or minimum["revision"] != logical.revision
                or minimum["logical_sha256"] != logical_hash):
            gap("minimum_binding_mismatch")
            return finish()
        required, floor, expected = _minimum(minimum, logical)
    except _INVALID:
        gap("minimum_inputs_unverified")
        return finish()

    result["binding"] = dict(minimum=_basis(source), policy=policy, mode=task.mode,
                             generation=task.generation, project_id=task.project_id,
                             revision=logical.revision, logical_sha256=logical_hash,
                             preview_digest=preview["preview_digest"])
    problems(floor, "minimum")
    baseline = {_key(row): row for row in floor["activations"]}
    if set(baseline) != expected:
        gap("minimum_scope_mismatch")
    for key in sorted(expected):
        row = baseline.get(key)
        where = dict(zip(_SCOPE, key))
        if not row or row["applicability"] != "APPLICABLE":
            gap("minimum_applicability_unverified", **where)
            continue
        identity = dict(where, check_id=row["check_id"], version=row["version"], scope=row["scope"])
        result["obligations"].append(identity)
        setting = checks.get(row["check_id"])
        if not setting or not setting["required"]:
            gap("minimum_policy_gap", **identity)
        if setting and setting["execution"] == "DISABLED":
            conflicts.append(dict(reason="minimum_disabled", setting_source=setting["setting_source"],
                                  **identity))
        if row["missing"] or row["input_hash"] is None:
            gap("minimum_inputs_missing", **identity)

    # 单独核计划；目录缺失不可吞掉上面已经证实的停用冲突。
    try:
        plan_source, plan = _original(sources, plans.PLAN_REFERENCE)
        if (not _keys(plan, plans._FIELDS) or plan["format"] != plans.PLAN_FORMAT
                or not _bound(plan, task, policy)):
            gap("plan_binding_mismatch")
            return finish()
        catalog, view, offered = _compile(logical, plan)
    except _INVALID:
        gap("planning_inputs_unverified")
        return finish()

    result["binding"]["plan"] = _basis(plan_source)
    if offered["catalog_hash"] != plan["catalog_sha256"]:
        gap("catalog_mismatch")
        return finish()
    problems(offered, "plan")
    if ({rule.validator for rule in catalog} != checks.keys()
            or any(rule.hard != checks[rule.validator]["required"] for rule in catalog)):
        gap("policy_catalog_mismatch")
    definitions = {rule.rule_id: rule for rule in catalog}
    for rule in required:
        if definitions.get(rule.rule_id) != rule:
            gap("minimum_rule_changed", rule_id=rule.rule_id)
    actual = {_key(row): row for row in offered["activations"]}
    for key in sorted(expected):
        if key not in actual or actual[key] != baseline.get(key):
            gap("minimum_activation_missing_or_changed", **dict(zip(_SCOPE, key)))
    return finish((plan, checks, view, catalog, offered))
