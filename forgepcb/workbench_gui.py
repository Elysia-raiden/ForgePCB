"""Offline Tk workbench. The caller supplies the shared ConfigurationService.

The GUI projects returned facts and edits a transient input draft. It does not
calculate choices or conflicts, authenticate operators, write a project file,
or call verification engines. No Tk initialization happens on import.
"""
from copy import deepcopy
from dataclasses import dataclass, replace
import json
from pathlib import Path
import sqlite3
from uuid import uuid4

from .transactions import WorkspacePinMismatch
from .workbench_decisions import DecisionPage


_SOURCE_KEYS = ("reference", "revision", "sha256")
_INPUT_LIMIT = 512 * 1024
_FROM_SERVICE = (OSError, ValueError, sqlite3.Error)
_POLICIES = {"关闭": "DISABLED", "手动": "MANUAL", "自动": "AUTO"}
_POLICY_NAMES = {value: label for label, value in _POLICIES.items()}
_STATUS = {
    "CONFIRMED_CURRENT": "当前版已确认", "HISTORICAL_CONFIRMATION": "只有历史确认", "NOT_CONFIGURED": "尚未配置",
    "BLOCKED": "阻断", "NOT_EVALUATED": "尚未验证", "UNKNOWN": "未知",
    "READY": "当前输入门禁就绪", "HOLD": "仍需证据", "DISABLED": "关闭（不是通过）",
    "MANUAL_PENDING": "等待手动证据", "NOT_SCHEDULED": "未调度",
    "configuration_unchanged": "配置未改变",
    "configuration_not_allowed": "当前任务未允许更改配置",
    "configuration_fact_locked": "当前任务已锁定配置",
    "required_evidence_missing": "必需验证缺证",
    "manual_evidence_missing": "必需手动验证缺证",
    "parent_drift": "工程父版与原件不一致",
    "readback_required": "等待原件读回",
}


def _label(value):
    return _STATUS.get(value, value) if type(value) is str else "未提供"


def _source(row):
    if type(row) is not dict or not row.get("reference"):
        return "来源未提供"
    version = row.get("revision", "？")
    locator = row.get("locator") or "原件"
    digest = f" · SHA-256 {row['sha256']}" if row.get("sha256") else ""
    return f"{row['reference']} @ {version} · {locator}{digest}"


def _strict_draft(path):
    def pairs(rows):
        seen = {}
        for key, value in rows:
            if key in seen:
                raise ValueError("草稿包含重复字段")
            seen[key] = value
        return seen

    def reject(_):
        raise ValueError("草稿包含非法数字")

    with Path(path).open("rb") as stream:
        raw = stream.read(_INPUT_LIMIT + 1)
    if len(raw) > _INPUT_LIMIT:
        raise ValueError("草稿超出大小限制")
    draft = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=reject)
    if type(draft) is not dict or type(draft.get("requirements")) is not dict or (
        type(draft["requirements"].get("ports")) is not dict or type(draft.get("library")) is not dict
        or type(draft.get("checks")) is not dict or type(draft.get("locks", {})) is not dict
    ):
        raise ValueError("需要具备接口、库、检查与可选锁字段的配置草稿")
    return draft


def _draft_from_configuration(configuration):
    if not configuration:
        return None
    return dict(requirements=deepcopy(configuration["requirements"]),
                library={key: configuration["library"][key] for key in _SOURCE_KEYS},
                checks={key: row["execution"] for key, row in configuration["checks"].items()
                        if row.get("setting_source") == "draft"},
                locks={})  # Saved and policy locks already belong to the service, not this draft.


_SEED_REASONS = {
    "seed_workspace_unverified": "当前逻辑工程边界未核",
    "seed_sources_unverified": "任务来源或原件摘要未核",
    "seed_source_missing": "本任务未登记配置需求原件",
    "seed_source_ambiguous": "本任务登记了多份配置需求原件，不能替用户选择",
    "seed_document_invalid": "配置需求原件格式无效",
    "seed_project_mismatch": "配置需求原件不属于当前工程",
    "seed_policy_missing_or_ambiguous": "当前配置政策缺失或无法唯一确定",
    "seed_policy_mismatch": "配置需求原件与当前配置政策版本不匹配",
    "seed_policy_invalid": "当前配置政策原件无效",
    "seed_library_unverified": "当前配置政策所指资源库未核",
    "seed_library_invalid": "资源库原件无效",
    "seed_device_package_mismatch": "需求的器件或封装与已核资源库不相符",
    "seed_requirements_invalid": "需求声明与现有资源库不相符或声明格式无效",
}


def _read_seed(service, snapshot):
    reader = getattr(service, "seed", None)
    if not callable(reader):
        return None
    reply = reader(expected_pin=snapshot["pin"])
    keys = ("project_id", "pin", "revision", "generation")
    if (type(reply) is not dict or type(reply.get("generation")) is not int
            or tuple(reply.get(k) for k in keys) != tuple(snapshot.get(k) for k in keys)):
        raise WorkspacePinMismatch("配置需求初值与窗口持有版次不符")
    return reply


def _seed_draft(seed):
    return seed["draft"] if seed and seed["state"] == "AVAILABLE" else None


def _starting_draft(snapshot, seed, started):
    saved = _draft_from_configuration(snapshot.get("configuration"))
    return saved if saved is not None else deepcopy(_seed_draft(seed)) if started else None


def _declaration_options(draft, seed, saved, *, explicit):
    """Do not promote alternative declarations to a tested assignment."""
    if not draft:
        return {}
    requirements = draft["requirements"]
    ports = requirements["ports"]
    options = {port: tuple(row["instances"]) for port, row in ports.items()}
    original = _seed_draft(seed)
    if explicit or original is None or draft["library"] != original["library"]:
        return options
    if saved:
        policy = next((row for row in seed["sources"] if row["role"] == "configuration_policy"), {})
        if any(saved.get("policy", {}).get(key) != policy.get(key) for key in _SOURCE_KEYS):
            return options
    source = original["requirements"]
    if ({key: value for key, value in requirements.items() if key != "ports"}
            != {key: value for key, value in source.items() if key != "ports"}):
        return options
    for port, row in ports.items():
        before = source["ports"].get(port)
        if before is not None and {k: v for k, v in row.items() if k != "instances"} == {
                k: v for k, v in before.items() if k != "instances"}:
            # The allocator uses the authored array order. The source may
            # offer more choices, but it must not silently change that order.
            options[port] = tuple(dict.fromkeys((*options[port], *before["instances"])))
    return options


_ABSENT = object()


@dataclass(frozen=True)
class _DraftBasis:
    pin: str
    saved: dict | None
    from_seed: bool = False


def _merge_local_edits(before, local, latest):
    """Use latest by default; carry only editable input values the user changed."""
    if local == before:
        return latest if latest is _ABSENT else deepcopy(latest)
    if all(type(value) is dict for value in (before, local, latest)):
        result = {}
        for key in sorted(before.keys() | local.keys() | latest.keys()):
            value = _merge_local_edits(before.get(key, _ABSENT), local.get(key, _ABSENT),
                                       latest.get(key, _ABSENT))
            if value is not _ABSENT:
                result[key] = value
        return result
    return local if local is _ABSENT else deepcopy(local)


def _changed_inputs(before, after, path=()):
    if before == after:
        return []
    if type(before) is dict and type(after) is dict:
        return [row for key in sorted(before.keys() | after.keys())
                for row in _changed_inputs(before.get(key, _ABSENT), after.get(key, _ABSENT), (*path, key))]
    return [(path, before, after)]


def _input_text(value):
    if value is _ABSENT:
        return "未填写（按共享服务默认或规则）"
    if value is None:
        return "未配置"
    text = json.dumps(value, ensure_ascii=False)
    return text if len(text) <= 180 else text[:177] + "…"


def _preview_lines(result):
    """Render only candidate/diagnostics returned by the service; no local solver."""
    status = result.get("status")
    labels = {"CONFLICT": "试配冲突 · 不可提交", "READY": "试配完成 · 未写入工程", "UNKNOWN": "试配未核实"}
    outputs = [labels.get(status, _label(status))]
    if result.get("pin"):
        outputs.append("预检父针：" + result["pin"])
    verification = result.get("verification") or {}
    outputs.append("当前验证：" + _label(verification.get("gate")))
    for obligation in verification.get("obligations", ()):
        outputs.append(f"待决 {obligation['check_id']}：{_label(obligation.get('reason'))}")
    for name, check in sorted(((result.get("configuration") or {}).get("checks") or {}).items()):
        required = "必需" if check.get("required") else "可选"
        mode = _POLICY_NAMES.get(check.get("execution"), "未知策略")
        outputs.append(f"检查 {name}：{required} · {mode} · 证据 {_label(check.get('evidence_status'))}")
    if result.get("confirmation_blockers"):
        outputs.append("\n确认阻断：" + "、".join(_label(row) for row in result["confirmation_blockers"]))
    for problem in result.get("conflicts", ()):
        witness = problem.get("witness") or problem
        code = problem.get("code") or witness.get("code") or "未分类冲突"
        terms = [problem.get("port"), problem.get("instance"), witness.get("resource"), witness.get("first"),
                 witness.get("second")]
        outputs.append("\n冲突：" + code + "  " + " / ".join(str(term) for term in terms if term))
        if problem.get("draft_locator"):
            outputs.append("  草稿位置：" + problem["draft_locator"])
        for name in ("source", "policy_source", "locked_library", "current_library"):
            if name in problem:
                outputs.append("  " + _source(problem[name]))
        for side in problem.get("sides", ()):
            owner = " / ".join(str(side[key]) for key in ("port", "instance", "role", "gpio", "pad", "net") if key in side)
            outputs.append("  对象：" + owner)
            for name in ("lock_source", "pin_source", "pad_source"):
                if name in side:
                    outputs.append("    " + _source(side[name]))
    options = result.get("resource_options") or {}
    domains = options.get("option_domains") or {}
    if domains:
        outputs.append("\n声明实例（已按锁收窄；不是经过验证的全局组合）")
        outputs.extend(f"  {port}：{' / '.join(instances)}" for port, instances in sorted(domains.items()))
    assignment = (result.get("configuration") or {}).get("assignment") or {}
    chosen = options.get("selected") if options else None
    if chosen is None and not options and assignment.get("status") == "FEASIBLE":
        chosen = {port: row.get("instance", "未提供") for port, row in assignment.get("assignments", {}).items()}
    if chosen and (not options or options.get("state") == "FEASIBLE_WITNESS"):
        outputs.append("\n合法候选（共享服务已核；不表示工程已通过验证）")
        outputs.extend(f"  {port} → {instance}" for port, instance in sorted(chosen.items()))
    conditional = [item for item in options.get("conditional_candidates", ()) if (
        item.get("state") == "ACTION_REQUIRED" and item.get("action") == "REPLACE_PENDING_DRAFT_LOCK_AND_PREVIEW"
        and item.get("can_confirm") is False)]
    if conditional:
        outputs.append("\n条件方案（仅供查看；须手动改本次草稿锁并重新预检）")
        for item in conditional:
            outputs.append(f"  {item['port']}：本次草稿 {item['requested_instance']} → {item['witnessed_instance']}")
            outputs.append("    见证整组：" + " / ".join(f"{key} → {value}"
                                                              for key, value in sorted(item["selected"].items())))
            if item.get("preserved_locks"):
                outputs.append("    保留的其它锁：" + " / ".join(f"{key} → {value}"
                                       for key, value in sorted(item["preserved_locks"].items())))
            outputs.append("    待定草稿锁来源：" + _source(item.get("pending_lock_source")))
    elif options.get("conditional_state") in ("NO_VERIFIED_CANDIDATE", "SOURCES_UNVERIFIED"):
        outputs.append("\n共享服务没有给出已核条件方案。")
    if options.get("conditional_truncated") is True:
        outputs.append("条件检查未覆盖全部可能，不表示未列选项不可行。")
    for row in result.get("sources", ()):
        outputs.append("来源：" + _source(row))
    return "\n".join(outputs)


def _overview_text(snapshot):
    verification = snapshot.get("verification") or {}
    plan = _bound_plan(snapshot)
    status = snapshot.get("configuration_status")
    events = snapshot.get("events", ())
    lines = [
        f"{snapshot['project_id']} · {snapshot['revision']}（任务代 {snapshot['generation']}）",
        "配置：" + _label(status), "当前执行计划门禁：" + (_label(plan.get("gate")) if plan else "未核"),
        "历史是否闭合、能否送审：本页没有独立核验，不推断。",
        "尾针：" + snapshot["pin"], f"已存事件：{len(events)}",
        "工作区状态：" + _label(snapshot.get("next_action")),
    ]
    if status == "CONFIRMED_CURRENT" and verification:
        lines.append("当前配置的预检门禁（非执行）：" + _label(verification.get("gate")))
        lines.extend(f"当前配置预检待决 {row['check_id']}：{_label(row.get('reason'))}"
                     for row in verification.get("obligations", ()))
    elif status == "HISTORICAL_CONFIRMATION" and verification:
        lines.append("上次确认的历史预检门禁（不是当前门禁）：" + _label(verification.get("gate")))
        lines.extend(f"历史预检缺口 {row['check_id']}：{_label(row.get('reason'))}"
                     for row in verification.get("obligations", ()))
    else:
        lines.append("未取得已确认的配置预检。")
    lines.extend(f"阻断：{_label(item)}" for item in snapshot.get("workspace_blockers", ()))
    lines.extend(f"当前计划未涵盖：{row.get('check_id', '未知检查')} · {_label(row.get('reason'))}"
                 for row in plan.get("uncovered_required_checks") or ())
    last = (snapshot.get("last_confirmation") or {}).get("confirmation") or {}
    if last:
        lines.append(f"最近确认人：{last.get('actor', '未提供')} · 操作 {last.get('operation_id', '未提供')}")
    return "\n\n".join(lines)


def _query_text(result, target, snapshot):
    if (result.get("target"), result.get("pin"), result.get("revision"), result.get("generation")) != (
            target, snapshot["pin"], snapshot["revision"], snapshot["generation"]):
        raise ValueError("资料结果与当前工作区尾针、版本或所查对象不符")
    lines = [f"已存对象查询：{target}", f"逻辑版 {result['revision']} · 任务代 {result['generation']}",
             f"尾针：{result['pin']}", "本页只读本工程已绑定的资料；没有提供手册原文、价格或在线查询。"]
    rows = result.get("rows") or {}
    if result.get("status") == "OK" and target in rows:
        lines.append("\n已读到本版记录")
        lines.extend(f"{key}\n{json.dumps(value, ensure_ascii=False, indent=2)}"
                     for key, value in sorted(rows.items()))
    else:
        lines.append("\n未提供此对象的已核本版记录。")
    sources = result.get("sources") or ()
    if sources:
        lines.append("\n已绑定来源（只显示定位与摘要）")
        lines.extend(_source(row) for row in sources)
    else:
        lines.append("\n此查询未返回已绑定来源。")
    lines.extend("资料缺口：" + _label(reason) for reason in result.get("gaps", ()))
    lines.extend("工作区阻断：" + _label(reason) for reason in result.get("workspace_blockers", ()))
    return "\n\n".join(lines)


def _unqueried_text(target, snapshot, *, searching=False, unavailable=None):
    identity = f"\n窗口尾针：{snapshot['pin']}" if snapshot else ""
    state = unavailable or ("查询中，尚无可展示结果。" if searching else "尚未查询此目标；不会保留上一查询的资料。")
    return (f"当前查询目标：{target or '未选'}{identity}\n{state}"
            "\n本页不提供手册原文、价格或在线查询。")


def _feature_text(snapshot, draft, selected, preview=None, seed_defaults=None):
    if snapshot is None:
        return "先打开逻辑工作区。功能策略不是执行，也不是验证通过。"
    lines = [f"逻辑版 {snapshot['revision']} · 任务代 {snapshot['generation']} · 尾针 {snapshot['pin']}",
             "此页只编辑验证策略；关闭不生成 PASS，也不取消必需证据。"]
    current_plan = _bound_plan(snapshot)
    lines.append("当前执行计划门禁：" + (_label(current_plan.get("gate")) if current_plan else "未核"))
    lines.extend(f"全工程当前计划未涵盖 {row.get('check_id', '未知检查')}：{_label(row.get('reason'))}"
                 for row in current_plan.get("uncovered_required_checks") or ())
    current = snapshot.get("configuration_status") == "CONFIRMED_CURRENT"
    verification = snapshot.get("verification") or {}
    if current and verification:
        lines.append("全工程当前配置预检门禁（非执行）：" + _label(verification.get("gate")))
        lines.extend(f"全工程当前配置预检待决 {row['check_id']}：{_label(row.get('reason'))}"
                     for row in verification.get("obligations", ()))
    elif snapshot.get("configuration_status") == "HISTORICAL_CONFIRMATION" and verification:
        lines.append("历史配置预检门禁（不是当前门禁）：" + _label(verification.get("gate")))
        lines.extend(f"历史配置预检缺口 {row['check_id']}：{_label(row.get('reason'))}"
                     for row in verification.get("obligations", ()))

    if selected:
        lines.append("所选检查：" + selected)
    shown = (snapshot.get("configuration") or {}).get("checks", {}).get(selected)
    if shown:
        prefix = "已存策略" if current else "历史保存策略（不是当前策略）"
        must = "必需" if shown.get("required") else "可选"
        lines.append(f"{prefix}：{must} · {_POLICY_NAMES.get(shown.get('execution'), '未提供')} "
                     f"· 证据 {_label(shown.get('evidence_status'))}")
        lines.append("依据：" + _source(shown.get("source")))
    elif selected:
        lines.append("未提供此检查的已存本版策略。")
    default = (seed_defaults or {}).get(selected)
    if default:
        must = "必需" if default["required"] else "可选"
        lines.append(f"本版已登记政策默认（不是证据）：{must} · {_POLICY_NAMES[default['default']]}")
    if selected and draft is not None:
        setting = draft.get("checks", {}).get(selected)
        lines.append("窗口草稿选择（未提交）：" + _POLICY_NAMES.get(setting, "沿用服务默认"))
    if preview is not None:
        check = (preview.get("configuration") or {}).get("checks", {}).get(selected)
        if check:
            must = "必需" if check.get("required") else "可选"
            lines.append(f"共享服务对草稿的预检：{must} · {_POLICY_NAMES.get(check.get('execution'), '未提供')} "
                         f"· 证据 {_label(check.get('evidence_status'))}")
        lines.append("草稿预检门禁（非执行）：" + _label((preview.get("verification") or {}).get("gate")))
        lines.extend(f"全工程草稿预检缺口 {row['check_id']}：{_label(row.get('reason'))}"
                     for row in (preview.get("verification") or {}).get("obligations", ()))
    return "\n\n".join(lines)


_UNVERIFIED_REVIEW = "独立历史原件与正式送审资格：未核（本窗口未接独立只读核验）。"
_STALE_SNAPSHOT = "窗口尾针已失效；没有采用其他版对象或证据。请先重读已存版本。"
_UNREAD_SNAPSHOT = "当前工作区读回失败；旧计划与来源已清除。请重新重读已存版本。"


def _bound_plan(snapshot):
    plan = snapshot.get("verification_plan")
    if type(plan) is not dict or plan.get("status") != "PLANNED" or type(plan.get("binding")) is not dict:
        return {}
    binding = plan["binding"]
    bound = (binding.get("project_id"), binding.get("revision"), binding.get("generation"), binding.get("domain"))
    source = plan.get("source")
    digest = source.get("sha256") if type(source) is dict else None
    if (type(bound[2]) is int
            and bound == (snapshot.get("project_id"), snapshot["revision"], snapshot["generation"], "logical")
            and type(digest) is str and len(digest) == 64 and all(c in "0123456789abcdef" for c in digest)
            and all(type(source.get(key)) is str and source[key] for key in ("reference", "revision"))):
        return plan
    return {}


@dataclass(frozen=True)
class _ResultRow:
    label: str
    detail: str
    target: str | None = None
    fact_target: str | None = None


def _result_scope(snapshot):
    return (f"{snapshot['project_id']} · 逻辑版 {snapshot['revision']} · 任务代 {snapshot['generation']}"
            f"\n尾针：{snapshot['pin']}")


def _plan_row(section, row):
    check = (row.get("target") or {}).get("check_id") or row.get("check_id")
    obj = row.get("object_id")
    reason = row.get("reason")
    label = " · ".join(word for word in (section, check, obj, reason) if word)
    detail = [label]
    if "blocking" in row:
        detail.append("规则编译：" + ("阻断" if row["blocking"] else "提示") + "（不是运行回执）")
    for caption, value in (("范围", (row.get("target") or {}).get("scope")),
                           ("对象", obj), ("片段", row.get("fragment_id")), ("规则", row.get("rule_id")),
                           ("适用性", row.get("applicability")), ("策略", row.get("execution")),
                           ("输入摘要", row.get("input_hash")), ("证据状态", row.get("evidence_status")),
                           ("输入缺口", row.get("input_gap"))):
        if value:
            detail.append(f"{caption}：{_label(value)}")
    if row.get("missing"):
        detail.append("所缺输入：" + "、".join(row["missing"]))
    source = row.get("source")
    if type(source) is dict:
        detail.append("来源：" + _source(source))
    elif type(source) is str and source:
        detail.append("规则声明来源：" + source)
    if obj:
        detail.append("可查本版对象；对象资料不等于回执或送审证据。")
    fact_target = "check/" + check if check else obj
    if section == "当前编译问题":
        from .logical_object_facts import issue_target

        try:
            fact_target = issue_target(row)
        except (KeyError, TypeError, ValueError):
            fact_target = None  # Never present a different object as this issue.
    return _ResultRow(label, "\n".join(detail), obj, fact_target)


def _results(snapshot):
    """Three separated authorities; never infer verdicts from planning or empty lists."""
    if snapshot is None:
        return "先打开逻辑工作区。\n" + _UNVERIFIED_REVIEW, ()
    lines = [_result_scope(snapshot), _UNVERIFIED_REVIEW,
             "运行回执与问题关闭未核；当前执行计划不读取运行档案。"]
    rows = []
    plan = _bound_plan(snapshot)
    if plan:
        lines += ["当前逻辑计划门禁：" + _label(plan.get("gate")),
                  "计划来源：" + _source(plan.get("source"))]
        if plan.get("compiler_status"):
            lines.append("规则编译：" + _label(plan["compiler_status"]) + "（不是运行回执）")
        for key, section in (("issues", "当前编译问题"), ("coverage_gaps", "当前计划覆盖缺口"),
                             ("uncovered_required_checks", "必需检查未涵盖"), ("manual_pending", "当前待手动"),
                             ("exclusions", "当前计划排除"), ("obligations", "当前计划义务")):
            rows.extend(_plan_row(section, row) for row in plan.get(key) or ())
        if not rows:
            lines.append("本计划未列覆盖缺口或问题，不代表历史闭合。")
    else:
        reported = snapshot.get("verification_plan")
        if type(reported) is not dict:
            reported = {}
        reason = reported.get("reason") if reported.get("status") != "PLANNED" else "计划来源或版次未核"
        lines.append("当前逻辑计划门禁：未核 · " + _label(reason))
    for reason in snapshot.get("workspace_blockers") or ():
        rows.append(_ResultRow("工作区阻断 · " + _label(reason), "工作区阻断：" + _label(reason)))

    status = snapshot.get("configuration_status")
    verification = snapshot.get("verification")
    if verification and status in ("CONFIRMED_CURRENT", "HISTORICAL_CONFIRMATION"):
        historic = status == "HISTORICAL_CONFIRMATION"
        heading = "上次确认的历史预检（不是当前结果）" if historic else "已确认配置的预检（不是运行结果）"
        lines.append(heading + "：" + _label(verification.get("gate")))
        saved = snapshot.get("last_confirmation") or {}
        event = saved.get("event") or {}
        confirmation = saved.get("confirmation") or {}
        provenance = [heading]
        for caption, value in (("确认事件", event.get("event_id")), ("确认后逻辑版", event.get("revision")),
                               ("原预检尾针", confirmation.get("pin"))):
            if value:
                provenance.append(f"{caption}：{value}")
        for obligation in verification.get("obligations") or ():
            check = obligation["check_id"]
            reason = _label(obligation.get("reason"))
            label = ("历史预检缺口" if historic else "已确认配置预检缺口") + f" · {check} · {reason}"
            mode = _POLICY_NAMES.get(obligation.get("execution"), "未提供")
            source = _source(obligation.get("source"))
            target = None if historic else "check/" + check
            rows.append(_ResultRow(label, "\n".join([label, *provenance, "原策略：" + mode,
                                                     "预检所记来源：" + source]), target, target))
    else:
        lines.append("已确认配置的预检：未提供。")
    lines.append("选择一条可展开详情。旧预检只展开其已存定位，不改查成当前证据。")
    return "\n\n".join(lines), tuple(rows)


def _result_object_text(reply, target, snapshot):
    # The material pane also checks exact target, pin, revision and generation.
    if (type(reply) is not dict or type(reply.get("generation")) is not int or "event_checkpoint" not in snapshot
            or "event_checkpoint" not in reply
            or (reply.get("project_id"), reply.get("event_checkpoint")) != (
                snapshot["project_id"], snapshot["event_checkpoint"])):
        raise ValueError("查询结果不属于本窗口的工程与事件切点")
    return _query_text(reply, target, snapshot)


@dataclass(frozen=True)
class _Candidate:
    draft: dict
    pin: str
    digest: str


@dataclass(frozen=True)
class _Submission:
    candidate: _Candidate
    actor: str
    operation_id: str
    receipt_event_id: str | None = None

    def perform(self, service):
        return service.confirm(deepcopy(self.candidate.draft), expected_pin=self.candidate.pin,
                               preview_digest=self.candidate.digest, actor=self.actor, operation_id=self.operation_id)


def _configuration_event_id(event, operation_id):
    if (type(event) is not dict or event.get("operation_id") != operation_id
            or event.get("snapshot_kind") != "logical"
            or event.get("changed_ids") not in (["configuration"], ("configuration",))):
        return None
    value = event.get("event_id")
    return value if type(value) is str and len(value) == 64 and all(c in "0123456789abcdef" for c in value) else None


def _receipt_event_id(receipt, attempt):
    """Take a locator only from the exact echoed approval tuple."""
    if type(receipt) is not dict or receipt.get("state") != "COMMITTED":
        return None
    confirmation = receipt.get("confirmation")
    if type(confirmation) is not dict or (
            confirmation.get("operation_id"), confirmation.get("actor"), confirmation.get("pin"),
            confirmation.get("preview_digest")) != (
                attempt.operation_id, attempt.actor, attempt.candidate.pin, attempt.candidate.digest):
        return None
    return _configuration_event_id(receipt.get("event"), attempt.operation_id)


def _pending_readback(snapshot, attempt):
    """Never treat an operation-ID collision as proof of this submission."""
    rows = [event for event in snapshot.get("events", ()) if event.get("operation_id") == attempt.operation_id]
    locator = attempt.receipt_event_id or _receipt_event_id(snapshot.get("last_confirmation"), attempt)
    if locator and len(rows) == 1 and _configuration_event_id(rows[0], attempt.operation_id) == locator:
        return "CONFIRMED"
    if rows:
        return "ID_UNPROVEN"
    if snapshot["pin"] != attempt.candidate.pin and not attempt.receipt_event_id:
        return "STALE"
    return "UNPROVEN"


class Workbench:
    """Actual Tk controls over one explicitly opened offline service."""

    decision_view = None
    draft_actions = None
    draft_basis = None
    draft_loaded = False
    seed_basis = None
    seed_started = False
    pending_seen_advance = False
    port_query_target = ""

    def __init__(self, root, open_service, *, continuation_reader=None, direction_reader=None,
                 si3_authorize=None, milestone_processing=None, periodic_processing=None, periodic_reader=None,
                 reason_shelf=False, anomaly_reader=None, continuation_authorize=None, current_request_reader=None,
                 si3_navigation_authorize=None, current_request_status_reader=None, current_request_original_reader=None,
                 current_request_pin_guard=None):
        self._current_request_pin_guard = current_request_pin_guard
        self.si3_authorize = si3_authorize
        self.si3_navigation_authorize = si3_navigation_authorize
        self.entry_readers = (
            ("SI3 检查结果", callable(si3_authorize)),
            ("任务接续", callable(continuation_reader) or callable(continuation_authorize)),
            ("方向建议（直接读取）", callable(direction_reader)),
            ("异常复核", callable(anomaly_reader)),
            ("周期方向", callable(periodic_reader) or callable(getattr(periodic_processing, "read", None))),
            ("当前主动请求", callable(current_request_reader)),
        )
        import tkinter as tk
        from tkinter import filedialog, ttk

        self.root, self.tk, self.ttk, self.dialog = root, tk, ttk, filedialog
        self.open_service = open_service
        self.service = self.snapshot = self.draft = self.candidate = self.pending = None
        self.snapshot_unavailable = None
        self.rejected_pin = None
        self.options = {}
        self.dirty_form = False
        self.preview_result = None
        root.title("ForgePCB · 离线逻辑工作台")
        root.geometry("1024x700")
        root.minsize(620, 440)
        root.columnconfigure(0, weight=1)
        root.rowconfigure(1, weight=1)
        banner = ttk.Frame(root, padding=(12, 8))
        banner.grid(row=0, column=0, sticky="ew")
        self.open_button = ttk.Button(banner, name="open_workspace", text="打开工作区…", command=self.choose)
        self.open_button.pack(side="left")
        self.refresh_button = ttk.Button(banner, name="refresh", text="重读已存版本", command=self.refresh)
        self.refresh_button.pack(side="left", padx=(8, 0))
        self.project_name = tk.StringVar(value="未打开工作区")
        ttk.Label(banner, textvariable=self.project_name, font=("TkDefaultFont", 13, "bold")).pack(side="left", padx=12)

        self.tabs = ttk.Notebook(root, name="workbench_tabs")
        self.tabs.grid(row=1, column=0, sticky="nsew", padx=12)
        overview = self._page("项目总览")
        self.overview = self._text(overview, "overview")
        self._write(self.overview, self._entry_guidance())
        self.edit_page = self._page("工程配置")
        self._build_editor()
        self.data_page = self._page("器件与资料")
        self._build_data()
        self.feature_page = self._page("功能设置")
        self._build_features()
        self.result_page = self._page("检查结果")
        self._build_results()
        self.decision_page = self._page("设计决策")
        self.decision_view = DecisionPage(self, self.decision_page, continuation_reader=continuation_reader,
                                          direction_reader=direction_reader,
                                          milestone_processing=milestone_processing,
                                          periodic_processing=periodic_processing, periodic_reader=periodic_reader,
                                          reason_shelf=reason_shelf, anomaly_reader=anomaly_reader,
                                          continuation_authorize=continuation_authorize,
                                          current_request_reader=current_request_reader,
                                          current_request_status_reader=current_request_status_reader,
                                          current_request_original_reader=current_request_original_reader)
        self.status = tk.StringVar(value="请分别选择逻辑工程数据库和独立来源锚文件。")
        status_bar = ttk.Label(root, textvariable=self.status, wraplength=600, padding=(12, 8),
                               name="workbench_status")
        status_bar.grid(row=2, column=0, sticky="ew")
        status_bar.bind("<Configure>", lambda ev: status_bar.configure(wraplength=max(200, ev.width - 24)))
        self._set_controls()

    def _page(self, title):
        pane = self.ttk.Frame(self.tabs)
        pane.rowconfigure(0, weight=1)
        pane.columnconfigure(0, weight=1)
        self.tabs.add(pane, text=title)
        return pane

    def _entry_guidance(self):
        if self.snapshot is None:
            return (
                "先打开已有逻辑工作区\n\n"
                "点「打开工作区…」，先选已初始化的工程数据库，再选与该工程对应的独立来源锚。"
                "工作台不会扫描附近文件、创建工程或猜测来源锚。\n\n"
                "还没有数据库和来源锚？先准备独立提供的工程包（包含 task 与 logical 的 JSON），"
                "再用 python -m forgepcb config init --db DB --origin ORIGIN --bundle BUNDLE 初始化。"
                "缺工程包时，请向工程提供方索取。打开工程不等于接入独立结果或建议来源。"
            )
        sources = "\n".join(
            f"{label}：{'已配置读取入口，仍须显式读取并核验' if present else '未接独立宿主，保持未核'}"
            for label, present in self.entry_readers
        )
        return f"读取入口（不是已核结果或授权）\n{sources}"

    def _text(self, parent, name, *, row=0, columns=1):
        ttk, tk = self.ttk, self.tk
        box = ttk.Frame(parent)
        box.grid(row=row, column=0, columnspan=columns, sticky="nsew", padx=6, pady=6)
        box.rowconfigure(0, weight=1)
        box.columnconfigure(0, weight=1)
        widget = tk.Text(box, name=name, wrap="word", state="disabled", height=6, width=32, padx=8, pady=6,
                         font="TkDefaultFont", takefocus=True)
        bar = ttk.Scrollbar(box, orient="vertical", command=widget.yview)
        widget.configure(yscrollcommand=bar.set)
        widget.grid(row=0, column=0, sticky="nsew")
        bar.grid(row=0, column=1, sticky="ns")
        return widget

    def _build_editor(self):
        ttk, tk, pane = self.ttk, self.tk, self.edit_page
        pane.rowconfigure(0, weight=0)
        pane.rowconfigure(1, weight=1)
        controls = ttk.Frame(pane, padding=8)
        controls.grid(row=0, column=0, sticky="ew")
        controls.columnconfigure(1, weight=1)
        self.seed_button = ttk.Button(controls, name="configuration_seed", text="从工程开始", command=self.start_from_seed)
        self.seed_button.grid(row=0, column=0, sticky="w")
        self.load_button = ttk.Button(controls, name="load_draft", text="载入草稿 JSON（只读）", command=self.load_draft)
        self.load_button.grid(row=0, column=1, sticky="w")
        self.preview_button = ttk.Button(controls, name="preview", text="试配预检", command=self.preview)
        self.preview_button.grid(row=6, column=0, sticky="w", pady=(6, 0))
        ttk.Label(controls, text="接口").grid(row=1, column=0, sticky="w", pady=(6, 0))
        self.port = ttk.Combobox(controls, name="port", state="readonly")
        self.port.grid(row=1, column=1, sticky="ew", pady=(6, 0))
        self.port.bind("<<ComboboxSelected>>", self.select_port)
        ttk.Label(controls, text="当前声明（勾选）\n另选声明（未勾选）").grid(row=2, column=0, sticky="nw")
        self.instances = tk.Listbox(controls, name="instances", height=3, selectmode="multiple", exportselection=False)
        self.instances.grid(row=2, column=1, sticky="ew")
        self.instances.bind("<<ListboxSelect>>", self.form_changed)
        ttk.Label(controls, text="草稿锁（空＝不新增）").grid(row=3, column=0, sticky="w")
        self.lock = ttk.Combobox(controls, name="lock", state="readonly")
        self.lock.grid(row=3, column=1, sticky="ew")
        self.lock.bind("<<ComboboxSelected>>", self.form_changed)
        self.saved_lock = tk.StringVar()
        ttk.Label(controls, textvariable=self.saved_lock, wraplength=330).grid(row=4, column=0, sticky="w")
        self.apply_button = ttk.Button(controls, name="apply_port", text="应用接口到草稿", command=self.apply_port)
        self.apply_button.grid(row=4, column=1, sticky="e")
        ttk.Label(controls, text="操作者（提交时记录）").grid(row=5, column=0, sticky="w", pady=(6, 0))
        self.actor_text = tk.StringVar()
        self.actor = ttk.Entry(controls, name="actor", textvariable=self.actor_text)
        self.actor.grid(row=5, column=1, sticky="ew", pady=(6, 0))
        self.actor_text.trace_add("write", lambda *_: self._set_controls())
        self.confirm_button = ttk.Button(controls, name="confirm", text="确认并提交", command=self.confirm)
        self.confirm_button.grid(row=6, column=1, sticky="e", pady=(6, 0))
        self.draft_actions = ttk.Frame(controls)
        self.draft_actions.grid(row=7, column=0, columnspan=2, sticky="ew", pady=(4, 0))
        self.use_current_button = ttk.Button(self.draft_actions, name="use_current_draft", text="采用当前已存配置",
                                             command=self.adopt_current_draft)
        self.use_current_button.pack(side="left")
        self.keep_draft_button = ttk.Button(self.draft_actions, name="keep_draft_intent", text="保留本次意图",
                                            command=self.keep_draft_intent)
        self.keep_draft_button.pack(side="left", padx=(6, 0))
        self.details = self._text(pane, "draft_details", row=1)

    def _build_data(self):
        ttk, pane = self.ttk, self.data_page
        pane.rowconfigure(0, weight=0)
        pane.rowconfigure(1, weight=1)
        controls = ttk.Frame(pane, padding=(8, 6))
        controls.grid(row=0, column=0, sticky="ew")
        controls.columnconfigure(0, weight=1)
        self.query_target_value = self.tk.StringVar(value="configuration")
        self.query_target = ttk.Entry(controls, name="query_target", textvariable=self.query_target_value)
        self.query_target.grid(row=0, column=0, sticky="ew")
        self.query_target.bind("<Return>", lambda _event: self.query())
        self.query_button = ttk.Button(controls, name="query", text="查已存对象与来源", command=self.query)
        self.query_button.grid(row=0, column=1, padx=(6, 0))
        self.query_port_button = ttk.Button(controls, name="query_selected_port", text="查所选接口",
                                             command=self.query_selected_port)
        self.query_port_button.grid(row=1, column=1, sticky="e", pady=(4, 0))
        facts = ttk.Frame(controls)
        facts.grid(row=1, column=0, sticky="w", pady=(4, 0))
        self.fact_button = ttk.Button(facts, name="query_facts", text="查最小证据链",
                                      command=self.query_facts, state="disabled")
        self.fact_button.pack(side="left")
        self.fact_next_button = ttk.Button(facts, name="facts_next", text="下一页",
                                           command=self.query_facts_next, state="disabled")
        self.fact_next_button.pack(side="left", padx=(4, 0))
        self.fact_cursor = None
        self.query_result = self._text(pane, "query_result", row=1)
        self.query_target_value.trace_add("write", self._query_target_changed)
        self._query_target_changed()

    def _build_features(self):
        ttk, pane = self.ttk, self.feature_page
        pane.rowconfigure(0, weight=0)
        pane.rowconfigure(1, weight=1)
        controls = ttk.Frame(pane, padding=(8, 6))
        controls.grid(row=0, column=0, sticky="ew")
        controls.columnconfigure(0, weight=1)
        self.check = ttk.Combobox(controls, name="check", state="readonly")
        self.check.grid(row=0, column=0, sticky="ew")
        self.check.bind("<<ComboboxSelected>>", self.select_check)
        self.policy = ttk.Combobox(controls, name="policy", state="readonly", width=9,
                                   values=("沿用默认", *_POLICIES))
        self.policy.grid(row=0, column=1, padx=(6, 0))
        self.policy.bind("<<ComboboxSelected>>", self.apply_policy)
        self.feature_preview_button = ttk.Button(controls, name="feature_preview", text="预检同一草稿",
                                                  command=self.preview)
        self.feature_preview_button.grid(row=1, column=0, sticky="w", pady=(4, 0))
        self.feature_review_button = ttk.Button(controls, name="feature_review", text="去工程配置审查提交",
            command=lambda: self.tabs.select(self.edit_page))
        self.feature_review_button.grid(row=1, column=1, sticky="e", pady=(4, 0))
        self.feature_detail = self._text(pane, "feature_detail", row=1)

    def _build_results(self):
        ttk, tk, pane = self.ttk, self.tk, self.result_page
        pane.rowconfigure(0, weight=0)
        pane.rowconfigure(3, weight=1)
        evidence = ttk.Frame(pane, padding=(8, 5))
        evidence.grid(row=0, column=0, sticky="ew")
        evidence.columnconfigure(0, weight=1)
        caption = ("只读 · SI3 独立来源待显式读取" if callable(self.si3_authorize)
                   else "只读 · 独立历史与正式送审：未核")
        ttk.Label(evidence, text=caption).grid(row=0, column=0, sticky="w")
        if callable(self.si3_authorize):
            self.si3_read_button = ttk.Button(evidence, name="read_si3", text="读取 SI3",
                                               command=self.read_si3_results, state="disabled")
            self.si3_read_button.grid(row=0, column=1, sticky="e", padx=(4, 0))
            self.si3_choice = ttk.Combobox(evidence, name="si3_choice", state="disabled")
            self.si3_choice.grid(row=1, column=0, sticky="ew")
            self.si3_choice.bind("<<ComboboxSelected>>", self._si3_selection_changed)
            self.si3_detail_button = ttk.Button(evidence, name="read_si3_detail", text="查所选详情",
                                                 command=self.read_si3_detail, state="disabled")
            self.si3_detail_button.grid(row=1, column=1, sticky="e", padx=(4, 0))
            self.si3_targets = ()
            if callable(self.si3_navigation_authorize):
                self.si3_navigation_choices = ()
                self.si3_navigation_epoch = 0
                self.si3_navigation_choice = ttk.Combobox(
                    evidence, name="si3_navigation_choice", state="disabled")
                self.si3_navigation_choice.grid(row=2, column=0, sticky="ew", pady=(4, 0))
                self.si3_navigation_choice.bind("<<ComboboxSelected>>", self._si3_navigation_selection_changed)
                self.si3_navigation_button = ttk.Button(
                    evidence, name="si3_navigation_button", text="查原作业方向建议",
                    command=self.read_si3_navigation, state="disabled")
                self.si3_navigation_button.grid(row=2, column=1, sticky="e", padx=(4, 0), pady=(4, 0))
        listing = ttk.Frame(pane, padding=(6, 4))
        listing.grid(row=1, column=0, sticky="ew")
        listing.columnconfigure(0, weight=1)
        self.result_list = tk.Listbox(listing, name="result_list", height=4, exportselection=False)
        self.result_list.grid(row=0, column=0, sticky="ew")
        scrollbar = ttk.Scrollbar(listing, orient="vertical", command=self.result_list.yview)
        self.result_list.configure(yscrollcommand=scrollbar.set)
        scrollbar.grid(row=0, column=1, sticky="ns")
        self.result_list.bind("<<ListboxSelect>>", self.select_result)
        controls = ttk.Frame(pane, padding=(8, 0))
        controls.grid(row=2, column=0, sticky="ew")
        self.result_summary_button = ttk.Button(controls, name="result_summary", text="本版概览",
                                                command=self.show_result_summary)
        self.result_summary_button.pack(side="left")
        self.result_object_button = ttk.Button(controls, name="result_object", text="查本版对象与来源",
                                               command=self.query_result_object)
        self.result_object_button.pack(side="left", padx=(6, 0))
        self.result_facts_button = ttk.Button(controls, name="result_facts", text="最小证据链",
                                              command=self.query_result_facts, state="disabled")
        self.result_facts_button.pack(side="left", padx=(4, 0))
        self.result_detail = self._text(pane, "result_detail", row=3)
        self._render_results()

    def _render_results(self):
        self.result_snapshot = self.snapshot
        self.result_summary, self.result_rows = _results(self.result_snapshot)
        if self.snapshot_unavailable:
            self.result_summary = self.snapshot_unavailable + "\n" + _UNVERIFIED_REVIEW
        self.result_list.delete(0, "end")
        for row in self.result_rows:
            self.result_list.insert("end", row.label)
        self.show_result_summary()

    def show_result_summary(self):
        Workbench._clear_si3_choices(self)
        self.result_list.selection_clear(0, "end")
        self.result_object_button.configure(state="disabled")
        if hasattr(self, "result_facts_button"):
            self.result_facts_button.configure(state="disabled")
        self._write(self.result_detail, self.result_summary)

    def _selected_result(self):
        selection = self.result_list.curselection()
        if (self.snapshot is not None and self.snapshot is self.result_snapshot
                and selection and selection[0] < len(self.result_rows)):
            return self.result_rows[selection[0]]
        return None

    def select_result(self, _event=None):
        Workbench._clear_si3_choices(self)
        row = self._selected_result()
        self.result_object_button.configure(state="normal" if row and row.target else "disabled")
        if hasattr(self, "result_facts_button"):
            self.result_facts_button.configure(state="normal" if row and
                                               row.fact_target else "disabled")
        if row is None:
            self._write(self.result_detail, self.result_summary)
        else:
            self._write(self.result_detail, f"{_result_scope(self.result_snapshot)}\n\n{row.detail}")

    def _clear_si3_choices(self):
        if hasattr(self, "si3_choice"):
            self.si3_targets = ()
            self.si3_choice.configure(values=(), state="disabled")
            self.si3_choice.set("")
            self.si3_detail_button.configure(state="disabled")
            self.si3_read_button.configure(state="normal" if self.snapshot is not None else "disabled")
        Workbench._clear_si3_navigation(self)

    def _clear_si3_navigation(self):
        if hasattr(self, "si3_navigation_choice"):
            self.si3_navigation_epoch += 1
            self.si3_navigation_choices = ()
            self.si3_navigation_choice.configure(values=(), state="disabled")
            self.si3_navigation_choice.set("")
            self.si3_navigation_button.configure(state="disabled")
            if self.decision_view is not None:
                self.decision_view.clear_result_navigation()

    def _si3_selection_changed(self, _event=None):
        self._clear_si3_navigation()
        self._write(self.result_detail, "已切换详情目标；此前结果已清除，请重新读取。")

    def _si3_navigation_selection_changed(self, _event=None):
        index = self.si3_navigation_choice.current()
        if self.decision_view is not None:
            self.decision_view.clear_result_navigation()
        self.si3_navigation_button.configure(
            state="normal" if 0 <= index < len(self.si3_navigation_choices) else "disabled")

    def read_si3_results(self):
        self._read_si3()

    def read_si3_detail(self):
        if hasattr(self, "si3_choice"):
            index = self.si3_choice.current()
            if 0 <= index < len(self.si3_targets):
                self._read_si3(target=self.si3_targets[index])

    def _read_si3(self, *, target=None):
        from .workbench_si3 import choices, describe, label_for, read_exact

        snapshot, service = self.snapshot, self.service
        if snapshot is None or service is None or not callable(self.si3_authorize):
            return
        # A detail read only reauthorizes its one scope. Do not retain the
        # old overview choices for other scopes through that read.
        self._clear_si3_choices()
        epoch = getattr(self, "si3_navigation_epoch", None)
        self._write(self.result_detail, "正在从独立宿主读取；旧结果已清除。")
        reply = read_exact(service, snapshot, authorize=self.si3_authorize, target=target)
        if (service is not self.service or snapshot is not self.snapshot
                or epoch != getattr(self, "si3_navigation_epoch", None)):
            return
        if reply.cut is None:
            self._clear_si3_choices()
        elif target is None:
            self.si3_targets = choices(reply)
            self.si3_choice.configure(values=tuple(map(label_for, self.si3_targets)),
                                      state="readonly" if self.si3_targets else "disabled")
            if self.si3_targets:
                self.si3_choice.current(0)
                self.si3_detail_button.configure(state="normal")
        if reply.cut is not None and hasattr(self, "si3_navigation_choice"):
            from .workbench_result_navigation import choices_for_navigation, label_for_navigation

            self.si3_navigation_choices = choices_for_navigation(reply)
            labels = tuple(f"{index}. {label_for_navigation(row)}"
                           for index, row in enumerate(self.si3_navigation_choices, start=1))
            self.si3_navigation_choice.configure(values=labels, state="readonly" if labels else "disabled")
            # Choosing a scope for detail is not selecting an original job.
            self.si3_navigation_choice.set("")
        self._write(self.result_detail, describe(reply))

    def read_si3_navigation(self):
        from .workbench_anomaly import AnomalyPresentation
        from .workbench_result_navigation import read_navigation

        if not hasattr(self, "si3_navigation_choice") or not callable(self.si3_navigation_authorize):
            return
        index = self.si3_navigation_choice.current()
        service, snapshot = self.service, self.snapshot
        if (service is None or snapshot is None or self.tabs.select() != str(self.result_page)
                or not 0 <= index < len(self.si3_navigation_choices)):
            return
        choice = self.si3_navigation_choices[index]
        self._clear_si3_choices()
        epoch = self.si3_navigation_epoch
        self._write(self.result_detail, "正在核对原作业和方向建议；此前结果已清除。")
        report = read_navigation(service, snapshot, choice, results_authorize=self.si3_authorize,
                                 navigation_authorize=self.si3_navigation_authorize)
        if (service is not self.service or snapshot is not self.snapshot
                or epoch != self.si3_navigation_epoch or self.tabs.select() != str(self.result_page)):
            return
        if type(report) is not AnomalyPresentation or report.state != "VERIFIED":
            self._write(self.result_detail, "所选原作业的方向建议未核。请显式重读结果后再选。")
            return
        self.decision_view.show_result_navigation(report)
        self._write(self.result_detail, "已定位所选原作业的只读方向建议。请重读结果后再选其他原作业。")
        self.tabs.select(self.decision_page)

    def _check_lookup_cut(self, service, snapshot, selected):
        # A synchronous query can finish after an independent Workspace
        # transaction. Diagnose a moved or unreadable cut before displaying it.
        if not selected():
            return False
        try:
            live = service.show(expected_pin=snapshot["pin"])
            keys = ("project_id", "pin", "revision", "generation", "event_checkpoint")
            if type(live) is not dict or type(live.get("generation")) is not int:
                raise ValueError("查询切点无法核实")
            if any(live.get(key) != snapshot.get(key) for key in keys):
                raise WorkspacePinMismatch("查询切点已变化")
        except WorkspacePinMismatch:
            if selected():
                self._invalidate_snapshot("查询未完成：" + _STALE_SNAPSHOT, rejected_pin=snapshot["pin"])
            return False
        except _FROM_SERVICE as error:
            if selected():
                self._invalidate_snapshot(f"{_UNREAD_SNAPSHOT}\n不能核对查询切点：{error}")
            return False
        return selected()

    def query_result_object(self):
        row, snapshot, service = self._selected_result(), self.result_snapshot, self.service
        if service is None or row is None or row.target is None:
            return

        def selected():
            return (self.service is service and self.snapshot is snapshot
                    and self.result_snapshot is snapshot and self._selected_result() is row)

        self.select_result()  # Discard any earlier object before the next read.
        try:
            reply = service.query(row.target, expected_pin=snapshot["pin"])
            detail = _result_object_text(reply, row.target, snapshot)
        except WorkspacePinMismatch:
            if selected():
                self._invalidate_snapshot(_STALE_SNAPSHOT, rejected_pin=snapshot["pin"])
        except _FROM_SERVICE as error:
            if Workbench._check_lookup_cut(self, service, snapshot, selected):
                self._write(self.result_detail, f"{_result_scope(snapshot)}\n\n{row.detail}"
                            f"\n\n本版对象未核：{error}")
        else:
            if Workbench._check_lookup_cut(self, service, snapshot, selected):
                self._write(self.result_detail, f"{_result_scope(snapshot)}\n\n{row.detail}\n\n{detail}")

    def _render_features(self):
        text = self.snapshot_unavailable or _feature_text(self.snapshot, self.draft, self.check.get(),
                                                          self.preview_result, self._seed_defaults())
        if self._draft_needs_choice():
            text = "窗口草稿基于较早工程版，不能试配。请到「工程配置」核对差异并选择。\n\n" + text
        self._write(self.feature_detail, text)

    def _sync_checks(self, *, preferred=None):
        config = (self.snapshot or {}).get("configuration") or {}
        trial = (self.preview_result or {}).get("configuration") or {}
        checks = sorted(set(config.get("checks", {})) | set((self.draft or {}).get("checks", {}))
                        | set(trial.get("checks", {})) | set(self._seed_defaults()))
        selected = self.check.get() if preferred is None else preferred
        self.check.configure(values=checks)
        self.check.set(selected if selected in checks else next(iter(checks), ""))
        self.select_check()

    def _seed_defaults(self):
        seed = self.seed_basis
        if self.snapshot is None or _seed_draft(seed) is None:
            return {}
        return seed["check_defaults"]

    def _seed_notice(self):
        if self.snapshot is None:
            return "当前工程未核。"
        if _seed_draft(self.seed_basis) is None:
            why = _SEED_REASONS.get((self.seed_basis or {}).get("reason"), "当前没有可核的工程初值")
            return f"{why}；可使用「载入草稿 JSON」。未猜测其他实例。"
        if not self.snapshot.get("configuration") and not self.seed_started:
            return "已核工程需求、政策和资源库；点「从工程开始」建立临时草稿。"
        return ("可编辑声明实例；未勾选的原始选项不会进入草稿，也不表示合法组合。"
                "保留已存和政策锁，须重新预检。")

    def _set_query_target(self, target):
        if target != self.query_target_value.get():
            self.query_target_value.set(target)

    def _query_target_changed(self, *_trace):
        Workbench._clear_fact_cursor(self)
        self._write(self.query_result, _unqueried_text(self.query_target_value.get().strip(), self.snapshot,
                                                      unavailable=self.snapshot_unavailable))

    def _port_is_queryable(self, key):
        if self.snapshot is None or not key:
            return False
        saved = self.snapshot.get("configuration")
        return not saved or key in saved["requirements"]["ports"]

    def query_selected_port(self):
        selected = self.port.get()
        if not self._port_is_queryable(selected):
            return
        self.port_query_target = "port/" + selected
        self._set_query_target(self.port_query_target)
        self.query()

    def _write(self, widget, text):
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        widget.insert("1.0", text)
        widget.configure(state="disabled")

    def _say(self, message):
        self.status.set(message)

    def _set_controls(self):
        active = self.snapshot is not None
        choice = self._draft_needs_choice()
        editable = active and self.pending is None and not choice
        editing = editable and self.draft is not None
        if self.draft_actions is not None:
            if choice:
                self.draft_actions.grid()
            else:
                self.draft_actions.grid_remove()
            state = "normal" if choice and self.pending is None else "disabled"
            self.use_current_button.configure(state=state)
            self.keep_draft_button.configure(state=state)
        self.open_button.configure(state="normal" if self.pending is None else "disabled")
        self.refresh_button.configure(state="normal" if self.service is not None else "disabled")
        self.query_button.configure(state="normal" if active else "disabled")
        if hasattr(self, "fact_button"):
            self.fact_button.configure(state="normal" if active else "disabled")
        self.query_port_button.configure(state="normal" if self._port_is_queryable(self.port.get()) else "disabled")
        button = getattr(self, "seed_button", None)
        if button is not None:
            available = editable and self.draft is None and _seed_draft(self.seed_basis) is not None
            button.configure(state="normal" if available else "disabled")
        importable = editable or (self.pending is None and self._seed_review())
        self.load_button.configure(state="normal" if importable else "disabled")
        self.port.configure(state="readonly" if editing else "disabled")
        self.instances.configure(state="normal" if editing else "disabled")
        self.lock.configure(state="readonly" if editing else "disabled")
        self.check.configure(state="readonly" if editing else "disabled")
        self.policy.configure(state="readonly" if editing else "disabled")
        self.apply_button.configure(state="normal" if editing and self.port.get() else "disabled")
        state = "normal" if editing and not self.dirty_form else "disabled"
        self.preview_button.configure(state=state)
        self.feature_preview_button.configure(state=state)
        self.feature_review_button.configure(state="normal" if active else "disabled")
        ready = (editing and self.candidate is not None and self.candidate.pin == self.snapshot["pin"]
                 and bool(self.actor_text.get().strip()) and not self.dirty_form)
        self.actor.configure(state="disabled" if self.pending else "normal")
        self.confirm_button.configure(state="normal" if ready or self._can_retry_pending() else "disabled",
                                      text="重试同一次确认" if self.pending else "确认并提交")

    def choose(self):
        if self._opening_blocked():
            return
        database = self.dialog.askopenfilename(parent=self.root, title="选已存在的逻辑工程数据库")
        if not database:
            return
        origin = self.dialog.askopenfilename(parent=self.root, title="另选独立来源锚文件")
        if origin:
            self.open_workspace(Path(database), Path(origin))

    def _opening_blocked(self):
        if self.pending is None:
            return False
        self._say("尚有未证实的确认。先重读工程或精确重试原操作；当前不能换工程。")
        return True

    def open_workspace(self, database, origin, *, opener=None):
        if self._opening_blocked():
            return False
        try:
            opened = (self.open_service if opener is None else opener)(database, origin)
            if opener is not None and isinstance(opened, tuple):
                service, snapshot = opened  # Root provides the initial explicitly pinned show.
            else:
                service = opened
                snapshot = service.show()
            seed = _read_seed(service, snapshot)
            same = service == self.service
            draft = _starting_draft(snapshot, seed, self.seed_started and same)
        except _FROM_SERVICE as error:
            self._say(f"未打开所选工作区：{error}")
            return False
        if same and snapshot["pin"] == self.rejected_pin:
            self._invalidate_snapshot(_STALE_SNAPSHOT)
            return False
        self.service, self.seed_basis = service, seed
        if not same:
            self.seed_started = False
            self.rejected_pin = None
            self.port.set("")
            self.check.set("")
            self.port_query_target = ""
            self._set_query_target("configuration")
        self._display_snapshot(snapshot, draft, preserve_draft=same, exact_port=same)
        self.tabs.select(0)
        self._say(self._draft_readback_message("已打开；未写入工程。到「工程配置」查看。"))
        return True

    def _invalidate_snapshot(self, message, *, rejected_pin=None):
        guard = getattr(self, "_current_request_pin_guard", None)
        if guard is not None:
            guard(None)
        self._remember_draft_basis()
        if rejected_pin is not None:
            self.rejected_pin = rejected_pin
        self.snapshot, self.snapshot_unavailable = None, message
        self.seed_basis = None
        self.candidate = self.preview_result = None
        self.project_name.set("已打开工作区 · 当前状态未核")
        self.saved_lock.set("已确认锁：当前未核")
        self._write(self.overview, message)
        self._write(self.details, message + "\n未确认草稿仍在窗口；原待定确认不自动重发。")
        self._query_target_changed()
        self._render_features()
        self._render_results()
        if self.decision_view is not None:
            self.decision_view.reset()
        self._set_controls()
        self._say(message)

    def _remember_draft_basis(self):
        if self.draft_basis is None and self.snapshot is not None:
            self.draft_basis = _DraftBasis(self.snapshot["pin"],
                                           _draft_from_configuration(self.snapshot.get("configuration")))

    def _draft_needs_choice(self):
        return (self.snapshot is not None and self.draft is not None and self.draft_basis is not None
                and self.draft_basis.pin != self.snapshot["pin"])

    def _seed_review(self):
        return (self._draft_needs_choice() and self.draft_basis.from_seed and not self.draft_loaded)

    def _seed_intent_issue(self, latest):
        if not self._seed_review():
            return None
        if latest is None:
            return ("原工程初稿未核（已撤回或不可用）；没有当前已核的配置基线，"
                    "不能保留旧需求来试配。请显式载入独立草稿，或在有同版已核初稿后重读。")
        before = self.draft_basis.saved
        touched = set()
        for path, _, _ in _changed_inputs(before, self.draft):
            if path[:2] == ("requirements", "ports") and len(path) == 4 and path[3] == "instances":
                touched.add(path[2])
            elif path[:1] == ("requirements",):
                return "需求结构有本地变化，不能自动接到当前版。请显式载入独立草稿或采用当前基线。"
            elif path[:1] == ("locks",):
                touched.update(path[1:] or self.draft.get("locks", {}))
        form = self._unapplied_form()
        if form and form[1]:
            touched.add(form[0])
        old_ports, new_ports = (draft["requirements"]["ports"] for draft in (before, latest))
        for key in sorted(touched):
            if (before["library"] != latest["library"] or key not in old_ports or key not in new_ports
                    or {k: v for k, v in old_ports[key].items() if k != "instances"} != {
                        k: v for k, v in new_ports[key].items() if k != "instances"}):
                return f"接口 {key} 在当前基线的身份未核；保留本地输入，请显式载入独立草稿或采用当前基线。"
        return None

    def _draft_has_local_input(self):
        return self.draft is not None and (self.draft_loaded or self.dirty_form or self.pending is not None
                                          or self.draft_basis is None or self.draft != self.draft_basis.saved)

    def _can_retry_pending(self):
        if self.pending is None:
            return False
        pin = self.pending.candidate.pin
        # Unknown transport can still be replayed by exact tuple. Once a
        # different parent is known, inspection is the only allowed action.
        return (not self.pending_seen_advance and pin != self.rejected_pin
                and (self.snapshot is None or self.snapshot["pin"] == pin))

    def _draft_readback_message(self, fallback):
        if self._draft_needs_choice():
            return "父版已推进。已保留本地输入；到「工程配置」核对差异并选择后再试配。"
        return fallback

    def _unapplied_form(self):
        if not self.dirty_form or not self.draft or not hasattr(self.instances, "curselection"):
            return None
        port = self.port.get()
        old = self.draft["requirements"]["ports"][port]["instances"]
        selected = [self.instances.get(index) for index in self.instances.curselection()]
        changes = {}
        if selected != old:
            changes["instances"] = selected
        if self.lock.get() != self.draft.get("locks", {}).get(port, ""):
            changes["lock"] = self.lock.get()
        return port, changes

    def _draft_review_text(self, then, latest):
        issue = self._seed_intent_issue(latest)
        if issue:
            lines = [issue, f"旧草稿父针：{self.draft_basis.pin}", f"当前尾针：{self.snapshot['pin']}",
                     "未把旧需求当作当前输入。以下是仍保留的本地改动（不能提交）："]
            lines.extend(f"本地修改 {'/'.join(path)}：{_input_text(old)} → {_input_text(new)}"
                         for path, old, new in _changed_inputs(then, self.draft))
            form = self._unapplied_form()
            if form and form[1]:
                lines.extend(f"未应用 {form[0]} · {field}：{_input_text(value)}"
                             for field, value in form[1].items())
            return "\n\n".join(lines)
        merged = self.draft if self.draft_loaded else _merge_local_edits(then, self.draft, latest)
        external = _changed_inputs(then, latest)
        lines = ["父版已推进，临时输入仍保留。先选择「采用当前已存配置」或「保留本次意图」，然后重新试配。",
                 f"旧草稿父针：{self.draft_basis.pin}", f"当前尾针：{self.snapshot['pin']}",
                 ("草稿来自显式载入，保留会继续使用完整载入内容。" if self.draft_loaded
                  else "保留只带入本次更改；未改字段跟随当前已存值。"),
                 "当前规则、来源、锁及确认条件仍由共享服务重新核对。"]
        for path, old, new in external:
            lines.append(f"他人已存变化 {'/'.join(path) or '配置'}：{_input_text(old)} → {_input_text(new)}")
        for path, old, new in _changed_inputs(latest, merged):
            conflict = any(path[:len(other)] == other or other[:len(path)] == path for other, *_ in external)
            label = "同字段并发变化，复核后才保留" if conflict else "本地保留差异"
            lines.append(f"{label} {'/'.join(path) or '配置'}：{_input_text(old)} → {_input_text(new)}")
        if self.dirty_form:
            lines.append("未应用的接口表单仍保留，保留意图后须先应用到草稿。")
            form = self._unapplied_form()
            if form:
                for key, value in form[1].items():
                    code = "允许实例" if key == "instances" else "草稿锁"
                    lines.append(f"未应用 {form[0]} · {code}：{_input_text(value)}")
        return "\n\n".join(lines)

    def _display_snapshot(self, snapshot, draft, *, preserve_draft=False, preserve_pending=False,
                          exact_port=False, retain_requested=False):
        guard = getattr(self, "_current_request_pin_guard", None)
        if guard is not None and not guard(snapshot.get("pin")):
            retain_requested = False
        self._remember_draft_basis()
        keep = preserve_draft and self._draft_has_local_input()
        redraw = not preserve_draft or self.draft != draft or self.dirty_form or self.draft_loaded
        self.snapshot, self.snapshot_unavailable = snapshot, None
        if snapshot.get("configuration"):
            self.seed_started = False
        self.candidate = self.preview_result = None
        if not preserve_pending:
            self.pending = None
            self.pending_seen_advance = False
        if not keep:
            self.draft_basis = _DraftBasis(snapshot["pin"], deepcopy(draft),
                                           from_seed=self.seed_started and draft is not None)
            self.draft_loaded = False
        self.project_name.set(f"{snapshot['project_id']} · {snapshot['revision']}（任务代 {snapshot['generation']}）")
        self._write(self.overview, _overview_text(snapshot) + "\n\n" + self._entry_guidance())
        tracked_key = self.port_query_target.removeprefix("port/")
        if exact_port and tracked_key and not self._port_is_queryable(tracked_key):
            if self.query_target.get() == self.port_query_target:
                self._set_query_target("configuration")
            self.port_query_target = ""
        self._query_target_changed()
        options = _declaration_options(draft, self.seed_basis, snapshot.get("configuration"), explicit=False)
        if not keep and (redraw or options != self.options):
            self._set_draft(draft, exact_port=exact_port)
        else:
            # Do not rewrite port widgets while the operator still owns their input.
            self._show_saved_lock(self.port.get())
            self._render_features()
            self._set_controls()
        details = (self._draft_review_text(self.draft_basis.saved, draft) if self._draft_needs_choice() else
                   self._seed_notice() + "\n\n当前没有可提交的预检。试配不会写入工程。")
        self._write(self.details, details)
        self._render_results()
        if self.decision_view is not None:
            keep_request = getattr(self.decision_view, "refresh_requested_selection", None)
            if retain_requested and callable(keep_request):
                keep_request()
            else:
                self.decision_view.reset()

    def _reviewed_draft_parent(self):
        if self.pending is not None or not self._draft_needs_choice():
            return None
        snapshot = self.snapshot
        try:
            fresh = self.service.show(expected_pin=snapshot["pin"])
            if fresh["pin"] != snapshot["pin"]:
                raise WorkspacePinMismatch("草稿复核父针不符")
            return fresh
        except WorkspacePinMismatch:
            self._invalidate_snapshot(_STALE_SNAPSHOT, rejected_pin=snapshot["pin"])
        except _FROM_SERVICE as error:
            self._invalidate_snapshot(f"{_UNREAD_SNAPSHOT}\n不能核对草稿父版：{error}")
        return None

    def adopt_current_draft(self):
        current = self._reviewed_draft_parent()
        if current is not None:
            self._display_snapshot(current, _starting_draft(current, self.seed_basis, self.seed_started))
            self._say("已采用当前已存配置作为窗口草稿；未写入工程。")

    def keep_draft_intent(self):
        current = self._reviewed_draft_parent()
        if current is None:
            return
        latest = _starting_draft(current, self.seed_basis, self.seed_started)
        issue = self._seed_intent_issue(latest)
        if issue:
            self.candidate = self.preview_result = None
            self._write(self.details, self._draft_review_text(self.draft_basis.saved, latest))
            self._say(issue)
            self._set_controls()
            return
        kept = deepcopy(self.draft) if self.draft_loaded else _merge_local_edits(
            self.draft_basis.saved, self.draft, latest)
        form = self._unapplied_form()
        if form and form[1] and form[0] not in (kept or {}).get("requirements", {}).get("ports", {}):
            self._say("当前已存配置没有这个接口；未应用输入仍保留，不能直接试配。")
            return
        self.draft_basis = _DraftBasis(current["pin"], deepcopy(latest),
                                       from_seed=self.seed_started and latest is not None)
        self._set_draft(kept)
        if form and form[1]:
            port, changes = form
            if "instances" in changes:
                desired = changes["instances"]
                self.options[port] = tuple(dict.fromkeys((*self.options[port], *desired)))
            self.port.set(port)
            self.select_port()
            if "instances" in changes:
                self.instances.selection_clear(0, "end")
                for index, instance in enumerate(self.options[port]):
                    if instance in desired:
                        self.instances.selection_set(index)
            if "lock" in changes:
                self.lock.set(changes["lock"])
            self.dirty_form = True
            self._set_controls()
        self._write(self.details, "已保留本次意图，原预检和确认不会复用。请应用未提交表单（如有）并重新试配。")
        self._say("仅更新窗口草稿；未写入工程。")

    def refresh(self):
        if self.service is None:
            return
        try:
            snapshot = self.service.show()
            seed = _read_seed(self.service, snapshot)
            draft = _starting_draft(snapshot, seed, self.seed_started)
        except WorkspacePinMismatch:
            self._invalidate_snapshot(_STALE_SNAPSHOT)
            return
        except _FROM_SERVICE as error:
            self._invalidate_snapshot(f"{_UNREAD_SNAPSHOT}\n不能重读工程：{error}")
            return
        if snapshot["pin"] == self.rejected_pin:
            self._invalidate_snapshot(_STALE_SNAPSHOT)
            return
        self.seed_basis = seed
        pending = self.pending
        if pending:
            if snapshot["pin"] != pending.candidate.pin:
                self.pending_seen_advance = True
            observed = _pending_readback(snapshot, pending)
            if observed == "ID_UNPROVEN":
                self._display_snapshot(snapshot, draft, preserve_draft=True, preserve_pending=True, exact_port=True)
                retry = "可重读或精确重试。" if self._can_retry_pending() else "父版已变，仅可重读核对，不重送。"
                self._say("已存历史有同编号，但未能核对为本次请求；仍保留原请求。" + retry)
                return
            if observed == "UNPROVEN":
                self._display_snapshot(snapshot, draft, preserve_draft=True, preserve_pending=True, exact_port=True)
                retry = "可显式重试同一次确认。" if self._can_retry_pending() else "父版已变，不重送。"
                self._say("尚未在当前已核历史确认本次请求；保留编号，" + retry)
                return
            self._display_snapshot(snapshot, draft, preserve_draft=observed != "CONFIRMED", exact_port=True)
            if observed == "CONFIRMED":
                self._say(f"本次确认已在工程原件中核实 · {pending.actor} · {pending.operation_id}")
            else:
                self._say("父版已推进，但已核历史没有本次编号；旧候选已丢弃。先核对保留输入，再重新试配。")
            return
        self._display_snapshot(snapshot, draft, preserve_draft=True, exact_port=True, retain_requested=True)
        self._say(self._draft_readback_message("已依据工作区原件重读；未写入工程。"))

    def _set_draft(self, draft, *, exact_port=False):
        old_port = self.port.get()
        self.draft, self.candidate, self.dirty_form = draft, None, False
        self.preview_result = None
        self.options = _declaration_options(draft, self.seed_basis, (self.snapshot or {}).get("configuration"),
                                            explicit=self.draft_loaded)
        self.port.configure(values=tuple(self.options))
        fallback = "" if exact_port else next(iter(self.options), "")
        self.port.set(old_port if old_port in self.options else fallback)
        self._sync_checks()
        self._set_controls()
        self.select_port()

    def start_from_seed(self):
        if (self.snapshot is None or self.pending or self.draft is not None or self._draft_needs_choice()):
            return
        try:
            seed = _read_seed(self.service, self.snapshot)
        except WorkspacePinMismatch:
            self._invalidate_snapshot(_STALE_SNAPSHOT, rejected_pin=self.snapshot["pin"])
            return
        except _FROM_SERVICE as error:
            self._say(f"工程初值未读到：{error}；可重读或载入草稿 JSON。")
            return
        self.seed_basis = seed
        initial = deepcopy(_seed_draft(seed))
        if initial is None:
            self._write(self.details, self._seed_notice())
            self._set_controls()
            return
        self.seed_started, self.draft_loaded = True, False
        self.draft_basis = _DraftBasis(self.snapshot["pin"], deepcopy(initial), from_seed=True)
        self._set_draft(initial)
        provenance = "\n".join(_source(row) for row in seed["sources"])
        self._write(self.details, "工程需求初稿 · 未预检、未提交\n" + self._seed_notice() + "\n\n" + provenance)
        self._say("初稿只保留在窗口。可调整接口或功能设置，再试配。")

    def load_draft(self):
        replacing_seed = self._seed_review()
        if self.snapshot is None or self.pending or (self._draft_needs_choice() and not replacing_seed):
            return
        pin = self.snapshot["pin"]
        title = ("选择独立草稿以明确替换保留的旧草稿" if replacing_seed
                 else "选择本机配置草稿（不会保存到工程）")
        path = self.dialog.askopenfilename(parent=self.root, title=title,
                                           filetypes=[("JSON", "*.json"), ("所有文件", "*")])
        if not path:
            return
        try:
            draft = _strict_draft(path)
            if any(type(port) is not dict or type(port.get("instances")) is not list
                   or any(type(instance) is not str for instance in port["instances"])
                   for port in draft["requirements"]["ports"].values()):
                raise ValueError("接口草稿缺少实例列表")
        except (_FROM_SERVICE + (UnicodeError, RecursionError)) as error:
            self._say(f"草稿未载入：{error}")
            return
        if replacing_seed:
            if self.snapshot is None or self.snapshot["pin"] != pin or self.pending:
                self._say("选择文件时工程已变；没有替换旧草稿，请重读。")
                return
            latest = _starting_draft(self.snapshot, self.seed_basis, self.seed_started)
            self.draft_basis = _DraftBasis(pin, latest)
        else:
            self._remember_draft_basis()
        self.draft_loaded = True
        self._set_draft(draft)
        self._write(self.details, "草稿仅保留在窗口，尚未预检。")
        self._say("已读取草稿；未写入工程。")

    def select_port(self, _event=None):
        key = self.port.get()
        previous = self.query_target.get()
        if previous in ("", "configuration", self.port_query_target):
            self.port_query_target = "port/" + key if key else ""
            target = self.port_query_target or "configuration"
            self._set_query_target(target)
        self._show_saved_lock(key)
        if Workbench._draft_needs_choice(self):
            return
        if not self.draft or key not in self.options:
            self.instances.configure(state="normal")
            self.instances.delete(0, "end")
            self.lock.configure(values=())
            self.lock.set("")
            self._set_controls()
            return
        writable = self.pending is None
        if writable:
            self.instances.configure(state="normal")
            self.instances.delete(0, "end")
            allowed = self.draft["requirements"]["ports"][key]["instances"]
            if _seed_draft(self.seed_basis) is not None and not self.draft_loaded:
                self.options[key] = tuple(dict.fromkeys((*allowed, *self.options[key])))
            for index, name in enumerate(self.options[key]):
                self.instances.insert("end", name)
                if name in allowed:
                    self.instances.selection_set(index)
            self.lock.configure(values=("", *self.options[key]))
            self.lock.set(self.draft.get("locks", {}).get(key, ""))
        self.dirty_form = False
        self._set_controls()

    def _show_saved_lock(self, key):
        if self.snapshot is None:
            self.saved_lock.set("已确认锁：当前未核")
            return
        config = (self.snapshot or {}).get("configuration") or {}
        saved = config.get("locks", {}).get(key)
        self.saved_lock.set("已确认锁：" + saved["instance"] + " · " + _source(saved.get("source"))
                            if saved else "已确认锁：无已读记录")

    def form_changed(self, _event=None):
        if self.snapshot is not None and self.draft and not self.pending and not self._draft_needs_choice():
            self.dirty_form = True
            self._discard_preview()
            self._set_controls()
            self._say("接口字段已动；先应用到草稿，再预检。")

    def apply_port(self):
        if (self.snapshot is None or not self.draft or self.pending or self._draft_needs_choice()
                or self.port.get() not in self.options):
            return
        values = [self.instances.get(index) for index in self.instances.curselection()]
        if not values:
            self._say("接口至少要保留一个实例；草稿未改变。")
            return
        key, value = self.port.get(), self.lock.get()
        self.draft["requirements"]["ports"][key]["instances"] = values
        locks = self.draft.setdefault("locks", {})
        if value:
            locks[key] = value
        else:
            locks.pop(key, None)
        self.dirty_form = False
        self._discard_preview()
        if _seed_draft(self.seed_basis) is not None and not self.draft_loaded:
            self.select_port()  # Regroup only the declarations just explicitly applied.
        else:
            self._set_controls()
        self._say("已应用到临时草稿；需要重新试配。")

    def select_check(self, _event=None):
        setting = (self.draft or {}).get("checks", {}).get(self.check.get())
        self.policy.set(_POLICY_NAMES.get(setting, "沿用默认"))
        self._render_features()

    def apply_policy(self, _event=None):
        if (self.snapshot is None or not self.draft or self.pending or self._draft_needs_choice()
                or not self.check.get()):
            return
        selected = self.policy.get()
        if selected != "沿用默认" and selected not in _POLICIES:
            return
        mode = _POLICIES.get(selected)
        if mode is None:
            self.draft["checks"].pop(self.check.get(), None)
        else:
            self.draft["checks"][self.check.get()] = mode
        self._discard_preview()
        self._set_controls()
        self._say("检查策略仅改变草稿；停用不表示通过。")

    def _discard_preview(self):
        self.candidate = self.preview_result = None
        self._write(self.details, "草稿已改变；上一预检不再适用。")
        self._render_features()

    def preview(self):
        if (self.snapshot is None or not self.draft or self.pending or self.dirty_form or self._draft_needs_choice()):
            return
        self.candidate = self.preview_result = None
        pin, draft = self.snapshot["pin"], deepcopy(self.draft)
        try:
            result = self.service.preview(deepcopy(draft), expected_pin=pin)
            if result.get("pin") != pin:
                raise ValueError("预检结果与窗口所持尾针不符")
        except WorkspacePinMismatch:
            self._invalidate_snapshot(_STALE_SNAPSHOT, rejected_pin=pin)
            return
        except _FROM_SERVICE as error:
            self._write(self.details, f"未完成预检：{error}\n请重读工作区再试配。")
            self._render_features()
            self._say("旧候选已失效，未写入工程。")
            self._set_controls()
            return
        self.preview_result = result
        self._write(self.details, _preview_lines(result))
        self._sync_checks()
        digest = result.get("preview_digest")
        if (result.get("can_confirm") is True and result.get("status") == "READY"
                and result.get("pin") == pin and type(digest) is str and len(digest) == 64
                and all(char in "0123456789abcdef" for char in digest)):
            self.candidate = _Candidate(draft, pin, digest)
        self._set_controls()
        self._say("预检允许确认；填写操作者后可提交。" if self.candidate else "无可提交的预检；请检查冲突和来源。")

    def confirm(self):
        if self.pending and not self._can_retry_pending():
            self._say("仍保留原操作编号；已知父版变更，不能重送。请重读已存历史核对。")
            return
        if not self.pending:
            if (self.snapshot is None or self.candidate is None or self.candidate.pin != self.snapshot["pin"]
                    or not self.actor_text.get().strip() or self.dirty_form or self._draft_needs_choice()):
                return
            self.pending_seen_advance = False
            self.pending = _Submission(self.candidate, self.actor_text.get().strip(), uuid4().hex)
        attempt = self.pending
        self._set_controls()
        try:
            receipt = attempt.perform(self.service)
        except WorkspacePinMismatch:
            self._invalidate_snapshot(_STALE_SNAPSHOT, rejected_pin=attempt.candidate.pin)
            self.refresh()
            return
        except _FROM_SERVICE as error:
            self._say(f"确认结果未核实（原编号 {attempt.operation_id}）；请重读或重试同一次确认。{error}")
            if isinstance(error, ValueError):
                self.refresh()  # Distinguish a real moved pin using facts, not exception wording.
            return
        event_id = _receipt_event_id(receipt, attempt)
        if event_id is None:
            self._say(f"确认回执未与本次输入绑定；保留原操作编号 {attempt.operation_id}，请核对。")
            self.refresh()
            return
        self.pending = replace(attempt, receipt_event_id=event_id)
        self.refresh()

    def _clear_fact_cursor(self):
        self.fact_cursor = None
        self.fact_read = object()
        if hasattr(self, "fact_next_button"):
            self.fact_next_button.configure(state="disabled")

    def query_result_facts(self):
        row = self._selected_result()
        if row is not None and (target := row.fact_target):
            self._set_query_target(target)
            self.tabs.select(self.data_page)
            self.query_facts()

    def query_facts(self):
        self._display_facts()

    def query_facts_next(self):
        self._display_facts(next_page=True)

    def _display_facts(self, *, next_page=False):
        from dataclasses import asdict
        from .logical_object_facts import present, read_facts

        snapshot, service = self.snapshot, self.service
        if snapshot is None or service is None:
            return
        target = self.query_target.get().strip()
        previous = getattr(self, "fact_cursor", None)
        if next_page and (previous is None or previous[:2] != (snapshot["pin"], target)):
            self._clear_fact_cursor()
            return
        self._clear_fact_cursor()
        read = self.fact_read

        def selected():
            return (self.snapshot is snapshot and self.service is service and self.fact_read is read
                    and self.query_target.get().strip() == target)

        self._write(self.query_result, "读取最小证据链；上一页不会作为未核内容保留。")
        page = read_facts(service, target, expected_pin=snapshot["pin"], limit=16,
                          page=asdict(previous[2]) if next_page else None)
        if not Workbench._check_lookup_cut(self, service, snapshot, selected):
            return
        if "workspace_pin_mismatch" in page.gaps:
            self._invalidate_snapshot("最小证据链未完成：" + _STALE_SNAPSHOT,
                                      rejected_pin=snapshot["pin"])
            return
        if page.cut is not None and (page.target != target or any(
                getattr(page.cut, key) != snapshot[key]
                for key in ("project_id", "pin", "revision", "generation", "event_checkpoint"))):
            self._write(self.query_result, "最小证据链未核：与窗口的对象或工程切点不符。")
            return
        display = "最小证据链 · 仅逻辑事实，不是仿真、原件内容或送审结论。"
        self._write(self.query_result, display + "\n\n" + present(page, format="text"))
        if page.cut is not None and page.next_page is not None:
            self.fact_cursor = (snapshot["pin"], target, page.next_page)
            self.fact_next_button.configure(state="normal")

    def query(self):
        if self.snapshot is None:
            return
        Workbench._clear_fact_cursor(self)
        read = self.fact_read
        target, snapshot, service = self.query_target.get().strip(), self.snapshot, self.service

        def selected():
            return (self.service is service and self.snapshot is snapshot and self.fact_read is read
                    and self.query_target.get().strip() == target)

        self._write(self.query_result, _unqueried_text(target, snapshot, searching=True))
        try:
            if not target:
                raise ValueError("请输入已存对象，例如 port/console")
            result = service.query(target, expected_pin=snapshot["pin"])
            detail = _query_text(result, target, snapshot)
        except WorkspacePinMismatch:
            if selected():
                self._invalidate_snapshot("查询未完成：" + _STALE_SNAPSHOT, rejected_pin=snapshot["pin"])
        except _FROM_SERVICE as error:
            if not selected() or (target and not Workbench._check_lookup_cut(self, service, snapshot, selected)):
                return
            self._write(self.query_result,
                        _unqueried_text(target, snapshot) + f"\n查询未完成：{error}\n请核对对象并重读工作区。")
            self._say("没有采用旧版或未核对的资料结果。")
        else:
            if Workbench._check_lookup_cut(self, service, snapshot, selected):
                self._write(self.query_result, detail)
                self._say("只读查询结束；对象或资料缺口见本页，未写入工程。")


def launch(*, open_service, initial=None, open_initial=None, continuation_reader=None, direction_reader=None,
           si3_authorize=None, milestone_processing=None, periodic_processing=None, periodic_reader=None,
           reason_shelf=False, anomaly_reader=None, continuation_authorize=None, current_request_reader=None,
           si3_navigation_authorize=None, current_request_status_reader=None, current_request_original_reader=None,
           current_request_pin_guard=None):
    """Show the local workbench. A normal close returns zero and emits no JSON."""
    try:
        import tkinter as tk
    except (ImportError, RuntimeError) as error:
        raise RuntimeError("本机没有可用的 Tk 图形环境，无法打开工作台。") from error
    try:
        root = tk.Tk()
    except tk.TclError as error:
        raise RuntimeError("本机没有可用的 Tk 显示环境，无法打开工作台。") from error
    app = Workbench(root, open_service, continuation_reader=continuation_reader,
                    direction_reader=direction_reader, si3_authorize=si3_authorize,
                    milestone_processing=milestone_processing, periodic_processing=periodic_processing,
                    periodic_reader=periodic_reader, reason_shelf=reason_shelf, anomaly_reader=anomaly_reader,
                    continuation_authorize=continuation_authorize, current_request_reader=current_request_reader,
                    si3_navigation_authorize=si3_navigation_authorize,
                    current_request_status_reader=current_request_status_reader,
                    current_request_original_reader=current_request_original_reader,
                    current_request_pin_guard=current_request_pin_guard)
    if initial is not None:
        app.open_workspace(*initial, opener=open_initial)
    root.mainloop()
    return 0
