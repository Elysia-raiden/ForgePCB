"""Shared workbench and CLI presentation of independently read SI3 evidence."""
from dataclasses import asdict
import sqlite3

from .configuration_service import ConfigurationService


_FIELDS = ("project_id", "pin", "revision", "generation", "event_checkpoint")


def read_exact(service, snapshot, *, authorize, target=None):
    """Host supplies the actual live permission callback, never a display report."""
    from .logical_si3_results import ResultsView, read

    result = read(service, expected_pin=snapshot["pin"], authorize=authorize, target=target)
    cut = result.cut
    if cut is not None and (
            any(getattr(cut, field) != snapshot[field] for field in _FIELDS)
            or cut.origin != service.workspace_origin):
        return ResultsView("HOLD", "workbench_results_cut_mismatch")
    return result


def command(args, *, authorize=None):
    """Ordinary argv cannot supply authority or an evidence report/path."""
    from .logical_si3_results import CheckScope, ResultsView

    selection = (args.check_id, args.scope, args.mode)
    if any(v is not None for v in selection) and not all(v is not None for v in selection):
        return asdict(ResultsView("HOLD", "exact_check_scope_and_mode_required")) | {"status": "HOLD"}
    try:
        target = CheckScope(*selection) if all(v is not None for v in selection) else None
        service = ConfigurationService.open(args.db, args.origin, expected_pin=args.pin)
        snapshot = service.show(expected_pin=args.pin)
    except (OSError, TypeError, ValueError, sqlite3.Error):
        return asdict(ResultsView("HOLD", "workspace_or_selection_unverified")) | {"status": "HOLD"}
    result = read_exact(service, snapshot, authorize=authorize, target=target)
    return asdict(result) | {"status": result.state}


def choices(result):
    return tuple(sorted({row.target for row in result.rows}
                        | {row.target for row in result.historical_failures}))


def label_for(target):
    return f"{target.check_id} / {target.scope} / {target.mode}"


def describe(result):
    title = "SI3 独立结果 · 只读，不授权执行、现场或发布。"
    if result.cut is None:
        return title + "\n未核：" + (result.reason or "未接独立可信来源")
    cut = result.cut
    lines = [title, f"{cut.project_id} · {cut.revision} · 代次 {cut.generation} · 工况 {cut.mode}",
             f"尾针 {cut.pin} · 事件切点 {cut.event_checkpoint}"]
    for name, panel in (("当前计划", result.plan), ("历史失败与门禁", result.history),
                        ("当前证据范围", result.current), ("独立送审资格", result.review)):
        if panel is None:
            lines.append(f"{name}：未核或不在授权范围")
        else:
            detail = " · ".join(value for value in
                                (panel.state, panel.gate, panel.evidence_state, panel.reason) if value)
            lines.append(f"{name}：{detail}")
    if result.reason:
        lines.append("当前读取：" + result.reason)
    for obs in result.rows:
        lines.append(f"{label_for(obs.target)} · {obs.object_id or '对象未核'}")
        lines.append(f"  判定：{obs.verdict or '未核'} · 当前准入：{obs.admission}"
                     f" · 依据：{obs.evidence_record or '未核'}")
        lines.append(f"  缺口：{obs.gap or '未报告'} · 下一动作：{obs.next_action}")
    for row in result.historical_failures:
        lines.append(f"原失败 {label_for(row.target)} · {row.object_id} · {row.finding_id}"
                     f" · 原作业 {row.source_job_id or '未核'}")
        if row.recheck is not None:
            lines.append(f"  复验作业 {row.recheck.job_id} · 审批事件 {row.recheck.repair_event_id}")
    lines.extend("缺口：" + text for text in result.gaps)
    if result.omitted_failures:
        lines.append(f"另有 {result.omitted_failures} 项未在本页展开。")
    return "\n".join(lines)
