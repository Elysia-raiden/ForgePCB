"""Bounded Chinese presentation of a freshly authorized P04 Continuation.

This is a pure projection, not an authority or another source reader. The
caller must obtain a current P04 report for both overview and each detail
request. An anchor compares rendered subjects; it grants no access.
"""
from dataclasses import asdict, dataclass
import re

from . import logical_continuation as p04
from .project import digest


_SECTIONS = ("goals", "locks", "attention", "targets")
_TITLES = {"goals": "当前目标", "locks": "本版锁", "attention": "未决与重评", "targets": "对象与已核变化"}
_PAGE = 8
_COMPACT = 116
_DETAIL = 500
_HASH = re.compile(r"[a-f0-9]{64}")
_REASON = {
    "prior_cut_unverified": "旧基线未核，不能判断相对旧版的变化",
    "task_generation_changed": "任务代次已推进，需要以本版资料继续",
    "task_goal_changed": "已授权目标发生变化",
    "task_sources_changed": "任务登记来源有变化，尚不能排除相关影响",
    "task_policy_changed": "任务工况或规则边界有变化",
    "task_locks_changed": "受保护对象的锁定条件有变化",
    "requested_goal_unavailable": "本次目标未在当前授权与工程中同时核实",
    "workspace_blocked": "工程当前存在阻断，未获得继续变更的条件",
    "target_projection_unverified": "部分对象或锁的本版依据未核",
    "related_input_changed": "本范围内存在已提交的相关变化，需要重评",
}
_GAP = {
    "manual_evidence_missing": "人工证据仍缺",
    "required_evidence_missing": "必需检查证据仍缺",
    "current_configuration_source_unavailable": "本版配置来源未核",
    "current_source_unavailable": "本版对象来源未核",
    "workspace_lock_intent_source_unverified": "本版锁的原确认未核",
    "dependency_unverified": "至少一项相关依赖未核",
    "configuration_not_confirmed": "尚无已确认配置",
    "configuration_not_confirmed_for_current_task_revision": "旧配置未绑定本任务切点",
    "related_delta_unverified": "相关变化未核",
    "related_delta_exceeds_read_limit": "相关事件超过本次读取上限，不能视为无变化",
    "target_not_in_current_projection": "本版投影未核得该对象",
    "cross_port_relations_not_inferred": "不据此推断跨接口关系",
    "native_and_circuit_relations_not_recorded": "不据此推断电路或原生关系",
    "firmware_evidence_not_verified": "未核固件证据",
    "downstream_and_native_relations_not_claimed": "不据此推断下游或原生关系",
    "target_original_location_not_verified": "对象原件定位未核",
}
_BOUNDARY = frozenset(("cross_port_relations_not_inferred", "native_and_circuit_relations_not_recorded",
                       "firmware_evidence_not_verified", "downstream_and_native_relations_not_claimed"))
_NEXT = {
    "fresh_approval_and_preflight": "如需修改，先取得本次批准并重新预检",
    "inspect_required_evidence_without_dispatch": "先核对当前缺失的证据，不派发检查",
    "reassess_current_inputs_before_proposing": "按当前目标、锁和有关变化重评，再给出建议",
    "resolve_blockers": "先核对并处理已报告的阻断，不沿用旧版动作",
    "retry_exact_create": "重新核对原初始化状态，不从此处重发",
    "reconcile_isolated_copy": "请由负责方核对隔离副本及独立读回",
}


@dataclass(frozen=True)
class ViewCut:
    project_id: str
    pin: str
    revision: str
    generation: int
    event_checkpoint: str


@dataclass(frozen=True)
class DetailAnchor:
    cut: p04.Cut
    report_sha256: str


@dataclass(frozen=True)
class DetailRequest:
    anchor: DetailAnchor
    section: str
    page: int = 0


@dataclass(frozen=True)
class Metrics:
    """Count returned plaintext and scoped rows, not engineering originals.

    An object counts as shown only if a full, unclipped displayed row
    represents it. That is distinct from whether its name appears in a
    shortened preview. Rows and clipped UTF-8 bytes are counted separately.
    """
    utf8_bytes: int
    shown_rows: int | None
    omitted_rows: int | None
    shown_objects: int | None
    omitted_objects: int | None
    clipped_utf8_bytes: int | None
    population: str | None  # overview: all sections; detail: one selected section


@dataclass(frozen=True)
class Section:
    key: str
    title: str
    rows: int
    objects: int


@dataclass(frozen=True)
class View:
    state: str  # CURRENT / REASSESS / STALE / UNVERIFIED
    reason: str
    text: str
    metrics: Metrics
    anchor: DetailAnchor | None = None
    sections: tuple[Section, ...] = ()
    next_request: DetailRequest | None = None
    read_only: bool = True


@dataclass(frozen=True)
class _Line:
    text: str
    objects: tuple[str, ...] = ()
    compact: bool = True
    lock_class: str | None = None


def _stamp(cut):
    return cut.project_id, cut.pin, cut.revision, cut.generation, cut.event_checkpoint


def _cut_ok(cut):
    values = _stamp(cut)
    return (all(type(value) is str and value.strip() for value in (values[0], values[2]))
            and all(type(value) is str and _HASH.fullmatch(value) for value in (values[1], values[4]))
            and type(values[3]) is int and values[3] > 0)


def _closed(state, reason):
    text = ("任务接续：已不是当前选择。请重新读取本版与当前授权。"
            if state == "STALE" else "任务接续：未核。本次没有可展示的已授权资料。")
    return View(state, reason, text, Metrics(len(text.encode("utf-8")), None, None, None, None, None, None))


def _short(value):
    return " ".join(value.split())


def _line(text, *objects, compact=True, lock_class=None):
    return _Line(text, tuple(objects), compact, lock_class)


def _gap(code):
    return _GAP.get(code.split(":", 1)[0], "仍有未分类的核验缺口")  # No raw locator or unrecognized code.


def _content(report):
    goals = tuple(_line(f"目标 {row.requirement_id}：{_short(row.text)}", "goal/" + row.requirement_id)
                  for row in report.goals)
    locks = []
    for row in report.object_locks:
        locks.append(_line(f"保护 {row.object_id}：{_short(row.reason)}", row.object_id, lock_class="object"))
    for row in sorted(report.resource_locks, key=lambda row: (row.state != "CURRENT", row.port)):
        obj = "port/" + row.port
        if row.state == "CURRENT" and row.instance and type(row.source) is p04.LockSource:
            locks.append(_line(f"接口锁 {row.port}：{row.instance}", obj, lock_class="interface"))
            source = row.source
            locks.append(_line(f"{row.port} 的锁来源：{source.reference} @ {source.revision} · SHA-256 {source.sha256}",
                               obj, compact=False))
            if source.confirmation_event:
                locks.append(_line(f"{row.port} 的确认事件：{source.confirmation_event}", obj, compact=False))
        elif row.state == "NO_LOCK_IN_CURRENT_CONFIGURATION":
            locks.append(_line(f"接口 {row.port}：本版未记录锁", obj, compact=False))
        else:
            locks.append(_line(f"接口锁 {row.port}：本版未核", obj))
    attention = [_line("重评依据：" + _REASON.get(code, "本版存在未分类的重评条件"))
                 for code in report.reasons]
    targets = []
    for row in report.targets:
        targets.append(_line(f"对象 {row.name}：{'本版已核范围' if row.state == 'CURRENT' else '未核'}", row.name))
        for gap in row.gaps:
            targets.append(_line(f"{row.name} · {_gap(gap)}", row.name))
            if gap not in _BOUNDARY:
                attention.append(_line(f"未决 {row.name}：{_gap(gap)}", row.name))
        if row.changed_ids is None or row.events is None:
            targets.append(_line(f"{row.name} · 未核比较基线；不表示没有变化", row.name))
            continue
        if not row.changed_ids:
            targets.append(_line(f"{row.name} · 已核净变化：无", row.name))
        for changed in row.changed_ids:
            targets.append(_line(f"{row.name} · 已核净变化：{changed}", row.name, changed))
        if not row.events:
            targets.append(_line(f"{row.name} · 本次比较未见相关提交事件", row.name))
        for event in row.events:
            targets.append(_line(f"{row.name} · 相关提交 {event.event_id}：{'、'.join(event.changed_ids)}",
                                 row.name, *event.changed_ids))
    action = report.next_action
    next_line = _line("下一步（不执行）：" + _NEXT.get(action, "先重新核实当前目标和授权范围"))
    choice = None
    if "requested_goal_unavailable" in report.reasons:
        choice = _line("需用户决定：确认要继续的任务目标；不能沿用未核的目标")
    elif action == "fresh_approval_and_preflight":
        choice = _line("如需用户决定：是否提出变更，以及允许改动的范围")
    attention = tuple(dict.fromkeys(attention)) + (next_line,) + ((choice,) if choice else ())
    return dict(goals=goals, locks=tuple(locks), attention=attention, targets=tuple(targets))


def _prepare(report, expected):
    if (type(expected) is not ViewCut or not _cut_ok(expected) or type(report) is not p04.Continuation
            or report.state not in ("CONTEXT", "REASSESS") or type(report.cut) is not p04.Cut
            or not _cut_ok(report.cut) or type(report.cut.scope_sha256) is not str
            or _HASH.fullmatch(report.cut.scope_sha256) is None):
        return _closed("UNVERIFIED", "current_continuation_unverified")
    if _stamp(report.cut) != _stamp(expected):
        return _closed("STALE", "continuation_cut_moved")
    try:
        content = _content(report)
        anchor = DetailAnchor(report.cut, digest(["forgepcb.p04-presentation/1", asdict(report)]))
        return anchor, content
    except (AttributeError, TypeError, ValueError, UnicodeError, RecursionError):
        return _closed("UNVERIFIED", "continuation_projection_unverified")


def _objects(rows):
    return {item for row in rows for item in row.objects}


def _compact_locks(rows):
    visible = tuple(row for row in rows if row.compact)
    first_by_class = {}
    for index, row in enumerate(visible):
        if row.lock_class in ("object", "interface"):
            first_by_class.setdefault(row.lock_class, index)
    chosen = set(first_by_class.values())
    for index in range(len(visible)):
        if len(chosen) >= 3:
            break
        chosen.add(index)
    return tuple(visible[index] for index in sorted(chosen))


def _render(heading, wanted, population, measure, width):
    lines, clipped = [heading, "只读建议，不授权采用、派发或送审。"], 0
    full_rows = []
    for row in wanted:
        if len(row.text) > width:
            clipped += len(row.text[width:].encode("utf-8"))
            lines.append(row.text[:width] + "…")
        else:
            lines.append(row.text)
            full_rows.append(row)
    omitted = len(population) - len(wanted)
    if omitted:
        lines.append(f"还有 {omitted} 条本范围内容未显示，可展开详情。" if measure == "all_sections" else
                     f"还有 {omitted} 条本节内容未在本页显示，可查看本节其他页。")
    text = "\n".join(lines)
    seen, all_objects = _objects(full_rows), _objects(population)
    metrics = Metrics(len(text.encode("utf-8")), len(wanted), omitted,
                      len(seen), len(all_objects - seen), clipped, measure)
    return text, metrics


def summary(report: p04.Continuation, *, expected: ViewCut) -> View:
    """No raw locks, event payloads or old report are attached to this view."""
    quad = _prepare(report, expected)
    if type(quad) is View:
        return quad
    anchor, entries = quad
    all_rows = tuple(row for section in _SECTIONS for row in entries[section])
    attention = entries["attention"]
    step_at = next(index for index, row in enumerate(attention) if row.text.startswith("下一步"))
    # Never omit the next step or the optional user decision; enforce a small
    # first screen and skip all provenance and target event details.
    compact_locks = _compact_locks(entries["locks"])
    first = (*entries["goals"][:2], *compact_locks, *attention[:min(3, step_at)], *attention[step_at:])
    heading = "任务接续：本版需重新评估" if report.state == "REASSESS" else "任务接续：当前切点"
    text, metrics = _render(heading, first, all_rows, "all_sections", _COMPACT)
    sections = tuple(Section(key, _TITLES[key], len(entries[key]), len(_objects(entries[key])))
                     for key in _SECTIONS)
    return View("REASSESS" if report.state == "REASSESS" else "CURRENT", "verified_current_scope",
                text, metrics, anchor, sections)


def detail(report: p04.Continuation, *, expected: ViewCut, request: DetailRequest) -> View:
    """Expand a page only against a separately refreshed exact P04 report."""
    quad = _prepare(report, expected)
    if type(quad) is View:
        return quad
    anchor, entries = quad
    if type(request) is not DetailRequest or type(request.anchor) is not DetailAnchor:
        return _closed("UNVERIFIED", "continuation_detail_selection_unverified")
    if request.anchor != anchor:
        return _closed("STALE", "continuation_detail_selection_changed")
    if type(request.section) is not str or request.section not in entries or type(request.page) is not int or request.page < 0:
        return _closed("UNVERIFIED", "continuation_detail_selection_unverified")
    rows = entries[request.section]
    start = request.page * _PAGE
    if start and start >= len(rows):
        return _closed("UNVERIFIED", "continuation_detail_page_unavailable")
    chosen = rows[start:start + _PAGE]
    section = Section(request.section, _TITLES[request.section], len(rows), len(_objects(rows)))
    heading = _TITLES[request.section] + ("：本次没有此类资料" if not rows else f" · 第 {request.page + 1} 页")
    text, metrics = _render(heading, chosen, rows, request.section, _DETAIL)
    follow = DetailRequest(anchor, request.section, request.page + 1) if start + _PAGE < len(rows) else None
    return View("REASSESS" if report.state == "REASSESS" else "CURRENT", "verified_current_detail",
                text, metrics, anchor, (section,), follow)
