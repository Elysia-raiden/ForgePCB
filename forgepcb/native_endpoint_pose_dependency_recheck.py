"""从相邻原生读回准备端点位姿复查，不执行布局检查或判定导通。"""

from . import event_inputs, rule_inputs
from .event_inputs import NativeReadback
from .events import EngineeringEvent, EventLog
from .identity_history import History


def _endpoint_roots(data, snapshot, target):
    """仅收集读回端点与位姿依赖边均指向目标持久件的铜段及其规则输入。"""
    facts = snapshot.index()
    roots = {}
    for trace in data.physical.traces:
        copper = "copper/" + trace.copper_id
        pins = tuple(end.pin for end in trace.terminals if end.component_id == target)
        if not pins or "placement/" + target not in facts[copper].depends_on:
            continue
        roots[copper] = (copper, pins)
        # 跨段检查可以显式声明另一段的 rule-input 根。
        rule_input = "rule-input/" + trace.copper_id
        if copper in facts[rule_input].depends_on:
            roots[rule_input] = (copper, pins)
    return roots


def _references(row, roots):
    inputs = {row["object_id"], *row["required_inputs"]}
    return tuple(sorted({roots[key] for key in inputs if key in roots}))


def _changes(plan, event, before, after, target):
    old_roots = _endpoint_roots(before, event.before, target)
    new_roots = _endpoint_roots(after, event.after, target)
    previous = {(row["check_id"], row["scope"]): row for row in plan["invalidated"]}
    for row in plan["reconsider"]:
        old = previous.get((row["check_id"], row["scope"]))
        if (old is None or row["input_hash"] is None
                or not (row["object_id"] or "").startswith("copper/")):
            continue
        before_refs = _references(old, old_roots)
        after_refs = _references(row, new_roots)
        if before_refs or after_refs:
            # 同一段铜的两端可能有相同脚号。单条交接也需能定位到对应持久件。
            yield dict(target_persistent_id=target,
                       check_id=row["check_id"], scope=row["scope"], rule_id=row["rule_id"],
                       object_id=row["object_id"], fragment_id=row["fragment_id"],
                       before_revision=event.before.revision, after_revision=event.after.revision,
                       before_endpoints=before_refs, after_endpoints=after_refs,
                       before_input_hash=old["input_hash"], after_input_hash=row["input_hash"])


def prepare_placed_endpoint_recheck(
        log: EventLog, before: NativeReadback, after: NativeReadback, rules, *,
        target_persistent_id: str, mode: str, operation_id: str, cause_id: str,
        sequence: int, parent_event_id: str | None, exceptions=(), receipts=()):
    """登记已确认的原生事件并返回增量、全量复核及目标位姿关联的依据差。

    确认方独立提供两版读回及其检查点、目标持久件键和源事件信息。登记会推进
    传入的日志。规则和工况按同一目录比较，当前回执只用于 stage_full。
    dependency_changes 限定于前后均有可比摘要的 trace 检查，每条保留
    target_persistent_id、前后修订号及端点 (铜对象 ID, 目标脚号元组)。恢复
    原位时输入摘要可重复，回执仍须匹配当前修订、检查、范围和摘要。位姿
    变化只说明检查依据需要复核，无法据此判定断线或导通。依赖不完整时保留
    committed 的全量重查要求。所有必检证据缺口见 stage_full.gaps。
    """
    _target(log, before, after, target_persistent_id)
    event, _ = event_inputs.record_commit(
        log, before, after, kind="native_readback", operation_id=operation_id,
        cause_id=cause_id, sequence=sequence, parent_event_id=parent_event_id)
    return review_placed_endpoint_recheck(
        log, event, before, after, rules, target_persistent_id=target_persistent_id,
        mode=mode, exceptions=exceptions, receipts=receipts)


def _target(log, before, after, target):
    if (type(log) is not EventLog or type(before) is not NativeReadback
            or type(after) is not NativeReadback or type(target) is not str):
        raise ValueError("需要事件日志、两版原生读回及目标持久件键")
    for data in (before, after):
        if type(data.history) is not History or not any(
                row["persistent_id"] == target for row in data.history.bindings(data.expected)):
            raise ValueError("目标持久件键必须在两版均有绑定")


def review_placed_endpoint_recheck(log, event, before, after, rules, *,
                                  target_persistent_id, mode, exceptions=(), receipts=()):
    """Read an already registered current event. Do not append, issue, or dispatch."""
    _target(log, before, after, target_persistent_id)
    if type(event) is not EngineeringEvent or log.head("native") != event.after:
        raise ValueError("需要当期已登记原生读回")
    plan = rule_inputs.committed(log, event, before, after, rules, mode=mode,
                                 exceptions=exceptions)
    full = rule_inputs.stage_full(after, rules, mode=mode, exceptions=exceptions,
                                  receipts=receipts, incremental=plan)

    placement = "placement/" + target_persistent_id
    pose_changed = placement in plan["changed_ids"]
    if any(s.index()[placement].depends_on is None for s in (event.before, event.after)):
        pose_changed = None
    changes = ()
    if pose_changed and not plan["full_recheck"]:
        changes = tuple(_changes(plan, event, before, after, target_persistent_id))
    return dict(target_persistent_id=target_persistent_id, pose_changed=pose_changed,
                event=event.record(), dependency_changes=changes, committed=plan, stage_full=full)
