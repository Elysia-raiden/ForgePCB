"""X04：从实际只读恢复结果取冷续接摘要，不重放命令、不恢复许可。

可信调用者负责打开受控 R04b 存储、提供本次读取授权、独立固定 Workspace 尾针，
并提供真实现场和模型观测。授权打开恢复存储涵盖 recover 本身对其持久记录及
隔离父版的完整性复核；摘要只投影明示允许的元数据，不打开原件、外部路径或
未决副本。建议都是动作类型，不是批准、排队、签收或已生效的证明。
"""
from dataclasses import dataclass
import re
import sqlite3

from .transaction_inputs import TaskPackage
from .transactions import Journal, Live, Task, Workspace


_SECTIONS = frozenset(("parents", "generation", "protected", "pending", "actions"))
_DOMAINS = frozenset(("logical", "native"))
_HASH = re.compile(r"[0-9a-f]{64}")


def _label(value):
    return type(value) is str and bool(value.strip())


def _listed(values, valid):
    return type(values) is tuple and all(valid(value) for value in values) and len(set(values)) == len(values)


def _object(value):
    return (type(value) is tuple and len(value) == 2 and _label(value[0]) and value[0] in _DOMAINS
            and _label(value[1]))


@dataclass(frozen=True, repr=False)
class ReadAccess:
    """本次授权绑定一个打开的本地实例；不凭存储名、路径或旧计划找授权。

    actions 允许知道整库级的阻塞和安全下一步；pending 允许知道是否有未决写。
    代次及其衍生关系须单独获准。两者都不授予未明确列出的对象/操作 ID
    或非选中域的父版。
    """
    store: Journal | Workspace
    project_id: str
    sections: tuple[str, ...]
    workspace_pin: str | None = None
    domains: tuple[str, ...] = ()
    lock_objects: tuple[tuple[str, str], ...] = ()
    operation_ids: tuple[str, ...] = ()

    def __post_init__(self):
        if (type(self.store) not in (Workspace, Journal) or not _label(self.project_id)
                or not _listed(self.sections, lambda v: _label(v) and v in _SECTIONS) or not self.sections
                or not _listed(self.domains, lambda v: _label(v) and v in _DOMAINS)
                or not _listed(self.lock_objects, _object)
                or not _listed(self.operation_ids, _label)):
            raise ValueError("恢复授权范围必须明确")
        if (self.workspace_pin is not None
                and (type(self.store) is not Workspace or type(self.workspace_pin) is not str
                     or not _HASH.fullmatch(self.workspace_pin))):
            raise ValueError("恢复尾针必须独立绑定 Workspace")


@dataclass(frozen=True, repr=False)
class CurrentContext:
    """上游独立提供本代所绑定的模型、实际模型及（旧 Journal 的）实际现场。

    模型标识应包含精确部署版本；Workspace 的当期资料须绑定同一个可信尾针，
    TaskPackage.tool_version 不是模型标识。禁止用
    recover 还原的 expected_live 值代替实际现场；Workspace 原生父版由其真读。
    """
    project_id: str
    generation: int
    bound_model: str | None = None
    observed_model: str | None = None
    journal_live: Live | None = None
    workspace_pin: str | None = None

    def __post_init__(self):
        if (not _label(self.project_id) or type(self.generation) is not int or self.generation < 1
                or any(value is not None and not _label(value)
                       for value in (self.bound_model, self.observed_model))
                or (self.journal_live is not None and type(self.journal_live) is not Live)
                or (self.workspace_pin is not None and (type(self.workspace_pin) is not str
                                                         or not _HASH.fullmatch(self.workspace_pin)))):
            raise ValueError("当前恢复现场证据无效")


@dataclass(frozen=True)
class Parent:
    """最近已登记的父版，不是现场文件仍与该父版相符的断言。"""
    domain: str
    revision: str
    fingerprint: str


@dataclass(frozen=True)
class PendingWrite:
    operation_id: str | None
    generation: int | None
    superseded: bool | None  # None 表示不可见或缺证，不是“未被更替”。
    effect: str = "UNKNOWN"


@dataclass(frozen=True)
class Brief:
    status: str
    reasons: tuple[str, ...] = ()
    parents: tuple[Parent, ...] | None = None
    generation: int | None = None
    protected: tuple[tuple[str, str], ...] | None = None
    pending: tuple[PendingWrite, ...] | None = None
    actions: tuple[str, ...] | None = None


def _workspace_pending(recovery):
    operation = recovery["active_operation"]
    if operation is None:
        return None
    # recover 已核整链。占位后只可能有臂定、未决核对及任务更替；实际提交就不再 active。
    offset = next(i for i, entry in enumerate(recovery["evidence"])
                  if entry.get("action") == "native"
                  and entry["result"]["copy_id"] == recovery["active_copy"]
                  and entry["payload"]["approval"]["operation_id"] == operation)
    rebinds = sum(entry["action"] == "task" for entry in recovery["evidence"][offset+1:])
    return operation, recovery["versions"][-rebinds-1]["task"].generation


def _journal_pending(recovery):
    operation = recovery["active_operation"]
    if operation is None:
        return None
    initial, *entries = recovery["entries"]
    generation = initial["task"]["generation"]
    for entry in entries:
        if entry["action"] == "task":
            generation = entry["payload"]["generation"]
        elif entry["action"] == "acquire" and entry["payload"]["plan"]["operation_id"] == operation:
            return operation, generation
    raise ValueError("未决操作无可核历史")


def _project(recovery, access, current, workspace):
    sections = set(access.sections)
    show_generation = "generation" in sections
    if workspace:
        task = recovery["task"]
        if type(task) is not TaskPackage or task.project_id != access.project_id:
            return Brief("UNKNOWN", ("scope_unverified",))
        parents = {domain: value.snapshot() for domain, value in recovery["inputs"].items()
                   if domain in access.domains and "parents" in access.sections}
        locks = tuple(sorted({(domain, obj) for domain, obj, _ in task.locks}
                             & set(access.lock_objects))) if "protected" in access.sections else None
        # 上游先放任务的自由文本阻塞，再追加实际现场诊断；不能把任务文本当现场观察。
        runtime = recovery["blockers"][len(task.blockers):]
        issues = []
    else:
        head, task = recovery["head"], recovery["task"]
        if head.project_id != access.project_id or (task is not None and type(task) is not Task):
            return Brief("UNKNOWN", ("scope_unverified",))
        parents = {"native": head} if "native" in access.domains and "parents" in access.sections else {}
        locks = None  # locks_ref 不是锁对象，也不能跟随引用去读资料。
        runtime = ()
        issues = ["task_history_missing" if task is None else "task_references_only"]
        if recovery["history_before_initial"] == "NOT_PROVIDED":
            issues.append("prior_history_missing")

    generation = task.generation if show_generation and task is not None else None
    operation = recovery["active_operation"]
    pending_generation = superseded = None
    if operation is not None and show_generation and sections.intersection(("pending", "actions")):
        _, pending_generation = _workspace_pending(recovery) if workspace else _journal_pending(recovery)
        if generation is not None and pending_generation is not None:
            superseded = pending_generation != generation

    actions = []
    if operation is not None:
        issues.append("pending_write_effect_unknown")
        actions.append("inspect_isolated_copy")
        if superseded is True:
            issues.append("pending_previous_generation")
    if not workspace:
        actions.append("recover_task_history")
    if "initialization_pending" in runtime:
        issues.append("initialization_pending")
        actions.append("verify_initialization_evidence")  # 不映射为重试创建
    if "parent_drift" in runtime:
        issues.append("parent_drift")
        actions.append("verify_fresh_parent")
    if any(issue not in ("initialization_pending", "parent_drift", "readback_required") for issue in runtime):
        issues.append("runtime_blocker_unverified")
        actions.append("verify_recovery_evidence")
    if workspace and task.blockers:
        issues.append("task_blocked")
        actions.append("resolve_task_blockers")

    if task is not None and "actions" in sections:
        if type(current) is not CurrentContext or current.project_id != access.project_id:
            issues.append("current_context_missing")
            actions.append("refresh_execution_context")
        elif not show_generation:
            # 比较私有代次、Workspace 尾针或包含代次的任务摘要，不能通过
            # READY/UNKNOWN 或不同后续动作间接暴露。给稳定的安全补证建议。
            issues.append("execution_context_unverified")
            actions.append("refresh_execution_context")
        elif current.generation != generation:
            issues.append("task_generation_drift")
            actions.append("refresh_execution_context")
        elif workspace and current.workspace_pin != access.workspace_pin:
            issues.append("current_binding_unverified")
            actions.append("refresh_execution_context")
        elif any(not model or model.strip().lower() == "unknown"
                 for model in (current.bound_model, current.observed_model)):
            issues.append("model_unverified")
            actions.append("refresh_execution_context")
        elif current.bound_model != current.observed_model:
            issues.append("model_drift")
            actions.append("refresh_execution_context")
        if not workspace:
            live = current.journal_live if type(current) is CurrentContext and current.project_id == access.project_id else None
            expected = recovery["expected_live"]
            if live is None or live.project_id != access.project_id:
                issues.append("live_parent_unverified")
                actions.append("verify_fresh_parent")
            elif (live.parent_hash, live.scene_ref) != (expected.parent_hash, expected.scene_ref):
                issues.append("parent_drift")
                actions.append("verify_fresh_parent")
            elif show_generation and live.task_hash != expected.task_hash:
                issues.append("live_task_drift")
                actions.append("refresh_execution_context")

    status = "AVAILABLE"  # 不授权状态/动作时不从顶层暗示保护区是否有未决写。
    if "actions" in sections:
        status = "UNKNOWN" if issues else "READY_FOR_PREFLIGHT"
        if not issues:
            actions.append("fresh_approval_and_preflight")
    public_pending = None
    if "pending" in sections:
        public_pending = () if operation is None else (PendingWrite(
            operation if operation in access.operation_ids else None, pending_generation, superseded),)
    return Brief(status, tuple(issues) if "actions" in sections else (),
                 tuple(Parent(domain, snap.revision, snap.fingerprint)
                       for domain, snap in sorted(parents.items()))
                 if "parents" in sections and "initialization_pending" not in runtime else None,
                 generation if "generation" in sections else None, locks, public_pending,
                 tuple(dict.fromkeys(actions)) if "actions" in sections else None)


def read(store: Journal | Workspace | None, *, access: ReadAccess | None = None,
         current: CurrentContext | None = None) -> Brief:
    """从受控实例实际恢复后，只交付当次请求获准的摘要；不接受自报恢复字典。"""
    if store is None:
        return Brief("UNKNOWN", ("no_session",))
    if type(access) is not ReadAccess or access.store is not store:
        return Brief("UNKNOWN", ("not_authorized",))
    workspace = type(store) is Workspace
    if workspace and access.workspace_pin is None:
        return Brief("UNKNOWN", ("workspace_checkpoint_missing",))
    try:
        restored = store.recover(expected=access.workspace_pin) if workspace else store.recover()
        return _project(restored, access, current, workspace)
    except (OSError, sqlite3.Error, KeyError, IndexError, AttributeError,
            TypeError, ValueError, RecursionError, OverflowError, StopIteration):
        # 库路径、原件及外部诊断可能出现在异常里，不向摘要接收者转发。
        return Brief("UNKNOWN", ("recovery_unverified",))
