"""Z02：在共同证据和用户锁下并列比较外部配置，不代选或修改工程。

原件引用、库钉值、驱动比较的边界动作及每案原锁绑定由可信控制端提供，
不是候选能自行签发的声明。这里只读给 B01/B03 的受限软件结果。
"""
from copy import deepcopy
from dataclasses import dataclass
import re

from . import boundary, boundary_questions, resource_conflicts
from .project import canonical, digest
from .source_checks import Source


def _label(value):
    return type(value) is str and bool(value) and value == value.strip()


def _sha(value):
    return type(value) is str and re.fullmatch("[0-9a-f]{64}", value) is not None


def _typed(values, kind):
    return type(values) is tuple and all(type(value) is kind for value in values)


@dataclass(frozen=True)
class Candidate:
    candidate_id: str
    author: str  # 仅归属标签；用户主配、模型代配和混合配走完全相同的门槛。
    requirements: dict

    def __post_init__(self):
        if (not _label(self.candidate_id) or type(self.author) is not str
                or self.author not in ("USER", "MODEL", "MIXED")
                or type(self.requirements) is not dict):
            raise ValueError("需要具名外部候选、归属和规范需求")


@dataclass(frozen=True)
class CaseEvidence:
    """控制端独立提供的本方案精确 B01 锁绑定；可附已获权的本案加严动作。"""
    requirements_sha256: str
    locks: tuple[resource_conflicts.PortLock, ...]
    extra_actions: tuple[boundary_questions.ActionRequest, ...] = ()

    def __post_init__(self):
        if (not _sha(self.requirements_sha256) or not _typed(self.locks, resource_conflicts.PortLock)
                or not _typed(self.extra_actions, boundary_questions.ActionRequest)):
            raise ValueError("需要本案固定需求、原锁绑定和可选的证据动作")


@dataclass(frozen=True)
class ComparisonAuthority:
    project_id: str
    revision: str
    library_sha256: str
    library_source: Source
    reference_requirements: dict
    reference_sha256: str
    user_locks: tuple[resource_conflicts.PortLock, ...]
    required_actions: tuple[boundary_questions.ActionRequest, ...]
    cases: tuple[CaseEvidence, ...] = ()

    def __post_init__(self):
        if (not _label(self.project_id) or not _label(self.revision)
                or not _sha(self.library_sha256) or type(self.library_source) is not Source
                or type(self.reference_requirements) is not dict or not _sha(self.reference_sha256)
                or not _typed(self.user_locks, resource_conflicts.PortLock)
                or not _typed(self.required_actions, boundary_questions.ActionRequest)
                or not _typed(self.cases, CaseEvidence)):
            raise ValueError("缺少统一工程、源库或独立约束登记")


def _digest(value):
    try:
        return digest(value)
    except (TypeError, ValueError, RecursionError):
        return None


def _library_matches(library, authority):
    try:
        declared = library["source"]
        origin = Source(declared["url"], declared["revision"], declared["sha256"])
    except (KeyError, TypeError, ValueError):
        return False
    return origin == authority.library_source and _digest(library) == authority.library_sha256


def _modes(spec):
    declared = spec.get("modes")
    if type(declared) is not dict or not declared or any(
            not _label(key) or type(ports) is not list or any(not _label(p) for p in ports)
            for key, ports in declared.items()):
        return None
    return declared


def _identity(lock):
    return lock.port, lock.instance, lock.source, lock.locator


def _contract(reference, authority):
    if _digest(reference) != authority.reference_sha256 or _modes(reference) is None:
        raise ValueError("参考需求未与独立钉值和工况绑定")
    ports, fixed = reference.get("ports"), reference.get("fixed")
    if (type(ports) is not dict or type(fixed) is not dict or
            len({lock.port for lock in authority.user_locks}) != len(authority.user_locks) or
            any(lock.requirements_sha256 != authority.reference_sha256
                or type(ports.get(lock.port)) is not dict
                or ports[lock.port].get("instances") != [lock.instance] for lock in authority.user_locks)):
        raise ValueError("参考需求和可信用户锁不一致")
    cases = {case.requirements_sha256: case for case in authority.cases}
    if len(cases) != len(authority.cases):
        raise ValueError("方案证据绑定有歧义")
    return cases


def _actions_by_mode(authority, requests):
    modes = {}
    for request in requests:
        scope = request.action.scope
        if (type(scope) is not boundary.ActionScope or
                (scope.project_id, scope.revision) != (authority.project_id, authority.revision)
                or not _label(scope.mode)):
            raise ValueError("边界动作未绑定同一工程版本工况")
        modes.setdefault(scope.mode, []).append(request)
    return modes


def _lock_changes(spec, reference, locks, modes):
    ports, fixed = spec.get("ports"), spec.get("fixed")
    changes = []
    if type(ports) is not dict or type(fixed) is not dict or modes is None:
        return None
    for key in sorted(reference["fixed"]):
        if key not in fixed or canonical(fixed[key]) != canonical(reference["fixed"][key]):
            changes.append(dict(reason="fixed_pad_changed", pad=key))
    for lock in sorted(locks, key=lambda item: item.port):
        target = ports.get(lock.port)
        if type(target) is not dict or target.get("instances") != [lock.instance]:
            changes.append(dict(reason="locked_instance_changed", port=lock.port))
            continue
        if canonical(target) != canonical(reference["ports"][lock.port]):
            changes.append(dict(reason="locked_interface_changed", port=lock.port))
        active = {mode for mode, names in modes.items() if lock.port in names}
        original = {mode for mode, names in reference["modes"].items() if lock.port in names}
        if active != original:
            changes.append(dict(reason="locked_modes_changed", port=lock.port))
    return tuple(changes)


def _resource(spec, library, signature, changes, registered, authority, library_ok, budget):
    if changes:
        return dict(status="REJECT", reason="user_lock_violation", lock_changes=changes, analysis=None)
    if changes is None or signature is None:
        return dict(status="UNKNOWN", reason="unverified_candidate_shape", lock_changes=(), analysis=None)
    if not library_ok:
        return dict(status="UNKNOWN", reason="library_source_unverified", lock_changes=(), analysis=None)

    # 不自行把参考锁重新签成新需求摘要。只有独立登记和同一原锁才能进 B01。
    locks = registered.locks if registered is not None else (
        authority.user_locks if signature == authority.reference_sha256 else ())
    if ({_identity(lock) for lock in locks} != {_identity(lock) for lock in authority.user_locks}
            or len(locks) != len(authority.user_locks)
            or any(lock.requirements_sha256 != signature for lock in locks)):
        return dict(status="UNKNOWN", reason="candidate_lock_binding_unverified", lock_changes=(), analysis=None)
    try:
        analysis = resource_conflicts.analyze(spec, library, locks=locks, budget=budget)
    except (KeyError, TypeError, ValueError, AttributeError, RecursionError):
        return dict(status="UNKNOWN", reason="resource_contract_unverified", lock_changes=(), analysis=None)
    return dict(status=analysis["status"], reason=analysis["reason"], lock_changes=(), analysis=analysis)


def _boundaries(limits, authority, common, extra, modes):
    observed = modes if modes is not None else {}
    by_mode = _actions_by_mode(authority, extra)
    output = []
    for mode in sorted(observed.keys() | common.keys() | by_mode.keys()):
        requests = (*common.get(mode, ()), *by_mode.get(mode, ()))
        # 没有共同要求或候选工况，不给完整可比结论。已获权的边界动作
        # 仍独立预检，避免资源证据不足吞掉已经能证实的边界拒绝。
        reason = ("required_mode_not_in_candidate" if mode not in observed else
                  "required_boundary_actions_missing" if not common.get(mode) else None)
        explained = None
        states = set()
        if requests:
            scope = boundary.ActionScope(authority.project_id, authority.revision, mode)
            explained = boundary_questions.project(limits, scope, requests)
            states = {action["status"] for action in explained["actions"]}
        status = ("REJECT" if "REJECT" in states else "UNKNOWN" if reason is not None else
                  "HOLD" if "HOLD" in states else "COMPARABLE")
        output.append(dict(mode=mode, status=status, reason=reason, explanation=explained))
    return tuple(output)


def compare(limits, library, candidates, *, authority, budget=10000):
    """同源、同权并列给出软件资源可行性和按工况的边界待决项。"""
    if (type(authority) is not ComparisonAuthority or type(limits) is not boundary.Boundary
            or (limits.project_id, limits.revision) != (authority.project_id, authority.revision)
            or type(library) is not dict or not _typed(candidates, Candidate)
            or not candidates or len({case.candidate_id for case in candidates}) != len(candidates)
            or type(budget) is not int or budget < 0):
        raise ValueError("需要同一授权边界、有限资源库和具名候选")
    reference, lib = deepcopy(authority.reference_requirements), deepcopy(library)
    registry = _contract(reference, authority)
    common = _actions_by_mode(authority, authority.required_actions)
    library_ok = _library_matches(lib, authority)

    rows = []
    for candidate in candidates:
        spec = deepcopy(candidate.requirements)
        signature, modes = _digest(spec), _modes(spec)
        registered = registry.get(signature)
        # 无法形成原始需求摘要时不解析其候选细节。
        changes = None if signature is None else _lock_changes(spec, reference, authority.user_locks, modes)
        extra = registered.extra_actions if registered is not None else ()
        bounds = _boundaries(limits, authority, common, extra, modes)
        resource = _resource(spec, lib, signature, changes, registered, authority, library_ok, budget)
        states = {row["status"] for row in bounds}
        if resource["status"] in ("REJECT", "FAIL") or "REJECT" in states:
            status = "BLOCKED"
        elif resource["status"] != "PASS" or not bounds or "UNKNOWN" in states:
            status = "UNKNOWN"
        elif "HOLD" in states:
            status = "PENDING_CONFIRMATION"
        else:
            status = "FEASIBLE_IN_SCOPE"
        rows.append(dict(candidate_id=candidate.candidate_id, author=candidate.author, requirements_sha256=signature,
                         status=status, resource=resource, boundary_by_mode=bounds))
    return dict(project_id=authority.project_id, revision=authority.revision, library_binding_verified=library_ok,
                candidates=tuple(rows), authorizes_execution=False, authorizes_lock_change=False)
