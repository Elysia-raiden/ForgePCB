"""只读说明两个锁定接口的资源争用；唯一分配判定器是 resources.solve。

原始锁来源与候选放宽由可信调用方分别给出。不读取来源、不签发权限；
备选只是当前有限资源库下已复验的假设，不是工程修改或固件/制造通过。
"""
from copy import deepcopy
from dataclasses import asdict, dataclass
import re

from . import resources
from .project import digest
from .source_checks import Source


@dataclass(frozen=True)
class PortLock:
    """对当前需求中的单一接口实例，提供独立已核原件及定位。"""
    port: str
    instance: str
    requirements_sha256: str
    source: Source
    locator: str

    def __post_init__(self):
        resources.named(self.port)
        resources.named(self.instance)
        if (type(self.requirements_sha256) is not str
                or not re.fullmatch("[0-9a-f]{64}", self.requirements_sha256)
                or type(self.source) is not Source or type(self.locator) is not str or not self.locator.strip()):
            raise ValueError("锁需绑定已固定需求与独立原件位置")


@dataclass(frozen=True)
class AllowedChange:
    """仅允许复算这条精确锁的一种替代实例，不批准改写原工程。"""
    lock: PortLock
    instance: str

    def __post_init__(self):
        if type(self.lock) is not PortLock:
            raise ValueError("备选需绑定待调整的原锁")
        if resources.named(self.instance) == self.lock.instance:
            raise ValueError("备选实例必须与原锁不同")


def _conflicts(spec, library, locks, report):
    # 只翻译求解器确实报告的两个锁 owner；不把候选试探、固定焊盘或单侧原因
    # 包装成双锁结论。角色/物理焊盘仍由同一个库检查入口解析。
    roles = resources.capabilities(library)
    sides = {}
    for lock in locks:
        for role, mux in roles[lock.instance].items():
            owner = f"{lock.port}:{lock.instance}.{role}@{mux['gpio']}"
            sides[owner] = dict(
                port=lock.port, instance=lock.instance, role=role,
                net=spec["ports"][lock.port]["signals"][role], **mux,
                lock_evidence=dict(source=asdict(lock.source), locator=lock.locator),
                pin_evidence=dict(source=deepcopy(library["source"]), library_sha256=report["library"],
                                  mux_locator=f"/functions/{lock.instance}/{role}",
                                  pad_locator=f"/pads/{mux['pad']}"),
            )
    conflicts = []
    for row in report["rejected"]:
        left, right = sides.get(row["first"]), sides.get(row["second"])
        if (row["code"] != "pad" or left is None or right is None or left["port"] == right["port"]
                or left["pad"] != row["resource"] or right["pad"] != row["resource"]):
            continue
        conflicts.append(dict(pad=row["resource"], sides=tuple(sorted((left, right), key=lambda v: v["port"])),
                              solver_witness=dict(row)))
    return tuple(sorted(conflicts, key=lambda row: (
        row["pad"], tuple((side["port"], side["role"]) for side in row["sides"]))))


def analyze(spec, library, *, locks=(), allowed=(), budget=10000):
    """双锁诊断与单侧复算共享一次候选访问预算。

    两条锁每条必须匹配原始 singleton 候选与独立来源。非该范围或预算
    不足时给 UNKNOWN，不推断其他冲突对象或未声明备选。证实的基线
    冲突不会因后续备选探索预算不足而消失，备选状态独立记录。
    completed_attempts 只记真实回包访问数；accounted_attempt_budget 另含
    耗尽调用预扣的剩余额，不把无法回读的计数写成实际访问数。
    """
    if type(budget) is not int or budget < 0:
        raise ValueError("需要非负整数候选预算")
    if type(locks) is not tuple or any(type(lock) is not PortLock for lock in locks):
        raise ValueError("需要明确的接口锁元组")
    if type(allowed) is not tuple or any(type(item) is not AllowedChange for item in allowed):
        raise ValueError("备选只能来自明示调整范围")
    if len(set(allowed)) != len(allowed) or any(item.lock not in locks for item in allowed):
        raise ValueError("备选重复或未绑定这次输入的原锁")

    requirements_sha256 = digest(spec)
    answer = dict(status="UNKNOWN", reason="missing_lock_evidence", conflicts=(), baseline=None,
                  alternatives=(), alternatives_status="NOT_REQUESTED",
                  requirements=requirements_sha256, library=digest(library),
                  budget=dict(limit=budget, completed_attempts=0, accounted_attempt_budget=0,
                              exhausted=False))
    if len(locks) != 2 or locks[0].port == locks[1].port:
        return answer
    if (locks[0].source.sha256 == locks[1].source.sha256
            or locks[0].source.reference == locks[1].source.reference):
        return answer | dict(reason="lock_sources_not_independent")
    ports = spec.get("ports") if type(spec) is dict else None
    if (type(ports) is not dict or any(lock.requirements_sha256 != requirements_sha256
                                     or type(ports.get(lock.port)) is not dict
                                     or ports[lock.port].get("instances") != [lock.instance]
                                     for lock in locks)):
        return answer | dict(reason="lock_binding_mismatch")

    accounting = answer["budget"]

    def solve(candidate):
        remaining = budget - accounting["accounted_attempt_budget"]
        if remaining == 0:
            accounting["exhausted"] = True
            return None, "not_evaluated_budget"
        try:
            observed = resources.solve(candidate, library, budget=remaining)
        except RecursionError:
            raise
        except RuntimeError:
            # 耗尽时没有实际访问计数回包。保守扣完已交给本次调用的剩余额，
            # 不把其当作有据访问数，也不再将同一额度交给后续备选。
            accounting.update(accounted_attempt_budget=budget, exhausted=True)
            return None, "search_budget"
        accounting["completed_attempts"] += observed["attempts"]
        accounting["accounted_attempt_budget"] += observed["attempts"]
        return observed, None

    baseline, _ = solve(spec)
    if baseline is None:
        return answer | dict(reason="search_budget")
    answer.update(baseline=baseline)
    if baseline["status"] == "PASS":
        return answer | dict(status="PASS", reason="assignment_found")

    conflicts = _conflicts(spec, library, locks, baseline)
    if not conflicts:
        return answer | dict(reason="dual_lock_conflict_not_observed")
    answer.update(status="FAIL", reason="locked_pad_contention", conflicts=conflicts)

    trials = []
    for change in sorted(allowed, key=lambda row: (row.lock.port, row.instance)):
        if accounting["accounted_attempt_budget"] == budget:
            accounting["exhausted"] = True
            trials.append(dict(port=change.lock.port, before=change.lock.instance, proposed=change.instance,
                               status="UNKNOWN", reason="not_evaluated_budget"))
            continue
        if change.instance not in library["functions"]:
            # 未声明的原生复用实例不是可证明的工况，不改网名、脚号或其他锁猜测。
            trials.append(dict(port=change.lock.port, before=change.lock.instance, proposed=change.instance,
                               status="UNKNOWN", reason="instance_not_in_library"))
            continue
        candidate = deepcopy(spec)
        candidate["ports"][change.lock.port]["instances"] = [change.instance]
        trial = dict(port=change.lock.port, before=change.lock.instance, proposed=change.instance,
                     requirements=digest(candidate))
        try:
            observed, reason = solve(candidate)
        except ValueError:
            trial.update(status="UNKNOWN", reason="candidate_outside_contract")
        else:
            if observed is None:
                trial.update(status="UNKNOWN", reason=reason)
            else:
                trial.update(status=observed["status"], report=observed)
        trials.append(trial)
    if trials:
        answer.update(alternatives=tuple(trials),
                      alternatives_status="UNKNOWN" if any(t["status"] == "UNKNOWN" for t in trials)
                      else "COMPLETE")
    return answer
