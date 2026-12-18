"""Y01：把 R00 动作预检投影为待确认边界、证据缺口和可继续的比较。

可信调用方提供当前工程边界、同工程/修订/工况的动作及可选加严依赖。
来源是可信调用方已获准使用的本地引用，不在这里签发权限、读取引用或接受自报预检。
"""
from dataclasses import dataclass

from . import boundary
from .project import digest


def _text(value):
    return type(value) is str and bool(value.strip())


@dataclass(frozen=True)
class ActionRequest:
    action_id: str
    action: boundary.Action
    require: tuple[tuple[str, str], ...] = ()

    def __post_init__(self):
        if (not _text(self.action_id) or not isinstance(self.action, boundary.Action)
                or type(self.require) is not tuple):
            raise ValueError("需要具名 R00 动作和可选的加严依赖")


def _origin(fact):
    if fact is None:
        return None
    return {k: fact[k] for k in ("source", "decider", "state", "trigger", "confirm_by")}


def _cost_evidence(report):
    pending = report["pending_inputs"]
    if not pending:
        return ()
    # 由真实 preflight 接纳后才有当前 cost；不回显过期/错配的依据来源。
    cost = report["cost"]
    basis = report["cost_basis"] if cost is not None else None
    basis_key = digest(basis) if basis is not None else None
    quoted_items = {item["material"]: item for item in cost["items"]} if basis is not None else {}
    needs = []
    basis_gaps = tuple(sorted(key for key in pending
                              if key == "cost_basis" or key.startswith("cost_basis:")))
    if basis_gaps:
        needs.append((None, dict(input="cost_basis", reasons=basis_gaps, source=None)))
    for key in sorted(set(pending) - set(basis_gaps)):
        category, _, material = key.partition(":")
        binding = None
        if basis_key is not None:
            if category == "quote":
                binding = (basis_key,)
            elif category == "fees":
                binding = (basis_key, cost["fees"]["as_of"])
            elif category == "price":
                item = quoted_items[material]
                # 已读到报价但没有覆盖实际采购档位。不同档位或报价版本
                # 不能仅凭共用来源引用合并；这些计价数据不返回。
                binding = (basis_key, digest(item["quote"]), item["buy"])
        # CostBasis 覆盖报价/费用而不证明库存来源；未绑定一律按动作分开。
        source = basis["source"] if binding is not None else None
        needs.append((binding, dict(input=key, reasons=(key,), source=source)))
    return tuple(needs)


def project(limits, scope, requests):
    """真实预检每个动作一次；只对未被拒绝且能影响动作的边界提出待决项。

    可继续仅指该动作当前可以比较/审查，不是写入、复用、发布、采购或投板许可。
    原 R00 的 HOLD 和 REJECT 不提升，即使问题已列出或另一个无关动作可继续。
    """
    if (type(limits) is not boundary.Boundary or type(scope) is not boundary.ActionScope
            or not all(_text(s) for s in (scope.project_id, scope.revision, scope.mode))
            or (scope.project_id, scope.revision) != (limits.project_id, limits.revision)
            or type(requests) is not tuple or not requests
            or any(type(req) is not ActionRequest for req in requests)):
        raise ValueError("需要同工程、版本、工况的当前边界和显式动作列表")
    by_id = {req.action_id: req for req in requests}
    if len(by_id) != len(requests) or any(type(req.action.scope) is not boundary.ActionScope
                                        or req.action.scope != scope for req in requests):
        raise ValueError("动作标识重复或动作不在当前工程、版本、工况")

    decisions, evidence_requests, actions, can_continue = {}, {}, [], []
    for action_id, req in sorted(by_id.items()):
        report = boundary.preflight(limits, req.action, require=req.require)
        status = report["status"]
        blockers, pending = [], []
        exposure_pending = any(dep["status"] == "HOLD" and "interface_exposure" in dep["reasons"]
                               for dep in report["dependencies"])
        for dep in report["dependencies"]:
            key = dep["group"], dep["key"]
            reasons = tuple(dep["reasons"])
            origin = _origin(dep["fact"])
            if dep["status"] == "REJECT":
                blockers.append(dict(kind="confirmed_boundary", dependency=key,
                                     reasons=reasons, origin=origin))
            elif dep["status"] == "HOLD":
                # 上游可为“建议外露”列出条件依赖；先确认暴露事实。
                # 调用方单独加严的依赖仍必须问，不能用这一层删去。
                contingent = exposure_pending and all(r.startswith("external_interface:") for r in reasons)
                pending.append(dict(dependency=key, origin=origin, reasons=reasons, conditional=contingent))
                if status == "HOLD" and not contingent:
                    identity = key, tuple(origin.items()) if origin is not None else ()
                    decision = decisions.setdefault(identity, dict(
                        dependency=key, kind="confirm_boundary" if origin else "declare_boundary",
                        origin=origin, affected_actions=[]))
                    decision["affected_actions"].append(dict(action_id=action_id, reasons=reasons))

        notes = []
        economics = report["dimensions"]["economic"]
        if report["cost"] is not None:
            if report["cost"]["status"] == "REJECT":
                blockers.append(dict(kind="hard_budget", dependency=("economic", "hard_limit"),
                                     reasons=("known_spend_exceeds_hard_limit",),
                                     origin=_origin(economics["hard_limit"])))
            if report["cost"]["target_exceeded"] is True:
                notes.append(dict(kind="soft_target_exceeded", dependency=("economic", "target"),
                                  origin=_origin(economics["target"])))
        needed = _cost_evidence(report)
        if status == "HOLD":
            for binding, item in needed:
                identity = item["input"], binding, action_id if binding is None else None
                entry = evidence_requests.setdefault(identity, item | dict(affected_actions=[]))
                entry["affected_actions"].append(action_id)
        if status == "COMPARABLE":
            can_continue.append(action_id)
        actions.append(dict(action_id=action_id, action=report["action"], status=status,
                            blockers=tuple(blockers), pending_boundaries=tuple(pending),
                            evidence_needed=tuple(row for _, row in needed), notices=tuple(notes),
                            authorizes_execution=report["authorizes_execution"]))

    questions = tuple(decision | dict(affected_actions=tuple(decision["affected_actions"]))
                      for decision in sorted(decisions.values(), key=lambda decision: decision["dependency"]))
    evidence_needed = tuple(item | dict(affected_actions=tuple(item["affected_actions"]))
                            for item in evidence_requests.values())
    return dict(project_id=scope.project_id, revision=scope.revision, mode=scope.mode, actions=tuple(actions),
                questions=questions, evidence_needed=evidence_needed, can_continue=tuple(can_continue),
                authorizes_execution=False)
