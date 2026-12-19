"""Explain a static dispatch budget conflict without scheduling or waiving a rule.

The trusted caller supplies the same whole-plan grants and execution groups as
shared_dispatch_budget. Only uncovered hard checks can support these witnesses;
optional dispatch pressure and missing evidence are reported separately.
"""
from collections import defaultdict
from dataclasses import dataclass

from . import shared_dispatch_budget as shared
from .verification_queue import Request


@dataclass(frozen=True)
class _Work:
    plan: str
    key: tuple[str, str]
    obj: str
    estimate: int
    request: Request | None = None

    @property
    def order(self):
        return self.plan, self.key

    def ref(self):
        return dict(plan=self.plan, check_id=self.key[0], scope=self.key[1], object_id=self.obj,
                    estimate_micros=self.estimate)


def _key(row):
    return row["target"].check_id, row["target"].scope


def _minimum(items, measure, cap):
    """Smallest prefix by descending nonnegative weight; no global scheduling claim."""
    subset, observed = [], 0
    for row in sorted(items, key=lambda item: (-measure(item), item.order)):
        subset.append(row)
        observed += measure(row)
        if observed > cap:
            return tuple(sorted(subset, key=lambda item: item.order)), observed
    return (), None


def _witness(axis, cap, lower, subset):
    return dict(axis=axis, limit=cap, lower=lower, contributors=tuple(row.ref() for row in subset))


_AXES = (
    ("calls", "calls_lower", "max_calls"),
    ("estimate_micros", "estimate_lower_micros", "max_cost_micros"),
)
_BLOCKED_BUDGET = frozenset(("over_call_budget", "over_cost_budget", "over_per_check_budget"))


def _weight(axis, work):
    return 1 if axis == "calls" else work.estimate


def _local(name, source, observed):
    candidates = {req.key: req for req in (*observed["auto_candidates"], *observed["manual_candidates"])}
    exclusions = {_key(row): row for row in (*observed["exclusions"], *observed["manual_pending"])}
    prefs = {p.target: p for p in source.preferences}
    eligible, planned, witnesses, gaps = [], [], [], []
    for needed in sorted(observed["coverage_gaps"], key=_key):
        if not needed["hard"]:
            continue
        key = _key(needed)
        req = candidates.get(key)
        if req is not None:
            work = _Work(name, key, needed["object_id"], req.estimate_micros, req)
            eligible.append(work)
            planned.append(work)
            continue
        excluded = exclusions.get(key)
        reason = excluded["reason"] if excluded else "planning_evidence_missing"
        pref = prefs.get(needed["target"])
        if reason in _BLOCKED_BUDGET and pref is not None and type(pref.estimate_micros) is int:
            work = _Work(name, key, needed["object_id"], pref.estimate_micros)
            if reason == "over_per_check_budget":
                witnesses.append(_witness("per_check_estimate_micros", pref.budget_micros,
                                          pref.estimate_micros, (work,)))
            else:
                # The real planner reached this aggregate budget test after
                # all earlier activation, trigger and per-check tests passed.
                eligible.append(work)
        else:
            gaps.append(dict(plan=name, check_id=key[0], scope=key[1], object_id=needed["object_id"],
                             reason=reason))
    for axis, _, cap_field in _AXES:
        cap = getattr(source.budget, cap_field)
        subset, lower = _minimum(eligible, lambda row: _weight(axis, row), cap)
        if subset:
            witnesses.append(_witness(axis, cap, lower, subset))
    incomplete = bool(gaps or observed["unmatched_preferences"] or observed["unused_triggers"]
                      or observed["upstream_status"] != "COMPILED")
    return dict(plan=name, witnesses=tuple(witnesses), evidence_gaps=tuple(gaps),
                upstream_gate=observed["upstream_gate"], incomplete=incomplete), tuple(planned)


def _present_queue(plan, grant):
    queue = grant.queue
    if queue is None or queue._gap or plan.route.runtime_epoch is not None:
        return None
    # Equality of two display namespaces is not identity. A separately
    # granted actual queue must also still match this exact observed plan.
    if (queue.snapshot, queue.generation, queue._namespace, queue._scene_ref) != (
            plan.source.view.facts, plan.source.generation, plan.route.queue_namespace, plan.route.scene):
        return None
    return queue


def _independent_units(group, admitted, grants, planned):
    # This proposes a short set of original candidate occurrences. Each
    # distinct complete route/request cohort forces at least one operation;
    # identical occurrences need actual independently bound distinct queues
    # to force more. The true shared reducer rechecks the witness below.
    requests = defaultdict(dict)
    unbound = {}
    for name in sorted(set(group.members) & admitted.keys()):
        plan, _ = admitted[name]
        queue = _present_queue(plan, grants[name])
        for row in sorted(planned[name], key=lambda item: item.order):
            cohort = plan.route, shared.request_fingerprint(row.request)
            if queue is None:
                unbound.setdefault(cohort, row)
            else:
                requests[cohort].setdefault(queue, row)
    return tuple(work for choices in requests.values() for work in choices.values()) + tuple(
        work for cohort, work in unbound.items() if cohort not in requests)


def _check_shared_witness(group, authority, admitted, grants, subset):
    # Keep the original grants, Group, source plans, and admitted immutable
    # request values. Mask unrelated candidate occurrences only for this
    # local counterfactual proof of the existing reducer's lower bound.
    selected = defaultdict(set)
    for row in subset:
        selected[row.plan].add(row.key)
    proof = {}
    for name, keys in selected.items():
        plan, observed = admitted[name]
        cut = {field: tuple(req for req in observed[field] if req.key in keys)
               for field in ("auto_candidates", "manual_candidates")}
        proof[name] = plan, observed | cut
    return shared._group(group, authority, proof, grants)


def explain(plans, *, authority: shared.Authority):
    """Return small witnesses within one authorized window at a time.

    Lower-bound witnesses can survive missing adjacent material. No witness
    does not mean all obligations are covered or a dispatch is authorized.
    Shared witnesses use already selected candidates only; local exclusions
    are not invented as new operations in the shared budget.
    """
    upstream = shared.evaluate(plans, authority=authority)
    empty = dict(status="UNKNOWN", dispatch_forecast=upstream["status"], plans=(), groups=(),
                 authorizes_dispatch=False, authorizes_reservation=False, actual_spend_micros=None)
    if not authority.validity.active(authority.at):
        return empty
    admitted, grants = shared._read_plans(plans, authority)
    local, planned = {}, {}
    for name, (plan, observed) in sorted(admitted.items()):
        local[name], planned[name] = _local(name, plan.source, observed)

    visible_groups = []
    unresolved = not authority.exhaustive or upstream["status"] == "UNKNOWN"
    upstream_groups = {group["group"]: group for group in upstream["groups"]}
    for group in sorted(authority.groups, key=lambda item: item.group_id):
        summary = upstream_groups[group.group_id]
        if not set(group.members) & admitted.keys():
            # A group containing only unverified plans cannot reveal which
            # plans were supplied or what those plans would have cost.
            unresolved |= bool(group.members) or not group.complete
            continue
        incomplete = (not group.complete or summary["status"] == "UNKNOWN" or any(
            name not in admitted or local[name]["incomplete"] or
            grants[name].queue is not None and _present_queue(admitted[name][0], grants[name]) is None
            for name in group.members))
        units = _independent_units(group, admitted, grants, planned)
        witnesses = []
        for axis, lower_field, cap_field in _AXES:
            cap = getattr(authority.budget, cap_field)
            subset, lower = _minimum(units, lambda row: _weight(axis, row), cap)
            if not subset:
                continue
            actual_lower = summary[lower_field]
            verified = _check_shared_witness(group, authority, admitted, grants, subset)[lower_field]
            if type(actual_lower) is int and lower <= actual_lower and verified == lower:
                witnesses.append(_witness(axis, cap, lower, subset))
            else:
                incomplete = True
        visible_groups.append(dict(group=group.group_id, dispatch_forecast=summary["status"],
                                   witnesses=tuple(witnesses), incomplete=incomplete))
        unresolved |= incomplete
    has_witness = any(plan["witnesses"] for plan in local.values()) or any(g["witnesses"] for g in visible_groups)
    status = "PRESSURE" if has_witness else "UNKNOWN" if unresolved else "NO_PRESSURE_WITNESSED"
    return empty | dict(status=status, plans=tuple(local.values()), groups=tuple(visible_groups))
