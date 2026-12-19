"""Z01: bounds on planned calls for authoritatively declared execution groups.

Each group is one feasible set of coexecuting *plans* in the same accounting
window. Work charged to that same window belongs together even if it runs
sequentially. Exhaustiveness means the sets cover every allowed alternative;
it does not mean the plans have run. The local trusted caller supplies complete
whole-plan grants and its actual queue observations, and serializes queue
access. No budget, rule obligation, dispatch or accounting state is changed.
"""
from collections import defaultdict
from dataclasses import asdict, dataclass
import re

from . import check_plan, plan_queue_audit
from .check_plan_delta import PlanInput
from .project import digest
from .verification_queue import Request, VerificationQueue


def _text(value):
    return type(value) is str and bool(value) and value == value.strip()


def _hex(value):
    return type(value) is str and re.fullmatch("[0-9a-f]{64}", value) is not None


def _ids(values):
    return (type(values) is tuple and all(_text(item) for item in values)
            and len(values) == len(set(values)))


def _rows(values, cls):
    return type(values) is tuple and all(type(item) is cls for item in values)


@dataclass(frozen=True)
class Window:
    start: int
    end: int
    withdrawn: bool = False

    def __post_init__(self):
        if (type(self.start) is not int or type(self.end) is not int or not 0 <= self.start < self.end
                or type(self.withdrawn) is not bool):
            raise ValueError("需要可信有效期及撤回状态")

    def active(self, at):
        return not self.withdrawn and self.start <= at < self.end


@dataclass(frozen=True)
class Account:
    project: str
    revision: str
    pool: str
    currency: str
    purpose: str

    def __post_init__(self):
        if not all(_text(v) for v in (self.project, self.revision, self.pool, self.currency, self.purpose)):
            raise ValueError("需要同一工程版本、预算池、币种和用途")


@dataclass(frozen=True)
class Route:
    mode: str
    domain: str
    scene: str
    role: str
    queue_namespace: str
    runtime_epoch: int | None = None

    def __post_init__(self):
        if (self.domain not in ("logical", "native")
                or not all(_text(v) for v in (self.mode, self.scene, self.role, self.queue_namespace))
                or (self.runtime_epoch is not None and
                    (type(self.runtime_epoch) is not int or self.runtime_epoch < 1))):
            raise ValueError("需要明确的工况、现场、角色和任务运行代次")


@dataclass(frozen=True, repr=False)
class Plan:
    plan_id: str
    account: Account
    route: Route
    source: PlanInput

    def __post_init__(self):
        if (not _text(self.plan_id) or type(self.account) is not Account or type(self.route) is not Route
                or type(self.source) is not PlanInput):
            raise ValueError("需要实际检查计划及明确的账务和作用域")


@dataclass(frozen=True, repr=False)
class Grant:
    """A current disclosure grant to the complete independently fixed plan.

    Partial permission to a plan cannot establish its whole-plan estimate:
    candidate selection is coupled by the local budget. Pass a separate
    independently authorized plan, not a redaction of a mixed plan. A
    confirmed merge also requires the caller's independently bound actual
    queue for each plan; an identical namespace is not a live run identity.
    """
    plan_id: str
    account: Account
    route: Route
    input_sha256: str
    validity: Window
    queue: VerificationQueue | None = None

    def __post_init__(self):
        if (not _text(self.plan_id) or type(self.account) is not Account
                or type(self.route) is not Route or not _hex(self.input_sha256)
                or type(self.validity) is not Window
                or (self.queue is not None and type(self.queue) is not VerificationQueue)):
            raise ValueError("需要真实计划的当前完整披露许可")


@dataclass(frozen=True)
class Group:
    group_id: str
    members: tuple[str, ...]
    complete: bool

    def __post_init__(self):
        if not _text(self.group_id) or not _ids(self.members) or type(self.complete) is not bool:
            raise ValueError("需要显式可共存组及完整性")


def request_fingerprint(request: Request):
    if type(request) is not Request:
        raise ValueError("需要完整实际检查请求")
    return digest(["shared-planned-request:1", asdict(request)])


@dataclass(frozen=True, repr=False)
class Merge:
    """Independently attested coalescence of exact member-plan occurrences.

    Bind the actual queue, its independent checkpoint, the actual shared
    job, and these exact members in this group. A queue count alone cannot
    attribute another submitter's merge to the member plans.
    """
    group_id: str
    account: Account
    members: tuple[str, ...]
    request_sha256: str
    queue: VerificationQueue
    queue_sha256: str
    job_id: str
    validity: Window

    def __post_init__(self):
        if (not _text(self.group_id) or type(self.account) is not Account
                or not _ids(self.members) or len(self.members) < 2
                or not all(_hex(v) for v in (self.request_sha256, self.queue_sha256, self.job_id))
                or type(self.queue) is not VerificationQueue or type(self.validity) is not Window):
            raise ValueError("需要实际作业、完整请求和可信合并关系")


@dataclass(frozen=True, repr=False)
class Authority:
    account: Account
    budget: check_plan.DispatchBudget
    at: int
    validity: Window
    groups: tuple[Group, ...]
    exhaustive: bool
    grants: tuple[Grant, ...]
    merges: tuple[Merge, ...] = ()

    def __post_init__(self):
        if (type(self.account) is not Account or type(self.budget) is not check_plan.DispatchBudget
                or type(self.at) is not int or self.at < 0 or type(self.validity) is not Window
                or not _rows(self.groups, Group) or not self.groups or not _ids(tuple(g.group_id for g in self.groups))
                or type(self.exhaustive) is not bool or not _rows(self.grants, Grant)
                or not _ids(tuple(g.plan_id for g in self.grants)) or not _rows(self.merges, Merge)):
            raise ValueError("需要可信工程预算、授权和已声明的执行组合")


def _project(inputs):
    return check_plan.project(inputs.view, inputs.catalog, expected_catalog_hash=inputs.expected_catalog_hash,
                              generation=inputs.generation, preferences=inputs.preferences,
                              triggered=inputs.triggered, budget=inputs.budget,
                              exceptions=inputs.exceptions, receipts=inputs.receipts)


def _read_plans(plans, authority):
    admitted = {}
    members = {name for g in authority.groups for name in g.members}
    grants = {g.plan_id: g for g in authority.grants
              if g.plan_id in members and g.account == authority.account and g.validity.active(authority.at)}
    matches = defaultdict(list)
    for plan in plans:
        grant = grants.get(plan.plan_id)
        if grant is None or plan.account != authority.account or plan.route != grant.route:
            continue
        view = plan.source.view
        if (view.facts.project_id, view.facts.revision, view.mode, view.facts.snapshot_kind) != (
                authority.account.project, authority.account.revision, grant.route.mode, grant.route.domain):
            continue
        try:
            if plan_queue_audit.plan_digest(plan.source) == grant.input_sha256:
                matches[plan.plan_id].append(plan)
        except (TypeError, ValueError, RecursionError):
            continue
    for name, rows in matches.items():
        if any(row != rows[0] for row in rows[1:]):
            continue
        try:
            admitted[name] = rows[0], _project(rows[0].source)
        except (TypeError, ValueError, RecursionError):
            continue
    return admitted, grants


def _coalesced(merge, group, cohort, authority, admitted, grants):
    if (merge.group_id != group.group_id or merge.account != authority.account
            or not merge.validity.active(authority.at)):
        return False
    if (not set(merge.members) <= cohort.keys()
            or any(grants[name].queue is not merge.queue for name in merge.members)):
        return False
    name = min(merge.members)
    plan, _ = admitted[name]
    queue, spec = merge.queue, cohort[name]
    if any(cohort[member] != spec for member in merge.members):
        return False
    if queue._scene_ref != plan.route.scene or plan.route.runtime_epoch is not None:
        # check_plan's descriptors do not attest controller runtime epochs.
        # A real epoch-tagged job needs issuance evidence beyond this proof.
        return False
    try:
        proof = plan_queue_audit.audit(plan.source, queue, authority=plan_queue_audit.Authority(
            authority.account.project, plan.route.domain, grants[name].input_sha256,
            plan.route.queue_namespace, merge.queue_sha256, (spec.key,)))
        if proof["status"] != "AUDITED":
            return False
        row, = proof["rows"]
        if row["distinct_matching_jobs"] != 1:
            return False
        job = queue.get(merge.job_id)
        return (job.request == spec and job.state == "QUEUED"
                and any(observed["job_id"] == job.job_id and observed["latest"]
                        and observed["match"] == "MATCHED_REQUEST"
                        and observed["same_job_merges"] is not None
                        and observed["same_job_merges"] >= len(merge.members) - 1 for observed in row["jobs"]))
    except (KeyError, TypeError, ValueError, RecursionError):
        return False


def _deductions(group, request_sha, cohort, authority, admitted, grants):
    proven = []
    for witness in authority.merges:
        if witness.request_sha256 == request_sha and _coalesced(witness, group, cohort, authority, admitted, grants):
            proven.append(((id(witness.queue), witness.job_id), frozenset(witness.members)))
    used, seen = set(), set()
    deducted = 0
    for job, members in sorted(set(proven), key=lambda row: (row[0], sorted(row[1]))):
        if job in seen or not used.isdisjoint(members):
            # Conflicting attributions are not proof of either discount.
            return 0
        used.update(members)
        seen.add(job)
        deducted += len(members) - 1
    return deducted


def _verdict(budget, calls_low, calls_high, cost_low, cost_high):
    if calls_low is None or cost_low is None:
        return "UNKNOWN"
    if calls_low > budget.max_calls or cost_low > budget.max_cost_micros:
        return "REJECT"
    if (calls_high is not None and cost_high is not None and calls_high <= budget.max_calls
            and cost_high <= budget.max_cost_micros):
        return "WITHIN_ESTIMATE"
    return "UNKNOWN"


def _group(group, authority, admitted, grants):
    calls_low = calls_upper = cost_low = cost_upper = unpriced = 0
    bounded = group.complete
    unplanned_required = False
    visible = group.complete and not group.members
    cohorts = defaultdict(dict)
    for name in group.members:
        if name not in admitted:
            bounded = False
            continue
        visible = True
        plan, observed = admitted[name]
        candidates = (*observed["auto_candidates"], *observed["manual_candidates"])
        for request in candidates:
            cohorts[plan.route, request_fingerprint(request)][name] = request
        ready = {r.key for r in candidates}
        unplanned_required |= any(row["hard"] and (row["target"].check_id, row["target"].scope) not in ready
                                  for row in observed["coverage_gaps"])
        unpriced += sum(row["reason"] == "missing_estimate" for row in observed["exclusions"])
        # Disabled checks and untriggered manual work do not consume this
        # *dispatch* envelope. They remain obligations, not waived checks.
        determined = ("already_covered", "disabled", "not_applicable", "missing_estimate")
        bounded &= not (observed["unmatched_preferences"] or observed["unused_triggers"] or any(
            row["hard"] and row["applicability"] != "NOT_APPLICABLE" and row["reason"] not in determined
            for row in observed["exclusions"]))
    for (_, signature), cohort in cohorts.items():
        # Exact equal requests on the same route can *possibly* be one
        # operation. Until the real same-job relationship is independently
        # witnessed count every occurrence in the upper bound.
        request = next(iter(cohort.values()))
        units = len(cohort) - _deductions(group, signature, cohort, authority, admitted, grants)
        # Explicitly different live queues cannot merge even identical
        # requests. An unbound plan is only *possibly* on an existing one.
        known_queues = {grants[name].queue for name in cohort if grants[name].queue is not None}
        minimum = max(1, len(known_queues))
        calls_low += minimum
        calls_upper += units
        cost_low += minimum * request.estimate_micros
        cost_upper += units * request.estimate_micros
    if not visible:
        calls_low = cost_low = unplanned_required = None
    calls_high = calls_upper + unpriced if bounded else None
    cost_high = cost_upper if bounded and not unpriced else None
    return dict(group=group.group_id, status=_verdict(authority.budget, calls_low, calls_high, cost_low, cost_high),
                calls_lower=calls_low, calls_upper=calls_high,
                estimate_lower_micros=cost_low, estimate_upper_micros=cost_high,
                visible_required_not_planned=unplanned_required)


def evaluate(plans, *, authority: Authority):
    """Forecast over known possible groups, never a charge or dispatch decision."""
    if not _rows(plans, Plan) or type(authority) is not Authority:
        raise ValueError("需要真实计划和独立可信的预算声明")
    empty = dict(status="UNKNOWN", groups=(), calls_lower=None, calls_upper=None,
                 estimate_lower_micros=None, estimate_upper_micros=None, currency=None, actual_spend_micros=None,
                 authorizes_dispatch=False, authorizes_reservation=False)
    if not authority.validity.active(authority.at):
        return empty
    admitted, grants = _read_plans(plans, authority)
    results = tuple(_group(group, authority, admitted, grants)
                    for group in sorted(authority.groups, key=lambda g: g.group_id))
    def lower(field):
        return max((group[field] for group in results if group[field] is not None), default=None)

    low_count, low_cost = lower("calls_lower"), lower("estimate_lower_micros")

    def upper(field):
        values = [group[field] for group in results]
        return max(values) if authority.exhaustive and all(v is not None for v in values) else None

    high_count, high_cost = upper("calls_upper"), upper("estimate_upper_micros")
    return empty | dict(status=_verdict(authority.budget, low_count, high_count, low_cost, high_cost),
                        groups=results, currency=authority.account.currency, calls_lower=low_count,
                        calls_upper=high_count, estimate_lower_micros=low_cost, estimate_upper_micros=high_cost)
