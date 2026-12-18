"""Z01/Z03: compare a fixed check plan with actual VerificationQueue delivery.

Trusted upstream pins plans, a namespaced live queue observation, optional
original issuance records and the exact check scope to disclose. The queue's
caller continues to serialize access. This service does not claim, retry, cancel,
release budget, sign a receipt or change the engineering gate.
"""
from collections import Counter
from dataclasses import asdict, dataclass, replace
import re

from . import check_plan
from .check_plan_delta import PlanInput
from .project import digest
from .verification_queue import Request, VerificationQueue


def _text(value):
    return type(value) is str and bool(value.strip())


def _hex(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def plan_digest(inputs: PlanInput):
    if type(inputs) is not PlanInput:
        raise ValueError("需要真实检查计划的原始输入")
    return digest(["plan-queue-input:1", asdict(inputs)])


def _capture(queue):
    # The queue's public latest() intentionally omits replaced and old jobs.
    # Take the actual immutable job observations in queue creation order.
    return (queue._namespace, queue._scene_ref, queue.snapshot, queue.generation, queue._gap,
            tuple(queue._jobs.values()), dict(queue._latest))


def _queue_digest(capture):
    namespace, scene, snapshot, generation, gap, jobs, latest = capture
    return digest(["plan-queue-observation:1", namespace, scene, asdict(snapshot), generation, gap,
                   [asdict(j) for j in jobs], sorted(latest.items())])


def queue_checkpoint(queue: VerificationQueue):
    """For a trusted observer to pin; the digest alone does not authenticate a queue."""
    if type(queue) is not VerificationQueue or not _text(queue._namespace):
        raise ValueError("需要已标识的真实验证队列")
    return _queue_digest(_capture(queue))


@dataclass(frozen=True)
class Issued:
    """Trusted original issuance, tied to the complete request AND actual job ID.

    For a consumed manual trigger, plan is the actual previously authorized
    input including its trigger and budget. Do not derive this record from the
    queue under review. A receipt is neither a plan nor evidence of permission.
    """
    job_id: str
    plan: PlanInput
    request: Request

    def __post_init__(self):
        if not _hex(self.job_id) or type(self.plan) is not PlanInput or type(self.request) is not Request:
            raise ValueError("需要固定实际作业和原始完整派发描述")

    @property
    def fingerprint(self):
        return digest(["plan-queue-issued:1", self.job_id, plan_digest(self.plan), asdict(self.request)])


@dataclass(frozen=True)
class Authority:
    """Independently fixed records, not a permission issued from these inputs.

    checks are exact (check_id, scope) disclosure tuples. Whole-plan upstream
    gate/status are included, but no other check details or receipt bodies.
    """
    project_id: str
    domain: str
    plan_sha256: str
    queue_namespace: str
    queue_sha256: str
    checks: tuple[tuple[str, str], ...]
    issued_sha256: tuple[str, ...] = ()

    def __post_init__(self):
        if (not _text(self.project_id) or self.domain not in ("logical", "native")
                or not _hex(self.plan_sha256) or not _text(self.queue_namespace)
                or not _hex(self.queue_sha256) or type(self.checks) is not tuple
                or any(type(k) is not tuple or len(k) != 2 or not all(_text(v) for v in k) for k in self.checks)
                or len(set(self.checks)) != len(self.checks)
                or type(self.issued_sha256) is not tuple or not all(_hex(k) for k in self.issued_sha256)
                or len(set(self.issued_sha256)) != len(self.issued_sha256)):
            raise ValueError("需要可信计划、队列快照和精确可披露的检查作用域")


def _project(plan):
    return check_plan.project(plan.view, plan.catalog, expected_catalog_hash=plan.expected_catalog_hash,
                              generation=plan.generation, preferences=plan.preferences,
                              triggered=plan.triggered, budget=plan.budget, exceptions=plan.exceptions,
                              receipts=plan.receipts)


def _candidates(projected):
    return {r.key: (execution, r) for field, execution in (
        ("auto_candidates", "AUTO"), ("manual_candidates", "MANUAL")) for r in projected[field]}


def _key(row):
    return row["target"].check_id, row["target"].scope


def _scope(inputs):
    fact = inputs.view.facts
    return fact.project_id, fact.snapshot_kind


def _preferences(inputs, projected):
    unmatched = set(projected["unmatched_preferences"])
    return {(p.target.check_id, p.target.scope): p for p in inputs.preferences if p.target not in unmatched}


def _verified_issuance(issued, by_id, authority):
    allowed = set(authority.checks)
    verified, memo = {}, {}
    for record in issued:
        job = by_id.get(record.job_id)
        if (job is None or job.request != record.request or job.request.key not in allowed
                or _scope(record.plan) != (authority.project_id, authority.domain)):
            continue
        anchor = plan_digest(record.plan)
        if anchor not in memo:
            try:
                original = _project(record.plan)
                memo[anchor] = (_candidates(original), _preferences(record.plan, original))
            except (ValueError, TypeError, RecursionError):
                memo[anchor] = ({}, {})
        candidates, prefs = memo[anchor]
        candidate = candidates.get(job.request.key)
        if candidate is None:
            continue
        execution, canonical = candidate
        # Only trusted issuance can supply the controller's runtime epoch.
        # All other Request fields, including runtime gaps, must still match.
        if replace(record.request, runtime_epoch=None) == canonical:
            verified[record.job_id] = (execution, canonical, prefs.get(job.request.key))
    return verified


def _merge_count(job, prior):
    # The queue can carry the previous STALE job's merge count + 1 into the
    # next generation. That carry is not a repeated delivery of this request.
    carry = (prior.merged + 1 if prior is not None and prior.state == "STALE"
             and prior.reason == "superseded"
             and prior.request.binding.generation < job.request.binding.generation else 0)
    return job.merged - carry if job.merged >= carry else None


def _jobs_for(keyed, jobs, generation, candidate, exclusion, manual, preference, verified, latest):
    observed, prev, exact = [], None, Counter()
    matching = 0
    for job in jobs:
        repeated = False
        merged = _merge_count(job, prev)
        prev = job
        issued = verified.get(job.job_id)
        req = job.request
        current = req.binding.generation == generation
        if current:
            full = digest(asdict(req))
            repeated = exact[full] > 0
            exact[full] += 1
        if not current:
            kind = "OTHER_GENERATION"
        elif candidate is not None:
            if req != candidate[1] and (issued is None or issued[:2] != candidate):
                kind = "REQUEST_MISMATCH"
            else:
                matching += 1
                kind = "REPEATED_EXACT_REQUEST" if repeated else "MATCHED_REQUEST"
        elif manual is not None and issued is not None and issued[0] == "MANUAL" and issued[2] == preference:
            kind = "EARLIER_MANUAL_ISSUANCE"
        elif manual is not None:
            kind = "MANUAL_AUTHORITY_UNVERIFIED"
        elif exclusion is not None:
            kind = ("MANUAL_NOT_AUTHORIZED_BY_PLAN" if exclusion["execution"] == "MANUAL" and issued is None
                    else "NOT_SELECTED")
        else:
            kind = "NO_PLANNED_TARGET"
        # RUNNING/DONE are queue facts, not proof of external execution. A
        # CANCELLED job's past claim status cannot be guessed from this snapshot.
        observed.append(dict(job_id=job.job_id, generation=req.binding.generation,
                             state=job.state, queue_reason=job.reason, match=kind,
                             latest=latest.get(keyed) == job.job_id, same_job_merges=merged,
                             repeated_exact_request=repeated, independently_issued=issued is not None))
    return tuple(observed), matching


def _unknown(reason):
    return dict(status="UNKNOWN", reason=reason, rows=(), upstream_gate=None)


def audit(inputs: PlanInput, queue: VerificationQueue, *, authority: Authority, issued=()):
    """Read a queue at its exact current plan binding; only then call absence missing.

    A verified job tied to an earlier manual plan survives consumption of its
    trigger. A genuine current RUNNING observation with no such proof is
    returned as observed, not retroactively authorized or marked unclaimed.
    Distinct jobs with one exact request are counted even after a retry; the
    audit does not infer whether that retry was billed or externally executed.
    """
    if (type(inputs) is not PlanInput or type(queue) is not VerificationQueue
            or type(authority) is not Authority or type(issued) is not tuple
            or any(type(r) is not Issued for r in issued)):
        raise ValueError("需要实际计划、验证队列、已固定授权与原始派发记录")
    if _scope(inputs) != (authority.project_id, authority.domain):
        return _unknown("plan_scope_mismatch")
    try:
        if plan_digest(inputs) != authority.plan_sha256:
            return _unknown("plan_binding_mismatch")
        if (len({r.job_id for r in issued}) != len(issued)
                or {r.fingerprint for r in issued} != set(authority.issued_sha256)):
            return _unknown("issuance_binding_mismatch")
        observed = _capture(queue)
        namespace, _, snapshot, generation, gap, jobs, latest = observed
        if (namespace != authority.queue_namespace or snapshot != inputs.view.facts
                or generation != inputs.generation):
            return _unknown("queue_head_mismatch")
        if gap or _queue_digest(observed) != authority.queue_sha256:
            return _unknown("queue_observation_unverified")
        projected = _project(inputs)
    except (ValueError, TypeError, RuntimeError):
        return _unknown("audit_inputs_unverified")

    by_key = {}
    allowed = set(authority.checks)
    for job in jobs:
        if job.request.key in allowed:
            by_key.setdefault(job.request.key, []).append(job)
    authorized = _verified_issuance(issued, {job.job_id: job for group in by_key.values() for job in group},
                                  authority)
    candidates = _candidates(projected)
    excluded, pending, obligations, gaps = (
        {_key(row): row for row in projected[field]} for field in
        ("exclusions", "manual_pending", "obligations", "coverage_gaps"))
    preferences = _preferences(inputs, projected)
    rows = []
    for key in sorted(allowed):
        candidate, exclusion, manual = candidates.get(key), excluded.get(key), pending.get(key)
        matches, count = _jobs_for(key, by_key.get(key, ()), generation, candidate, exclusion, manual,
                                   preferences.get(key), authorized, latest)
        rows.append(dict(check=key, hard_obligation=key in obligations,
                         coverage_gap=gaps[key]["reason"] if key in gaps else None,
                         execution=candidate[0] if candidate else (manual or exclusion or {}).get("execution"),
                         plan_reason=(None if candidate else (manual or exclusion or {}).get(
                             "reason", "not_observed_in_plan")),
                         submission=("POSTED" if count else "MISSING") if candidate else "NOT_EXPECTED",
                         distinct_matching_jobs=count, jobs=matches))
    return dict(status="AUDITED", project_id=authority.project_id, domain=authority.domain,
                revision=snapshot.revision, generation=generation, upstream_entry=projected["upstream_entry"],
                upstream_status=projected["upstream_status"], upstream_gate=projected["upstream_gate"],
                rows=tuple(rows))
