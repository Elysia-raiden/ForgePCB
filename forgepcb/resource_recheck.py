"""X01/X03: explain a two-lock resource result against independently reviewed libraries.

Neither the observed library nor its solution can supply the independent expected
pins or functions. This module uses the two existing reviewers/solver adapters,
does not change either lock, and does not issue a receipt or authorize a change.
"""
from copy import deepcopy
from dataclasses import asdict, dataclass, replace
from hashlib import sha256
import re

from . import pin_review_delta, resource_conflicts
from .project import canonical, digest


def _hex(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _typed(rows, cls):
    return type(rows) is tuple and all(type(r) is cls for r in rows)


def _review_identity(review):
    if review is None:
        return None
    return dict(artifact=None if review.artifact is None else sha256(review.artifact).hexdigest(),
                assertion=None if review.assertion is None else review.assertion.fingerprint,
                expected_review=review.reviewed_hash, withdrawal=review.withdrawn,
                extraction=review.extraction_version, verifier=review.verifier, lineage=review.lineage)


def library_digest(bundle: pin_review_delta.LibraryVersion):
    """Exact consumed library, revision, scope, and each verified-review input."""
    if type(bundle) is not pin_review_delta.LibraryVersion:
        raise ValueError("需要实际消费的库、修订、作用域与独立断言")
    return digest(["resource-library:1", bundle.revision, bundle.scope, bundle.library,
                   _review_identity(bundle.pinout), _review_identity(bundle.functions)])


def lock_digest(spec, locks, allowed=()):
    """Bind the same original requirements, lock sources and only explicit options."""
    if (type(spec) is not dict or not _typed(locks, resource_conflicts.PortLock)
            or not _typed(allowed, resource_conflicts.AllowedChange)):
        raise ValueError("需要原始需求、接口双锁和明确的一侧复算范围")
    return digest(["resource-locks:1", spec, sorted((asdict(r) for r in locks), key=canonical),
                   sorted((asdict(r) for r in allowed), key=canonical)])


@dataclass(frozen=True)
class Authority:
    """Independently held exact input anchors, not produced from a proposed report."""
    lock_sha256: str
    before_sha256: str
    after_sha256: str

    def __post_init__(self):
        if not all(_hex(h) for h in (self.lock_sha256, self.before_sha256, self.after_sha256)):
            raise ValueError("需要独立固定的双锁范围和两侧库审查锚点")


def _matched_fields(review, *, pinout=False):
    # Use only facts actually compared by the real reviewer. Its global UNKNOWN
    # may be incomplete coverage, not an assertion that each compared fact was
    # wrong. A stale or withdrawn source cannot supply any such fact.
    if review["binding_gaps"] or review["validity"] == "STALE":
        return set()
    failed = set()
    for item in review["findings"]:
        cause = item["cause"]
        failed.add("pad:" + cause[4:] if pinout and cause.startswith("pin:") else cause)
    return set(review["compared"]) - failed


def _evidence(review, side, bundle):
    which = "previous" if side == "before" else "current"
    pins, functions = (review[k][which] for k in ("pinout", "functions"))
    exact = (review[f"{which}_library_digest"] == digest(bundle.library)
             and all((r["binding"]["revision"], r["binding"]["scope"]) ==
                     (bundle.revision, bundle.scope) for r in (pins, functions)))
    pin_fields = _matched_fields(pins, pinout=True) if exact else set()
    function_fields = _matched_fields(functions) if exact else set()
    full = exact and all(r["verdict"] == "PASS" and r["validity"] == "VALID" and not r["binding_gaps"]
                         for r in (pins, functions))
    return dict(exact=exact, full=full, pins=pin_fields, functions=function_fields,
                reviews=dict(pinout=pins, functions=functions))


def _confirmed(conflict, evidence):
    physical = {"model", "package", "pad:" + conflict["pad"]}
    return (physical <= evidence["pins"] and physical <= evidence["functions"]
            and all(f"mux:{s['instance']}.{s['role']}" in evidence["functions"] for s in conflict["sides"]))


def _unknown(reason, allowed, evidence=None):
    return dict(status="UNKNOWN", reason=reason, solver_observation=None, conflicts=(),
                alternatives=(), alternatives_status="UNKNOWN" if allowed else "NOT_REQUESTED",
                evidence=None if evidence is None else evidence["reviews"])


def _evaluate(spec, bundle, locks, allowed, evidence, accounting):
    if not evidence["exact"]:
        return _unknown("library_review_binding_mismatch", allowed, evidence)
    if not evidence["full"] and (not {"model", "package"} <= evidence["pins"] or
                                 not {"model", "package"} <= evidence["functions"]
                                 or not any(k.startswith("mux:") for k in evidence["functions"])):
        return _unknown("locked_function_evidence_missing", allowed, evidence)
    remaining = accounting["limit"] - accounting["accounted_attempt_budget"]
    if remaining == 0:
        accounting["exhausted"] = True
        return _unknown("not_evaluated_budget", allowed, evidence)
    try:
        report = resource_conflicts.analyze(spec, bundle.library, locks=locks,
                                            allowed=allowed if evidence["full"] else (), budget=remaining)
    except (KeyError, ValueError, TypeError, AttributeError, RuntimeError):
        # An exceptional call publishes no actual visit count. Never reissue
        # its offered budget to the other library.
        accounting.update(accounted_attempt_budget=accounting["limit"], exhausted=True)
        return _unknown("resource_analysis_unavailable", allowed, evidence)

    budget = report["budget"]
    visited, charged = budget["completed_attempts"], budget["accounted_attempt_budget"]
    if not (type(visited) is int and type(charged) is int and 0 <= visited <= charged <= remaining):
        accounting.update(accounted_attempt_budget=accounting["limit"], exhausted=True)
        return _unknown("resource_budget_unverified", allowed, evidence)
    accounting["completed_attempts"] += visited
    accounting["accounted_attempt_budget"] += charged
    accounting["exhausted"] |= budget["exhausted"]
    baseline = report["baseline"]
    if (report["library"] != digest(bundle.library) or report["requirements"] != digest(spec)
            or (baseline is not None and (baseline["library"], baseline["requirements"]) !=
                (report["library"], report["requirements"]))):
        return _unknown("solver_binding_mismatch", allowed, evidence)

    confirmed = tuple(c for c in report["conflicts"] if _confirmed(c, evidence))
    if confirmed:
        outcome, why = "FAIL", "independently_supported_locked_pad_contention"
    elif report["status"] == "PASS" and evidence["full"]:
        outcome, why = "PASS", "verified_library_assignment_found"
    else:
        outcome = "UNKNOWN"
        why = ("locked_collision_evidence_incomplete" if report["conflicts"] else
               "library_review_incomplete" if report["status"] == "PASS" else report["reason"])
    # Even a full verdict must not release alternatives when its baseline
    # conflict witness failed the exact evidence comparison.
    expose_trials = evidence["full"] and bool(confirmed)
    trials_status = report["alternatives_status"] if expose_trials else (
        "UNKNOWN" if allowed and outcome != "PASS" else "NOT_REQUESTED")
    return dict(status=outcome, reason=why, evidence=evidence["reviews"], conflicts=confirmed,
                unverified_conflicts=len(report["conflicts"]) - len(confirmed),
                solver_observation=dict(status=report["status"], reason=report["reason"], budget=budget,
                                        library_sha256=report["library"], requirements_sha256=report["requirements"],
                                        baseline_execution_digest=baseline["execution_digest"] if baseline else None),
                alternatives=report["alternatives"] if expose_trials else (), alternatives_status=trials_status)


def recheck(spec, before: pin_review_delta.LibraryVersion, after: pin_review_delta.LibraryVersion, *,
            locks, allowed=(), authority: Authority, budget):
    """Recheck two scoped libraries under one hard shared candidate allowance.

    Calls are deterministic (before then after). Genuine budget exhaustion
    is accounted by resource_conflicts; missing returned visits are never
    presented as actual measured calls. A partial library review can confirm
    only independently compared concrete contention witnesses, not a usable
    assignment or alternative. A result on one side never stands in for the other.
    """
    if (type(authority) is not Authority or type(before) is not pin_review_delta.LibraryVersion
            or type(after) is not pin_review_delta.LibraryVersion or type(budget) is not int or budget < 0):
        raise ValueError("需要两侧固定库复核、明确双锁授权和一次总候选预算")
    spec = deepcopy(spec)
    accounting = dict(limit=budget, completed_attempts=0, accounted_attempt_budget=0, exhausted=False)
    if lock_digest(spec, locks, allowed) != authority.lock_sha256:
        blocked = _unknown("lock_scope_unverified", allowed)
        return dict(before=blocked, after=blocked.copy(), library_delta=None, budget=accounting)

    versions = dict(before=replace(before, library=deepcopy(before.library)),
                    after=replace(after, library=deepcopy(after.library)))
    anchors = dict(before=authority.before_sha256, after=authority.after_sha256)
    accepted = {}
    for side, bundle in versions.items():
        try:
            if library_digest(bundle) == anchors[side]:
                accepted[side] = bundle
        except (TypeError, ValueError, RecursionError):
            continue
    pair = pin_review_delta.explain(accepted["before"], accepted["after"]) if len(accepted) == 2 else None
    results = {}
    for side in versions:
        if side not in accepted:
            # An unaccepted input supplies neither comparison evidence nor
            # report identity. The same neutral refusal applies to every
            # offered revision and scope that lacks the independent anchor.
            results[side] = _unknown("library_scope_unverified", allowed)
            continue
        bundle = accepted[side]
        local = pair if pair is not None else pin_review_delta.explain(bundle, bundle)
        evidence = _evidence(local, side, bundle)
        side_result = _evaluate(spec, bundle, locks, allowed, evidence, accounting)
        results[side] = dict(revision=bundle.revision, scope=bundle.scope) | side_result
    return results | dict(library_delta=pair, budget=accounting)
