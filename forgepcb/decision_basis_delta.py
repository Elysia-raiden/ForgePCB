"""Y05: re-evaluation advice from a recorded rejection and current pin assignment.

Only an authenticated caller can supply the independent registry bindings below.
A candidate ID, a decision record, and receipt/library fingerprints on their own
are not authority. The result never confirms a candidate, changes a lock, or
conveys a decision to another actor.
"""
from copy import deepcopy
from dataclasses import dataclass, replace
import re

from . import decision_revisit, knowledge, pin_review_delta, resource_recheck


def _label(value):
    return type(value) is str and bool(value.strip()) and value == value.strip()


def _sha(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


@dataclass(frozen=True)
class Candidate:
    """Independent registry identity, including incarnation after reuse of an ID."""

    uid: str
    incarnation: str

    def __post_init__(self):
        if not all(_label(value) for value in (self.uid, self.incarnation)):
            raise ValueError("需要稳定候选及代次")


@dataclass(frozen=True)
class ResourceAccess:
    """Trusted current permission to replay an exact two-lock frame (no options).

    A historical frame has its own independent binding and present permission;
    a current frame never lends its authority to the historical one.
    """

    candidate: Candidate
    context: knowledge.Context
    principal: str
    granted_at: int
    expires_at: int
    lock_sha256: str
    library_sha256: str

    def __post_init__(self):
        if (type(self.candidate) is not Candidate or type(self.context) is not knowledge.Context
                or not _label(self.principal)
                or type(self.granted_at) is not int or type(self.expires_at) is not int
                or not 0 <= self.granted_at < self.expires_at
                or not all(_sha(value) for value in (self.lock_sha256, self.library_sha256))):
            raise ValueError("需要独立的双锁、库及读取范围")


@dataclass(frozen=True, order=True)
class Contention:
    """Confirmed pad and the two (port, instance, role) keys; not GPIO aliases."""

    pad: str
    owners: tuple[tuple[str, str, str], tuple[str, str, str]]

    def __post_init__(self):
        if (not _label(self.pad) or type(self.owners) is not tuple or len(self.owners) != 2
                or any(type(side) is not tuple or len(side) != 3
                       or not all(_label(value) for value in side) for side in self.owners)
                or self.owners[0][0] == self.owners[1][0]):
            raise ValueError("需要精确焊盘及双方角色")
        object.__setattr__(self, "owners", tuple(sorted(self.owners)))


@dataclass(frozen=True)
class HistoricalBasis:
    """Independently registered association of the old decision and its cause.

    Do not synthesize this association by parsing the decision's prose, by
    matching a display subject, or by running today's solver on today's input.
    """

    resources: ResourceAccess
    subject: str
    decision_sha256: str
    contention: Contention

    def __post_init__(self):
        if (type(self.resources) is not ResourceAccess or not _label(self.subject)
                or not _sha(self.decision_sha256) or type(self.contention) is not Contention):
            raise ValueError("需要独立历史决定与冲突关联")


@dataclass(frozen=True)
class History:
    record: decision_revisit.RecordAt
    proof: knowledge.Evidence | None
    library: pin_review_delta.LibraryVersion | None


@dataclass(frozen=True)
class Current:
    status: str  # ASSIGNMENT_FOUND / CONFLICT_CONFIRMED / UNKNOWN
    conflicts: tuple[Contention, ...] = ()


@dataclass(frozen=True)
class Report:
    current: Current
    revision_reason: str | None = None  # no admitted historical rejection => no historical projection


def _permits(access, candidate, context, principal, now):
    return (type(access) is ResourceAccess and
            (access.candidate, access.context, access.principal) == (candidate, context, principal)
            and access.granted_at <= now < access.expires_at)


def _fixed_library(library, access):
    # No resource_recheck result (including the rejected outer binding) ever
    # enters the report unless the exact input was independently pinned first.
    if (type(library) is not pin_review_delta.LibraryVersion
            or (library.revision, library.scope) != (access.context.revision, access.context.scope)):
        return None
    try:
        fixed = deepcopy(library)
        return fixed if resource_recheck.library_digest(fixed) == access.library_sha256 else None
    except (AttributeError, KeyError, TypeError, ValueError, RecursionError):
        return None


def _active_pair(spec, locks, scenario):
    modes = spec.get("modes")
    members = modes.get(scenario) if type(modes) is dict else None
    return (len(locks) == 2 and all(type(lock.port) is str for lock in locks)
            and locks[0].port != locks[1].port and type(members) is list
            and all(lock.port in members for lock in locks))


def _verified_side(spec, locks, bundle, access, limit):
    # The public API compares two versions. A self-comparison uses exactly the
    # authorized frame, not an inaccessible before-frame as a placeholder;
    # only its first side is observed here. Both internal calls count against
    # the allowance. An exceptional call leaves no reusable unspent allowance.
    if limit <= 0:
        return Current("UNKNOWN"), 0
    authority = resource_recheck.Authority(access.lock_sha256, access.library_sha256,
                                           access.library_sha256)
    try:
        result = resource_recheck.recheck(spec, bundle, bundle, locks=locks,
                                          authority=authority, budget=limit)
        side = result["before"]
        used = result["budget"]["accounted_attempt_budget"]
        if type(used) is not int or not 0 <= used <= limit:
            return Current("UNKNOWN"), 0
        if side["status"] == "FAIL":
            conflicts = tuple(sorted({Contention(row["pad"], tuple(
                (item["port"], item["instance"], item["role"]) for item in row["sides"]))
                for row in side["conflicts"]}))
            if conflicts:
                return Current("CONFLICT_CONFIRMED", conflicts), limit - used
        elif side["status"] == "PASS":
            return Current("ASSIGNMENT_FOUND"), limit - used
        return Current("UNKNOWN"), limit - used
    except (AttributeError, KeyError, TypeError, ValueError, RuntimeError):
        return Current("UNKNOWN"), 0


def _historical_rejection(candidate, context, principal, now, history, basis, access):
    if type(basis) is not HistoricalBasis or type(history) is not History:
        return False
    prior = basis.resources.context
    if (replace(prior, revision=context.revision) != context
            or not _permits(basis.resources, candidate, prior, principal, now)
            or type(access) is not knowledge.Access
            or (access.context, access.principal) != (context, principal)
            or not access.granted_at <= now < access.expires_at
            or basis.decision_sha256 not in access.record_hashes):
        return False
    # Reject unapproved keys before reading the body. Even a public catalog
    # record needs a registered association and a grant for this historical use.
    row = history.record
    if (type(row) is not decision_revisit.RecordAt or row.fingerprint != basis.decision_sha256
            or row.record.context != prior or row.record.subject != basis.subject):
        return False
    query = decision_revisit.Current(context, principal, now, (basis.subject,), basis.subject)
    admission = decision_revisit.revisit(query, records=(row,), current_access=access,
                                         evidence={basis.decision_sha256: history.proof})
    return any(reminder.decision_sha256 == basis.decision_sha256
               and reminder.historical_state == "rejected" and "historical_rejection" in reminder.reasons
               for reminder in admission.reminders)


def review(candidate: Candidate, *, context: knowledge.Context, principal: str, now: int,
           spec: dict, locks: tuple, current: pin_review_delta.LibraryVersion,
           current_access: ResourceAccess | None, budget: int,
           history: History | None = None, historical_basis: HistoricalBasis | None = None,
           history_access: knowledge.Access | None = None) -> Report:
    """Explain one explicitly authorized candidate, without deciding or editing.

    The current lane is evaluated first and independently, including when
    historical permission is absent. Only its unused solver budget can be
    spent replaying admitted history. This can leave the comparison unknown.
    The old registered cause must be reproduced under the same requirements
    and locks, independently pinned old library, and exact non-version
    context. This bridge makes no claims about changes to the lock contract.
    """
    if (type(candidate) is not Candidate or type(context) is not knowledge.Context
            or not _label(principal) or type(now) is not int or now < 0
            or type(budget) is not int or budget < 0):
        raise ValueError("需要明确候选、上下文与有界复核")
    unknown = Report(Current("UNKNOWN"))
    if not _permits(current_access, candidate, context, principal, now):
        return unknown
    try:
        fixed_spec = deepcopy(spec)
        aligned = (resource_recheck.lock_digest(fixed_spec, locks) == current_access.lock_sha256
                   and fixed_spec.get("device") == context.model
                   and _active_pair(fixed_spec, locks, context.scenario))
    except (AttributeError, KeyError, TypeError, ValueError, RecursionError):
        return unknown
    library = _fixed_library(current, current_access) if aligned else None
    if library is None:
        return unknown
    present, remaining = _verified_side(fixed_spec, locks, library, current_access, budget)
    if not _historical_rejection(candidate, context, principal, now, history, historical_basis, history_access):
        return Report(present)
    old_access, contention = historical_basis.resources, historical_basis.contention
    old_library = (_fixed_library(history.library, old_access) if remaining > 0
                   and old_access.lock_sha256 == current_access.lock_sha256 else None)
    old, _ = (_verified_side(fixed_spec, locks, old_library, old_access, remaining)
              if old_library is not None else (Current("UNKNOWN"), 0))
    if contention not in old.conflicts:
        why = "HISTORICAL_CONTENTION_UNVERIFIED"
    elif present.status == "ASSIGNMENT_FOUND":
        why = "PRIOR_CONTENTION_CLEARED"
    elif contention in present.conflicts:
        why = "PRIOR_CONTENTION_PERSISTS"
    elif present.conflicts:
        why = "DIFFERENT_CURRENT_CONTENTION"
    else:
        why = "CURRENT_ASSIGNMENT_UNVERIFIED"
    return Report(present, why)
