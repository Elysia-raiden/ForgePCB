"""P04: one read-only, scoped continuation of an independently authorized logical task.

The trusted local host supplies current_authorization; it must not construct
that decision from a caller's request or prior Cut. A Cut is a comparison
baseline, not a capability, approval, consumption receipt, or event cursor.
This service has no proposal adoption, dispatch, write or engineering gate.
"""
from dataclasses import dataclass
import re
import sqlite3

from . import configuration_query, recovery_brief
from .project import digest
from .transaction_inputs import TaskPackage
from .transactions import Workspace


_MAX_SCOPE = 32
_MAX_TARGET_EVENTS = 64
_HASH = re.compile(r"[0-9a-f]{64}")
_CONFIG_ID = re.compile(r"(?:port|check)/[A-Za-z0-9_.:-]+")


def _sha(value):
    return type(value) is str and _HASH.fullmatch(value) is not None


def _name(value):
    return (type(value) is str and 0 < len(value) <= 180 and value == value.strip()
            and not any(ord(char) < 32 or char in "*?" for char in value))


def _target(value):
    return (_name(value) and value != "configuration"
            and (not value.startswith(("port/", "check/")) or _CONFIG_ID.fullmatch(value) is not None))


def _listed(items, validate):
    return (type(items) is tuple and len(items) <= _MAX_SCOPE and all(map(validate, items))
            and len(items) == len(set(items)))


@dataclass(frozen=True, repr=False)
class Access:
    """Host's current decision bound to a real already-open logical Workspace.

    Only these goals and lock IDs are approved. A target includes the explicit
    upstream relations returned by the existing configuration query, not an
    implicit grant to other objects, history, native data or raw originals.
    """
    store: Workspace
    project_id: str
    expected_pin: str
    requirement_ids: tuple[str, ...]
    targets: tuple[str, ...]
    protected_objects: tuple[str, ...] = ()

    def __post_init__(self):
        if (type(self.store) is not Workspace or not _name(self.project_id) or not _sha(self.expected_pin)
                or not _listed(self.requirement_ids, _name) or not self.requirement_ids
                or not _listed(self.targets, _target) or not self.targets
                or not _listed(self.protected_objects, _name)):
            raise ValueError("logical continuation requires explicit bounded read authority")


@dataclass(frozen=True)
class Cut:
    project_id: str
    pin: str
    generation: int
    revision: str
    event_checkpoint: str
    scope_sha256: str


@dataclass(frozen=True)
class Goal:
    requirement_id: str
    text: str


@dataclass(frozen=True)
class ObjectLock:
    object_id: str
    reason: str


@dataclass(frozen=True)
class LockSource:
    reference: str
    revision: str
    sha256: str
    locator: str
    confirmation_event: str | None = None


@dataclass(frozen=True)
class ResourceLock:
    port: str
    state: str  # CURRENT, NO_LOCK_IN_CURRENT_CONFIGURATION, UNVERIFIED
    instance: str | None = None
    source: LockSource | None = None


@dataclass(frozen=True)
class RelatedEvent:
    event_id: str
    changed_ids: tuple[str, ...]


@dataclass(frozen=True)
class Target:
    name: str
    state: str  # CURRENT or UNVERIFIED
    gaps: tuple[str, ...]
    # None: no verified comparison, distinct from known empty tuples.
    changed_ids: tuple[str, ...] | None = None
    events: tuple[RelatedEvent, ...] | None = None


@dataclass(frozen=True)
class Continuation:
    state: str  # CONTEXT, REASSESS, UNAVAILABLE; not engineering readiness
    reasons: tuple[str, ...]
    cut: Cut | None = None
    goals: tuple[Goal, ...] = ()
    object_locks: tuple[ObjectLock, ...] = ()
    resource_locks: tuple[ResourceLock, ...] = ()
    targets: tuple[Target, ...] = ()
    workspace_next_action: str | None = None
    next_action: str | None = None


_UNAUTHORIZED = Continuation("UNAVAILABLE", ("authorization_unavailable",))
_UNVERIFIED = Continuation("UNAVAILABLE", ("workspace_unverified",))
_NOT_LOGICAL = Continuation("UNAVAILABLE", ("logical_only_required",))
_ERRORS = (OSError, sqlite3.Error, AttributeError, KeyError, IndexError, TypeError, ValueError,
           RecursionError, OverflowError)
_SCOPE_GAPS = frozenset(("current_configuration_source_unavailable", "current_source_unavailable",
                         "workspace_lock_intent_source_unverified", "dependency_unverified"))


def _authorized(lookup, store):
    if not callable(lookup):
        return None
    try:
        result = lookup()
    except Exception:
        return None
    return result if type(result) is Access and result.store is store else None


def _scope(access, origin):
    # Bind the prior to the identical local origin and disclosed read scope.
    # This digest is deliberately not an authentication token.
    return digest(["forgepcb.logical-continuation.scope/1", origin, access.project_id,
                   sorted(access.requirement_ids), sorted(access.targets), sorted(access.protected_objects)])


def _current_cut(state, logical, access):
    task = state["task"]
    return Cut(task.project_id, state["pin"], task.generation, logical.revision,
               state["checkpoint"], _scope(access, state["origin"]))


def _prior_version(prior, cut, versions):
    if (type(prior) is not Cut or prior.project_id != cut.project_id or prior.scope_sha256 != cut.scope_sha256
            or not _sha(prior.pin) or not _sha(prior.event_checkpoint) or not _name(prior.revision)
            or type(prior.generation) is not int or not 1 <= prior.generation <= cut.generation):
        return None
    if prior.generation == cut.generation:
        return versions[-1] if prior == cut else None
    row = versions[prior.generation - 1]
    end = versions[prior.generation]
    # A version's last historical pin is the actual parent of its successor.
    # The separately pinned current recover verified the entire original journal.
    old = row["inputs"].get("logical")
    if (row["task"].generation != prior.generation or old is None or old.revision != prior.revision
            or row["checkpoint"] != prior.event_checkpoint or end["parent_pin"] != prior.pin):
        return None
    return row


def _assumptions(task, access):
    goal_ids = set(access.requirement_ids)
    protected = set(access.protected_objects)
    related = protected | set(access.targets)
    if any(name.startswith(("port/", "check/")) for name in access.targets):
        related.add("configuration")
    rules = sorted(name for domain, name in task.rules if domain == "logical" and name in related)
    locks = sorted((name, reason) for domain, name, reason in task.locks
                   if domain == "logical" and name in protected)
    return {
        "task_goal_changed": sorted((k, v) for k, v in task.requirements if k in goal_ids),
        # All registered sources have task authority. A changed source roster
        # is conservatively relevant, but never returned or identified here.
        "task_sources_changed": sorted((s.reference, s.revision, s.sha256) for s, _ in task.sources),
        "task_policy_changed": (task.mode, task.tool_version, rules, sorted(task.blockers)),
        "task_locks_changed": locks,
    }


def _changed_assumptions(versions, prior, access):
    old = _assumptions(versions[prior.generation - 1]["task"], access)
    changes = set()
    for version in versions[prior.generation:]:
        new = _assumptions(version["task"], access)
        changes.update(key for key in old if old[key] != new[key])
        old = new
    return tuple(sorted(changes))


def _resource_lock(name, report):
    port = name.removeprefix("port/")
    row = report["rows"].get(name)
    if report["status"] != "OK" or row is None or "workspace_lock_intent_source_unverified" in report["gaps"]:
        return ResourceLock(port, "UNVERIFIED")
    lock = row.get("lock")
    if lock is None:
        return ResourceLock(port, "NO_LOCK_IN_CURRENT_CONFIGURATION")
    authored = lock.get("source") or {}
    required = ("reference", "revision", "sha256", "locator")
    paired = [s for s in report["sources"] if all(s.get(key) == authored.get(key) for key in required)]
    if (len(paired) != 1 or not all(key in authored for key in required)
            or not _sha(authored["sha256"])):
        return ResourceLock(port, "UNVERIFIED")
    proof, = paired
    if (authored["reference"] == configuration_query.LOCK_INTENT
            and (proof.get("basis") != "workspace_confirmation" or not _sha(proof.get("event_id")))):
        return ResourceLock(port, "UNVERIFIED")
    return ResourceLock(port, "CURRENT", lock["instance"],
                        LockSource(*(authored[key] for key in required), proof.get("event_id")))


def _target_report(name, report, *, has_prior):
    gaps = tuple(report["gaps"])
    unavailable = (report["status"] != "OK"
                   or any(gap.split(":", 1)[0] in _SCOPE_GAPS for gap in gaps))
    if unavailable:
        return Target(name, "UNVERIFIED", gaps)
    if not has_prior:
        return Target(name, "CURRENT", gaps)
    comparison = report["comparison"]
    if comparison is None:
        return Target(name, "UNVERIFIED", (*gaps, "related_delta_unverified"))
    if len(comparison["events"]) > _MAX_TARGET_EVENTS:
        # Not a cursor. An oversized projection is explicitly incomplete.
        return Target(name, "UNVERIFIED", (*gaps, "related_delta_exceeds_read_limit"))
    changes = tuple(row["id"] for row in comparison["changes"])
    events = tuple(RelatedEvent(row["event_id"], tuple(change["id"] for change in row["changes"]))
                   for row in comparison["events"])
    return Target(name, "CURRENT", gaps, changes, events)


def _live(state):
    # Rotation of authority, tail or recovery status invalidates the output.
    return (state["origin"], state["pin"], state["checkpoint"], state["blockers"],
            state["next_action"], state["active_operation"])


def read(store: Workspace, *, current_authorization, prior: Cut | None = None) -> Continuation:
    """Re-read the current trusted cut; only return authorized scoped facts.

    Store opening remains the host's controlled read-only operation. No
    returned action executes anything; a fresh external approval and preflight
    are required for any eventual write. Repeated reads have no durable effect.
    """
    if type(store) is not Workspace or (access := _authorized(current_authorization, store)) is None:
        return _UNAUTHORIZED
    try:
        state = store.recover(expected=access.expected_pin)
        if type(state["task"]) is not TaskPackage or state["task"].project_id != access.project_id:
            return _UNAUTHORIZED
        if set(state["inputs"]) != {"logical"} or state["active_operation"] is not None:
            return _NOT_LOGICAL
        task = state["task"]
        logical = state["inputs"]["logical"]
        current = _current_cut(state, logical, access)
        versions = state["versions"]
        if len(versions) != task.generation or versions[-1]["inputs"].get("logical") != logical:
            return _UNVERIFIED

        # Reuse the proven Workspace lock/parent view. Do not fabricate an
        # execution/model observation merely to get recovery_brief actions.
        nodes = tuple(("logical", name) for name in access.protected_objects)
        recovery = recovery_brief.read(store, access=recovery_brief.ReadAccess(
            store, access.project_id, ("parents", "generation", "protected"),
            workspace_pin=access.expected_pin, domains=("logical",), lock_objects=nodes))
        expected_parent = recovery_brief.Parent("logical", logical.revision, logical.snapshot().fingerprint)
        if (recovery.status != "AVAILABLE" or recovery.generation != task.generation
                or recovery.parents != (expected_parent,) or recovery.protected is None):
            return _UNVERIFIED
        binding = dict(task.requirements)
        goals = tuple(Goal(key, binding[key]) for key in sorted(access.requirement_ids) if key in binding)
        lock_reasons = {(domain, name): reason for domain, name, reason in task.locks}
        object_locks = tuple(ObjectLock(name, lock_reasons["logical", name])
                             for _, name in recovery.protected)

        reasons = []
        previous = None if prior is None else _prior_version(prior, current, versions)
        if prior is not None and previous is None:
            reasons.append("prior_cut_unverified")
        elif previous is not None and prior.generation != current.generation:
            reasons.extend(("task_generation_changed", *_changed_assumptions(versions, prior, access)))
        if len(goals) != len(access.requirement_ids):
            reasons.append("requested_goal_unavailable")
        if state["blockers"]:
            reasons.append("workspace_blocked")

        targets, resource_locks = [], []
        for name in sorted(access.targets):
            view = configuration_query.query(state, target=name,
                                             since_revision=prior.revision if previous is not None else None)
            if (view["pin"], view["generation"], view["revision"], view["event_checkpoint"]) != (
                    current.pin, current.generation, current.revision, current.event_checkpoint):
                return _UNVERIFIED
            targets.append(_target_report(name, view, has_prior=previous is not None))
            if name.startswith("port/"):
                resource_locks.append(_resource_lock(name, view))
        if any(item.state == "UNVERIFIED" for item in (*targets, *resource_locks)):
            reasons.append("target_projection_unverified")
        if any(item.changed_ids or item.events for item in targets):
            reasons.append("related_input_changed")

        if _authorized(current_authorization, store) != access:
            return _UNAUTHORIZED
        if _live(store.recover(expected=access.expected_pin)) != _live(state):
            return _UNVERIFIED
        if state["blockers"]:
            action = state["next_action"]
        elif reasons:
            action = "reassess_current_inputs_before_proposing"
        elif any(gap in ("manual_evidence_missing", "required_evidence_missing")
                 for item in targets for gap in item.gaps):
            action = "inspect_required_evidence_without_dispatch"
        else:
            action = "fresh_approval_and_preflight"
        return Continuation("REASSESS" if reasons else "CONTEXT", tuple(reasons), current, goals,
                            object_locks, tuple(resource_locks), tuple(targets), state["next_action"], action)
    except _ERRORS:
        return _UNVERIFIED
