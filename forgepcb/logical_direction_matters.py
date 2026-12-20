"""A12: independently authorized periodic matters separate from reviews and tickets.

The current host must attest uninterrupted enrollment for its ledger, principal
and lineage. This reader does not issue, extend or restore that grant. It
recovers one genuine Workspace read and never changes any ledger, authorization,
engineering evidence or A11 round. Older windows are identities, not reviews.
"""
from copy import deepcopy
from dataclasses import asdict, dataclass
from pathlib import Path
import re

from . import configuration_query, configuration_workflow
from . import logical_continuation as p04, logical_direction_review as p05
from . import logical_direction_triggers as triggers
from .configuration_service import ConfigurationService
from .project import canonical, digest
from .source_checks import Source
from .transaction_inputs import _sources
from .transactions import WorkspacePinMismatch


_HOST_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:@/-]{0,127}")
_MAX_WINDOWS = 8
_MAX_RELATED_FACTS = 256
_SEALABLE_STATES = ("RECONSIDER", "RETAIN")
_OUTSIDE_LOGICAL_REVIEW = frozenset((
    "cross_port_relations_not_inferred", "native_and_circuit_relations_not_recorded",
    "firmware_evidence_not_verified", "downstream_and_native_relations_not_claimed",
))
_UNAVAILABLE = "current_matter_authority_unavailable"
_ERRORS = triggers._READ_ERRORS + (IndexError,)


@dataclass(frozen=True)
class MatterAuthority:
    """Independently enrolled, continuous host authority; not an actor display name."""
    ledger_id: str
    subject_id: str
    lineage_id: str

    def __post_init__(self):
        if any(type(item) is not str or _HOST_ID.fullmatch(item) is None
               for item in (self.ledger_id, self.subject_id, self.lineage_id)):
            raise ValueError("independent matter ledger, subject and continuous lineage required")


@dataclass(frozen=True, repr=False)
class PeriodicAccess:
    authority: MatterAuthority
    continuation: p04.Access
    basis: p05.Basis
    policy: triggers.RegisteredTrigger
    workspace_database: Path


@dataclass(frozen=True)
class EffectiveEvent:
    event_id: str
    event_sha256: str


@dataclass(frozen=True)
class PeriodicWindow:
    number: int  # 1-based complete policy window, not task generation
    events: tuple[EffectiveEvent, ...]
    item_seal: str
    basis_seal: str | None = None
    current: bool = False


@dataclass(frozen=True)
class PeriodicCoverage:
    state: str  # COMPLETE or TRUNCATED output; a withheld trace has no coverage
    completed_windows: int
    first_returned_number: int | None
    omitted_before: int


@dataclass(frozen=True)
class PeriodicSubject:
    authority: MatterAuthority
    cut: p04.Cut
    mode: str
    source_sha: str
    round_id: str | None
    item_seal: str | None
    basis_seal: str | None
    coverage: PeriodicCoverage


@dataclass(frozen=True)
class PeriodicBasisEvidence:
    """How today's comparison tracked sources, not a past-to-current diff."""
    state: str  # PROVEN, CONSERVATIVE, UNVERIFIED
    reason: str


@dataclass(frozen=True)
class PeriodicRead:
    state: str  # CURRENT, HOLD, REASSESS; none imply processing permission
    reason: str
    review: p05.Review
    progress: triggers.PeriodicProgress | None = None
    windows: tuple[PeriodicWindow, ...] = ()
    coverage: PeriodicCoverage | None = None
    subject: PeriodicSubject | None = None
    basis_evidence: PeriodicBasisEvidence | None = None


def _withheld(reason=_UNAVAILABLE, *, moved=False):
    state = "REASSESS" if moved else "HOLD"
    return PeriodicRead(state, reason, p05.Review(state, reason))


def _capture(store, raw):
    if (type(raw) is not PeriodicAccess or type(raw.authority) is not MatterAuthority
            or not isinstance(raw.workspace_database, Path) or not raw.workspace_database.is_absolute()):
        raise triggers._Unverified(_UNAVAILABLE)
    native = triggers.TriggerAccess(raw.continuation, raw.basis, periodic=raw.policy)
    allowed, proof = triggers._freeze(store, native)
    if raw.policy is None:
        raise triggers._Unverified("independent_periodic_source_unavailable")
    # Preserve the full exact current raw inputs for terminal pairing. This
    # digest is deliberately distinct from both item and comparison basis.
    source_sha = digest(["forgepcb.periodic-current-raw/1", asdict(raw.authority),
                         str(raw.workspace_database), proof])
    return allowed, source_sha


def _identity(state):
    return (state["origin"], state["pin"], state["checkpoint"], state["task"].generation,
            state["blockers"], state["active_operation"])


def _sort_records(items):
    return sorted((asdict(item) for item in items), key=canonical)


def _fact_closure(facts, roots):
    """Recover known upstream logical relationships; absent edges are not empty."""
    found, active = set(), set()

    def visit(key):
        if key in found:
            return True
        row = facts.get(key)
        if (row is None or row.depends_on is None or row.value_ref == "missing" or key in active
                or len(found) + len(active) >= _MAX_RELATED_FACTS):
            return False
        active.add(key)
        if not all(visit(child) for child in row.depends_on):
            return False
        active.remove(key)
        found.add(key)
        return True

    return found if all(visit(key) for key in sorted(roots)) else None


def _related_basis(state, access):
    task = state["task"]
    facts = state["inputs"]["logical"].snapshot().index()
    fact_roots = set(access.protected_objects)
    lock_roots = set()
    scoped = []
    for target in sorted(access.targets):
        report = configuration_query.query(state, target=target)
        rows = report["rows"]
        if (report["status"] != "OK" or not rows
                or set(report["gaps"]) - _OUTSIDE_LOGICAL_REVIEW):
            return None
        if target.startswith(("port/", "check/")):
            # P05 covers declared configuration subrows, not every check.
            # A lock on the real configuration container affects all of them,
            # but its whole value contains unrelated check settings.
            container = _fact_closure(facts, ("configuration",))
            if container is None:
                return None
            lock_roots.add("configuration")
            fact_roots.update((rows.keys() & facts.keys()) | (container - {"configuration"}))
        else:
            closure = _fact_closure(facts, (target,))
            if closure is None or closure != rows.keys():
                return None
            fact_roots.update(closure)
        scoped.append((target, digest(rows), sorted(report["sources"], key=canonical)))

    closure = _fact_closure(facts, fact_roots)
    if closure is None:
        return None
    related = closure | lock_roots
    effective_locks = []
    for domain, key, reason in task.locks:
        if domain != "logical":
            continue
        # A TaskPackage lock also constrains its own upstream facts. Recover
        # that closure independently; a missing edge cannot prove unrelatedness.
        constrained = _fact_closure(facts, (key,))
        if constrained is None:
            return None
        if constrained & related:
            effective_locks.append((key, reason, sorted(constrained)))
    return scoped, [facts[key].ref for key in sorted(closure)], sorted(effective_locks)


def _action_behavior(request):
    action = asdict(request.action)
    # P05 already checked each action's actual revision and the corresponding
    # access remains exact. Exclude only its rebased revision and display ID.
    del action["scope"]["revision"]
    return type(request.action).__name__, action, request.require


def _source_relevance(state, allowed, related, periodic_source):
    """Closed read set for the current logical configuration comparison.

    Outside the explicitly understood path retain the entire registered
    roster. No Source is dropped by reference prefix, display category or
    the absence of its identifier in the rendered output.
    """
    task, basis = state["task"], allowed.basis
    full = sorted((s.reference, s.revision, s.sha256) for s, _ in task.sources)

    def conservative(reason):
        return full, PeriodicBasisEvidence("CONSERVATIVE", reason)

    if len({ref for ref, _, _ in full}) != len(full):
        # Exact selectors do not make a competing revision irrelevant.
        return conservative("source_reference_ambiguous")

    scoped, facts, locks = related
    if (any(not target.startswith(("port/", "check/")) for target, _, _ in scoped)
            or any(key not in ("configuration", "title") for key, _, _ in facts)
            or any(key not in ("configuration", "title") for _, _, keys in locks for key in keys)
            or any(entry.get("action") not in ("initialize", "task", "configuration")
                   for entry in state["evidence"][1:])):
        # Only these two exact fact constructors are source-free/inline
        # outside the registered configuration selectors below. Other
        # protected/upstream facts or logical approval chains are not
        # certified here, even when every displayed option agrees.
        return conservative("source_dependency_scope_not_closed")

    def pin(row):
        return Source(row["reference"], row["revision"], row["sha256"])

    try:
        registry = configuration_workflow._source_index(task)
        required = _sources(state["inputs"]["logical"])  # Actual TaskPackage.check read set.
        if len(state["inputs"]) != 1:
            return conservative("source_dependency_scope_not_closed")
        config = state["configuration"]
        policy = pin(config["policy"])
        library = pin(config["library"])
        if policy.reference != configuration_workflow.POLICY_REFERENCE:
            return conservative("source_membership_unverified")

        def original(source):
            found, text = registry[(source.reference, source.revision)]
            if found != source:
                raise ValueError("source pin mismatch")
            return text

        # Check the very same configuration policy selector and bound
        # library read by the committed configuration/P05 comparison.
        policy_document = configuration_workflow._strict_object(original(policy))
        if configuration_workflow._policy(policy_document) != library:
            return conservative("source_membership_unverified")
        library_document = configuration_workflow._strict_object(original(library))
        upstream = library_document["source"]
        authority = basis.authority
        if (Source(upstream["url"], upstream["revision"], upstream["sha256"]) != authority.library_source
                or digest(library_document) != authority.library_sha256):
            return conservative("source_membership_unverified")
        required.update((policy, library, basis.objective_source))
        # A saved lock can still point to the library that originally
        # established its upstream resource binding, even after the
        # current configuration pins an equivalent replacement library.
        for persisted_lock in config.get("resource_locks", {}).values():
            required.add(pin(persisted_lock["library"]))

        virtual = set()
        for _, _, sources in scoped:
            for row in sources:
                source = pin(row)
                if row.get("basis") == "workspace_confirmation":
                    if source.reference != configuration_query.LOCK_INTENT or not p05._sha(row.get("event_id")):
                        return conservative("source_membership_unverified")
                    virtual.add((source, row["locator"]))
                elif "basis" not in row:
                    required.add(source)
                else:
                    return conservative("source_dependency_scope_not_closed")
        for lock in (*authority.user_locks, *(row for case in authority.cases for row in case.locks)):
            if lock.source.reference == configuration_query.LOCK_INTENT:
                if (lock.source, lock.locator) not in virtual:
                    return conservative("source_membership_unverified")
            else:
                required.add(lock.source)
        for source in required:
            original(source)

        # These are independently supplied to actual readers, not resolved
        # from task.sources. Keep any matching registered family rather than
        # falsely saying that a competing local original is unrelated.
        references = ({source.reference for source in required}
                      | {periodic_source.reference, authority.library_source.reference,
                         configuration_query.LOCK_INTENT}
                      | {fact.source for fact in basis.limits.facts})
        return [row for row in full if row[0] in references], PeriodicBasisEvidence(
            "PROVEN", "related_source_membership_verified")
    except _ERRORS:
        return conservative("source_membership_unverified")


def _comparison_seal(store, state, allowed, review, cut, cause, periodic_source):
    """Prove a version-independent comparison basis only for determinate, scoped inputs."""
    if (review.state not in _SEALABLE_STATES or review.cut != cut or not review.round_id
            or len(review.options) != 2
            or review.causes != p05._causes((cause,), cut.pin)):
        return None, PeriodicBasisEvidence("UNVERIFIED", "current_comparison_unverified")
    access, basis = allowed.continuation, allowed.basis
    context = p04.read(store, current_authorization=lambda: access)
    if (context.state != "CONTEXT" or context.cut != cut or context.reasons
            or any(row.state != "CURRENT" or set(row.gaps) - _OUTSIDE_LOGICAL_REVIEW
                   for row in context.targets)):
        return None, PeriodicBasisEvidence("UNVERIFIED", "related_fact_or_lock_unverified")
    # P04 proves the current comparison prerequisites; independently
    # recover the underlying relationship and lock scope, not its display.
    related = _related_basis(state, access)
    if related is None:
        return None, PeriodicBasisEvidence("UNVERIFIED", "related_fact_or_lock_unverified")
    sources, evidence = _source_relevance(state, allowed, related, periodic_source)
    task, authority = state["task"], basis.authority
    actions = sorted(map(_action_behavior, authority.required_actions), key=canonical)
    configuration = state["configuration"]
    # Legacy rows are not migrated or reinterpreted as equivalent. They
    # remain readable history until a fresh explicit comparison is handled.
    return digest(["forgepcb.periodic-direction-comparison/3", task.mode,
                   asdict(basis.objective_source), _sort_records(context.goals), related,
                   (evidence.state, evidence.reason, sources),
                   task.tool_version, sorted(task.rules),
                   configuration["policy"], configuration["library"], configuration["assignment"]["assignments"],
                   authority.reference_sha256, authority.library_sha256, asdict(authority.library_source),
                   _sort_records(authority.user_locks), _sort_records(authority.cases), actions,
                   _sort_records(basis.limits.facts), digest(basis.alternate.requirements),
                   cause.fact_id, cause.evidence_sha256, review.goal_id, review.objective_pads,
                   review.state, review.reason,
                   [(row.state, row.resource_reason, row.free_requested_pads) for row in review.options]]), evidence


def _windows(authority, policy_source, objective_source, current, goal, history, progress, review, basis_seal):
    policy_id, scope, baseline, threshold, effective = history
    total = progress.completed_windows
    omitted = max(0, total - _MAX_WINDOWS)
    first = omitted + 1 if total else None
    coverage = PeriodicCoverage("TRUNCATED" if omitted else "COMPLETE", total, first, omitted)
    windows = []
    for number in range(omitted + 1, total + 1):
        part = effective[(number - 1) * threshold:number * threshold]
        item = digest(["forgepcb.periodic-matter/1", asdict(authority),
                       current["origin"], current["project_id"], current["mode"], goal,
                       asdict(objective_source), current["scope_sha256"], "PERIODIC",
                       asdict(policy_source), policy_id, scope, baseline, threshold, number, part])
        attached = number == total and review.cut is not None and review.round_id is not None
        windows.append(PeriodicWindow(number, tuple(EffectiveEvent(*pair) for pair in part),
                                      item, basis_seal if attached else None, attached))
    return tuple(windows), coverage


def read_periodic(service: ConfigurationService, *, authorize, final_authorize=None) -> PeriodicRead:
    """Read verified progress, ordered windows and at most one *current* real review.

    Optional trusted final_authorize(workspace, subject) must return the exact
    same raw PeriodicAccess, not a view. It runs as the terminal host observation
    on the same open Workspace, after recovery and anchor/custody checks. A
    coherent outer host can bind its separate processing intent at this point.
    """
    if (type(service) is not ConfigurationService or not callable(authorize)
            or final_authorize is not None and not callable(final_authorize)):
        return _withheld()

    def provider(store):
        try:
            return authorize(store)
        except Exception:
            return None

    def project(store, lookup):
        try:
            raw = lookup()
            allowed, source_sha = _capture(store, raw)
            if not raw.workspace_database.samefile(service.database_path):
                return _withheld("matter_workspace_binding_unverified")
            pin = allowed.continuation.expected_pin
            state = store.recover(expected=pin)
            if state["blockers"] or state["active_operation"] is not None:
                return _withheld("periodic_workspace_unverified")
            current = triggers._scope_cut(state, allowed)
            objective = p05._objective(state, allowed.basis.objective_source)
            if (objective is None or objective["goal_id"] not in allowed.continuation.requirement_ids
                    or objective["goal_id"] not in dict(state["task"].requirements)):
                return _withheld("review_inputs_unverified")
            policy = deepcopy(raw.policy)
            history = triggers._periodic_history(policy, allowed, state, current)
            cause, progress = triggers._periodic_cause(policy, current, history)
            cut = p04._current_cut(state, state["inputs"]["logical"], allowed.continuation)
            review = p05.Review("HOLD", "periodic_threshold_not_reached")
            basis_seal = basis_evidence = None
            if cause is not None:
                def current_review_authorization():
                    try:
                        observed, current_sha = _capture(store, lookup())
                        return p05.Access(observed.continuation, (cause,), observed.basis) if current_sha == source_sha else None
                    except _ERRORS:
                        return None

                review = p05.read(store, current_authorization=current_review_authorization)
                if review.state == "REASSESS":
                    return _withheld(review.reason, moved=True)
                if review.reason == "current_review_authority_unavailable":
                    return _withheld()
                if (review.cut is not None and (review.cut != cut
                        or review.causes != p05._causes((cause,), pin))):
                    return _withheld("periodic_review_binding_unverified")
                try:
                    basis_seal, basis_evidence = _comparison_seal(
                        store, state, allowed, review, cut, cause, policy.source)
                except _ERRORS:
                    # The interval and its original events are separately
                    # verified; a failed related comparison is not a false
                    # equivalence and does not erase the observed windows.
                    basis_seal = None
                    basis_evidence = PeriodicBasisEvidence("UNVERIFIED", "related_fact_or_lock_unverified")
            windows, coverage = _windows(raw.authority, policy.source, allowed.basis.objective_source, current,
                                         objective["goal_id"], history, progress, review, basis_seal)
            newest = windows[-1] if windows and windows[-1].current else None
            subject = PeriodicSubject(raw.authority, cut, current["mode"], source_sha,
                                      review.round_id if newest else None, newest.item_seal if newest else None,
                                      basis_seal, coverage)
            if _identity(store.recover(expected=pin)) != _identity(state):
                return _withheld("review_basis_not_current", moved=True)
            if not raw.workspace_database.samefile(service.database_path):
                return _withheld("matter_workspace_binding_unverified")
            reason = ("periodic_threshold_not_reached" if cause is None else
                      "periodic_current_review_verified" if basis_seal is not None else
                      "periodic_current_comparison_not_comparable")
            return PeriodicRead("CURRENT", reason, review, progress, windows, coverage, subject, basis_evidence)
        except WorkspacePinMismatch:
            return _withheld("review_basis_not_current", moved=True)
        except triggers._Unverified as exc:
            return _withheld(str(exc))
        except _ERRORS:
            return _withheld("periodic_inputs_unverified")

    def finalize(store, result):
        if result.subject is None:
            return result
        try:
            raw = authorize(store) if final_authorize is None else final_authorize(store, result.subject)
            _, observed = _capture(store, raw)
            if observed == result.subject.source_sha:
                return result
        except Exception:
            pass
        return _withheld()

    return service._operate_with_current_read_authority(
        provider, project, _withheld("workspace_binding_unavailable"), finalize=finalize)
