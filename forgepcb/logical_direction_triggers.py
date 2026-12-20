"""A11 host-only independent REQUESTED/PERIODIC inputs for the existing P05.

The caller is a trusted local host resolving registered originals; arbitrary UI
input, a hash, a past Review and an engineering commit do not confer access.
This module creates no durable record, dispatch, approval or source registry.
"""
from copy import deepcopy
from dataclasses import asdict, dataclass, field, replace
from hashlib import sha256
import json
import re
import sqlite3

from . import configuration_changes as changes
from . import logical_continuation as p04, logical_direction_review as p05
from .configuration_service import ConfigurationService
from .logical_direction_followup import _current_milestone, _withheld
from .nets import unique_object
from .project import canonical, digest
from .source_checks import Source
from .transactions import Workspace, WorkspacePinMismatch


REQUEST_REFERENCE = "forgepcb.direction-request"
PERIODIC_REFERENCE = "forgepcb.direction-periodic"
REQUEST_FORMAT = REQUEST_REFERENCE + "/1"
PERIODIC_FORMAT = PERIODIC_REFERENCE + "/1"
_ID = re.compile(r"[A-Za-z0-9_.:-]{1,96}")
_CUT_FIELDS = ("origin", "project_id", "pin", "revision", "generation", "mode", "event_checkpoint", "scope_sha256")
_BASE_FIELDS = ("workspace_pin", "revision", "generation", "sequence", "event_checkpoint")
_MAX_ORIGINAL_BYTES = 8192
_MAX_CAUSES = 32
_MAX_THRESHOLD = 1000
_READ_ERRORS = (OSError, sqlite3.Error, AttributeError, KeyError, TypeError, ValueError, RecursionError, OverflowError)


@dataclass(frozen=True, repr=False)
class RegisteredTrigger:
    """Original collected by the host's independent registry, not from UI data."""

    source: Source
    text: str = field(repr=False)


@dataclass(frozen=True, repr=False)
class TriggerAccess:
    """The current host decision for a *specific* open workspace and originals."""

    continuation: p04.Access
    basis: p05.Basis
    requested: tuple[RegisteredTrigger, ...] = ()
    periodic: RegisteredTrigger | None = None
    milestone: bool = False


@dataclass(frozen=True)
class PeriodicProgress:
    state: str  # WAITING or DUE; not a consumption status.
    effective_commits: int
    threshold: int
    completed_windows: int


@dataclass(frozen=True)
class TriggerFollowup:
    state: str  # CURRENT, HOLD, REASSESS
    reason: str
    review: p05.Review
    periodic: PeriodicProgress | None = None
    consumption_state: str = "UNVERIFIED_NO_CONSUMER_LEDGER"
    progress_cut: p04.Cut | None = None  # Exact independently reverified scope, including below threshold.


class _Unverified(ValueError):
    pass


def trigger_scope_sha256(access, *, mode, objective_source):
    """Bind an independently known scope to the direction original; not a token."""
    if type(access) is not p04.Access or type(objective_source) is not Source or type(mode) is not str:
        raise ValueError("exact access, direction original and mode required")
    return digest(["forgepcb.logical-direction-trigger-scope/1", p04._scope(access, access.store.origin),
                   mode, asdict(objective_source)])


def _capture(store, value):
    if (type(value) is not TriggerAccess or type(value.continuation) is not p04.Access
            or value.continuation.store is not store or type(value.basis) is not p05.Basis
            or type(value.requested) is not tuple or type(value.milestone) is not bool
            or len(value.requested) + (value.periodic is not None) + value.milestone > _MAX_CAUSES
            or any(type(original) is not RegisteredTrigger for original in value.requested)
            or (value.periodic is not None and type(value.periodic) is not RegisteredTrigger)):
        raise _Unverified("current_review_authority_unavailable")
    # Basis contains mutable nested dictionaries; capture the value that was
    # actually permitted and compared, not the provider's object by reference.
    return p05.Access(value.continuation, (), deepcopy(value.basis))


def _bytes(original, reference):
    if (type(original) is not RegisteredTrigger or type(original.source) is not Source
            or original.source.reference != reference or type(original.text) is not str
            or not 0 < len(original.text) <= _MAX_ORIGINAL_BYTES):
        raise _Unverified("independent_trigger_original_unverified")
    raw = original.text.encode("utf-8")
    if len(raw) > _MAX_ORIGINAL_BYTES or sha256(raw).hexdigest() != original.source.sha256:
        raise _Unverified("independent_trigger_original_unverified")
    return raw


def _freeze(store, grant):
    allowed = _capture(store, grant)
    # Normalize duplicate identical request originals. A pair with the same
    # request ID but different distinct proof is tested during derivation.
    requests = tuple(sorted({(row.source.reference, row.source.revision,
                              sha256(_bytes(row, REQUEST_REFERENCE)).hexdigest()) for row in grant.requested}))
    periodic = ((grant.periodic.source.reference, grant.periodic.source.revision,
                 sha256(_bytes(grant.periodic, PERIODIC_REFERENCE)).hexdigest()) if grant.periodic else None)
    a = allowed.continuation
    identity = ((a.project_id, a.expected_pin, a.requirement_ids, a.targets, a.protected_objects),
                canonical(asdict(allowed.basis)), requests, periodic, grant.milestone)
    return allowed, identity


def _document(original, reference, format_name, keys):
    try:
        obj = json.loads(_bytes(original, reference), object_pairs_hook=unique_object)
    except (TypeError, ValueError, RecursionError):
        raise _Unverified("independent_trigger_original_unverified") from None
    if type(obj) is not dict or obj.keys() != {"format", *keys} or obj["format"] != format_name:
        raise _Unverified("independent_trigger_original_unverified")
    return obj


def _scope_cut(state, allowed):
    task, access = state["task"], allowed.continuation
    if (task.project_id != access.project_id or set(state["inputs"]) != {"logical"}
            or state["origin"] != access.store.origin):
        raise _Unverified("current_review_authority_unavailable")
    if (allowed.basis.pin != state["pin"] or type(allowed.basis.generation) is not int
            or allowed.basis.generation != task.generation):
        raise _Unverified("review_basis_not_current")
    scope = trigger_scope_sha256(access, mode=task.mode, objective_source=allowed.basis.objective_source)
    return dict(origin=state["origin"], project_id=task.project_id, pin=state["pin"],
                revision=state["inputs"]["logical"].revision, generation=task.generation,
                mode=task.mode, event_checkpoint=state["checkpoint"], scope_sha256=scope)


def _requested(registration, cut):
    doc = _document(registration, REQUEST_REFERENCE, REQUEST_FORMAT, ("request_id", "cut"))
    request_id, claimed = doc["request_id"], doc["cut"]
    if (type(request_id) is not str or not _ID.fullmatch(request_id) or type(claimed) is not dict
            or claimed.keys() != set(_CUT_FIELDS) or type(claimed["generation"]) is not int or claimed != cut):
        raise _Unverified("requested_cut_or_scope_unverified")
    return p05.Cause("REQUESTED", "request/" + request_id, registration.source.sha256, cut["pin"])


def _periodic_history(registration, allowed, state, cut):
    doc = _document(registration, PERIODIC_REFERENCE, PERIODIC_FORMAT,
                    ("policy_id", "scope_sha256", "threshold", "targets", "baseline"))
    policy, threshold, targets, baseline = (doc[key] for key in ("policy_id", "threshold", "targets", "baseline"))
    if (type(policy) is not str or not _ID.fullmatch(policy) or doc["scope_sha256"] != cut["scope_sha256"]
            or type(threshold) is not int or not 1 <= threshold <= _MAX_THRESHOLD
            or type(targets) is not list or not 1 <= len(targets) <= 12
            or not all(changes._selector(key) for key in targets) or len(set(targets)) != len(targets)
            or not set(targets) <= set(allowed.continuation.targets)):
        raise _Unverified("periodic_scope_or_threshold_unverified")
    if (type(baseline) is not dict or baseline.keys() != set(_BASE_FIELDS)
            or type(baseline["generation"]) is not int or type(baseline["sequence"]) is not int):
        raise _Unverified("periodic_baseline_unverified")
    scope = tuple(sorted(targets))
    try:
        frames = changes._frames(state, scope)
    except _READ_ERRORS:
        raise _Unverified("periodic_scope_trace_unverified") from None
    start = baseline["generation"] - 1
    if (not 0 <= start < len(frames)
            or baseline != {key: frames[start][0][key] for key in _BASE_FIELDS}
            or state["versions"][start]["task"].mode != cut["mode"]):
        raise _Unverified("periodic_baseline_unverified")
    # Compare existing v2 scoped value digests only at actual committed
    # engineering events. A task-only step may change “historical” labels,
    # but cannot create an effective event or consume a periodic window.
    def selected(frame):
        values = changes._scope_values(frame, scope)
        if any(values[key]["state"] not in ("UNCONFIGURED", "CONFIRMED", "HISTORICAL") for key in scope):
            raise _Unverified("periodic_scope_trace_unverified")
        return tuple(values[key]["value_sha256"] for key in scope)

    if any(value is None for value in selected(frames[-1])):
        raise _Unverified("periodic_scope_trace_unverified")
    effective = []
    previous = selected(frames[start])
    for index, frame in enumerate(frames[start + 1:], start + 1):
        marker, _, event, _ = frame
        task = state["versions"][index]["task"]
        if task.mode != cut["mode"] or marker["project_id"] != cut["project_id"]:
            raise _Unverified("periodic_baseline_unverified")
        after = selected(frame)
        if after != previous:
            if event is None:
                raise _Unverified("periodic_scope_trace_unverified")
            effective.append((event.event_id, digest(event.record())))
        previous = after
    if len({event_id for event_id, _ in effective}) != len(effective):
        raise _Unverified("periodic_scope_trace_unverified")
    return policy, scope, baseline, threshold, tuple(effective)


def _periodic_progress(threshold, effective):
    total = len(effective)
    windows, _ = divmod(total, threshold)
    return PeriodicProgress("DUE" if windows else "WAITING", total, threshold, windows)


def _periodic_cause(registration, cut, history):
    policy, scope, baseline, threshold, effective = history
    progress = _periodic_progress(threshold, effective)
    windows = progress.completed_windows
    if not windows:
        return None, progress
    end = windows * threshold
    proof = digest(["forgepcb.periodic-effective-commits/1", asdict(registration.source), baseline,
                    scope, threshold, effective[end - threshold:end]])
    fact_id = digest(["forgepcb.periodic-window/1", cut["scope_sha256"], policy, effective[end - 1][0]])
    return p05.Cause("PERIODIC", "periodic/" + fact_id, proof, cut["pin"]), progress


def _periodic(registration, allowed, state, cut):
    return _periodic_cause(registration, cut, _periodic_history(registration, allowed, state, cut))


def _derive(grant, allowed, state):
    cut = _scope_cut(state, allowed)
    if not (grant.requested or grant.periodic or grant.milestone):
        raise _Unverified("independent_trigger_source_unavailable")
    causes = [_requested(row, cut) for row in grant.requested]
    periodic = None
    if grant.periodic:
        objective = p05._objective(state, allowed.basis.objective_source)
        if (objective is None or objective["goal_id"] not in allowed.continuation.requirement_ids
                or objective["goal_id"] not in dict(state["task"].requirements)):
            raise _Unverified("review_inputs_unverified")
        cause, periodic = _periodic(grant.periodic, allowed, state, cut)
        if cause is not None:
            causes.append(cause)
    if grant.milestone:
        milestone = _current_milestone(state)
        if milestone is None:
            raise _Unverified("milestone_not_verified")
        causes.append(p05.Cause("MILESTONE", *milestone, cut["pin"]))
    causes = tuple(sorted(set(causes), key=lambda row: (row.kind, row.fact_id, row.evidence_sha256)))
    if causes and p05._causes(causes, cut["pin"]) is None:
        raise _Unverified("conflicting_or_invalid_trigger_evidence")
    return cut, causes, periodic


def _hold(reason):
    result = _withheld(reason, moved=reason == "review_basis_not_current")
    return TriggerFollowup(result.state, result.reason, result.review)


def read_triggers(service: ConfigurationService, *, authorize) -> TriggerFollowup:
    """Recompute current advice from registered host originals, not prior display.

    The registered request names the exact current cut and its stable request
    ID. The periodic original specifies the approved count scope, verified
    historical cut and threshold. This wrapper adds no consumption semantics.
    All passed branches use real P05 plus a final same-open-handle host
    observation after storage/custody checks. This is not a cross-store lease.
    """
    if type(service) is not ConfigurationService or not callable(authorize):
        return _hold("current_review_authority_unavailable")
    approved = derived = denial = pending_access = waiting_cut = None

    def current(store):
        nonlocal approved, derived, denial, pending_access
        try:
            grant = authorize(store)
            allowed, identity = _freeze(store, grant)
            if approved is not None and identity != approved:
                raise _Unverified("current_review_authority_unavailable")
            actual = store.recover(expected=allowed.continuation.expected_pin)
            new = _derive(grant, allowed, actual)
            if derived is not None and new != derived:
                raise _Unverified("trigger_evidence_changed_during_read")
            approved, derived, denial = identity, new, None
            pending_access = allowed.continuation if new[2] is not None and not new[1] else None
            return replace(allowed, causes=new[1]) if new[1] else None
        except WorkspacePinMismatch:
            denial = "review_basis_not_current"
        except _Unverified as error:
            denial = str(error)
        except Exception:
            denial = "independent_trigger_source_unavailable"
        return None

    def project(store, current_authorization):
        nonlocal denial, waiting_cut
        review = p05.read(store, current_authorization=current_authorization)
        if denial is None and pending_access is not None:
            # Below threshold no P05 comparison ran. The registered objective
            # and explicit periodic targets were verified against this real
            # task and scoped replay, which may include a task-only successor
            # without a fresh comparable configuration. Bind the count, not
            # a P04/P05 advisory, to the same recovered scoped cut.
            try:
                cut = derived[0]
                state = store.recover(expected=cut["pin"])
                observed = p04._current_cut(state, state["inputs"]["logical"], pending_access)
                if (state["origin"] != cut["origin"] or state["task"].mode != cut["mode"]
                        or state["blockers"] or state["active_operation"] is not None
                        or (observed.project_id, observed.pin, observed.generation, observed.revision,
                            observed.event_checkpoint) != tuple(cut[key] for key in
                                ("project_id", "pin", "generation", "revision", "event_checkpoint"))):
                    denial = "periodic_current_scope_unverified"
                else:
                    waiting_cut = observed
            except WorkspacePinMismatch:
                denial = "review_basis_not_current"
            except _READ_ERRORS:
                denial = "periodic_current_scope_unverified"
        return review

    def finalize(store, review):
        nonlocal denial
        if denial is not None or derived is None or (review.cut is None and waiting_cut is None):
            return review
        try:
            _, observed = _freeze(store, authorize(store))
        except Exception:
            observed = None
        if observed != approved:
            denial = "current_review_authority_unavailable"
            return p05.Review("HOLD", denial)
        return review

    review = service._operate_with_current_read_authority(
        current, project, p05.Review("HOLD", "workspace_binding_unavailable"), finalize=finalize)
    if review.reason == "workspace_binding_unavailable":
        return TriggerFollowup("HOLD", review.reason, review)
    if denial is not None:
        return _hold(denial)
    if review.state == "REASSESS":
        return TriggerFollowup("REASSESS", review.reason, review)
    progress_cut = review.cut if review.cut is not None else waiting_cut
    progress = derived[2] if derived is not None and progress_cut is not None else None
    if waiting_cut is not None and progress is not None:
        reason = "periodic_threshold_not_reached"
        return TriggerFollowup("HOLD", reason, p05.Review("HOLD", reason), progress, progress_cut=waiting_cut)
    progress_cut = review.cut if progress is not None else None
    if review.cut is not None and review.state in ("RECONSIDER", "RETAIN"):
        return TriggerFollowup("CURRENT", "verified_direction_triggers_recomputed", review, progress,
                               progress_cut=progress_cut)
    return TriggerFollowup("HOLD", review.reason, review, progress, progress_cut=progress_cut)
