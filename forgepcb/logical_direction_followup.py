"""Read-only A10 milestone continuation over the existing hosted P04/P05 path.

No consumption store is bound to this route. A re-computable current
suggestion may have been seen or handled; neither is inferred from reading it.
Only the trusted host can ask to read a milestone. A matching event is
evidence of a committed configuration, not authorization to show or adopt it.
"""
from copy import deepcopy
from dataclasses import asdict, dataclass, replace
import sqlite3

from . import logical_continuation as continuation, logical_direction_review as direction
from .configuration_service import ConfigurationService
from .events import EngineeringEvent
from .project import canonical, digest
from .transactions import Workspace, WorkspacePinMismatch


@dataclass(frozen=True)
class Followup:
    state: str  # CURRENT, HOLD, REASSESS; never an outstanding/processed status
    reason: str
    review: direction.Review
    consumption_state: str = "UNVERIFIED_NO_CONSUMER_LEDGER"


def _withheld(reason, *, moved=False):
    if moved:
        return Followup("REASSESS", reason, direction.Review("REASSESS", "review_basis_not_current"))
    code = "trigger_evidence_unverified" if reason in (
        "independent_trigger_source_unavailable", "milestone_not_verified") else "current_review_authority_unavailable"
    return Followup("HOLD", reason, direction.Review("HOLD", code))


def _current_milestone(state):
    """Use the independently replayed commit, not the display or past review."""
    saved = state["configuration_confirmation"]
    if saved is None:
        return None
    logical = state["inputs"]["logical"]
    task = state["task"]
    confirmation = saved["confirmation"]
    preview = confirmation["preview"]
    if (preview["generation"] + 1 != task.generation
            or saved["event"]["revision"] != logical.revision):
        return None
    events = state["events"]
    if not events or type(event := events[-1]) is not EngineeringEvent:
        return None
    record = event.record()
    if (record["kind"] != "logic_committed" or record["snapshot_kind"] != "logical"
            or tuple(record["changed_ids"]) != ("configuration",)
            or record["project_id"] != task.project_id or event.after != logical.snapshot()
            or event.operation_id != confirmation["operation_id"]
            or canonical(record) != canonical(saved["event"])):
        return None
    return "commit/" + event.event_id, digest(record)


def _delivery_identity(store, grant):
    """Identify an already proved scope/material without another storage read."""
    if (type(store) is not Workspace or type(grant) is not direction.Access
            or type(grant.continuation) is not continuation.Access or grant.continuation.store is not store
            or type(grant.basis) is not direction.Basis or type(grant.causes) is not tuple
            or not 1 <= len(grant.causes) <= 32
            or any(type(item) is not direction.Cause for item in grant.causes)):
        return None
    access = grant.continuation
    causes = tuple(sorted({(item.kind, item.fact_id, item.evidence_sha256, item.expected_pin)
                           for item in grant.causes}))
    return ((access.project_id, access.expected_pin, access.requirement_ids,
             access.targets, access.protected_objects), canonical(asdict(grant.basis)), causes)


def read_milestone(service: ConfigurationService, *, authorize, final_authorize=None) -> Followup:
    """Recompute a current milestone at the genuine ConfigurationService.

    The existing trusted local host callback must return a P05 Access for the
    specific opened read-only Workspace, with MILESTONE Cause rows. Each row
    must cite the current confirmed configuration's exact engineering event:
    fact_id=commit/<event_id>, evidence_sha256=digest(the canonical event record),
    and that current independent pin. No event or cause is created here.
    Seen, outstanding, acknowledged and resolved are all unverified.
    The host's final permission observation must be side-effect-free; after
    the shared storage/custody checks it may withhold, never grant new content.
    A trusted composition may supply final_authorize to compare an additional
    independent consent in the same terminal observation. It must still
    return exactly the originally authorized raw P05 grant on this handle.
    """
    if (type(service) is not ConfigurationService or not callable(authorize)
            or (final_authorize is not None and not callable(final_authorize))):
        return _withheld("current_review_authority_unavailable")
    denied = None
    approved = None

    def current(store):
        nonlocal denied, approved
        grant = authorize(store)
        if (type(store) is not Workspace or type(grant) is not direction.Access
                or type(grant.continuation) is not continuation.Access or grant.continuation.store is not store):
            denied = "current_review_authority_unavailable"
            return None
        access = grant.continuation
        try:
            restored = store.recover(expected=access.expected_pin)
            task = restored["task"]
            if task.project_id != access.project_id or set(restored["inputs"]) != {"logical"}:
                denied = "current_review_authority_unavailable"
                return None
            causes = grant.causes
            if (type(causes) is not tuple or not 1 <= len(causes) <= 32
                    or any(type(item) is not direction.Cause for item in causes)):
                denied = "milestone_not_verified"
                return None
            # A valid milestone in a mixed request cannot silently give
            # unsupported cause types the appearance of acceptance.
            if any(item.kind != "MILESTONE" for item in causes):
                denied = "independent_trigger_source_unavailable"
                return None
            expected = _current_milestone(restored)
            if expected is None or any(
                    (item.fact_id, item.evidence_sha256, item.expected_pin) != (*expected, access.expected_pin)
                    for item in causes):
                denied = "milestone_not_verified"
                return None
        except WorkspacePinMismatch:
            denied = "review_basis_not_current"
            return None
        except (OSError, sqlite3.Error, AttributeError, KeyError, TypeError, ValueError, RecursionError):
            denied = "milestone_not_verified"
            return None
        try:
            # The provider may reuse mutable candidate dictionaries. Keep the
            # actual material we allowed, not a reference it can later mutate.
            captured = replace(grant, basis=deepcopy(grant.basis))
            identity = _delivery_identity(store, captured)
        except (TypeError, ValueError, RecursionError):
            identity = None
        if identity is None or (approved is not None and identity != approved):
            denied = "current_review_authority_unavailable"
            return None
        approved = identity
        denied = None
        return captured

    def finalize(store, review):
        nonlocal denied
        if review.cut is None:
            return review
        try:
            # This is the last external read: P05 terminal recovery and the
            # service custody checks already completed on this same handle.
            # Never call current() here: it rereads storage after authorize().
            observe = authorize if final_authorize is None else final_authorize
            observed = _delivery_identity(store, observe(store))
        except Exception:
            observed = None
        if approved is None or observed != approved:
            denied = "current_review_authority_unavailable"
            return direction.Review("HOLD", denied)
        return review

    review = service._operate_with_current_read_authority(
        current,
        lambda workspace, permission: direction.read(workspace, current_authorization=permission),
        direction.Review("HOLD", "workspace_binding_unavailable"),
        finalize=finalize,
    )
    if review.reason == "workspace_binding_unavailable":
        return Followup("HOLD", review.reason, review)
    if denied is not None:
        return _withheld(denied, moved=denied == "review_basis_not_current")
    if review.state == "REASSESS":
        return Followup("REASSESS", review.reason, review)
    if review.cut is not None and review.state in ("RECONSIDER", "RETAIN"):
        return Followup("CURRENT", "verified_milestone_recomputed", review)
    return Followup("HOLD", review.reason, review)
