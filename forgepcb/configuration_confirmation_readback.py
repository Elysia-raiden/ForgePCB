"""Read-only reconciliation of a retained logical configuration attempt.

Use Workspace's verified replay, not a resend, the latest confirmation, or
the apparent effect of a draft. A trusted local host owns the two bindings:
the attempted identity and the independently verified current read cut.
"""
from dataclasses import dataclass
import re
import sqlite3
from threading import Event

from .configuration_service import ConfigurationService
from .logical_object_facts import FactCut
from .project import canonical
from .transactions import Workspace, WorkspacePinMismatch


_SHA = re.compile(r"[0-9a-f]{64}")
_ERRORS = (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError,
           OverflowError, RecursionError, sqlite3.Error)


@dataclass(frozen=True, repr=False)
class PendingConfirmation:
    workspace_origin: str
    parent_pin: str
    actor: str
    operation_id: str
    preview_digest: str


@dataclass(frozen=True, repr=False)
class ReadbackAccess:
    """One independently held intent and cut on the actual read-only handle."""
    workspace: Workspace
    current_cut: FactCut
    pending: PendingConfirmation
    retired: Event  # Owned by the host, set (never cleared) on revocation.


def _sha(text):
    return type(text) is str and bool(_SHA.fullmatch(text))


def _unknown(reason):
    return dict(state="UNVERIFIED", reason=reason, confirmation=None, read_only=True,
                draft_bytes_verified=False, authorizes_retry=False)


def _access(current_authority, workspace):
    try:
        grant = current_authority()
    except Exception:
        return None
    if (type(grant) is not ReadbackAccess or grant.workspace is not workspace
            or type(grant.current_cut) is not FactCut or type(grant.pending) is not PendingConfirmation
            or type(grant.retired) is not Event or grant.retired.is_set()):
        return None
    cut, pending = grant.current_cut, grant.pending
    if (not all(_sha(value) for value in (cut.pin, cut.event_checkpoint, pending.workspace_origin,
                                         pending.parent_pin, pending.preview_digest))
            or type(cut.generation) is not int or cut.generation < 1
            or any(type(value) is not str or not value.strip() for value in
                   (cut.project_id, cut.mode, cut.revision, pending.actor, pending.operation_id))):
        return None
    return grant


def _position(state):
    if (set(state["inputs"]) != {"logical"} or state["active_operation"] is not None
            or set(state["blockers"]) & {"initialization_pending", "parent_drift", "readback_required"}):
        return None
    task, logical = state["task"], state["inputs"]["logical"]
    if (task.project_id, task.mode) != (logical.project_id, logical.stackup.scope.mode):
        return None
    return FactCut(task.project_id, state["pin"], logical.revision, task.generation, task.mode, state["checkpoint"])


def _project(state, grant):
    pending, current = grant.pending, grant.current_cut
    wanted = dict(pin=pending.parent_pin, actor=pending.actor,
                  operation_id=pending.operation_id, preview_digest=pending.preview_digest)
    records = [row for row in state["evidence"] if row.get("action") == "configuration"
               and row["payload"]["operation_id"] == pending.operation_id]
    if not records:
        if pending.operation_id in state["decisions"] or pending.operation_id in state["outcomes"]:
            return _unknown("operation_not_a_configuration_confirmation")
        if pending.parent_pin != current.pin and not any(v["parent_pin"] == pending.parent_pin for v in state["versions"]):
            return _unknown("attempt_parent_not_in_verified_history")
        # Absence at this cut is not proof that a request was never sent, nor
        # permission to repeat it; a writer may still be processing elsewhere.
        return _unknown("confirmation_not_found_at_verified_cut")
    if len(records) != 1:
        return _unknown("confirmation_history_unverified")
    record, = records
    if any(record["payload"][key] != value for key, value in wanted.items()):
        return _unknown("confirmation_attempt_mismatch")

    # Workspace.recover already replayed and verified every stored result.
    # Join this exact transaction to its logical commit and its task frame;
    # no need to reconstruct the draft or inspect its serialized bytes.
    result = record["result"]
    confirmation, saved_event = result["confirmation"], result["event"]
    seq = saved_event["sequence"]
    generation = confirmation["preview"]["generation"] + 1
    if (type(seq) is not int or not 1 <= seq <= len(state["events"])
            or not 2 <= generation <= len(state["versions"])):
        return _unknown("confirmation_history_unverified")
    event = state["events"][seq - 1]
    frame = state["versions"][generation - 1]
    if (result["state"] != "COMMITTED" or any(confirmation[key] != v for key, v in wanted.items())
            or frame["parent_pin"] != pending.parent_pin or frame["task"].generation != generation
            or frame["event"] != event or canonical(event.record()) != canonical(saved_event)
            or saved_event["kind"] != "logic_committed" or saved_event["snapshot_kind"] != "logical"
            or tuple(saved_event["changed_ids"]) != ("configuration",)
            or saved_event["operation_id"] != pending.operation_id or saved_event["project_id"] != current.project_id):
        return _unknown("confirmation_history_unverified")

    if generation == current.generation and event.after.revision == current.revision:
        relation = "CURRENT"
    elif event.after.revision == current.revision:
        relation = "HISTORICAL_TASK_ADVANCED"
    else:
        relation = "HISTORICAL_REVISION_ADVANCED"
    return dict(state="CONFIRMED", reason=None, read_only=True, draft_bytes_verified=False, authorizes_retry=False,
                confirmation=dict(event_id=event.event_id, sequence=seq, generation=generation,
                                  operation_id=event.operation_id, parent_revision=event.before.revision,
                                  revision=event.after.revision, relation=relation))


def read(service: ConfigurationService, *, authorize=None):
    """Project a minimal receipt, never a current write pin or a retry decision.

    ``authorize(workspace)`` supplies independently retained host inputs. It
    is not called with transport fields, and has no route through public argv.
    """
    if type(service) is not ConfigurationService or not callable(authorize):
        return _unknown("confirmation_authority_unavailable")
    accepted = None

    def project(workspace, current_authority):
        nonlocal accepted
        grant = _access(current_authority, workspace)
        if grant is None:
            return _unknown("confirmation_authority_unavailable")
        if grant.pending.workspace_origin != workspace.origin:
            return _unknown("attempt_workspace_mismatch")
        try:
            state = workspace.recover(expected=grant.current_cut.pin)
            if _position(state) != grant.current_cut:
                return _unknown("current_cut_unverified")
            found = _project(state, grant)
        except WorkspacePinMismatch:
            return _unknown("current_pin_mismatch")
        except _ERRORS:
            return _unknown("confirmation_history_unverified")

        if _access(current_authority, workspace) != grant:
            return _unknown("confirmation_authority_changed")
        try:
            # The last callback may itself coexist with a writer. Check the
            # actual pinned journal again after that external observation.
            terminal = workspace.recover(expected=grant.current_cut.pin)
            if _position(terminal) != grant.current_cut:
                return _unknown("workspace_moved_during_read")
        except WorkspacePinMismatch:
            return _unknown("workspace_moved_during_read")
        except _ERRORS:
            return _unknown("confirmation_history_unverified")
        accepted = grant
        return found

    def finalize(_workspace, result):
        # Check the independent in-process retirement signal after the final
        # recovery AND the shared service's database / origin identity check.
        if accepted is not None and accepted.retired.is_set():
            return _unknown("confirmation_authority_changed")
        return result

    return service._operate_with_current_read_authority(authorize, project,
        _unknown("workspace_binding_unverified"), finalize=finalize)
