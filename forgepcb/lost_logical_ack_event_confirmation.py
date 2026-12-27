"""Cold, read-only confirmation for a logical commit whose reply was lost.

The caller supplies the trusted Workspace tail and the complete input digest
that was submitted as the logical target.  This module only reads the
Workspace recovery, independently reloads its EventLog, and compares the
durable logical transaction evidence.  It has no submit, retry, or
configuration-confirmation path.
"""

from dataclasses import dataclass
import re

from .events import EventLog
from .project import canonical
from .transaction_inputs import Approval, decode, input_digest
from .transactions import Workspace


_SHA256 = re.compile(r"[0-9a-f]{64}")


def _text(value, name):
    if type(value) is not str or not value or value != value.strip():
        raise ValueError(f"{name} must be a non-empty string")
    return value


def _sha(value, name):
    if type(value) is not str or _SHA256.fullmatch(value) is None:
        raise ValueError(f"{name} must be a SHA-256 digest")
    return value


def _scope(value):
    if type(value) is not tuple or not value or any(
            type(item) is not str or not item or item != item.strip() for item in value):
        raise ValueError("approval_scope must be a non-empty tuple of strings")
    if len(set(value)) != len(value):
        raise ValueError("approval_scope contains duplicates")
    return value


@dataclass(frozen=True)
class LogicalAckRequest:
    """The trusted, complete identity of the original logical request.

    ``workspace_pin`` is the current durable transaction tail supplied by the
    trusted caller.  ``target_input_digest`` is transaction_inputs.input_digest
    of the complete target LogicalDesign.  ``approval_scope`` is the exact
    whitelist that accompanied the Approval.
    """

    project_id: str
    workspace_pin: str
    operation_id: str
    target_input_digest: str
    approval_scope: tuple[str, ...]

    def __post_init__(self):
        _text(self.project_id, "project_id")
        _sha(self.workspace_pin, "workspace_pin")
        # Commit preserves surrounding whitespace. Match the literal ID.
        if type(self.operation_id) is not str or not self.operation_id.strip():
            raise ValueError("operation_id must be a non-empty string")
        _sha(self.target_input_digest, "target_input_digest")
        _scope(self.approval_scope)


def _request_from_kwargs(*, project_id, workspace_pin, operation_id,
                         target_input_digest, approval_scope):
    return LogicalAckRequest(project_id, workspace_pin, operation_id,
                             target_input_digest, approval_scope)


def _position(generation, current_generation):
    return "CURRENT" if generation == current_generation else "HISTORICAL"


def _versions(state):
    versions = state["versions"]
    if type(versions) is not tuple or not versions:
        raise ValueError("recovered version history is incomplete")
    return versions


def _logical_transaction(state, log, request, expected_approval):
    """Return the exact committed logical transaction, or None.

    Every candidate is checked against both the durable transaction entry and
    the independently reloaded event.  A configuration action is deliberately
    excluded even though its event kind is also a logical snapshot event.
    """
    versions = _versions(state)
    events = {event.event_id: event for event in log.events}
    current = state["inputs"].get("logical")
    if current is None:
        return None

    candidates = []
    for entry in state["evidence"]:
        if entry.get("action") != "logical":
            continue
        payload = entry.get("payload")
        result = entry.get("result")
        if (type(payload) is not dict or type(result) is not dict
                or result.get("state") != "COMMITTED"):
            continue
        approval_doc = payload.get("approval")
        target_doc = payload.get("target")
        event_doc = result.get("event")
        if (type(approval_doc) is not dict or type(target_doc) is not dict
                or type(event_doc) is not dict):
            continue
        if event_doc.get("operation_id") != request.operation_id:
            continue

        # Decode the complete target and Approval from the durable request.
        # This also rejects a partial or non-canonical target as evidence.
        try:
            approval = decode(Approval, approval_doc)
            target = decode(type(current), target_doc)
        except (TypeError, ValueError, KeyError, IndexError, AttributeError):
            continue
        if ((expected_approval is not None and approval != expected_approval)
                or approval.operation_id != request.operation_id
                or approval.whitelist != request.approval_scope
                or approval.target != request.target_input_digest
                or input_digest(target) != request.target_input_digest):
            continue

        event = events.get(event_doc.get("event_id"))
        if event is None or event.after.snapshot_kind != "logical":
            continue
        if (event.operation_id != request.operation_id
                or canonical(event.record()) != canonical(event_doc)
                or event.before.project_id != request.project_id
                or event.after.project_id != request.project_id):
            continue

        matching_version = None
        version_index = None
        for index, version in enumerate(versions):
            if version.get("event") == event:
                matching_version = version
                version_index = index
                break
        if matching_version is None or version_index == 0:
            continue
        recorded_target = matching_version["inputs"].get("logical")
        previous_logical = versions[version_index - 1]["inputs"].get("logical")
        if recorded_target is None or previous_logical is None:
            continue
        if (recorded_target != target or event.after != recorded_target.snapshot()
                or event.before != previous_logical.snapshot()
                or approval.pin != matching_version["parent_pin"]):
            continue

        candidates.append((matching_version, previous_logical, recorded_target, event))

    if len(candidates) != 1:
        return None
    version, before, target, event = candidates[0]
    return dict(version=version, before=before, target=target, event=event, current=current)


def confirm(store: Workspace, request: LogicalAckRequest | None = None, *,
            project_id=None, workspace_pin=None, operation_id=None,
            target_input_digest=None, approval_scope=None, expected_approval=None):
    """Confirm a lost logical-commit acknowledgement without writing.

    A request may be supplied as ``LogicalAckRequest`` or through the keyword
    fields.  The return value contains only whether exact committed evidence
    exists, its current/history position, and the event/version coordinates
    needed to audit that conclusion.
    """
    if expected_approval is not None and type(expected_approval) is not Approval:
        raise TypeError("expected_approval must be an Approval")
    if type(store) is not Workspace:
        raise TypeError("store must be a Workspace")
    if request is None:
        request = _request_from_kwargs(project_id=project_id, workspace_pin=workspace_pin,
                                       operation_id=operation_id,
                                       target_input_digest=target_input_digest,
                                       approval_scope=approval_scope)
    elif type(request) is not LogicalAckRequest:
        raise TypeError("request must be a LogicalAckRequest")
    elif any(value is not None for value in
             (project_id, workspace_pin, operation_id, target_input_digest, approval_scope)):
        raise TypeError("request and keyword fields cannot be mixed")

    state = store.recover(expected=request.workspace_pin)
    if state["origin"] != store.origin or state["task"].project_id != request.project_id:
        return dict(submitted=False, position=None)

    # The checkpoint is independently supplied by recovery and verified by
    # EventLog.loads.  No event or transaction is appended in this path.
    log = EventLog.loads(state["event_log"], expected=state["checkpoint"])
    if tuple(state["events"]) != log.events:
        raise ValueError("recovered event projection differs from EventLog checkpoint")
    found = _logical_transaction(state, log, request, expected_approval)
    if found is None:
        return dict(submitted=False, position=None)

    target, event, current = found["target"], found["event"], found["current"]
    return dict(
        submitted=True,
        position=_position(found["version"]["task"].generation, state["task"].generation),
        event_id=event.event_id,
        sequence=event.sequence,
        generation=found["version"]["task"].generation,
        parent_revision=event.before.revision,
        revision=event.after.revision,
        before_input_digest=input_digest(found["before"]),
        target_input_digest=input_digest(target),
        current_input_digest=input_digest(current),
        event_checkpoint=state["checkpoint"],
        workspace_pin=state["pin"],
    )


def confirm_lost_logical_ack(store, request=None, **kwargs):
    """Named alias for callers that use the feature name as the entrypoint."""
    return confirm(store, request, **kwargs)


check = confirm
