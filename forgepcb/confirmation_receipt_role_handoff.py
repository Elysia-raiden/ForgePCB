"""Hand one confirmed configuration receipt to its currently authorized reader.

Only a trusted local host supplies the retained approval and authorize(workspace).
It saves the approved attempt before sending and independently verifies the
current reader, permitted record and cut on reopen. A history row cannot supply
either input. The host sets the readback's retirement event on loss of access.
"""
from dataclasses import dataclass

from . import configuration_confirmation_readback as readback
from .configuration_service import ConfigurationService


@dataclass(frozen=True, repr=False)
class ApprovedAttempt:
    """A pre-send record with its host-assigned, stable storage identity."""

    position: str
    pending: readback.PendingConfirmation


@dataclass(frozen=True, repr=False)
class ReceiptAccess:
    """Current read permission for one operation at one approved position."""

    reader: str
    can_read_receipt: bool
    binding: readback.ReadbackAccess
    allowed_position: str | None = None
    allowed_operation_id: str | None = None


def read(service: ConfigurationService, *, approval: ApprovedAttempt | None = None,
         authorize=None, current_access=None) -> dict:
    """Return only the verified event identity, or a uniform empty result.

    The host obtains approval.position from its own record store and supplies
    allowed_position and allowed_operation_id from current read permissions,
    independently of that lookup. The retained attempt cannot grant itself access.
    After verified replay, current_access() must return the exact last access
    still held by the host. This local lookup receives no receipt or handle.
    On withdrawal the host sets binding.retired and never clears it. Reissue
    requires a new event and a fresh read, even for the same approved attempt.
    """
    withheld = dict(state="UNVERIFIED", confirmation=None, read_only=True, authorizes_retry=False)
    if (not callable(authorize) or not callable(current_access) or type(approval) is not ApprovedAttempt
            or type(approval.position) is not str or not approval.position.strip()
            or type(approval.pending) is not readback.PendingConfirmation):
        return withheld
    accepted = None

    def current(workspace):
        nonlocal accepted
        access = authorize(workspace)
        if (type(access) is not ReceiptAccess or access.can_read_receipt is not True
                or type(access.allowed_position) is not str or access.allowed_position != approval.position
                or type(access.allowed_operation_id) is not str
                or access.allowed_operation_id != approval.pending.operation_id
                or type(access.reader) is not str
                or type(access.binding) is not readback.ReadbackAccess
                or type(access.binding.pending) is not readback.PendingConfirmation
                or access.reader != access.binding.pending.actor
                or access.binding.pending != approval.pending):
            return None
        accepted = access
        return access.binding

    # The shared reader checks this decision on both sides of pinned replay,
    # including the original workspace, actor, operation, parent and preview.
    result = readback.read(service, authorize=current)
    if result["state"] != "CONFIRMED" or accepted is None:
        return withheld
    event = result["confirmation"]
    receipt = {key: event[key] for key in
               ("operation_id", "event_id", "sequence", "generation", "relation")}
    response = dict(state="CONFIRMED", confirmation=receipt, read_only=True, authorizes_retry=False)
    # A replacement decision cannot take delivery of the old decision's read.
    # Check retirement last, including revocation during the host lookup.
    try:
        live = current_access()
    except Exception:
        return withheld
    if live is not accepted or accepted.binding.retired.is_set():
        return withheld
    return response
