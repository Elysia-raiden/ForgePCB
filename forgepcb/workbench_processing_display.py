"""Passive presentation for the independent processing controls; never authority."""
from dataclasses import asdict, dataclass, replace
from typing import Literal

from .project import digest


@dataclass(frozen=True)
class ProcessingDisplayState:
    """A reason row may render this without reading any records or retaining a ticket."""

    freshness: Literal["NOT_VERIFIED", "CURRENT", "LAST_READ"] = "NOT_VERIFIED"
    item_state: Literal["PENDING", "PROMPTED", "VIEWED", "DEFERRED", "HANDLED", "REASSESS"] | None = None
    reason: Literal["NOT_READ", "VERIFIED", "AUTHORITY_UNAVAILABLE", "READ_UNVERIFIED", "NO_CURRENT_ITEM"] = "NOT_READ"
    outcome: Literal["NONE", "RECORD_NOT_WRITTEN"] = "NONE"
    pending_reply: bool = False


@dataclass(frozen=True)
class _Operation:
    """Minimal in-process association, not an actionable ticket or a grant."""
    context: tuple
    ticket_sha: str  # Binds the exact original item, version, cut and evidence.
    action: str
    operation_id: str


class _ProcessingDisplay:
    def _initialize_display(self):
        self._display_state = ProcessingDisplayState()
        self._display_observers = []
        self._display_epoch = 0
        self._unconfirmed = set()

    @property
    def display_state(self) -> ProcessingDisplayState:
        return self._display_state

    def observe_display(self, callback):
        """Register a renderer and give it the current immutable presentation."""
        if not callable(callback):
            raise TypeError("a processing display observer must be callable")
        self._display_observers.append(callback)
        callback(self._display_state)

    def reset(self):
        self._clear_controls()
        self._present(ProcessingDisplayState())

    def deactivate(self):
        """Drop the live operation; keep only last-read presentation for this reason."""
        state = self.display_state
        self._clear_controls()
        if state.freshness == "CURRENT":
            self._present(replace(state, freshness="LAST_READ"))

    def _begin_read(self):
        # Invalidate actions and cached presentation, not in-process operations.
        self.reset()
        return self._display_epoch

    def _operation_context(self, service, ticket):
        cut = ticket.cut
        # The fixed producer holds its independently supplied ledger/subject
        # binding. This UI association cannot stand in for its live checks.
        return (self.controller, service.workspace_origin, service.database_path, service.origin_path,
                cut.project_id, cut.scope_sha256, ticket.ledger_id)

    def _operation(self, service, ticket, action, operation_id):
        return _Operation(self._operation_context(service, ticket), digest(asdict(ticket)), action, operation_id)

    def _observe_outcome(self, operation, outcome):
        already_pending = operation in self._unconfirmed
        if outcome == "RECORDED":
            self._unconfirmed.discard(operation)
        elif outcome == "REPLY_UNCERTAIN":
            self._unconfirmed.add(operation)
        return already_pending

    def _present_current(self, service, ticket, item_state):
        # Display only an anonymous pending hint, and only after the existing
        # processing reader admitted this same project, subject and ledger.
        # Reading a treatment (even for the same item) is not an op receipt.
        group = self._operation_context(service, ticket)
        pending = any(operation.context == group for operation in self._unconfirmed)
        self._present(ProcessingDisplayState("CURRENT", item_state, "VERIFIED", pending_reply=pending))

    def _not_verified(self, *, reason, outcome="NONE"):
        self._present(ProcessingDisplayState(reason=reason, outcome=outcome))

    def _present(self, state):
        if self._display_state != state:
            self._display_state = state
            for callback in tuple(self._display_observers):
                callback(state)

    def _display_is(self, epoch, service, snapshot):
        return self._display_epoch == epoch and self.page._window_is(service, snapshot)


_RECEIPT_STATES = {"PROMPT": "PROMPTED", "VIEW": "VIEWED", "DEFER": "DEFERRED",
                   "HANDLE": "HANDLED", "REOPEN": "PENDING"}


def _action_outcome(reply, result_type, receipt_type, refusals, ticket, action, operation_id):
    # An exception (including one hidden by a provider's generic failure) can
    # happen after the write. Only a recognized pre-write refusal proves that
    # this attempt was not recorded. An invalid receipt is not an acknowledgement.
    if type(reply) is not result_type or type(reply.reason) is not str or not reply.reason:
        return "REPLY_UNCERTAIN"
    receipt = reply.receipt
    if reply.state in ("HOLD", "UNVERIFIED") and receipt is None and reply.reason in refusals:
        return "RECORD_NOT_WRITTEN"
    if (reply.state == "RECORDED" and type(receipt) is receipt_type
            and receipt.operation_id == operation_id and receipt.item_sha == ticket.item_sha
            and type(receipt.version) is int and receipt.version > ticket.version
            and receipt.state == _RECEIPT_STATES[action]):
        return "RECORDED"
    return "REPLY_UNCERTAIN"
