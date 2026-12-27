"""Lost reply delivery for the trusted local LogicalHost, never a resubmit.

The owner retains the attempted input *before* sending it and independently
issues a one-operation read permission to a session. Neither comes from JSON.
"""
from dataclasses import dataclass
from threading import Event, Lock
import os
import sqlite3

from . import configuration_confirmation_readback as config
from . import confirmation_receipt_role_handoff as handoff
from . import lost_logical_ack_event_confirmation as logical
from .configuration_service import _anchor
from .logical_object_facts import FactCut
from .transaction_inputs import Approval


@dataclass(frozen=True, repr=False)
class LogicalAttempt:
    position: str
    workspace_origin: str
    reader: str
    approval: Approval


@dataclass(frozen=True, repr=False)
class ReceiptPermission:
    workspace_origin: str
    reader: str
    kind: str
    position: str
    operation_id: str
    cut: FactCut


class ReceiptSession:
    """One trusted reader and retained request; reissue requires a new session.

    The host serializes observations. Revocation may occur on another thread.
    Do not call retire synchronously from the output sink.
    """

    def __init__(self, permission: ReceiptPermission,
                 attempt: handoff.ApprovedAttempt | LogicalAttempt):
        self._permission = permission
        self._attempt = attempt
        self._retired = Event()
        self._delivery = Lock()

    def retire(self):
        with self._delivery:
            self._retired.set()

    def _configuration(self, service):
        permit = self._permission
        last = None

        def authorize(workspace):
            nonlocal last
            binding = config.ReadbackAccess(workspace, permit.cut, self._attempt.pending, self._retired)
            last = handoff.ReceiptAccess(permit.reader, True, binding, permit.position, permit.operation_id)
            return last

        return handoff.read(service, approval=self._attempt, authorize=authorize,
                            current_access=lambda: last)["confirmation"]

    def _logical(self, workspace):
        permit, attempt = self._permission, self._attempt
        approval = attempt.approval
        if (type(approval) is not Approval or attempt.workspace_origin != workspace.origin
                or attempt.reader != permit.reader or approval.operation_id != permit.operation_id):
            return None
        request = logical.LogicalAckRequest(permit.cut.project_id, permit.cut.pin,
                                            permit.operation_id, approval.target, approval.whitelist)
        hit = logical.confirm(workspace, request, expected_approval=approval)
        if not hit["submitted"]:
            return None
        return dict(operation_id=permit.operation_id, event_id=hit["event_id"],
                    sequence=hit["sequence"], generation=hit["generation"], relation=hit["position"])

    def deliver(self, service, pin, key, current, stack):
        """Keep writer exclusion and the permission through the actual handoff."""
        denied = {"status": "UNVERIFIED"}
        permit, attempt = self._permission, self._attempt
        if (type(permit) is not ReceiptPermission or type(permit.cut) is not FactCut
                or type(permit.cut.generation) is not int or permit.cut.generation < 1
                or self._retired.is_set() or permit.workspace_origin != service.workspace_origin
                or permit.cut.pin != pin or not all(type(v) is str and v.strip() for v in
                    (permit.reader, permit.position, permit.operation_id, permit.kind))
                or type(attempt) not in (handoff.ApprovedAttempt, LogicalAttempt)
                or attempt.position != permit.position):
            return denied
        try:
            identity = service.database_path.stat()
            if permit.kind == "configuration" and type(attempt) is handoff.ApprovedAttempt:
                event = self._configuration(service)
            elif permit.kind == "logical" and type(attempt) is LogicalAttempt:
                with service._workspace() as workspace:
                    event = self._logical(workspace)
            else:
                return denied
            if event is None:
                return denied
            # Acquire in workspace -> permission order. A read-only SQLite
            # transaction alone would not exclude commits in WAL mode.
            guard = stack.enter_context(service._workspace(write=True))
            state = guard.recover(expected=pin)
            if config._position(state) != permit.cut:
                return denied
            # The read cut already excludes incomplete storage. An outstanding
            # design issue prevents execution, not retrieval of a past receipt.
            stack.enter_context(guard._delivery_guard(pin, permit.cut.generation,
                                                     fixed_pin=True, require_clear=False))
            stack.enter_context(self._delivery)
            if (self._retired.is_set() or not current()
                    or not os.path.samestat(identity, service.database_path.stat())
                    or _anchor(service.origin_path) != permit.workspace_origin):
                return denied
            return dict(status="CONFIRMED", observation_id=key, kind=permit.kind,
                        confirmation=event, read_only=True, authorizes_retry=False)
        except (ValueError, OSError, sqlite3.Error, TypeError, KeyError, AttributeError, IndexError):
            return denied
