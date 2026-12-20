"""Explicit versioned host adjunct for verified periodic direction items.

Stable item, evaluated basis, and current operation ticket are distinct.
The existing milestone store is not imported, migrated, or treated as empty.
No default host is installed; reading does not record, resolve, or dispatch.
"""
from contextlib import closing
from dataclasses import asdict, dataclass, replace
from pathlib import Path
import os
import re
from typing import TYPE_CHECKING
from uuid import uuid4

from .configuration_service import ConfigurationService, _anchor
from .logical_continuation import Cut
from .logical_direction_consumption import (
    Binding, _BOUND, _LABEL, _connect, _identity, _independent_path,
    _locators, _sha, _text, _workspace_files,
)
from .logical_direction_review import Reason, Review
from .logical_direction_triggers import PeriodicProgress
from .project import digest

if TYPE_CHECKING:
    from .logical_direction_matters import PeriodicBasisEvidence


_FORMAT = "forgepcb.periodic-host-consumption/1"
_HOST_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:@/-]{0,127}")
_META = """CREATE TABLE periodic_meta(
    singleton INTEGER PRIMARY KEY CHECK(singleton=1), format TEXT NOT NULL,
    ledger_id TEXT NOT NULL, binding_sha TEXT NOT NULL,
    tail_seq INTEGER NOT NULL, tail_sha TEXT NOT NULL)"""
_EVENTS = """CREATE TABLE periodic_events(
    seq INTEGER PRIMARY KEY, op TEXT NOT NULL UNIQUE, item_sha TEXT NOT NULL,
    basis_sha TEXT NOT NULL, ticket_sha TEXT NOT NULL, previous INTEGER NOT NULL,
    action TEXT NOT NULL, record_sha TEXT NOT NULL)"""
_SCHEMA = [("periodic_events", _EVENTS), ("periodic_meta", _META)]
_ACTIONS = {
    "PROMPT": (("PENDING", "REASSESS"), "PROMPTED", "explicit_prompt"),
    "VIEW": (("PENDING", "REASSESS", "PROMPTED"), "VIEWED", "explicit_view"),
    "DEFER": (("PENDING", "REASSESS", "PROMPTED", "VIEWED"), "DEFERRED", "defer_until_verified_basis_changes"),
    "HANDLE": (("PENDING", "REASSESS", "PROMPTED", "VIEWED", "DEFERRED"),
               "HANDLED", "explicit_handling_not_resolution"),
    "REOPEN": (("DEFERRED",), "PENDING", "explicit_reopen"),
}


class _Unrecognized(ValueError):
    pass


@dataclass(frozen=True)
class PeriodicBinding:
    """Fixed by an independent host, never chosen by the display."""
    project: Binding
    subject_id: str
    lineage_id: str
    mode: str

    def __post_init__(self):
        if (type(self.project) is not Binding or not _text(self.mode)
                or any(type(value) is not str or _HOST_ID.fullmatch(value) is None
                       for value in (self.subject_id, self.lineage_id))):
            raise ValueError("explicit periodic subject, continuous lineage, and mode required")


@dataclass(frozen=True)
class PeriodicLedgerRef:
    path: Path
    ledger_id: str
    device: int
    inode: int
    workspace_files: tuple[tuple[int, int], tuple[int, int]]
    format: str = _FORMAT


@dataclass(frozen=True)
class PeriodicTicket:
    ledger_id: str
    item_sha: str
    basis_sha: str
    version: int
    cut: Cut
    round_id: str
    facts_sha: str
    round_facts_sha: str
    direction_source_sha: str


@dataclass(frozen=True)
class PeriodicIntent:
    binding: PeriodicBinding
    ticket: PeriodicTicket
    action: str
    operation_id: str | None


@dataclass(frozen=True)
class PeriodicDeliveryRequest:
    """Previously verified exact inputs for a single current host observation."""
    intent: PeriodicIntent
    direction_source_sha: str
    subject: object  # Exact native PeriodicSubject; ephemeral, never stored.


@dataclass(frozen=True)
class PeriodicDelivery:
    request: PeriodicDeliveryRequest
    direction: object  # Exact native periodic authority; never a displayed Review.
    processing_permitted: bool


@dataclass(frozen=True)
class PeriodicReceipt:
    operation_id: str
    item_sha: str
    version: int
    state: str
    reason: str


@dataclass(frozen=True, repr=False)
class PeriodicReceiptClue:
    """In-process selector only; never a ticket or disclosure permission."""

    ledger_id: str
    item_sha: str
    basis_sha: str
    cut: Cut
    version: int
    ticket_sha: str
    action: str
    operation_id: str
    _controller: object


@dataclass(frozen=True, repr=False)
class PeriodicReceiptRequest:
    binding: PeriodicBinding
    clue: PeriodicReceiptClue
    subject: object  # Exact native PeriodicSubject, rechecked on the terminal read.


@dataclass(frozen=True, repr=False)
class PeriodicReceiptDisclosure:
    request: PeriodicReceiptRequest
    direction: object  # Fresh raw native PeriodicAccess on the same Workspace.
    receipt_permitted: bool


@dataclass(frozen=True)
class PeriodicReceiptRead:
    state: str
    reason: str
    receipt: PeriodicReceipt | None = None
    clue: PeriodicReceiptClue | None = None
    read_only: bool = True


_RECEIPT_UNVERIFIED = PeriodicReceiptRead("UNVERIFIED", "periodic_original_receipt_unverified")


@dataclass(frozen=True)
class PeriodicItemView:
    state: str
    reason: str
    ticket: PeriodicTicket


@dataclass(frozen=True)
class PeriodicView:
    state: str
    reason: str
    item: PeriodicItemView | None = None
    review: Review | None = None
    coverage: object | None = None
    progress: PeriodicProgress | None = None
    basis_evidence: "PeriodicBasisEvidence | None" = None


@dataclass(frozen=True)
class PeriodicActionResult:
    state: str
    reason: str
    receipt: PeriodicReceipt | None = None


@dataclass(frozen=True)
class _Entry:
    item: str
    basis: str
    ticket: str
    previous: int
    action: str
    receipt: PeriodicReceipt


def _binding_sha(ref, binding):
    return digest((_FORMAT, asdict(binding), ref.workspace_files))


def _genesis(ref, binding):
    return digest((_FORMAT, ref.ledger_id, _binding_sha(ref, binding)))


def _custody(ref, service, binding, originals):
    reserved = _locators(service, binding.project, originals)
    _independent_path(ref.path, reserved)
    if (_identity(ref.path) != (ref.device, ref.inode)
            or _workspace_files(service) != ref.workspace_files):
        raise ValueError("periodic or engineering store identity changed")


def provision_periodic(path: Path, *, service: ConfigurationService, binding: PeriodicBinding,
                      originals: tuple[Path, ...]) -> PeriodicLedgerRef:
    """Create only an empty dedicated periodic adjunct at a host-reserved path."""
    if type(binding) is not PeriodicBinding:
        raise ValueError("independently fixed periodic binding required")
    reserved = _locators(service, binding.project, originals)
    _independent_path(path, reserved)
    workspace_files = _workspace_files(service)
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
    try:
        info = os.fstat(fd)
        ref = PeriodicLedgerRef(path, uuid4().hex, info.st_dev, info.st_ino, workspace_files)
    finally:
        os.close(fd)
    # Before SQLite opens, check custody; an interrupted exclusive enrollment
    # is not automatically repaired, treated as empty, or migrated.
    _custody(ref, service, binding, originals)
    with closing(_connect(path, "rw")) as db:
        _custody(ref, service, binding, originals)
        db.execute("BEGIN IMMEDIATE")
        db.execute(_META)
        db.execute(_EVENTS)
        db.execute("INSERT INTO periodic_meta VALUES(1, ?, ?, ?, 0, ?)",
                   (_FORMAT, ref.ledger_id, _binding_sha(ref, binding), _genesis(ref, binding)))
        # At this point SQLite owns its temporary journal, so check physical
        # identities, without misclassifying that active journal as an alias.
        if (_identity(path) != (ref.device, ref.inode) or _workspace_files(service) != workspace_files):
            raise ValueError("periodic or engineering store identity changed")
        db.execute("COMMIT")
    return ref


def _metadata(db, ref, binding):
    schema = db.execute(
        "SELECT name, sql FROM sqlite_schema WHERE substr(name, 1, 7) <> 'sqlite_' ORDER BY name").fetchall()
    if schema != _SCHEMA or db.execute("PRAGMA journal_mode").fetchone() != ("delete",):
        raise _Unrecognized("unrecognized periodic ledger format")
    rows = db.execute(
        "SELECT singleton, format, ledger_id, binding_sha, tail_seq, tail_sha FROM periodic_meta").fetchall()
    if len(rows) != 1 or rows[0][1] != _FORMAT:
        raise _Unrecognized("unrecognized periodic ledger version")
    singleton, _, ledger, identity, tail, seal = rows[0]
    if ((singleton, ledger, identity) != (1, ref.ledger_id, _binding_sha(ref, binding))
            or type(tail) is not int or not 0 <= tail <= _BOUND or not _sha(seal)):
        raise ValueError("periodic ledger binding or chain unavailable")
    return tail, seal


def _head(previous, seq, op, item, basis, ticket, version, action):
    return digest((_FORMAT, previous, seq, op, item, basis, ticket, version, action))


def _state(prior, basis):
    if prior is None:
        return "PENDING", "not_yet_prompted"
    if prior.basis == basis:
        return prior.receipt.state, prior.receipt.reason
    if prior.receipt.state == "DEFERRED":
        return "PENDING", "deferral_condition_changed"
    return "REASSESS", "verified_basis_changed"


def _replay(db, ref, binding):
    tail, seal = _metadata(db, ref, binding)
    items, operations, last = {}, {}, _genesis(ref, binding)
    rows = db.execute("SELECT seq, op, item_sha, basis_sha, ticket_sha, previous, action, record_sha "
                      "FROM periodic_events ORDER BY seq LIMIT ?", (_BOUND + 1,))
    for seq, (index, op, item, basis, ticket, version, action, row_seal) in enumerate(rows, 1):
        prior = items.get(item)
        rule = _ACTIONS.get(action)
        if (index != seq or seq > tail or type(op) is not str or _LABEL.fullmatch(op) is None or op in operations
                or not all(map(_sha, (item, basis, ticket))) or version != (prior.receipt.version if prior else 0)
                or rule is None or _state(prior, basis)[0] not in rule[0]
                or row_seal != _head(last, seq, op, item, basis, ticket, version, action)):
            raise ValueError("periodic ledger history gap")
        receipt = PeriodicReceipt(op, item, seq, rule[1], rule[2])
        entry = _Entry(item, basis, ticket, version, action, receipt)
        items[item] = operations[op] = entry
        last = row_seal
    if len(operations) != tail or last != seal:
        raise ValueError("periodic ledger history gap")
    return tail, seal, items, operations


def _append(db, tail, seal, ticket, action, operation_id):
    seq = tail + 1
    ticket_sha = digest(asdict(ticket))
    row_seal = _head(seal, seq, operation_id, ticket.item_sha, ticket.basis_sha, ticket_sha, ticket.version, action)
    db.execute("INSERT INTO periodic_events VALUES(?, ?, ?, ?, ?, ?, ?, ?)",
               (seq, operation_id, ticket.item_sha, ticket.basis_sha, ticket_sha, ticket.version, action, row_seal))
    db.execute("UPDATE periodic_meta SET tail_seq=?, tail_sha=? WHERE singleton=1", (seq, row_seal))
    db.execute("COMMIT")
    _, state, reason = _ACTIONS[action]
    return PeriodicReceipt(operation_id, ticket.item_sha, seq, state, reason)


def _ticket_shape(value):
    return (type(value) is PeriodicTicket and type(value.version) is int and 0 <= value.version <= _BOUND
            and type(value.cut) is Cut and type(value.cut.generation) is int
            and all(map(_sha, (value.item_sha, value.basis_sha, value.round_id, value.facts_sha,
                               value.round_facts_sha, value.direction_source_sha))))


def _live_item(native, ref, binding, observed, authority, items):
    if type(observed) is not native.PeriodicRead or observed.state != "CURRENT":
        return None
    subject, review = observed.subject, observed.review
    if (type(subject) is not native.PeriodicSubject or subject.authority != authority
            or subject.mode != binding.mode or not _sha(subject.source_sha)
            or type(review) is not Review or review.state not in ("RECONSIDER", "RETAIN")
            or any(flag is not False for flag in (review.authorizes_adoption, review.authorizes_dispatch,
                                                  review.authorizes_release))
            or type(review.cut) is not Cut or review.cut != subject.cut or review.round_id != subject.round_id
            or not all(map(_sha, (review.cut.pin, review.cut.event_checkpoint, review.round_id)))
            or (review.cut.project_id, review.cut.scope_sha256, review.goal_id)
            != (binding.project.project_id, binding.project.scope_sha256, binding.project.object_id)
            or type(observed.windows) is not tuple or not observed.windows
            or any(type(window) is not native.PeriodicWindow for window in observed.windows)
            or observed.coverage != subject.coverage or type(subject.coverage) is not native.PeriodicCoverage):
        return None
    window = observed.windows[-1]
    if (window.current is not True or any(row.current is not False for row in observed.windows[:-1])
            or window.item_seal != subject.item_seal or window.basis_seal != subject.basis_seal
            or not all(map(_sha, (window.item_seal, window.basis_seal)))
            or type(window.events) is not tuple or not window.events
            or any(type(event) is not native.EffectiveEvent or not _sha(event.event_id)
                   or not _sha(event.event_sha256) for event in window.events)
            or type(review.causes) is not tuple or len(review.causes) != 1):
        return None
    reason = review.causes[0]
    if (type(reason) is not Reason or reason.kinds != ("PERIODIC",)
            or not _text(reason.fact_id) or not _sha(reason.evidence_sha256)):
        return None

    # The first hash is stable across verified cut-only changes. The ticket
    # also carries the exact current cut, full round, ordered approved facts,
    # and basis; no old view or history proves any of those current fields.
    item = digest((_FORMAT, ref.ledger_id, asdict(binding), window.item_seal))
    prior = items.get(item)
    facts = digest(tuple((event.event_id, event.event_sha256) for event in window.events))
    round_facts = digest((reason.fact_id, reason.evidence_sha256, reason.kinds))
    ticket = PeriodicTicket(ref.ledger_id, item, window.basis_seal, prior.receipt.version if prior else 0,
                            subject.cut, subject.round_id, facts, round_facts, subject.source_sha)
    return PeriodicItemView(*_state(prior, window.basis_seal), ticket)


class PeriodicConsumption:
    """Current authorized read and one explicit local action at a time.

    authorize supplies an actual native raw PeriodicAccess. The preliminary
    permits lookup decides whether to keep checking. Only deliver, observing
    both independent grants in a single coherent host read, can permit item
    output or a write. A separate disclose_receipt callback is necessary to
    read an original operation. No default host or cross-store atomicity.
    """

    def __init__(self, ref: PeriodicLedgerRef | None, *, binding: PeriodicBinding,
                 originals: tuple[Path, ...], authorize, permits, deliver=None, disclose_receipt=None):
        if type(binding) is not PeriodicBinding or not callable(authorize) or not callable(permits):
            raise ValueError("independent native periodic and processing authorities required")
        self._ref, self._binding, self._originals = ref, binding, originals
        self._authorize, self._permits, self._deliver = authorize, permits, deliver
        self._disclose_receipt = disclose_receipt
        self._receipt_controller = object()

    def read(self, service: ConfigurationService) -> PeriodicView:
        """Pure read. Only the latest actually reviewed native window may act."""
        return self._operate(service, None, "READ", None)

    def receipt_clue(self, ticket: PeriodicTicket, *, action: str,
                     operation_id: str) -> PeriodicReceiptClue | None:
        """Copy only a match for the attempted operation; do not query or authorize."""
        if (type(self._ref) is not PeriodicLedgerRef or not _ticket_shape(ticket)
                or ticket.ledger_id != self._ref.ledger_id
                or (ticket.cut.project_id, ticket.cut.scope_sha256) != (
                    self._binding.project.project_id, self._binding.project.scope_sha256)
                or type(action) is not str or action not in _ACTIONS
                or type(operation_id) is not str or _LABEL.fullmatch(operation_id) is None):
            return None
        return PeriodicReceiptClue(ticket.ledger_id, ticket.item_sha, ticket.basis_sha, ticket.cut,
                                   ticket.version, digest(asdict(ticket)), action, operation_id,
                                   self._receipt_controller)

    def read_receipt(self, service: ConfigurationService, *, clue: PeriodicReceiptClue) -> PeriodicReceiptRead:
        """Read one original same-cut receipt, never the item state or an action retry.

        The host's dedicated callback is an independent, coherent observation
        of both the current direction grant and this original receipt's
        disclosure permission. It has the exact request but no found row.
        Absence, ordinary refusal and moved evidence all remain unverified.
        """
        ref, binding, originals = self._ref, self._binding, self._originals
        if (not callable(self._disclose_receipt) or type(clue) is not PeriodicReceiptClue
                or clue._controller is not self._receipt_controller
                or type(ref) is not PeriodicLedgerRef or ref.format != _FORMAT
                or not isinstance(ref.path, Path) or not ref.path.is_absolute()
                or type(ref.ledger_id) is not str or re.fullmatch(r"[0-9a-f]{32}", ref.ledger_id) is None
                or type(service) is not ConfigurationService or service.workspace_origin != binding.project.workspace_origin
                or clue.ledger_id != ref.ledger_id or type(clue.cut) is not Cut
                or type(clue.version) is not int or not 0 <= clue.version <= _BOUND
                or type(clue.action) is not str or clue.action not in _ACTIONS
                or type(clue.operation_id) is not str or _LABEL.fullmatch(clue.operation_id) is None):
            return _RECEIPT_UNVERIFIED
        try:
            from . import logical_direction_matters as native

            authority = native.MatterAuthority(ref.ledger_id, binding.subject_id, binding.lineage_id)

            def admitted(raw):
                return (type(raw) is native.PeriodicAccess and type(raw.authority) is native.MatterAuthority
                        and raw.authority == authority)

            def current(store):
                _custody(ref, service, binding, originals)
                raw = self._authorize(store)
                return raw if admitted(raw) else None

            def ledger_head():
                _custody(ref, service, binding, originals)
                with closing(_connect(ref.path, "ro")) as ledger:
                    ledger.execute("BEGIN")
                    head = _metadata(ledger, ref, binding)
                _custody(ref, service, binding, originals)
                return head

            _custody(ref, service, binding, originals)
            with closing(_connect(ref.path, "ro")) as ledger:
                ledger.execute("BEGIN")
                tail, seal, items, operations = _replay(ledger, ref, binding)

            first = native.read_periodic(service, authorize=current)
            item = _live_item(native, ref, binding, first, authority, items)
            if item is None:
                return _RECEIPT_UNVERIFIED
            original = replace(item.ticket, version=clue.version)
            if self.receipt_clue(original, action=clue.action, operation_id=clue.operation_id) != clue:
                return _RECEIPT_UNVERIFIED
            request = PeriodicReceiptRequest(binding, clue, first.subject)
            observations = 0

            def paired(store, subject):
                nonlocal observations
                observations += 1
                if observations != 1 or subject != first.subject or ledger_head() != (tail, seal):
                    return None
                decision = self._disclose_receipt(store, request)
                if (type(decision) is not PeriodicReceiptDisclosure or decision.request != request
                        or decision.receipt_permitted is not True or not admitted(decision.direction)):
                    return None
                # The independent host may have taken time to answer. Keep
                # both custody checks tied to the same pinned live Workspace
                # and original ledger snapshot, without claiming cross-store atomicity.
                state = store.recover(expected=clue.cut.pin)
                task, design = state["task"], state["inputs"].get("logical")
                if (state["blockers"] or state["active_operation"] is not None or design is None
                        or (state["origin"], state["pin"], state["checkpoint"], task.project_id,
                            task.generation, task.mode, design.revision) != (
                            binding.project.workspace_origin, clue.cut.pin, clue.cut.event_checkpoint,
                            clue.cut.project_id, clue.cut.generation, binding.mode, clue.cut.revision)
                        or ledger_head() != (tail, seal) or _anchor(service.origin_path) != state["origin"]):
                    return None
                return decision.direction

            last = native.read_periodic(service, authorize=current, final_authorize=paired)
            if observations != 1 or last != first:
                return _RECEIPT_UNVERIFIED
            row = operations.get(clue.operation_id)
            if row is None or (row.item, row.basis, row.ticket, row.previous, row.action) != (
                    clue.item_sha, clue.basis_sha, clue.ticket_sha, clue.version, clue.action):
                return _RECEIPT_UNVERIFIED
            return PeriodicReceiptRead("VERIFIED", "periodic_original_receipt_verified", row.receipt, clue)
        except Exception:
            return _RECEIPT_UNVERIFIED

    def act(self, service: ConfigurationService, *, expected: PeriodicTicket, action: str,
            operation_id: str) -> PeriodicActionResult:
        if (not _ticket_shape(expected) or type(action) is not str or action not in _ACTIONS
                or type(operation_id) is not str or _LABEL.fullmatch(operation_id) is None):
            return PeriodicActionResult("HOLD", "invalid_explicit_periodic_action")
        return self._operate(service, expected, action, operation_id)

    def _operate(self, service, expected, action, operation_id):
        reading = action == "READ"
        view = PeriodicView if reading else PeriodicActionResult
        ref, binding, originals = self._ref, self._binding, self._originals
        if ref is None:
            return view("UNVERIFIED", "no_independent_periodic_store")
        if (type(ref) is not PeriodicLedgerRef or ref.format != _FORMAT or not isinstance(ref.path, Path)
                or not ref.path.is_absolute() or type(ref.ledger_id) is not str
                or re.fullmatch(r"[0-9a-f]{32}", ref.ledger_id) is None):
            return view("UNVERIFIED", "unrecognized_periodic_ledger_reference")
        if not callable(self._deliver):
            return view("UNVERIFIED", "no_coherent_periodic_delivery_authority")
        if type(service) is not ConfigurationService or service.workspace_origin != binding.project.workspace_origin:
            return view("HOLD", "periodic_workspace_binding_unavailable")
        if expected is not None and expected.ledger_id != ref.ledger_id:
            return view("HOLD", "cross_ledger_periodic_ticket")
        try:
            # Dedicated native reader only. An older install lacking the
            # current periodic implementation cannot consume any item.
            from . import logical_direction_matters as native
        except ImportError:
            return view("UNVERIFIED", "native_periodic_reader_unavailable")

        try:
            authority = native.MatterAuthority(ref.ledger_id, binding.subject_id, binding.lineage_id)

            def admitted(raw):
                return (type(raw) is native.PeriodicAccess and type(raw.authority) is native.MatterAuthority
                        and raw.authority == authority)

            def current(store):
                _custody(ref, service, binding, originals)
                raw = self._authorize(store)
                return raw if admitted(raw) else None

            _custody(ref, service, binding, originals)
            if not reading:
                # Do not begin a write transaction on an old/foreign version.
                with closing(_connect(ref.path, "ro")) as db:
                    _metadata(db, ref, binding)
                _custody(ref, service, binding, originals)
            with closing(_connect(ref.path, "ro" if reading else "rw")) as db:
                db.execute("BEGIN" if reading else "BEGIN IMMEDIATE")
                tail, seal, items, operations = _replay(db, ref, binding)
                first = native.read_periodic(service, authorize=current)
                item = _live_item(native, ref, binding, first, authority, items)
                if item is None:
                    return view("HOLD", "current_verified_periodic_item_unavailable")
                ticket = item.ticket
                if expected is not None and expected != replace(ticket, version=expected.version):
                    return view("HOLD", "periodic_ticket_not_current")
                intent = PeriodicIntent(binding, ticket if reading else expected, action, operation_id)
                if self._permits(intent) is not True:
                    return view("HOLD", "current_periodic_processing_permission_unavailable")
                request = PeriodicDeliveryRequest(intent, first.subject.source_sha, first.subject)
                observations = 0
                paired_ok = False

                def paired(store, subject):
                    nonlocal observations, paired_ok
                    observations += 1
                    _custody(ref, service, binding, originals)
                    if type(subject) is not native.PeriodicSubject or subject != first.subject:
                        return None
                    decision = self._deliver(store, request)
                    _custody(ref, service, binding, originals)
                    if (type(decision) is not PeriodicDelivery or decision.request != request
                            or decision.processing_permitted is not True or not admitted(decision.direction)):
                        return None
                    # The real native reader compares this raw grant to its
                    # captured one, on the same just-verified Workspace.
                    paired_ok = True
                    return decision.direction

                last = native.read_periodic(service, authorize=current, final_authorize=paired)
                if observations != 1 or not paired_ok or last != first:
                    return view("HOLD", "periodic_delivery_authority_or_cut_changed")
                if reading:
                    progress = first.progress if type(first.progress) is PeriodicProgress else None
                    evidence = (first.basis_evidence
                                if type(first.basis_evidence) is native.PeriodicBasisEvidence else None)
                    return PeriodicView("CURRENT", "periodic_processing_state_verified", item, first.review,
                                        first.coverage, progress, evidence)
                duplicate = operations.get(operation_id)
                if duplicate is not None:
                    if duplicate.ticket == digest(asdict(expected)) and duplicate.action == action:
                        return PeriodicActionResult("RECORDED", "exact_retry", duplicate.receipt)
                    return view("HOLD", "periodic_operation_id_conflict")
                if expected.version != ticket.version:
                    return view("HOLD", "periodic_ticket_not_current")
                if item.state not in _ACTIONS[action][0] or tail >= _BOUND:
                    return view("HOLD", "periodic_transition_or_capacity_unavailable")
                receipt = _append(db, tail, seal, ticket, action, operation_id)
                return PeriodicActionResult("RECORDED", receipt.reason, receipt)
        except _Unrecognized:
            return view("UNVERIFIED", "unrecognized_periodic_ledger_version")
        except Exception:
            return view("HOLD", "independent_periodic_store_or_provider_unverified")
