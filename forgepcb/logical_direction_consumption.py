"""Explicit host-local processing for current read-only direction suggestions.

This adjunct is neither a Workspace nor a source of engineering authority.
Only an independently configured local host provisions it and supplies the
live direction and processing permission callbacks. Reads never enroll or mark
anything. Production UI/CLI do not accept an adjunct path as permission.
"""
from contextlib import closing
from dataclasses import asdict, dataclass
from pathlib import Path
import os
import re
import sqlite3
import stat
from uuid import uuid4

from .configuration_service import ConfigurationService, _anchor
from .logical_continuation import Cut
from .logical_direction_followup import _delivery_identity, read_milestone
from .logical_direction_review import Access, Reason, Review
from .project import digest

_BOUND = 4096
_META = """CREATE TABLE consumption_meta(
    singleton INTEGER PRIMARY KEY CHECK(singleton=1), ledger_id TEXT NOT NULL,
    binding_sha TEXT NOT NULL, tail_seq INTEGER NOT NULL, tail_sha TEXT NOT NULL)"""
_ACTIONS = """CREATE TABLE consumption_actions(
    seq INTEGER PRIMARY KEY, op TEXT NOT NULL UNIQUE, item_sha TEXT NOT NULL,
    previous INTEGER NOT NULL, action TEXT NOT NULL, record_sha TEXT NOT NULL)"""
_SCHEMA = [("consumption_actions", _ACTIONS), ("consumption_meta", _META)]
_TRANSITIONS = {
    "PROMPT": (("PENDING",), "PROMPTED", "explicit_prompt"),
    "VIEW": (("PENDING", "PROMPTED"), "VIEWED", "explicit_view"),
    "DEFER": (("PENDING", "PROMPTED", "VIEWED"), "DEFERRED", "defer_until_reconsidered"),
    "HANDLE": (("PENDING", "PROMPTED", "VIEWED", "DEFERRED"), "HANDLED", "explicit_handling_not_resolution"),
    "REOPEN": (("DEFERRED",), "PENDING", "explicit_reopen"),
}
_REASSESS = "reassess_on_changed_cut_scope_authority_or_facts"
_LABEL = re.compile(r"[a-zA-Z0-9_.:@/-]{1,128}")


def _sha(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _text(value):
    return (type(value) is str and 0 < len(value) <= 256 and value == value.strip()
            and all(ord(char) >= 32 for char in value))


@dataclass(frozen=True)
class Binding:
    """Supplied independently by the host, not derived from displayed advice."""
    workspace_origin: str
    project_id: str
    scope_sha256: str
    object_id: str
    authority_id: str

    def __post_init__(self):
        if (not _sha(self.workspace_origin) or not _sha(self.scope_sha256)
                or not all(map(_text, (self.project_id, self.object_id, self.authority_id)))):
            raise ValueError("explicit independent processing binding required")


@dataclass(frozen=True)
class LedgerRef:
    path: Path
    ledger_id: str
    device: int
    inode: int
    workspace_files: tuple[tuple[int, int], tuple[int, int]]


@dataclass(frozen=True)
class Ticket:
    ledger_id: str
    item_sha: str
    cut: Cut
    round_id: str
    facts_sha: str
    version: int


@dataclass(frozen=True)
class Intent:
    """Last, side-effect-free host permission check for this exact operation."""
    binding: Binding
    ticket: Ticket
    action: str
    operation_id: str | None


@dataclass(frozen=True)
class DeliveryRequest:
    """Exact previously verified subject; not an authorization."""
    intent: Intent
    direction_source_sha: str


@dataclass(frozen=True)
class Delivery:
    """One host snapshot proving both the raw direction and processing grants."""
    request: DeliveryRequest
    direction: Access
    processing_permitted: bool


@dataclass(frozen=True)
class Receipt:
    operation_id: str
    item_sha: str
    version: int
    state: str
    reason: str


@dataclass(frozen=True, repr=False)
class MilestoneReceiptClue:
    """In-process selector only; never a milestone ticket or permission."""

    ledger_id: str
    item_sha: str
    cut: Cut
    version: int
    ticket_sha: str
    action: str
    operation_id: str
    _controller: object


@dataclass(frozen=True, repr=False)
class MilestoneReceiptRequest:
    binding: Binding
    clue: MilestoneReceiptClue
    direction_source_sha: str


@dataclass(frozen=True, repr=False)
class MilestoneReceiptDisclosure:
    request: MilestoneReceiptRequest
    direction: Access  # Fresh raw P05 access on the same verified Workspace.
    receipt_permitted: bool


@dataclass(frozen=True)
class MilestoneReceiptRead:
    state: str
    reason: str
    receipt: Receipt | None = None
    clue: MilestoneReceiptClue | None = None
    read_only: bool = True


_RECEIPT_UNVERIFIED = MilestoneReceiptRead("UNVERIFIED", "milestone_original_receipt_unverified")


@dataclass(frozen=True)
class Renewal:
    state: str
    reasons: tuple[str, ...]
    changed_targets: tuple[tuple[str, tuple[str, ...] | None, tuple[str, ...]], ...]
    next_action: str | None


@dataclass(frozen=True)
class View:
    state: str
    reason: str
    ticket: Ticket | None = None
    review: Review | None = None
    reevaluate_on: str | None = None
    renewal: Renewal | None = None


@dataclass(frozen=True)
class ActionResult:
    state: str
    reason: str
    receipt: Receipt | None = None


def _identity(path):
    row = path.lstat()
    if not stat.S_ISREG(row.st_mode) or row.st_nlink != 1:
        raise ValueError("processing store must be an independent single-link file")
    return row.st_dev, row.st_ino


def _connect(path, mode):
    return sqlite3.connect(path.as_uri() + f"?mode={mode}", uri=True, timeout=3, isolation_level=None)


def _genesis(ref, binding):
    return digest(("logical_direction_consumption/v1", ref.ledger_id, _binding_sha(ref, binding)))


def _binding_sha(ref, binding):
    return digest((asdict(binding), ref.workspace_files))


def _workspace_files(service):
    return tuple((row.st_dev, row.st_ino) for row in
                 (service.database_path.stat(), service.origin_path.stat()))


def _locators(service, binding, originals):
    if (type(service) is not ConfigurationService or type(binding) is not Binding
            or service.workspace_origin != binding.workspace_origin or type(originals) is not tuple
            or any(not isinstance(path, Path) or not path.is_absolute() for path in originals)):
        raise ValueError("independent project and reserved original locators required")
    return (service.database_path, service.origin_path, *originals)


def _independent_path(path, originals):
    if not isinstance(path, Path) or not path.is_absolute() or path.resolve() != path:
        raise ValueError("explicit canonical host SQLite path required")
    sides = tuple(path.with_name(path.name + suffix) for suffix in ("-journal", "-wal", "-shm"))
    for candidate in (path, *sides):
        for original in originals:
            if candidate == original.resolve() or (
                    candidate.exists() and original.exists() and candidate.samefile(original)):
                raise ValueError("processing store overlaps an engineering original")
    for side in sides:
        try:
            side.lstat()
        except FileNotFoundError:
            continue
        raise ValueError("ambiguous processing SQLite sidecar")


def provision(path: Path, *, service: ConfigurationService, binding: Binding, originals: tuple[Path, ...]) -> LedgerRef:
    """Exclusively construct an empty adjunct. Host supplies reserved originals
    (including independent budget/task locators), even when not yet present.
    Runtime reads and actions never call this method.
    """
    reserved = _locators(service, binding, originals)
    _independent_path(path, reserved)
    workspace_files = _workspace_files(service)
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
    try:
        info = os.fstat(fd)
        ref = LedgerRef(path, uuid4().hex, info.st_dev, info.st_ino, workspace_files)
    finally:
        os.close(fd)
    # The host owns this directory; there is no automatic recovery or overwrite
    # if initialization is interrupted. An incomplete file stays unverified.
    with closing(_connect(path, "rw")) as db:
        _independent_path(path, reserved)
        if _identity(path) != (ref.device, ref.inode) or _workspace_files(service) != workspace_files:
            raise ValueError("processing or engineering store identity changed")
        db.execute("BEGIN IMMEDIATE")
        db.execute(_META)
        db.execute(_ACTIONS)
        db.execute("INSERT INTO consumption_meta VALUES(1, ?, ?, 0, ?)",
                   (ref.ledger_id, _binding_sha(ref, binding), _genesis(ref, binding)))
        if _identity(path) != (ref.device, ref.inode):
            raise ValueError("processing store identity changed")
        db.execute("COMMIT")
    return ref


def _meta(db, ref, binding):
    schema = db.execute("SELECT name, sql FROM sqlite_schema WHERE substr(name, 1, 7) <> 'sqlite_' ORDER BY name").fetchall()
    if schema != _SCHEMA or db.execute("PRAGMA journal_mode").fetchone() != ("delete",):
        raise ValueError("not an enrolled processing store")
    rows = db.execute("SELECT singleton, ledger_id, binding_sha, tail_seq, tail_sha FROM consumption_meta").fetchall()
    if len(rows) != 1:
        raise ValueError("processing seal unavailable")
    singleton, ledger, scope, tail, seal = rows[0]
    if ((singleton, ledger, scope) != (1, ref.ledger_id, _binding_sha(ref, binding))
            or type(tail) is not int or not 0 <= tail <= _BOUND or not _sha(seal)):
        raise ValueError("processing store binding unavailable")
    return tail, seal


def _record(seal, seq, op, item, previous, action):
    return digest(("logical_direction_action/v1", seal, seq, op, item, previous, action))


def _replay(db, ref, binding):
    tail, seal = _meta(db, ref, binding)
    by_item, by_op, head = {}, {}, _genesis(ref, binding)
    rows = db.execute("SELECT seq, op, item_sha, previous, action, record_sha FROM consumption_actions "
                      "ORDER BY seq LIMIT ?", (_BOUND + 1,))
    for seq, (index, op, item, previous, action, record) in enumerate(rows, 1):
        prior = by_item.get(item)
        old_version, old_state = (prior.version, prior.state) if prior else (0, "PENDING")
        rule = _TRANSITIONS.get(action)
        if (index != seq or seq > tail or type(op) is not str or _LABEL.fullmatch(op) is None or op in by_op
                or not _sha(item) or previous != old_version or rule is None or old_state not in rule[0]
                or record != _record(head, seq, op, item, previous, action)):
            raise ValueError("processing history gap")
        by_item[item] = result = Receipt(op, item, seq, rule[1], rule[2])
        by_op[op] = previous, action, result
        head = record
    if len(by_op) != tail or head != seal:
        raise ValueError("processing history gap")
    return tail, seal, by_item, by_op


def _item(ref, binding, review):
    cut = review.cut
    if (type(cut) is not Cut or type(cut.generation) is not int or cut.generation < 0
            or not all(map(_sha, (cut.pin, cut.event_checkpoint, review.round_id)))
            or not _text(cut.revision) or (cut.project_id, cut.scope_sha256, review.goal_id)
            != (binding.project_id, binding.scope_sha256, binding.object_id)
            or type(review.causes) is not tuple or not 1 <= len(review.causes) <= 32):
        return None
    grouped = {}
    for cause in review.causes:
        if (type(cause) is not Reason or not _text(cause.fact_id) or not _sha(cause.evidence_sha256)
                or type(cause.kinds) is not tuple or not cause.kinds
                or any(type(kind) is not str or kind not in ("MILESTONE", "REQUESTED", "PERIODIC", "ANOMALY")
                       for kind in cause.kinds)):
            return None
        known, kinds = grouped.setdefault(cause.fact_id, (cause.evidence_sha256, set()))
        if known != cause.evidence_sha256:
            return None
        kinds.update(cause.kinds)
    facts = digest(sorted((fact, evidence, sorted(kinds)) for fact, (evidence, kinds) in grouped.items()))
    return _key(ref, binding, cut, review.round_id, facts), facts


def _key(ref, binding, cut, round_id, facts):
    return digest((ref.ledger_id, asdict(binding), asdict(cut), round_id, facts))


def _ticket(value):
    return (type(value) is Ticket and type(value.version) is int and 0 <= value.version <= _BOUND
            and type(value.cut) is Cut and type(value.cut.generation) is int
            and all(map(_sha, (value.item_sha, value.round_id, value.facts_sha))))


class Consumption:
    """Host-only composition. Both providers must be live, not cached outputs.

    direction_authorize is the independent P05 host callback consumed by
    the genuine current milestone reader, not a callback yielding any Review.
    permits(Intent) is the preliminary independent processing-policy read.
    deliver(store, DeliveryRequest) must read *both* independent grants in one
    coherent, side-effect-free host snapshot and return an exact Delivery.
    Do not combine cached or separately ordered results into this snapshot;
    without a paired provider no processing information is authorized. This
    does not make the Workspace and adjunct one transactional store.
    A separate disclose_receipt callback must observe both the genuine current
    direction grant and specific permission to disclose the original operation.
    Neither a LedgerRef nor a Ticket or clue authorizes anything. The host must
    protect the adjunct directory and retain the original LedgerRef separately.
    """

    def __init__(self, ref: LedgerRef | None, *, binding: Binding, originals: tuple[Path, ...],
                 direction_authorize, permits, deliver=None, disclose_receipt=None):
        if type(binding) is not Binding or not callable(direction_authorize) or not callable(permits):
            raise ValueError("independent direction and processing hosts required")
        if ref is not None and (type(ref) is not LedgerRef or not isinstance(ref.path, Path)
                                or not ref.path.is_absolute() or type(ref.ledger_id) is not str
                                or re.fullmatch(r"[0-9a-f]{32}", ref.ledger_id) is None):
            raise ValueError("enrolled processing reference required")
        self.ref, self.binding = ref, binding
        self._originals = originals
        self._direction_authorize, self._permits, self._deliver = direction_authorize, permits, deliver
        self._disclose_receipt = disclose_receipt
        self._receipt_controller = object()

    def _custody(self, service):
        _independent_path(self.ref.path, _locators(service, self.binding, self._originals))
        if (_identity(self.ref.path) != (self.ref.device, self.ref.inode)
                or _workspace_files(service) != self.ref.workspace_files):
            raise ValueError("processing or engineering store identity changed")

    def read(self, service: ConfigurationService, *, prior: Ticket | None = None) -> View:
        """Pure read, optionally with the prior scoped cut for genuine P04 delta."""
        if prior is not None and not _ticket(prior):
            return View("HOLD", "invalid_prior_processing_ticket")
        return self._operate(service, None, "READ", None, prior=prior)

    def receipt_clue(self, ticket: Ticket, *, action: str, operation_id: str) -> MilestoneReceiptClue | None:
        """Copy the attempted operation's match without querying or authorizing."""
        if (self.ref is None or not _ticket(ticket) or not _text(ticket.cut.revision)
                or not all(map(_sha, (ticket.cut.pin, ticket.cut.event_checkpoint, ticket.cut.scope_sha256)))
                or not self._prior_scope(ticket) or type(action) is not str or action not in _TRANSITIONS
                or type(operation_id) is not str or _LABEL.fullmatch(operation_id) is None):
            return None
        return MilestoneReceiptClue(ticket.ledger_id, ticket.item_sha, ticket.cut, ticket.version,
                                    digest(asdict(ticket)), action, operation_id, self._receipt_controller)

    def read_receipt(self, service: ConfigurationService, *, clue: MilestoneReceiptClue) -> MilestoneReceiptRead:
        """Read one original on this controller and current cut; never retry an action.

        This uses a dedicated host snapshot with fresh direction and exact
        disclosure permission. The host sees the request, not whether the
        operation exists. Missing rows, refusal or drift all stay unverified.
        """
        ref, binding = self.ref, self.binding
        if (not callable(self._disclose_receipt) or type(clue) is not MilestoneReceiptClue
                or clue._controller is not self._receipt_controller or ref is None
                or type(service) is not ConfigurationService or service.workspace_origin != binding.workspace_origin
                or clue.ledger_id != ref.ledger_id or type(clue.cut) is not Cut
                or type(clue.version) is not int or not 0 <= clue.version <= _BOUND
                or type(clue.action) is not str or clue.action not in _TRANSITIONS
                or type(clue.operation_id) is not str or _LABEL.fullmatch(clue.operation_id) is None):
            return _RECEIPT_UNVERIFIED
        try:
            def custody():
                if (self.ref, self.binding) != (ref, binding):
                    raise ValueError("milestone receipt host binding changed")
                self._custody(service)

            custody()
            with closing(_connect(ref.path, "ro")) as db:
                db.execute("BEGIN")
                tail, seal, _, operations = _replay(db, ref, binding)

            def ledger_head():
                custody()
                with closing(_connect(ref.path, "ro")) as db:
                    db.execute("BEGIN")
                    head = _meta(db, ref, binding)
                custody()
                return head

            source = None

            def current(store):
                nonlocal source
                custody()
                grant = self._direction_authorize(store)
                identity = _delivery_identity(store, grant)
                if identity is None or (source is not None and identity != source):
                    return None
                source = identity
                return grant

            first = read_milestone(service, authorize=current)
            review = first.review
            item = _item(ref, binding, review) if first.state == "CURRENT" else None
            if item is None or source is None:
                return _RECEIPT_UNVERIFIED

            # The historical schema has no ticket-digest column. Independently
            # reconstruct the original Ticket from the genuine real current P05
            # cut, round and facts, using the claimed original pre-version.
            key, facts = item
            original = Ticket(ref.ledger_id, key, review.cut, review.round_id, facts, clue.version)
            if self.receipt_clue(original, action=clue.action, operation_id=clue.operation_id) != clue:
                return _RECEIPT_UNVERIFIED

            request = MilestoneReceiptRequest(binding, clue, digest(source))
            observations = 0

            def paired(store):
                nonlocal observations
                observations += 1
                if observations != 1 or ledger_head() != (tail, seal):
                    return None
                allowed = self._disclose_receipt(store, request)
                if (type(allowed) is not MilestoneReceiptDisclosure or allowed.request != request
                        or allowed.receipt_permitted is not True
                        or _delivery_identity(store, allowed.direction) != source):
                    return None
                # Do not deliver the previously prepared receipt if an actual
                # Workspace commit or ledger write moved either source while
                # the host was deciding. This is not cross-store atomicity.
                restored = store.recover(expected=clue.cut.pin)
                task = restored["task"]
                if (restored["blockers"] or restored["active_operation"] is not None
                        or set(restored["inputs"]) != {"logical"}
                        or (restored["origin"], restored["pin"], restored["checkpoint"],
                            task.project_id, task.generation, restored["inputs"]["logical"].revision) != (
                            binding.workspace_origin, clue.cut.pin, clue.cut.event_checkpoint,
                            clue.cut.project_id, clue.cut.generation, clue.cut.revision)
                        or ledger_head() != (tail, seal) or _anchor(service.origin_path) != restored["origin"]):
                    return None
                return allowed.direction

            latest = read_milestone(service, authorize=current, final_authorize=paired)
            if observations != 1 or latest != first:
                return _RECEIPT_UNVERIFIED
            row = operations.get(clue.operation_id)
            if row is None:
                return _RECEIPT_UNVERIFIED
            previous, action, receipt = row
            if (previous, action, receipt.item_sha) != (original.version, clue.action, original.item_sha):
                return _RECEIPT_UNVERIFIED
            return MilestoneReceiptRead("VERIFIED", "milestone_original_receipt_verified", receipt, clue)
        except Exception:
            return _RECEIPT_UNVERIFIED

    def act(self, service: ConfigurationService, *, expected: Ticket, action: str,
            operation_id: str) -> ActionResult:
        """Record an explicit local action. No RESOLVE/adopt/dispatch/release action."""
        if (not _ticket(expected) or type(action) is not str or action not in _TRANSITIONS
                or type(operation_id) is not str or _LABEL.fullmatch(operation_id) is None):
            return ActionResult("HOLD", "invalid_explicit_processing_action")
        return self._operate(service, expected, action, operation_id)

    def _scope_grant(self, store):
        grant = self._direction_authorize(store)
        return grant.continuation if type(grant) is Access else None

    def _prior_scope(self, prior):
        return ((prior.ledger_id, prior.cut.project_id, prior.cut.scope_sha256)
                == (self.ref.ledger_id, self.binding.project_id, self.binding.scope_sha256)
                and prior.item_sha == _key(self.ref, self.binding, prior.cut, prior.round_id, prior.facts_sha))

    def _operate(self, service, expected, action, operation_id, *, prior=None):
        reading = action == "READ"
        result_type = View if reading else ActionResult
        if self.ref is None:
            return result_type("UNVERIFIED", "no_independent_processing_store")
        if not callable(self._deliver):
            return result_type("UNVERIFIED", "no_coherent_delivery_authority")
        if type(service) is not ConfigurationService or service.workspace_origin != self.binding.workspace_origin:
            return result_type("HOLD", "workspace_binding_unavailable")
        if expected is not None and expected.ledger_id != self.ref.ledger_id:
            return result_type("HOLD", "cross_ledger_processing_ticket")

        try:
            self._custody(service)
            if not reading:
                # Never acquire a write transaction on an unrecognized SQLite file.
                with closing(_connect(self.ref.path, "ro")) as existing:
                    _meta(existing, self.ref, self.binding)
                self._custody(service)
            with closing(_connect(self.ref.path, "ro" if reading else "rw")) as db:
                db.execute("BEGIN" if reading else "BEGIN IMMEDIATE")
                tail, seal, items, operations = _replay(db, self.ref, self.binding)
                if prior is not None and not self._prior_scope(prior):
                    return result_type("HOLD", "prior_processing_scope_unverified")
                delta = (None if prior is None else service.continuation(
                    authorize=self._scope_grant, prior=prior.cut))
                self._custody(service)

                source_identity = None

                def authorized_direction(store):
                    nonlocal source_identity
                    # A10 calls again after its real terminal restore. Freeze
                    # the exact normalized raw grant, without retaining inputs.
                    self._custody(service)
                    grant = self._direction_authorize(store)
                    identity = _delivery_identity(store, grant)
                    if identity is None or (source_identity is not None and identity != source_identity):
                        return None
                    source_identity = identity
                    return grant

                followup = read_milestone(service, authorize=authorized_direction)
                review = followup.review
                item = _item(self.ref, self.binding, review) if followup.state == "CURRENT" else None
                if item is None:
                    return result_type("HOLD", "current_direction_or_scope_unverified")
                key, facts = item
                last = items.get(key)
                version, state = (last.version, last.state) if last else (0, "PENDING")
                ticket = Ticket(self.ref.ledger_id, key, review.cut, review.round_id, facts, version)
                if not reading and expected != Ticket(self.ref.ledger_id, key, review.cut,
                                                      review.round_id, facts, expected.version):
                    return result_type("HOLD", "processing_ticket_not_current")

                intent = Intent(self.binding, ticket if reading else expected, action, operation_id)
                if self._permits(intent) is not True:
                    return result_type("HOLD", "current_processing_authority_unavailable")
                if source_identity is None:
                    return result_type("HOLD", "delivery_authority_or_cut_changed")
                request = DeliveryRequest(intent, digest(source_identity))

                def paired_authority(store):
                    # The real P05 terminal replay and same-handle checks have
                    # completed. This one host snapshot observes both grants,
                    # not a sequence whose last callback can veto the first.
                    self._custody(service)
                    decision = self._deliver(store, request)
                    self._custody(service)
                    if (type(decision) is not Delivery or decision.request != request
                            or decision.processing_permitted is not True
                            or _delivery_identity(store, decision.direction) != source_identity):
                        return None
                    return decision.direction

                # A permit may have waited while either store or authorization
                # changed. Recover the actual current Workspace again; the
                # original typed facts must still match at the final snapshot.
                latest = read_milestone(service, authorize=authorized_direction, final_authorize=paired_authority)
                if latest.state != "CURRENT" or latest.review != review:
                    return result_type("HOLD", "delivery_authority_or_cut_changed")
                if reading:
                    renewal = None
                    if delta is not None:
                        renewal = (Renewal(delta.state, delta.reasons, tuple(
                            (row.name, row.changed_ids, row.gaps)
                            for row in delta.targets if row.changed_ids != () or row.gaps), delta.next_action)
                            if delta.cut == ticket.cut and delta.state in ("CONTEXT", "REASSESS")
                            else Renewal("UNVERIFIED", ("current_continuation_unverified",), (), None))
                    return View(state, last.reason if last else "not_yet_prompted", ticket, review, _REASSESS, renewal)
                repeated = operations.get(operation_id)
                if repeated is not None:
                    version_at_write, prior_action, receipt = repeated
                    if (version_at_write, prior_action, receipt.item_sha) == (expected.version, action, key):
                        return ActionResult("RECORDED", "exact_retry", receipt)
                    return result_type("HOLD", "processing_operation_conflict")
                if expected.version != version:
                    return result_type("HOLD", "processing_ticket_not_current")
                rule = _TRANSITIONS[action]
                if state not in rule[0] or tail >= _BOUND:
                    return result_type("HOLD", "processing_transition_or_capacity_unavailable")
                seq = tail + 1
                seal = _record(seal, seq, operation_id, key, version, action)
                db.execute("INSERT INTO consumption_actions VALUES(?, ?, ?, ?, ?, ?)",
                           (seq, operation_id, key, version, action, seal))
                db.execute("UPDATE consumption_meta SET tail_seq=?, tail_sha=? WHERE singleton=1", (seq, seal))
                db.execute("COMMIT")
                return ActionResult("RECORDED", rule[2], Receipt(operation_id, key, seq, rule[1], rule[2]))
        except Exception:
            # Storage or a host provider failed. No pending assumption, content,
            # guessed acknowledgement or stale fallback escapes.
            return result_type("HOLD", "independent_processing_store_or_provider_unverified")
