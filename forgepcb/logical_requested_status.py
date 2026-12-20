"""Read a separately authorized REQUESTED status; no provisioning or action API.

The existing trusted host retains the exact independent ledger reference and
head, and supplies one current observation of both raw REQUESTED authority
and the distinct status-read permission. Neither a selection nor a hash
authorizes anything. Other reasons' ledgers are not REQUESTED inputs.
"""
from contextlib import closing
from dataclasses import asdict, dataclass
from pathlib import Path
import os
import re
import sqlite3

from . import logical_continuation as p04, logical_direction_review as p05
from . import logical_direction_triggers as triggers, logical_requested as native
from .configuration_service import ConfigurationService
from .logical_direction_consumption import _identity, _independent_path, _workspace_files
from .project import digest


_FORMAT = "forgepcb.requested-status-ledger/1"
_BOUND = 4096
_LABEL = re.compile(r"[A-Za-z0-9_.:-]{1,96}")
_META = (("format", "TEXT"), ("ledger_id", "TEXT"), ("binding_sha", "TEXT"), ("tail_seq", "INTEGER"),
         ("tail_sha", "TEXT"))
_ROWS = (("seq", "INTEGER"), ("operation", "TEXT"), ("item_sha", "TEXT"), ("basis_sha", "TEXT"),
         ("selection_sha", "TEXT"), ("previous", "INTEGER"), ("action", "TEXT"), ("record_sha", "TEXT"))
_UNVERIFIED = "requested_status_unverified"


@dataclass(frozen=True, repr=False)
class RequestStatusBinding:
    owner: native.RequestOwner
    origin: str
    project_id: str
    mode: str
    scope_sha256: str
    goal_id: str


@dataclass(frozen=True, repr=False)
class RequestStatusHead:
    sequence: int
    sha256: str


@dataclass(frozen=True, repr=False)
class RequestStatusLedger:
    path: Path
    ledger_id: str
    device: int
    inode: int
    workspace_files: tuple[tuple[int, int], tuple[int, int]]
    head: RequestStatusHead
    reserved_originals: tuple[Path, ...]
    format: str = _FORMAT


@dataclass(frozen=True)
class RequestStatusSelection:
    """Comparison keys from a current /2 read, never an action ticket."""
    item_sha: str
    cut: p04.Cut
    round_id: str
    basis_sha: str


@dataclass(frozen=True, repr=False)
class RequestStatusPermission:
    binding: RequestStatusBinding
    ledger: RequestStatusLedger
    selection: RequestStatusSelection


@dataclass(frozen=True, repr=False)
class RequestStatusAccess:
    direction: native.RequestedAccess
    status: RequestStatusPermission


@dataclass(frozen=True)
class RequestedStatus:
    state: str  # CURRENT or UNVERIFIED.
    reason: str
    item_state: str | None = None  # PENDING or HANDLED; no operation or action credentials.


def _valid_selection(value):
    return (type(value) is RequestStatusSelection and type(value.cut) is p04.Cut
            and all(type(field) is str and field.strip() for field in (value.cut.project_id, value.cut.revision))
            and type(value.cut.generation) is int and value.cut.generation > 0
            and all(map(p05._sha, (value.item_sha, value.round_id, value.basis_sha, value.cut.pin,
                                  value.cut.event_checkpoint, value.cut.scope_sha256))))


def selection_from(read: native.RequestedRead) -> RequestStatusSelection | None:
    """A pure selector from a verified, comparable native read."""
    if (type(read) is not native.RequestedRead or type(read.followup) is not triggers.TriggerFollowup
            or read.followup.state != "CURRENT" or type(read.followup.review) is not p05.Review
            or type(read.subject) is not native.RequestedSubject
            or type(read.basis_evidence) is not native.RequestedBasisEvidence
            or read.basis_evidence.reason != "related_basis_verified"
            or read.followup.review.cut != read.subject.cut
            or read.followup.review.round_id != read.subject.round_id):
        return None
    value = RequestStatusSelection(read.subject.item_sha, read.subject.cut, read.subject.round_id,
                                   read.basis_evidence.sha256)
    return value if _valid_selection(value) else None


def _binding_sha(binding, ref):
    return digest([_FORMAT, asdict(binding), ref.workspace_files])


def _genesis(binding, ref):
    return digest([_FORMAT, ref.ledger_id, _binding_sha(binding, ref)])


def _record(previous_sha, fields):
    return digest([_FORMAT, previous_sha, fields])


def _custody(service, ref):
    reserved = (service.database_path, service.origin_path, *ref.reserved_originals)
    _independent_path(ref.path, reserved)
    if _identity(ref.path) != (ref.device, ref.inode) or _workspace_files(service) != ref.workspace_files:
        raise ValueError("independent ledger or Workspace identity moved")
    with ref.path.open("rb") as source:
        info = os.fstat(source.fileno())
        if (info.st_dev, info.st_ino) != (ref.device, ref.inode):
            raise ValueError("independent ledger identity moved")
        header = source.read(20)
    # Only a complete plain rollback-journal baseline can be opened here;
    # another SQLite journal protocol or recovery need is not an empty ledger.
    if len(header) != 20 or header[:16] != b"SQLite format 3\x00" or header[18:20] != b"\x01\x01":
        raise ValueError("requested ledger format unavailable")


def _replay(db, binding, ref, target):
    tables = db.execute(
        "SELECT name, type FROM sqlite_schema WHERE substr(name, 1, 7) <> 'sqlite_' ORDER BY name").fetchall()
    if tables != [("requested_events", "table"), ("requested_meta", "table")]:
        raise ValueError("independent REQUESTED ledger schema unavailable")
    for table, columns in (("requested_meta", _META), ("requested_events", _ROWS)):
        seen = db.execute(f"PRAGMA table_xinfo({table})").fetchall()
        if tuple((row[1], row[2], row[6]) for row in seen) != tuple((*column, 0) for column in columns):
            raise ValueError("independent REQUESTED ledger schema unavailable")
    if db.execute("PRAGMA journal_mode").fetchone() != ("delete",):
        raise ValueError("independent REQUESTED ledger schema unavailable")
    if db.execute("SELECT format, ledger_id, binding_sha, tail_seq, tail_sha FROM requested_meta").fetchall() != [
            (_FORMAT, ref.ledger_id, _binding_sha(binding, ref), ref.head.sequence, ref.head.sha256)]:
        raise ValueError("retained ledger head unavailable")
    index, previous_sha = 0, _genesis(binding, ref)
    operations, selections, items = set(), set(), {}
    rows = db.execute("SELECT seq, operation, item_sha, basis_sha, selection_sha, previous, action, record_sha "
                      "FROM requested_events ORDER BY seq LIMIT ?", (_BOUND + 1,))
    for index, row in enumerate(rows, 1):
        seq, operation, item, basis, selected, previous, action, record_sha = row
        if (type(seq) is not int or seq != index or seq > ref.head.sequence
                or type(operation) is not str or not _LABEL.fullmatch(operation) or operation in operations
                or not all(map(p05._sha, (item, basis, selected))) or type(previous) is not int
                or (item, selected) in selections
                or previous != items.get(item, (0, "", ""))[0] or action != "HANDLE"
                or record_sha != _record(previous_sha, row[:-1])):
            raise ValueError("requested status ledger prefix unavailable")
        operations.add(operation)
        # Status is once per exact selection, not once per stable item. A
        # separately retained later selection may legitimately recur on it.
        selections.add((item, selected))
        items[item] = seq, basis, selected
        previous_sha = record_sha
    if (index, previous_sha) != (ref.head.sequence, ref.head.sha256):
        raise ValueError("requested status ledger prefix unavailable")
    retained = items.get(target.item_sha)
    if retained is None:
        return "PENDING"
    return "HANDLED" if retained[1:] == (target.basis_sha, digest(asdict(target))) else None


def read_status(service, *, binding=None, ledger=None, expected=None, observe=None) -> RequestedStatus:
    """Explicit read of one selection; fresh consent is required at delivery.

    The authorizer returns RequestStatusAccess from the same coherent host
    observation of current request membership and distinct read permission.
    A preflight uses no ledger; the final native read observes the pair again
    after the complete owner-pinned ledger snapshot has been replayed.
    """
    withheld = RequestedStatus("UNVERIFIED", _UNVERIFIED)
    if (type(service) is not ConfigurationService or type(binding) is not RequestStatusBinding
            or type(binding.owner) is not native.RequestOwner or type(ledger) is not RequestStatusLedger
            or ledger.format != _FORMAT or not _valid_selection(expected) or not callable(observe)
            or not isinstance(ledger.path, Path) or not ledger.path.is_absolute()
            or type(ledger.ledger_id) is not str or not _LABEL.fullmatch(ledger.ledger_id)
            or type(ledger.head) is not RequestStatusHead or type(ledger.head.sequence) is not int
            or not 0 <= ledger.head.sequence <= _BOUND or not p05._sha(ledger.head.sha256)
            or ledger.ledger_id == binding.owner.registry_id
            or type(ledger.reserved_originals) is not tuple or not ledger.reserved_originals
            or any(not isinstance(path, Path) or not path.is_absolute() for path in ledger.reserved_originals)
            or (binding.origin, binding.project_id, binding.scope_sha256) != (
                service.workspace_origin, expected.cut.project_id, expected.cut.scope_sha256)):
        return withheld
    required = RequestStatusPermission(binding, ledger, expected)
    first_pair = None

    def provider(store, *, checking_custody=False):
        nonlocal first_pair
        if checking_custody:
            _custody(service, ledger)
        raw = observe(store)
        if (type(raw) is not RequestStatusAccess or type(raw.status) is not RequestStatusPermission
                or raw.status != required or type(raw.direction) is not native.RequestedAccess
                or type(raw.direction.permission) is not native.RequestPermission
                or raw.direction.permission.owner != binding.owner or type(raw.direction.originals) is not native.RequestOriginals):
            return None
        intent = triggers._document(raw.direction.originals.intent, native.INTENT_REFERENCE,
                                           native.INTENT_FORMAT, native._INTENT_FIELDS)
        if intent["mode"] != binding.mode:
            return None
        pair = raw.direction.originals, raw.direction.permission
        if first_pair is not None and pair != first_pair:
            return None
        first_pair = pair
        return raw.direction

    try:
        first = native.read_requested(service, observe=provider)
        if selection_from(first) != expected or first.followup.review.goal_id != binding.goal_id:
            return withheld
        _custody(service, ledger)
        with closing(sqlite3.connect(ledger.path.as_uri() + "?mode=ro", uri=True, isolation_level=None, timeout=3)) as db:
            db.execute("BEGIN")
            candidate = _replay(db, binding, ledger, expected)
            # This hook runs for the terminal native callback after both the
            # ledger's complete snapshot and the final Workspace custody reads.
            last = native.read_requested(service, observe=lambda ws: provider(ws, checking_custody=True))
            if last != first or candidate is None:
                return withheld
            return RequestedStatus("CURRENT", "requested_status_verified", candidate)
    except triggers._READ_ERRORS:
        return withheld
