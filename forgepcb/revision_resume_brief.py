"""Bound a revision handoff to existing recovery and read-only evidence outlets.

This is a local, serialized control-side composition, not another cursor,
authorization service or recovery protocol. The trusted resolver provides one
current decision for all arms, and a separately retained prior read anchor.
No names, payloads, file locations, receipts or write permissions are inferred.
"""

from dataclasses import asdict, dataclass, replace
import re
import sqlite3

from . import event_delta, events, recovery_brief, reread_set, resume_digest, resume_window
from .project import canonical, digest
from .transaction_inputs import TaskPackage
from .transactions import Workspace
from .verification_queue import VerificationQueue


def _sha(x):
    return type(x) is str and re.fullmatch("[a-f0-9]{64}", x) is not None


@dataclass(frozen=True, repr=False)
class PreviouslyRead:
    """An actual earlier read retained by its trusted Workspace owner, not a cursor."""
    origin: str
    generation: int
    checkpoint: str
    anchor: event_delta.Anchor

    def __post_init__(self):
        if (not _sha(self.origin) or type(self.generation) is not int or self.generation < 1
                or not _sha(self.checkpoint) or type(self.anchor) is not event_delta.Anchor):
            raise ValueError("An independently retained Workspace read is required")


@dataclass(frozen=True, repr=False)
class Access:
    """One current joint decision; none of these arms authorizes either other arm."""
    resume: resume_window.Access
    previously_read: PreviouslyRead
    reread: reread_set.Access | None = None


@dataclass(frozen=True, repr=False)
class PriorRead:
    """Private original query retention plus this projection's exact authority shape."""
    upstream: resume_window.PriorRead
    scope_sha256: str


@dataclass(frozen=True)
class Change:
    object_id: str
    kind: str


@dataclass(frozen=True)
class ReadDecision:
    object_id: str
    current: str  # ABSENT is not an instruction to fetch an original.
    outcome: str
    reason: str


@dataclass(frozen=True)
class Brief:
    state: str  # READ / NO_CHANGE / REBUILD / HOLD
    reason: str
    changes: tuple[Change, ...] | None = None
    protected: tuple[str, ...] | None = None
    reads: tuple[ReadDecision, ...] | None = None
    pending_effect: str | None = None
    next_query: resume_digest.Query | None = None


_DENIED = Brief("HOLD", "current_scope_unavailable")
_REBUILD = Brief("REBUILD", "rebuild_revision_window")
_INVALID = (AttributeError, IndexError, KeyError, OSError, OverflowError, RecursionError,
            sqlite3.Error, StopIteration, TypeError, ValueError)


def _binding(frame, store, window):
    if (type(frame) is not Access or type(frame.resume) is not resume_window.Access
            or type(frame.previously_read) is not PreviouslyRead
            or (frame.reread is not None and type(frame.reread) is not reread_set.Access)):
        return None
    a, previous = frame.resume, frame.previously_read
    r, c, reads = a.recovery, a.context, a.changes
    if (type(r) is not recovery_brief.ReadAccess or r.store is not store
            or type(c) is not recovery_brief.CurrentContext or type(reads) is not resume_digest.Access
            or previous.origin != store.origin or previous.anchor != a.known_parent
            or a.known_parent != window.since or reads.events.window != window
            or window.through.project_id != r.project_id or window.through.domain not in r.domains
            or not _sha(r.workspace_pin) or r.workspace_pin != c.workspace_pin
            or c.generation != reads.generation or c.project_id != r.project_id
            or previous.generation > reads.generation
            or not {"parents", "generation", "actions"} <= set(r.sections)):
        return None
    q, q_fields = None, None
    if a.findings is not None:
        proof = a.findings
        if (type(proof) is not resume_window.Findings or type(proof.scope) is not resume_digest.FindingScope
                or type(proof.scope.queue) is not VerificationQueue):
            return None
        q = proof.scope.queue
        q_fields = (proof.origin, proof.catalog_sha256, asdict(proof.scope.anchor), asdict(proof.scope.access))
    # Freeze only existing grant metadata, not raw records or queue data. Use
    # type-sensitive canonical data rather than mutable envelope aliases.
    return store.origin, q, canonical([
        (r.project_id, r.sections, r.workspace_pin, r.domains, r.lock_objects, r.operation_ids),
        asdict(c), asdict(reads), asdict(previous), q_fields,
        None if frame.reread is None else asdict(frame.reread),
    ])


class _Live:
    def __init__(self, get, store, window):
        self.get, self.store, self.window = get, store, window
        self.expected = None
        self.denied = False

    def current(self):
        if self.denied:
            return None
        try:
            frame = self.get() if callable(self.get) else None
            key = _binding(frame, self.store, self.window)
        except Exception:
            key = None
        if key is None or (self.expected is not None and (
                key[1] is not self.expected[1] or (key[0], key[2]) != (self.expected[0], self.expected[2]))):
            self.denied = True
            return None
        self.expected = key
        return frame

    def resume(self):
        frame = self.current()
        return None if frame is None else frame.resume


def _lineage(store, frame, window):
    # The same independently approved read of the same Workspace already
    # performed by resume_window. Use only the requested version's anchor
    # and later version markers; do not open attachments or pending copies.
    a, p = frame.resume, frame.previously_read
    restored = store.recover(expected=a.recovery.workspace_pin)
    task = restored["task"]
    versions = restored["versions"]
    if (restored["origin"] != p.origin or restored["pin"] != a.recovery.workspace_pin
            or restored["checkpoint"] != a.changes.checkpoint or type(task) is not TaskPackage
            or task.project_id != window.through.project_id or task.generation != a.changes.generation
            or len(versions) != task.generation):
        return None
    old = versions[p.generation-1]
    anchor = event_delta.Anchor.of(old["inputs"][window.since.domain].snapshot())
    if old["checkpoint"] != p.checkpoint or old["task"].generation != p.generation or anchor != p.anchor:
        return None
    # A normal committed revision also increments generation. Only actual
    # event-bearing generations continue this task; explicit task rebinds
    # have no commit at their version, even if the head looks unchanged.
    if any(type(v["event"]) is not events.EngineeringEvent for v in versions[p.generation:]):
        return None
    return restored["event_log"]


def _protected(store, frame, window, allowed):
    r = frame.resume.recovery
    if "protected" not in r.sections:
        return None
    domain = window.through.domain
    scope = tuple((d, key) for d, key in r.lock_objects if d == domain and key in allowed)
    if not scope:
        return ()
    narrowed = replace(r, sections=("protected",), domains=(domain,), lock_objects=scope, operation_ids=())
    observed = recovery_brief.read(store, access=narrowed)
    if observed.status != "AVAILABLE" or observed.protected is None:
        return None
    return tuple(key for d, key in observed.protected if (d, key) in scope)


def _reads(frame, window, allowed, raw_log, prior):
    if not allowed:
        return ()
    scope, p = frame.reread, frame.previously_read
    active = frame.resume.changes
    if (scope is None or (scope.reader_id, scope.generation, scope.window, scope.checkpoint) != (
            active.events.reader_id, active.generation, window, active.checkpoint)
            or not set(scope.evidence_ids) <= allowed
            or any(not set(target.roots) <= allowed for target in scope.targets)):
        return None
    if not scope.targets:
        return ()
    if not scope.reference_ids:
        prior = None  # An old inventory is not opened without current reference rights.
    elif (type(prior) is not reread_set.Inventory or prior.reader_id != scope.reader_id
          or prior.generation != p.generation or prior.snapshot != window.since
          or {r.target.object_id for r in prior.reads} != set(scope.reference_ids)
          or any(not set(r.target.roots).union(r.dependencies) <= allowed for r in prior.reads)
          or prior.fingerprint != scope.prior_sha256):
        return None
    log = events.EventLog.loads(raw_log, expected=scope.checkpoint)
    report = reread_set.compare(log, log.head(window.through.domain), current_access=scope, prior_reads=prior)
    if report.status != "REVIEWED":
        return None
    return tuple(ReadDecision(row.object_id, row.current, row.outcome, row.reason)
                 for row in report.rows if row.object_id in allowed)


def _changes(page, allowed):
    out = []
    for row in page.rows:
        if row.category == "change":
            if (len(row.objects) != 1 or row.objects[0] not in allowed
                    or row.state not in ("added", "updated", "deleted")):
                return None
            out.append(Change(row.objects[0], row.state))
    return tuple(out)


def read(store, window, *, current_authorization, prior_reads=None, limit=12,
         query=None, known_view=None, prior=None, retain_prior=None):
    """Read a scoped live window; only existing resume continuations are accepted.

    The caller serializes the bound Workspace, scoped queue, and independent
    authority while taking the read. Each arm is checked at current scope;
    finish with the real resume fence after preparing both metadata projections.
    Nothing promises an atomic external snapshot after the read. retain_prior
    is a private control-side sink; its proof wraps an existing continuation
    and pins the other authority arms, without minting a cursor or a grant.
    """
    if type(store) is not Workspace or type(window) is not event_delta.Window:
        return _DENIED
    live = _Live(current_authorization, store, window)
    if live.current() is None:
        return _DENIED
    origin, _, grants = live.expected
    scope_sha256 = digest(["forgepcb.revision-resume-private-scope/1", origin, grants])
    continuation = query is not None or known_view is not None
    if continuation:
        if (type(prior) is not PriorRead or type(prior.upstream) is not resume_window.PriorRead
                or prior.scope_sha256 != scope_sha256):
            return _REBUILD
    elif prior is not None:
        return _REBUILD
    kw = dict(current_authorization=live.resume, limit=limit, query=query, known_view=known_view,
              prior=prior.upstream if continuation else None)
    try:
        page = resume_window.read(store, window, **kw)
        if live.denied:
            return _DENIED
        if page.state not in ("READ", "NO_CHANGE") or type(page.page) is not resume_digest.Page:
            return _REBUILD if page.state == "REBUILD" else _DENIED
        frame = live.current()
        if frame is None:
            return _DENIED
        raw_log = _lineage(store, frame, window)
        if raw_log is None:
            return _REBUILD
        allowed = frozenset(frame.resume.changes.events.object_ids)
        changes = _changes(page.page, allowed)
        if changes is None:
            return _REBUILD

        frame = live.current()
        if frame is None:
            return _DENIED
        protected = _protected(store, frame, window, allowed)
        frame = live.current()
        if frame is None:
            return _DENIED
        decisions = _reads(frame, window, allowed, raw_log, prior_reads)
        pending = page.pending_effect if "pending" in frame.resume.recovery.sections else None
        incomplete = (decisions is None or any(row.outcome == "UNKNOWN" for row in decisions)
                      or ("protected" in frame.resume.recovery.sections and protected is None)
                      or ("pending" in frame.resume.recovery.sections and pending is None))
        retained = []
        again = resume_window.read(store, window, **kw, retain_prior=retained.append
                                   if callable(retain_prior) and not incomplete else None)
        if live.denied:
            return _DENIED
        if again != page:
            return _REBUILD
    except _INVALID:
        return _DENIED if live.denied else _REBUILD

    if incomplete:
        return Brief("HOLD", "scoped_evidence_incomplete", changes, protected, decisions, pending)
    if retained:
        try:
            retain_prior(PriorRead(retained[0], scope_sha256))
        except Exception:
            return _DENIED
    return Brief(page.state, "committed_read_only", changes, protected, decisions, pending, page.page.next_query)
