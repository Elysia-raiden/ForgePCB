"""Read-only routing of late verification results at a recovered Workspace.

A trusted controller pins the current scope, the actual run objects, the
original claim/receipt and the current rules/scene. An old archive permit is
not current write permission. An archive/queue grant authorizes processing
that *complete normalized source* internally; only the selected stable work
scopes may leave this module. No historical costs, originals or diagnostics
are published. A controller requiring atomic cross-source publication must
serialize it. This module never resends, reconciles or settles an operation.
"""
from dataclasses import asdict, dataclass, replace
import re
import sqlite3
from typing import Callable

from . import finding_digest, recovery_brief, rules
from .events import Binding, Snapshot
from .project import digest
from .receipts import CheckResult
from .transaction_inputs import TaskPackage
from .transactions import Workspace
from .verification_queue import Job, Request, VerificationQueue
from .verification_service import ContinuousVerification


@dataclass(frozen=True, repr=False)
class Scope:
    project: str
    domain: str
    revision: str
    snapshot_hash: str
    generation: int
    mode: str
    workspace_origin: str


@dataclass(frozen=True, repr=False)
class Query:
    scope: Scope
    reader: str
    slots: tuple[str, ...]


@dataclass(frozen=True, repr=False)
class WorkKey:
    """Stable verification scope, not a display name or a job sequence number."""
    check_id: str
    check_scope: str
    roots: tuple[str, ...]


@dataclass(frozen=True, repr=False)
class Run:
    instance_id: str
    source: VerificationQueue | ContinuousVerification
    workspace_origin: str  # Independent origin binding captured with this actual run.


@dataclass(frozen=True, repr=False)
class JobAnchor:
    """Immutable scope from the actual request, retained independently at capture."""
    project: str
    domain: str
    revision: str
    snapshot_hash: str
    generation: int
    work: WorkKey

    @classmethod
    def from_binding(cls, bind):
        snap = bind.snapshot
        return cls(snap.project_id, snap.snapshot_kind, snap.revision, snap.fingerprint,
                   bind.generation, WorkKey(bind.check_id, bind.scope, bind.roots))


@dataclass(frozen=True, repr=False)
class Ticket:
    run: Run
    job_id: str
    request_hash: str
    anchor: JobAnchor
    observed_claim: bool = False

    @classmethod
    def pin(cls, run, job):
        """Controller-side capture while reading the actual run, at claim for old receipts."""
        if not _run(run) or type(job) is not Job or run.source.get(job.job_id) is not job:
            raise ValueError("an actual job from the named run is required")
        return cls(run, job.job_id, digest(asdict(job.request)), JobAnchor.from_binding(job.request.binding),
                   job.state == "RUNNING")


@dataclass(frozen=True, repr=False)
class ArchiveGrant:
    epoch: str
    run: Run
    ticket: Ticket
    receipt_hash: str | None  # Independent pin when the authorized returned receipt is available.


@dataclass(frozen=True, repr=False)
class Frame:
    """Current actual queue and independently observed rule/scene inputs.

    For model-dependent work `runtime_epoch` is supplied by a current trusted
    runtime observer, not copied from the request being checked. No observer
    is called by this bridge. Unobserved model-backed work stays unknown.
    """
    run: Run
    view: rules.View
    catalogue: tuple[rules.Rule, ...]
    scene: str
    exceptions: tuple[rules.ExceptionGrant, ...] = ()
    runtime_epoch: int | None = None

    def fingerprint(self):
        return digest(["late-result-frame-v1", self.run.instance_id, self.run.workspace_origin, asdict(self.view),
                       [asdict(v) for v in self.catalogue], self.scene,
                       [asdict(v) for v in self.exceptions], self.runtime_epoch])


@dataclass(frozen=True, repr=False)
class CurrentGrant:
    epoch: str
    ticket: Ticket
    frame: Frame | None
    frame_hash: str | None


@dataclass(frozen=True, repr=False)
class WriteLink:
    """Independent association to a named native operation in this Workspace."""
    operation_id: str
    generation: int


@dataclass(frozen=True, repr=False)
class Slot:
    name: str  # Explicit public alias, never synthesized from receipt or run labels.
    work: WorkKey
    archive: ArchiveGrant | None = None
    current: CurrentGrant | None = None
    write: WriteLink | None = None


@dataclass(frozen=True, repr=False)
class RecoveryGrant:
    epoch: str
    access: recovery_brief.ReadAccess
    context: recovery_brief.CurrentContext | None
    session_summary: bool = False


@dataclass(frozen=True, repr=False)
class Access:
    scope: Scope
    reader: str
    slots: tuple[Slot, ...]
    recovery: RecoveryGrant | None = None


@dataclass(frozen=True)
class Row:
    slot: str
    archive: str = "UNKNOWN"  # ARCHIVED / UNKNOWN
    current: str = "UNKNOWN"  # BLOCKED / RECHECK_REQUIRED / CLEAR / UNKNOWN
    write: str = "UNKNOWN"  # EFFECT_UNKNOWN / NO_PENDING_CONFIRMED / UNKNOWN
    next_action: str = "VERIFY_EVIDENCE"  # HOLD / INSPECT_WRITE_EFFECT / CONTINUE_READ_ONLY / VERIFY_EVIDENCE


@dataclass(frozen=True)
class Brief:
    session: str = "UNKNOWN"  # READ_ONLY only for the explicitly cleared Workspace summary.
    rows: tuple[Row, ...] = ()


def _name(x):
    return type(x) is str and bool(x) and x == x.strip()


def _sha(x):
    return type(x) is str and re.fullmatch(r"[0-9a-f]{64}", x) is not None


def _generation(x):
    return type(x) is int and x > 0


def _names(xs):
    return type(xs) is tuple and all(_name(x) for x in xs) and len(set(xs)) == len(xs)


def _run(value):
    if (type(value) is not Run or not _name(value.instance_id) or not _sha(value.workspace_origin)
            or type(value.source) not in (VerificationQueue, ContinuousVerification)):
        return False
    if type(value.source) is ContinuousVerification:
        # H61's service has no public owner accessor. Read only the Workspace
        # it was constructed with and actually uses in _read; do not sync the
        # service, open a store, or trust the offered run label to prove owner.
        owner = getattr(value.source, "_workspace", None)
        origin = getattr(owner, "origin", None) if type(owner) is Workspace else None
        return _sha(origin) and origin == value.workspace_origin
    # An in-memory queue has no Workspace; its authority is the independently
    # pinned trusted Run and exact object, not a discovered Workspace owner.
    return True


def _same_run(left, right):
    return (_run(left) and _run(right) and left.source is right.source
            and (left.instance_id, left.workspace_origin) == (right.instance_id, right.workspace_origin))


def _scope(value):
    return (type(value) is Scope and _generation(value.generation) and _sha(value.snapshot_hash)
            and _sha(value.workspace_origin) and all(_name(t) for t in (value.project, value.domain, value.revision, value.mode))
            and value.domain in ("native", "logical"))


def _work(value):
    return (type(value) is WorkKey and _name(value.check_id) and _name(value.check_scope)
            and _names(value.roots) and bool(value.roots))


def _ticket_scope(ticket, run, scope, work, *, historical):
    """Check independent disclosure metadata before touching get/archive/queue."""
    if (type(ticket) is not Ticket or not _same_run(ticket.run, run) or run.workspace_origin != scope.workspace_origin
            or not _sha(ticket.job_id) or not _sha(ticket.request_hash) or type(ticket.anchor) is not JobAnchor
            or type(ticket.observed_claim) is not bool):
        return False
    a = ticket.anchor
    if (not all(_name(x) for x in (a.project, a.domain, a.revision)) or not _sha(a.snapshot_hash)
            or not _generation(a.generation) or not _work(a.work)
            or (a.project, a.domain) != (scope.project, scope.domain)
            or replace(a.work, roots=tuple(sorted(a.work.roots))) != work):
        return False
    if historical:
        return a.generation < scope.generation
    return (a.revision, a.snapshot_hash, a.generation) == (scope.revision, scope.snapshot_hash, scope.generation)


def _archive_right(grant, scope, work):
    return (type(grant) is ArchiveGrant and _name(grant.epoch)
            and _ticket_scope(grant.ticket, grant.run, scope, work, historical=True))


def _current_right(grant, scope, work):
    if (type(grant) is not CurrentGrant or not _name(grant.epoch) or type(grant.ticket) is not Ticket
            or not _ticket_scope(grant.ticket, grant.ticket.run, scope, work, historical=False)
            or type(grant.ticket.run.source) is not VerificationQueue):
        return False
    if grant.frame is None:
        return True
    if (type(grant.frame) is not Frame or not _same_run(grant.ticket.run, grant.frame.run)
            or type(grant.frame.view) is not rules.View):
        return False
    frame = grant.frame
    snap = frame.view.facts
    return (type(snap) is Snapshot and (snap.project_id, snap.snapshot_kind, snap.revision, frame.view.mode) ==
            (scope.project, scope.domain, scope.revision, scope.mode))


_RECOVERY_FACTS = {"parents", "generation"}
_PENDING_FACTS = _RECOVERY_FACTS | {"pending"}
_SUMMARY_FACTS = _PENDING_FACTS | {"actions"}


def _recovery_right(grant, scope):
    return (type(grant) is RecoveryGrant and _name(grant.epoch) and type(grant.session_summary) is bool
            and type(grant.access) is recovery_brief.ReadAccess and type(grant.access.store) is Workspace
            and grant.access.store.origin == scope.workspace_origin and grant.access.project_id == scope.project
            and scope.domain in grant.access.domains and _sha(grant.access.workspace_pin)
            and _RECOVERY_FACTS <= set(grant.access.sections))


def _write_right(grant, scope, link):
    return (scope.domain == "native" and _write_link(link) and link.generation <= scope.generation
            and _recovery_right(grant, scope) and _PENDING_FACTS <= set(grant.access.sections)
            and link.operation_id in grant.access.operation_ids)


def _access(query, current):
    try:
        state = current()
        if (type(state) is not Access or not _scope(state.scope) or state.scope != query.scope
                or not _name(state.reader) or state.reader != query.reader or type(state.slots) is not tuple):
            return None, {}
        recovery = state.recovery if _recovery_right(state.recovery, query.scope) else None
        wanted, found, collisions = set(query.slots), {}, set()
        for slot in state.slots:
            if not (type(slot) is Slot and type(slot.name) is str and slot.name in wanted and _work(slot.work)):
                continue
            work = replace(slot.work, roots=tuple(sorted(slot.work.roots)))
            archive = slot.archive if _archive_right(slot.archive, query.scope, work) else None
            queue = slot.current if _current_right(slot.current, query.scope, work) else None
            write = slot.write if _write_right(recovery, query.scope, slot.write) else None
            if archive is None and queue is None and write is None:
                continue
            # Only genuine current rights may make a public alias visible or
            # ambiguous. Missing proof for an authorized arm is not denial.
            if slot.name in found:
                collisions.add(slot.name)
            found[slot.name] = Slot(slot.name, work, archive, queue, write)
        return recovery, {k: v for k, v in found.items() if k not in collisions}
    except Exception:
        return None, {}


def _job(ticket, run, still):
    if not still() or not _same_run(ticket.run, run):
        return None
    job = run.source.get(ticket.job_id)
    if not still():
        return None
    if type(job) is not Job or job.job_id != ticket.job_id or type(job.request) is not Request:
        return None
    request = job.request
    bind = request.binding
    if type(bind) is not Binding or type(bind.snapshot) is not Snapshot or not _generation(bind.generation):
        return None
    a, snap = ticket.anchor, bind.snapshot
    if ((snap.project_id, snap.snapshot_kind, snap.revision, bind.generation) !=
            (a.project, a.domain, a.revision, a.generation)
            or WorkKey(bind.check_id, bind.scope, bind.roots) != a.work):
        return None
    # Inspect only identifying metadata until the actual job belongs to the
    # selected scope; a wrong-domain job must not cause archive/payload reads.
    if snap.fingerprint != a.snapshot_hash or digest(asdict(request)) != ticket.request_hash:
        return None
    return job


def _archive(grant, scope, work, still):
    if (not _archive_right(grant, scope, work) or not _sha(grant.receipt_hash)
            or grant.ticket.observed_claim is not True):
        return "UNKNOWN"
    job = _job(grant.ticket, grant.run, still)
    if (job is None or job.request.binding.generation >= scope.generation
            or job.state in ("DONE", "REFERENCED") or not _sha(job.request.input_hash)):
        return "UNKNOWN"
    req = job.request
    if not still():
        return "UNKNOWN"
    entries = grant.run.source.archive
    if not still():
        return "UNKNOWN"
    for ident, reason, result in entries:
        if (ident != job.job_id or type(result) is not CheckResult
                or reason == "not_dispatched_or_duplicate"):
            continue
        if ((result.revision, result.key, result.input_hash) == (req.binding.snapshot.revision, req.key, req.input_hash)
                and digest(asdict(result)) == grant.receipt_hash):
            return "ARCHIVED"
    return "UNKNOWN"


def _model_dependencies(binding):
    facts = binding.snapshot.index()
    todo, seen = list(binding.roots), set()
    while todo:
        root = todo.pop()
        if root in seen:
            continue
        if root.startswith("model/"):
            return True
        seen.add(root)
        if root in facts:
            todo.extend(facts[root].depends_on or ())
    return False


def _unclosed(queue, job, still):
    # The standard finding view is global. Keep only membership in the exact
    # authorized check/scope/roots, not its globally selected origin/severity,
    # page position, omission, totals, rule names, or other scopes.
    cursor = None
    while still():
        page = finding_digest.page(queue, snapshot=queue.snapshot, generation=queue.generation,
                                   limit=32, cursor=cursor)
        if not still() or page.state != "CURRENT":
            return None
        for item in page.items:
            if item.category == "design_failure" and any(
                    src.check == job.request.key and src.roots == job.request.binding.roots
                    for src in item.scope_origins):
                return True
        cursor = page.next_cursor
        if cursor is None:
            return False
    return None


@dataclass(frozen=True)
class _Check:
    job: Job
    status: str


def _queue_in_scope(grant, scope):
    queue, expected = grant.frame.run.source, grant.frame.view.facts
    actual = queue.snapshot
    return (type(queue) is VerificationQueue and _generation(queue.generation)
            and queue.generation == scope.generation
            and type(actual) is Snapshot and actual == expected and actual.revision == scope.revision
            and actual.fingerprint == scope.snapshot_hash)


def _still_latest(grant, scope, proof, still):
    # Only a completed authorized observation can invalidate another alias.
    # None means the observation itself was unavailable, not a changed job.
    if not still() or not _queue_in_scope(grant, scope):
        return None
    queue = grant.frame.run.source
    seen = queue.latest(proof.job.request.key)
    if not still() or not _queue_in_scope(grant, scope) or (seen is not None and type(seen) is not Job):
        return None
    return seen is proof.job


def _current_proof_key(grant, proof):
    # Request-local, actual source and actual Job, not display/run aliases.
    # The independently admitted ticket also binds the exact request, work
    # roots, snapshot and generation. A distinct receipt object is not reused.
    ticket = grant.ticket
    return (id(ticket.run.source), ticket.job_id, ticket.request_hash, ticket.anchor, id(proof.job))


def _current(grant, scope, work, still):
    if (not _current_right(grant, scope, work) or grant.frame is None or not _sha(grant.frame_hash)
            or not _name(grant.frame.scene)):
        return None
    frame = grant.frame

    def available():
        return still() and _queue_in_scope(grant, scope)

    job = _job(grant.ticket, frame.run, available)
    queue = frame.run.source
    if job is None or not available() or queue.latest(job.request.key) is not job or not available():
        return None
    req = job.request
    if (req.binding.snapshot != frame.view.facts or req.binding.generation != scope.generation
            or not _sha(req.input_hash) or frame.fingerprint() != grant.frame_hash):
        return None
    if (req.runtime_epoch is not None or _model_dependencies(req.binding)) and (
            not _generation(frame.runtime_epoch) or frame.runtime_epoch != req.runtime_epoch):
        return None
    plan = rules.precheck(frame.view, frame.catalogue, exceptions=frame.exceptions)
    matched = [a for a in plan["activations"] if (a["check_id"], a["scope"]) == req.key]
    if len(matched) != 1:
        return None
    a = matched[0]
    roots = {*a["required_inputs"], a["object_id"]} - {None}
    if (not a["hard"] or a["applicability"] != "APPLICABLE" or a["validator_version"] != req.binding.checker_version
            or a["input_hash"] != req.input_hash or roots != set(req.binding.roots)):
        return None
    if not available():
        return None
    gate = queue.barrier(frame.view, frame.catalogue, observed_scene_ref=frame.scene, exceptions=frame.exceptions)
    if not available() or gate["reason"] or req.key not in gate["required"]:
        return None
    exact = tuple(gap for gap in gate["gaps"] if (gap["check_id"], gap["scope"]) == req.key)
    if len(exact) == 1 and exact[0]["reason"] == "receipt_fail":
        return _Check(job, "BLOCKED")
    if any(i["blocking"] and not i.get("pending") and
           (i["rule_id"], i["object_id"], i["fragment_id"]) ==
           (a["rule_id"], a["object_id"], a["fragment_id"]) for i in plan["issues"]):
        return _Check(job, "BLOCKED")
    open_issue = _unclosed(queue, job, available)
    if open_issue:
        return _Check(job, "RECHECK_REQUIRED")
    return (_Check(job, "CLEAR") if open_issue is False and not exact and
            job.state in ("DONE", "REFERENCED") else None)


def _write_link(link):
    return type(link) is WriteLink and _name(link.operation_id) and _generation(link.generation)


@dataclass(frozen=True)
class _Recovered:
    basis: RecoveryGrant | None = None
    pending: tuple | None = None
    clean: bool = False
    drift: bool = False
    summary_drift: bool = False
    summary: bool = False


def _summary_right(grant):
    return bool(grant and grant.session_summary and _SUMMARY_FACTS <= set(grant.access.sections))


def _workspace_in_scope(grant, scope):
    # The pinned cold reader checks the actual latest stored tail; its header
    # also supplies mode (the authorized recovery projection doesn't).
    source = grant.access
    try:
        restored = source.store.recover(expected=source.workspace_pin)
        task = restored["task"]
        snap = restored["inputs"][scope.domain].snapshot()
        return (type(task) is TaskPackage and (task.project_id, task.mode, task.generation) ==
                 (scope.project, scope.mode, scope.generation)
                 and type(snap) is Snapshot
                 and (snap.project_id, snap.snapshot_kind, snap.revision, snap.fingerprint) ==
                 (scope.project, scope.domain, scope.revision, scope.snapshot_hash))
    except (sqlite3.Error, ValueError, KeyError, TypeError, AttributeError, OSError):
        return False


def _tail_drift(live, recovered):
    live.check()
    grant = live.recovery
    if not _same_recovery_right(recovered.basis, grant):
        return False  # Do not inspect an ungranted Workspace or a replacement pin.
    valid = _workspace_in_scope(grant, live.query.scope)
    live.check()
    return not valid  # An actually observed stale tail stays stale for this request.


def _recovery(live):
    scope = live.query.scope
    live.check()
    opened = live.recovery
    if opened is None or not (_summary_right(opened) or any(
            slot.write or slot.current for slot in live.rights.values())):
        return _Recovered()
    source = opened.access
    valid = _workspace_in_scope(opened, scope)
    live.check()
    grant = live.recovery
    if not valid:
        # An already attempted, authorized version check cannot become
        # permission to read that queue just because recovery is withdrawn.
        return _Recovered(drift=True)
    if grant is None:
        return _Recovered()
    summary = _summary_right(grant)
    allowed_ops = {slot.write.operation_id for slot in live.rights.values() if slot.write is not None}
    if not summary and not allowed_ops and not any(slot.current for slot in live.rights.values()):
        return _Recovered()
    sections = set(_RECOVERY_FACTS)
    if summary or allowed_ops:
        sections.add("pending")
    if summary:
        sections.add("actions")
    rights = replace(grant.access, sections=tuple(s for s in grant.access.sections if s in sections),
                     domains=(scope.domain,), lock_objects=(), operation_ids=tuple(sorted(allowed_ops)))
    result = recovery_brief.read(source.store, access=rights, current=grant.context if summary else None)
    live.check()
    parent = result.parents[0] if result.parents and len(result.parents) == 1 else None
    same_parent = (parent is not None and result.generation == scope.generation
                   and (parent.revision, parent.fingerprint) == (scope.revision, scope.snapshot_hash))
    drift = ((parent is not None and (parent.revision, parent.fingerprint) != (scope.revision, scope.snapshot_hash))
             or (result.generation is not None and result.generation != scope.generation)
             or "recovery_unverified" in result.reasons)
    summary_drift = summary and "parent_drift" in result.reasons
    if not _same_recovery_right(grant, live.recovery):
        # Keep only the fail-closed version gate; do not release the revoked
        # arm's recovery state, diagnostics, or operation projection.
        return _Recovered(drift=drift, summary_drift=summary_drift)
    clean = summary and same_parent and result.status == "READY_FOR_PREFLIGHT" and result.pending == ()
    return _Recovered(grant, result.pending if same_parent else None, clean, drift,
                      summary_drift, bool(summary and same_parent))


def _write(scope, link, pending, summarize):
    if scope.domain != "native" or not _write_link(link) or pending is None:
        return "UNKNOWN"
    if any(item.operation_id == link.operation_id and item.generation == link.generation
           and item.effect == "UNKNOWN" for item in pending):
        return "EFFECT_UNKNOWN"
    # An invisible operation is neither absence nor resolution of this one.
    return "NO_PENDING_CONFIRMED" if summarize and pending == () else "UNKNOWN"


def _caught(fn, *args, fallback="UNKNOWN"):
    try:
        return fn(*args)
    except (AttributeError, KeyError, IndexError, TypeError, ValueError, OSError, OverflowError, RecursionError,
            sqlite3.Error):
        return fallback


def _same_arm(before, after):
    # Scope permission survives missing/changing evidence in an unchanged
    # grant. Do not use the changed evidence or promote a newly granted arm.
    return (before is not None and after is not None and before.epoch == after.epoch
            and _same_run(before.ticket.run, after.ticket.run)
            and (before.ticket.job_id, before.ticket.request_hash, before.ticket.anchor) ==
                (after.ticket.job_id, after.ticket.request_hash, after.ticket.anchor))


def _same_recovery_right(before, after):
    return (before is not None and after is not None and before.epoch == after.epoch
            and before.access.store is after.access.store and before.access.workspace_pin == after.access.workspace_pin)


def _retained_recovery(before, after):
    if not _same_recovery_right(before, after):
        return None
    # Narrow each separately granted projection. An operation grant does not
    # imply a session summary, and summary authority does not open an operation.
    def retained(old, new):
        return tuple(x for x in old if x in new)

    original, latest = before.access, after.access
    access = replace(original, sections=retained(original.sections, latest.sections),
                     domains=retained(original.domains, latest.domains),
                     lock_objects=retained(original.lock_objects, latest.lock_objects),
                     operation_ids=retained(original.operation_ids, latest.operation_ids))
    return replace(before, access=access, session_summary=before.session_summary and after.session_summary,
                   context=before.context if before.context == after.context else None)


def _same_proof(before, after):
    if before is None or before != after:
        return False
    if type(before) is CurrentGrant and before.frame is not None:
        a, b = before.frame.runtime_epoch, after.frame.runtime_epoch
        return type(a) is type(b) and (a is None or _generation(a))
    return True


class _Live:
    """Keep original per-arm authority and evidence, never revive an observed loss."""

    def __init__(self, query, read_access):
        self.query, self.read_access = query, read_access
        self.recovery, self.rights = _access(query, read_access)
        self.proofs = self.rights.copy()

    def check(self):
        recovery, latest = _access(self.query, self.read_access)
        self.recovery = _retained_recovery(self.recovery, recovery)
        rights, proofs = {}, {}
        for alias, old in self.rights.items():
            new = latest.get(alias)
            if new is None or old.work != new.work:
                continue
            a = old.archive if _same_arm(old.archive, new.archive) else None
            c = old.current if _same_arm(old.current, new.current) else None
            w = old.write if old.write == new.write and _write_right(self.recovery, self.query.scope, old.write) else None
            if a is None and c is None and w is None:
                continue
            rights[alias] = replace(old, archive=a, current=c, write=w)
            proof = self.proofs[alias]
            proofs[alias] = replace(old, archive=proof.archive if a and _same_proof(proof.archive, new.archive) else None,
                                    current=proof.current if c and _same_proof(proof.current, new.current) else None,
                                    write=w)
        self.rights, self.proofs = rights, proofs

    def permits(self, alias, arm, expected):
        self.check()
        return expected is not None and getattr(self.proofs.get(alias), arm, None) is expected


def read(query: Query, *, current: Callable[[], Access | None]) -> Brief:
    """Local live authority is checked before each source boundary and disclosure.

    The bridge does not issue or restore a permission. A controller needing
    atomic cross-service publication still has to serialize that operation.
    """
    if type(query) is not Query or not _scope(query.scope) or not _name(query.reader) or not _names(query.slots):
        return Brief()
    live = _Live(query, current)
    live.check()
    recovered = _caught(_recovery, live, fallback=_Recovered())
    stale = recovered.drift or recovered.summary_drift
    archives, checks = {}, {}
    for name in sorted(live.rights):
        live.check()
        item = live.proofs.get(name)
        if item is not None and item.archive is not None:
            archives[name] = _caught(_archive, item.archive, query.scope, item.work,
                                     lambda: live.permits(name, "archive", item.archive))

    # Finish the archive reads first. A genuinely stale Workspace observed
    # after either source proof must fence the first access to the current queue.
    for name in sorted(live.rights):
        live.check()
        item = live.proofs.get(name)
        if stale or item is None or item.current is None:
            continue
        stale = _tail_drift(live, recovered)
        item = live.proofs.get(name)  # The tail check can outlast an arm's grant.
        if not stale and item is not None and item.current is not None:
            proof = _caught(_current, item.current, query.scope, item.work,
                            lambda: live.permits(name, "current", item.current), fallback=None)
            if proof is not None:
                checks[name] = proof
    if not stale:
        stale = _tail_drift(live, recovered)

    superseded = set()
    for name, proof in tuple(checks.items()):
        live.check()
        item = live.proofs.get(name)
        if stale or item is None or item.current is None:
            checks.pop(name)
            continue
        latest = _caught(_still_latest, item.current, query.scope, proof,
                         lambda: live.permits(name, "current", item.current), fallback=None)
        if latest is False:
            superseded.add(_current_proof_key(item.current, proof))
        if latest is not True:
            checks.pop(name)
    live.check()
    base = not stale and _same_recovery_right(recovered.basis, live.recovery)
    summary_live = base and _summary_right(live.recovery) and recovered.basis.context == live.recovery.context
    clean = summary_live and recovered.clean
    output = []
    for name, item in sorted(live.proofs.items()):
        archive = archives.get(name, "UNKNOWN") if item.archive is not None else "UNKNOWN"
        proof = checks.get(name)
        status = (proof.status if proof is not None and item.current is not None
                  and _current_proof_key(item.current, proof) not in superseded
                  and _caught(_queue_in_scope, item.current, query.scope, fallback=False) else "UNKNOWN")
        write = (_write(query.scope, item.write, recovered.pending, summary_live and recovered.summary)
                 if base and item.write is not None else "UNKNOWN")
        advice = ("INSPECT_WRITE_EFFECT" if write == "EFFECT_UNKNOWN" else
                  "HOLD" if status in ("BLOCKED", "RECHECK_REQUIRED") else
                  "CONTINUE_READ_ONLY" if clean and status == "CLEAR" else "VERIFY_EVIDENCE")
        output.append(Row(name, archive, status, write, advice))
    return Brief("READ_ONLY" if clean else "UNKNOWN", tuple(output))
