"""Z05/X04: evaluate old facts and one saved original citation independently.

The controller supplies the actual committed log and its independent pin,
a task-bound current authorization, a saved citation, and a current native
observation. A revision label, old grant, read inventory or original's bytes
cannot issue a permit. Neither a changed revision nor an equivalent-looking
line is repaired here. No result contains locations, original bytes or keys.
"""
from dataclasses import dataclass
import re

from . import adapters, citation_recheck, events, original_index, reread_set, source_locator
from .event_delta import Anchor, Window


_Source = adapters.RecordSource | adapters.Gap | adapters.Opaque


def _label(value):
    return type(value) is str and bool(value.strip())


def _sha(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _source(value):
    if type(value) is adapters.RecordSource:
        return (type(value.ticket) is int and value.ticket >= 0 and _label(value.kind) and _label(value.native_id)
                and _label(value.locator) and _label(value.client))
    if type(value) is adapters.Gap:
        return _label(value.reason) and _label(value.locator) and type(value.native_id) is str
    return type(value) is adapters.Opaque


@dataclass(frozen=True, repr=False)
class Task:
    """Current, independently pinned task and actual committed comparison window.

    The trusted issuer associates the reader of the old inventory with this
    task; an arbitrary reader name is not proof of another task's old read.
    """

    task_id: str
    reader_id: str
    generation: int
    window: Window
    checkpoint: str

    def __post_init__(self):
        if (not _label(self.task_id) or not _label(self.reader_id)
                or type(self.generation) is not int or self.generation < 1
                or type(self.window) is not Window or not _sha(self.checkpoint)):
            raise ValueError("需要确切任务、读者、代次与提交窗口")


@dataclass(frozen=True, repr=False)
class CitationAccess:
    """Independent, currently approved stable-object association and original grant.

    The controller holds the exact saved citation and the authoritative scope,
    original manifest and source endpoints independently of the request. This
    association must be issued for this task, not inferred from native IDs.
    """

    task: Task
    object_id: str
    saved: original_index.OriginalLocation
    scope: adapters.Scope
    profile: adapters.Profile
    action: str
    manifest: source_locator.Manifest
    first: _Source
    grant: original_index.OriginalGrant
    last: _Source | None = None


@dataclass(frozen=True, repr=False)
class Access:
    """One current decision; either of the two permissions can be absent."""

    task: Task
    object_id: str
    facts: reread_set.Access | None = None
    citation: CitationAccess | None = None


@dataclass(frozen=True, repr=False)
class Citation:
    """Request evidence, not an authority or an updated reference."""

    saved: original_index.OriginalLocation
    observation: adapters.Observation
    first: _Source
    last: _Source | None = None


@dataclass(frozen=True)
class Result:
    facts: str = "UNKNOWN"  # REUSABLE / REREAD / UNKNOWN
    citation: str = "UNKNOWN"  # VERIFIED / UNKNOWN


def _authorized(source, task, object_id):
    try:
        access = source(task, object_id)
    except Exception:
        return None
    if (type(access) is Access and type(access.task) is Task and access.task == task
            and type(access.object_id) is str and access.object_id == object_id):
        return access
    return None


def _committed(log, current, task):
    try:
        return (Anchor.of(current) == task.window.through
                and log.head(task.window.through.domain) == current and log.checkpoint == task.checkpoint)
    except (KeyError, TypeError, ValueError, RecursionError):
        return False


def _facts(log, current, *, task, object_id, access, inventory):
    # The controller projects exactly one target, with any separately allowed
    # supporting objects in evidence_ids. This bridge never asks for another
    # object's result or turns citation permission into fact permission.
    if (type(access) is not reread_set.Access
            or (access.reader_id, access.generation, access.window, access.checkpoint)
            != (task.reader_id, task.generation, task.window, task.checkpoint)
            or len(access.targets) != 1 or access.targets[0].object_id != object_id):
        return "UNKNOWN"
    try:
        report = reread_set.compare(log, current, current_access=access, prior_reads=inventory)
    except (AttributeError, KeyError, TypeError, ValueError, RecursionError):
        return "UNKNOWN"
    if (type(report) is reread_set.Report and report.status == "REVIEWED" and len(report.rows) == 1 and report.rows[0].object_id == object_id
            and report.rows[0].outcome in ("REUSABLE", "REREAD")):
        return report.rows[0].outcome
    return "UNKNOWN"


def _same_ends(first, last, permit):
    # A bool or float transport ticket cannot match an actual integer ticket.
    return (_source(first) and _source(permit.first) and type(first) is type(permit.first)
            and first == permit.first
            and ((last is None and permit.last is None)
                 or (_source(last) and _source(permit.last) and type(last) is type(permit.last)
                     and last == permit.last)))


def _citation(current, *, task, object_id, permit, candidate, limits):
    if (type(permit) is not CitationAccess or type(permit.task) is not Task or permit.task != task
            or type(permit.object_id) is not str or permit.object_id != object_id
            or type(permit.grant) is not original_index.OriginalGrant
            or type(permit.manifest) is not source_locator.Manifest
            or type(permit.saved) is not original_index.OriginalLocation
            or type(candidate) is not Citation or type(candidate.saved) is not original_index.OriginalLocation
            or type(candidate.observation) is not adapters.Observation
            or type(limits) is not original_index.IndexLimits):
        return "UNKNOWN"
    loc, obs = candidate.saved, candidate.observation
    binding = permit.grant.binding
    if (loc != permit.saved or type(loc.binding) is not original_index.OriginalBinding
            or loc.binding != binding
            or (binding.project_id, binding.revision) != (current.project_id, current.revision)
            or (obs.project_id, obs.revision) != (current.project_id, current.revision)
            or (permit.manifest.project_id, permit.manifest.revision) != (current.project_id, current.revision)
            or type(permit.profile) is not adapters.Profile or type(obs.profile) is not adapters.Profile
            or obs.profile != permit.profile or type(permit.scope) is not adapters.Scope
            or type(obs.scope) is not adapters.Scope or obs.scope != permit.scope
            or type(permit.action) is not str or permit.action not in ("read", "readback")
            or obs.action != permit.action or not obs.capability_evidence
            or not _same_ends(candidate.first, candidate.last, permit)
            or not any(f.object_id == object_id for f in current.facts)):
        return "UNKNOWN"
    if permit.profile.evidence_for(permit.action, permit.scope) != obs.capability_evidence:
        return "UNKNOWN"

    # The verified recheck pins the original revision, whole artifact and
    # exact saved line/offset/digest, reduces any grant to the saved span, and
    # forces metadata-only lookup. Never rebind saved to the current revision.
    result = citation_recheck.recheck(loc, obs, candidate.first, last=candidate.last,
                                     manifest=permit.manifest, current_grant=permit.grant, limits=limits)
    return "VERIFIED" if result == citation_recheck.Recheck("VERIFIED", "same_original_location") else "UNKNOWN"


def evaluate(log: events.EventLog, current: events.Snapshot, *, task: Task, object_id: str,
             current_authorization, prior_reads: reread_set.Inventory | None = None,
             candidate: Citation | None = None, limits: original_index.IndexLimits = original_index.IndexLimits()):
    """Read two statuses for one stable object, without returning a new citation.

    Fact history and the saved original need not have been recorded at the
    same time. Only a saved citation of the currently committed revision can
    be VERIFIED. A caller holding only a current line grant need not have
    permission to reuse historical facts or disclose original bytes.

    The authorization provider is trusted and is queried again before native
    lookup and at return. The caller serializes authorization, commits and
    native observations; repeated checks are not a cross-source transaction.
    """
    if type(task) is not Task or not _label(object_id) or type(log) is not events.EventLog:
        return Result()
    initial = _authorized(current_authorization, task, object_id)
    if initial is None or not _committed(log, current, task):
        return Result()
    facts = _facts(log, current, task=task, object_id=object_id, access=initial.facts, inventory=prior_reads)
    before_citation = _authorized(current_authorization, task, object_id)
    if before_citation is None or not _committed(log, current, task):
        return Result()
    citation = "UNKNOWN"
    if before_citation.citation is not None and before_citation.citation == initial.citation:
        try:
            citation = _citation(current, task=task, object_id=object_id, permit=before_citation.citation,
                                 candidate=candidate, limits=limits)
        except (AttributeError, KeyError, TypeError, ValueError, RecursionError):
            pass  # Unavailable evidence must not report a locator or raw error.
    final = _authorized(current_authorization, task, object_id)
    if final is None or not _committed(log, current, task):
        return Result()
    return Result(facts if initial.facts == before_citation.facts == final.facts else "UNKNOWN",
                  citation if before_citation.citation == final.citation else "UNKNOWN")
