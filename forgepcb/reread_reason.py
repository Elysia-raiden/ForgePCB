"""Explain the first provable invalidation of an independently recorded read.

The trusted caller takes one current authority snapshot and serializes the
EventLog with it for this call, as for reread_set.compare. The comparator
may inspect its pinned history to decide reuse; its permission alone does
not allow this projection to open event evidence for explanation. This
module neither grants access nor fetches, retries or changes anything.
"""
from dataclasses import dataclass
from hashlib import sha256
import re

from . import events, impact_trace, reread_set
from .event_delta import Anchor, Window


def _label(value):
    return type(value) is str and bool(value.strip())


def _sha(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _ids(values):
    if (type(values) is not tuple or not all(_label(v) for v in values)
            or len(set(values)) != len(values)):
        raise ValueError("An explicit list of distinct stable object IDs is required")
    return tuple(sorted(values))


@dataclass(frozen=True)
class EventPin:
    """Permission for the trusted verifier to inspect one exact event.

    disclose_location additionally permits presenting that event's ID and
    version labels. Object visibility is separately bounded by Disclosure.
    The ordinal is only an internal selector and never appears in a result.
    """

    sequence: int
    sha256: str
    disclose_location: bool = False

    def __post_init__(self):
        if (type(self.sequence) is not int or self.sequence <= 0 or not _sha(self.sha256)
                or type(self.disclose_location) is not bool):
            raise ValueError("An exact committed event pin is required")


@dataclass(frozen=True)
class Disclosure:
    """Independent current grants, bound to the exact comparison window.

    An omitted event cannot be inspected here. A verified inspection-only
    event can rule out an earlier cause, but cannot itself be presented.
    sources selects possible path sources (not candidates for invalidation).
    """

    reader_id: str
    generation: int
    window: Window
    checkpoint: str
    events: tuple[EventPin, ...]
    visible_ids: tuple[str, ...]
    sources: tuple[str, ...] | None = None

    def __post_init__(self):
        if (not _label(self.reader_id) or type(self.generation) is not int or self.generation <= 0
                or type(self.window) is not Window or not _sha(self.checkpoint)
                or type(self.events) is not tuple or not all(type(e) is EventPin for e in self.events)
                or len({e.sequence for e in self.events}) != len(self.events)):
            raise ValueError("A current, versioned event disclosure is required")
        visible = _ids(self.visible_ids)
        object.__setattr__(self, "visible_ids", visible)
        if self.sources is not None:
            sources = _ids(self.sources)
            if not set(sources) <= set(visible):
                raise ValueError("Witness sources must be in the visible object scope")
            object.__setattr__(self, "sources", sources)
        object.__setattr__(self, "events", tuple(sorted(self.events, key=lambda e: e.sequence)))

    def matches(self, access):
        return (self.reader_id, self.generation, self.window, self.checkpoint) == (
            access.reader_id, access.generation, access.window, access.checkpoint)


@dataclass(frozen=True)
class Access:
    """One co-temporal authority decision; neither grant implies the other."""

    compare: reread_set.Access
    disclosure: Disclosure | None = None


@dataclass(frozen=True)
class Cause:
    event_id: str
    # May be an independent extra read root, not an edge to the report target.
    root_id: str
    outcome: str  # changed / dependency_recheck
    presence: str
    locations: tuple[impact_trace.Locator, ...]
    witness: impact_trace.Witness | None


@dataclass(frozen=True)
class Row:
    object_id: str
    current: str
    outcome: str
    # None is deliberately indistinguishable across missing, withheld,
    # truncated and unproved evidence; it does not say there was no cause.
    first_cause: Cause | None = None


@dataclass(frozen=True)
class Report:
    status: str
    reason: str
    rows: tuple[Row, ...] = ()


def _stream(log, window):
    # compare already validated the pinned committed history and its ancestry.
    # Select the interval using only routing metadata (domain and revisions);
    # no payload, event identity, or facts of an ungranted event are opened.
    if window.since == window.through:
        return
    in_window = False
    for event in log.events:
        if event.after.snapshot_kind != window.since.domain:
            continue
        if not in_window:
            if event.before.revision != window.since.revision:
                continue
            in_window = True
        yield event


def _verified_reads(inventory, access, wanted, before, allowed):
    if (type(inventory) is not reread_set.Inventory or access.prior_sha256 is None
            or inventory.reader_id != access.reader_id or inventory.generation > access.generation
            or inventory.snapshot != access.window.since or Anchor.of(before) != inventory.snapshot
            or inventory.fingerprint != access.prior_sha256):
        return {}
    verified = {}
    for row in inventory.reads:
        key = row.target.object_id
        if key not in wanted or row.target != wanted[key] or not set(row.dependencies) <= allowed:
            continue
        try:
            if reread_set.read_fingerprint(before, row.target, row.dependencies) == row.facts_sha256:
                verified[key] = row.target
        except ValueError:
            continue
    return verified


def _reason(event, pin, proof, target, roots, visible, changed, edge_limit):
    roots = tuple(sorted(roots & visible))
    if not pin.disclose_location or target.object_id not in visible or not roots:
        return None
    sources = None if proof.sources is None else tuple(sorted(set(proof.sources) & changed & visible))
    trace = impact_trace.explain(event, event.before, event.after, trusted_event_sha256=pin.sha256,
                                 targets=roots, visible_ids=tuple(sorted(visible)),
                                 limit=len(roots), edge_limit=edge_limit, sources=sources)
    # Each of these roots individually suffices, and all are from this exact
    # event. Prefer a directly observed target change when available.
    for row in sorted(trace.rows, key=lambda r: (r.object_id != target.object_id, r.object_id)):
        if row.outcome == "changed" or (row.outcome == "dependency_recheck" and row.witness is not None):
            return Cause(event.event_id, row.object_id, row.outcome, row.presence, row.locations, row.witness)
    return None


def _causes(log, access, proof, wanted, inventory, edge_limit):
    allowed = set(access.evidence_ids).union(t.object_id for t in access.targets)
    visible = set(proof.visible_ids) & allowed
    wanted = {k: t for k, t in wanted.items() if k in visible and set(t.roots) <= allowed}
    if not wanted or not proof.events:
        return {}
    pins = {pin.sequence: pin for pin in proof.events}
    first = True
    out = {}
    for event in _stream(log, access.window):
        pin = pins.get(event.sequence)
        # A gap in the authorized/verified prefix cannot be skipped to call
        # a later visible cause first, even if that later cause is genuine.
        if pin is None or sha256(event.dumps().encode("utf-8")).hexdigest() != pin.sha256:
            break
        if first:
            wanted = _verified_reads(inventory, access, wanted, event.before, allowed)
            first = False
        if not wanted:
            break
        delta = events.impact(event.before, event.after)
        changed = set(delta.changed_ids)
        observed = changed if delta.full_recheck else set(delta.observe_ids)
        for key, target in tuple(wanted.items()):
            roots = observed.intersection(target.roots)
            if roots:
                reason = _reason(event, pin, proof, target, roots, visible, changed, edge_limit)
                if reason is not None:
                    out[key] = reason
                del wanted[key]
            elif delta.full_recheck:
                # Unknown impact does not rule out an earlier invalidation.
                del wanted[key]
        if not wanted:
            break
    return out


def read(log: events.EventLog, current: events.Snapshot, *, current_access: Access | None,
         prior_reads: reread_set.Inventory | None = None, edge_limit: int = 16) -> Report:
    """Keep the actual scoped decision even when its first cause is withheld.

    To label a first cause, require an independently pinned complete old
    read, an intact committed prefix open to inspection, and one actual
    disclosable change or whole impact witness. merged_only describes only
    the union of two graphs, not a path on either real snapshot. edge_limit
    is per reported target; no gaps, counts or digests of unseen evidence
    are returned. None never authorizes reuse, a fetch, or a retry.
    """
    if type(edge_limit) is not int or edge_limit < 0:
        raise ValueError("The per-target witness limit must be a nonnegative integer")
    access = current_access.compare if type(current_access) is Access else None
    results = reread_set.compare(log, current, current_access=access, prior_reads=prior_reads)
    if results.status != "REVIEWED" or not results.rows:
        return Report(results.status, results.reason)
    proof = current_access.disclosure
    selected = {row.object_id for row in results.rows
                if row.outcome == "REREAD" and row.object_id in access.reference_ids
                and row.reason != "current_read_only"}
    causes = {}
    if selected and type(proof) is Disclosure and proof.matches(access):
        wanted = {target.object_id: target for target in access.targets if target.object_id in selected}
        try:
            causes = _causes(log, access, proof, wanted, prior_reads, edge_limit)
        except (KeyError, ValueError, RecursionError):
            pass  # No unverified diagnostic text, nor partial proof.
        try:
            if log.checkpoint != access.checkpoint:
                return Report("UNKNOWN", "history_unverified")
        except (ValueError, RecursionError):
            return Report("UNKNOWN", "history_unverified")
    return Report(results.status, results.reason,
                  tuple(Row(row.object_id, row.current, row.outcome, causes.get(row.object_id))
                        for row in results.rows))
