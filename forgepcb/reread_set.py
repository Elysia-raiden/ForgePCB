"""Q46-C02: plan reacquisition and reuse of already read dependency evidence.

The caller supplies its current permission and independent historical read
inventory pin. A hash of a supplied inventory is not itself evidence of a
read, a complete declaration of external roots, or a current permission.
Only normalized facts within one project/domain are supported. No original
bytes are read or returned; REUSABLE is not a receipt, approval or release.
The owner serializes access to the live EventLog while taking the view.
"""
from dataclasses import asdict, dataclass
import re

from . import events
from .event_delta import Anchor, Window
from .project import digest


def _label(value):
    return type(value) is str and bool(value.strip())


def _sha(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _keys(values):
    if (type(values) is not tuple or not all(_label(v) for v in values)
            or len(set(values)) != len(values)):
        raise ValueError("需要明确且不重复的稳定对象 ID")
    return tuple(sorted(values))


def _generation(value):
    return type(value) is int and value > 0


@dataclass(frozen=True)
class Target:
    """Independent read specification, including shared extra fact roots."""

    object_id: str
    extra_roots: tuple[str, ...] = ()

    def __post_init__(self):
        if not _label(self.object_id) or self.object_id in _keys(self.extra_roots):
            raise ValueError("需要目标及不同的额外依赖根")
        object.__setattr__(self, "extra_roots", _keys(self.extra_roots))

    @property
    def roots(self):
        return (self.object_id, *self.extra_roots)


@dataclass(frozen=True)
class Read:
    """Facts actually read earlier, not merely reachable in the old graph."""

    target: Target
    dependencies: tuple[str, ...]
    facts_sha256: str

    def __post_init__(self):
        if type(self.target) is not Target or not _sha(self.facts_sha256):
            raise ValueError("需要目标与实际已读事实摘要")
        object.__setattr__(self, "dependencies", _keys(self.dependencies))


@dataclass(frozen=True)
class Inventory:
    """Historical reader's exact read inventory; it conveys no permission."""

    reader_id: str
    generation: int
    snapshot: Anchor
    reads: tuple[Read, ...]

    def __post_init__(self):
        if (not _label(self.reader_id) or not _generation(self.generation)
                or type(self.snapshot) is not Anchor or type(self.reads) is not tuple
                or not all(type(r) is Read for r in self.reads)
                or len({r.target.object_id for r in self.reads}) != len(self.reads)):
            raise ValueError("需要固定于原快照与读者代次的已读清单")
        object.__setattr__(self, "reads", tuple(sorted(self.reads, key=lambda r: r.target.object_id)))

    @property
    def fingerprint(self):
        """To be held independently by the trusted read producer."""
        return digest(["forgepcb.reread-inventory/1", asdict(self)])


@dataclass(frozen=True)
class Access:
    """Current caller-held view and prior reference permission, not issuance.

    targets are reportable. evidence_ids only permits using supporting facts
    for the decision; it does not add reportable objects. reference_ids is an
    explicit subset of targets and prior_sha256 is the independent old pin.
    """

    reader_id: str
    generation: int
    window: Window
    checkpoint: str
    targets: tuple[Target, ...]
    evidence_ids: tuple[str, ...] = ()
    reference_ids: tuple[str, ...] = ()
    prior_sha256: str | None = None

    def __post_init__(self):
        if (not _label(self.reader_id) or not _generation(self.generation)
                or type(self.window) is not Window or not _sha(self.checkpoint)
                or (self.prior_sha256 is not None and not _sha(self.prior_sha256))
                or type(self.targets) is not tuple or not all(type(t) is Target for t in self.targets)):
            raise ValueError("需要可信历史检查点与当期精确读取范围")
        target_ids = _keys(tuple(t.object_id for t in self.targets))
        if not set(_keys(self.reference_ids)) <= set(target_ids):
            raise ValueError("老证据引用范围不能超过当前对象范围")
        object.__setattr__(self, "targets", tuple(sorted(self.targets, key=lambda t: t.object_id)))
        object.__setattr__(self, "reference_ids", _keys(self.reference_ids))
        object.__setattr__(self, "evidence_ids", _keys(self.evidence_ids))


@dataclass(frozen=True)
class Row:
    object_id: str
    current: str  # OBSERVED / ABSENT / UNKNOWN; not a data-delivery result
    outcome: str  # REREAD / REUSABLE / UNKNOWN
    reason: str


@dataclass(frozen=True)
class Report:
    status: str  # REVIEWED / UNKNOWN / BLOCKED
    reason: str
    rows: tuple[Row, ...] = ()


def _closure(index, roots, allowed=None):
    """Forward lookup for checking an actual read inventory, not impact analysis."""
    seen = set()
    todo = list(roots)
    while todo:
        key = todo.pop()
        if key in seen:
            continue
        if allowed is not None and key not in allowed:
            return None
        fact = index.get(key)
        if fact is None or fact.depends_on is None:
            return None
        seen.add(key)
        todo.extend(fact.depends_on)
    return tuple(sorted(seen))


def _fact_hash(snapshot, target, index, keys):
    return digest(["forgepcb.reread-facts/1", snapshot.project_id, snapshot.snapshot_kind,
                   target.roots, [index[k].ref for k in keys]])


def read_fingerprint(snapshot: events.Snapshot, target: Target, dependencies: tuple[str, ...]):
    """Check and hash a caller-observed complete dependency list at its read.

    This helper neither infers what was read nor supplies the independent pin.
    Its result excludes revision so exact unchanged facts can be compared.
    """
    if type(snapshot) is not events.Snapshot or type(target) is not Target:
        raise ValueError("需要实际快照及读对象范围")
    index = snapshot.index()
    keys = _keys(dependencies)
    if _closure(index, target.roots) != keys:
        raise ValueError("已读列表未覆盖完整稳定依赖")
    return _fact_hash(snapshot, target, index, keys)


def _history(log, current, access):
    if log.head(access.window.through.domain) != current or log.checkpoint != access.checkpoint:
        return None
    cursor = current
    selected = []
    for event in reversed(log.events):
        if cursor.revision == access.window.since.revision:
            break
        if event.after.snapshot_kind != cursor.snapshot_kind:
            continue
        if event.after != cursor:
            return None
        selected.append(event)
        cursor = event.before
    if Anchor.of(cursor) != access.window.since:
        return None
    return cursor, tuple(reversed(selected))


def _prior(access, inventory):
    if (type(inventory) is not Inventory or access.prior_sha256 is None
            or inventory.reader_id != access.reader_id or inventory.generation > access.generation
            or inventory.snapshot != access.window.since or inventory.fingerprint != access.prior_sha256):
        return {}
    return {r.target.object_id: r for r in inventory.reads}


def _row(target, access, prior, snapshots, indexes, allowed, changed, affected, incomplete, complete_now):
    key = target.object_id
    present = "OBSERVED" if key in indexes[-1] else ("ABSENT" if complete_now else "UNKNOWN")

    def result(outcome, reason):
        return Row(key, present, outcome, reason)

    if key in changed:
        return result("REREAD", "target_changed")
    if present != "OBSERVED":
        return result("UNKNOWN", "target_not_observed")
    if key not in access.reference_ids:
        return result("REREAD", "current_read_only")
    # Do not classify other objects through unauthorized or unproved paths.
    # In particular, don't turn an impact full-recheck fallback into a known
    # per-target change or use the absence of an impact row to certify reuse.
    if incomplete:
        return result("UNKNOWN", "dependency_evidence_unavailable")
    closures = tuple(_closure(index, target.roots, allowed) for index in indexes)

    def verified_prior():
        return (prior is not None and prior.target == target and prior.dependencies == closures[0]
                and prior.facts_sha256 == _fact_hash(snapshots[0], target, indexes[0], closures[0]))

    if any(keys is None for keys in closures):
        if closures[0] is None or closures[-1] is None:
            return result("UNKNOWN", "dependency_evidence_unavailable")
        # Current and old endpoints have verifiable closures. An independently
        # declared and authorized extra root can itself go away and come back
        # in a complete window. Use the same current authorization as the
        # endpoint closures: reportable roots need no duplicate support grant.
        # No unrelated missing/hidden path is excused.
        deleted_candidates = tuple(root for root in target.extra_roots
                                   if root in allowed and root in changed)
        for index, keys in zip(indexes[1:-1], closures[1:-1]):
            if keys is not None:
                continue
            absent = {root for root in deleted_candidates if root not in index}
            remaining = tuple(root for root in target.roots if root not in absent)
            if not absent or _closure(index, remaining, allowed) is None:
                return result("UNKNOWN", "dependency_evidence_unavailable")
        if not verified_prior():
            return result("UNKNOWN", "prior_read_unverified")
        return result("REREAD", "read_dependencies_changed")
    if any(root in affected for root in target.roots):
        return result("REREAD", "read_dependencies_changed")
    if not verified_prior():
        return result("UNKNOWN", "prior_read_unverified")
    current_hash = _fact_hash(snapshots[-1], target, indexes[-1], closures[-1])
    if prior.facts_sha256 != current_hash:
        return result("REREAD", "read_dependencies_changed")
    return result("REUSABLE", "verified_unchanged_read")


def compare(log: events.EventLog, current: events.Snapshot, *, current_access: Access | None,
            prior_reads: Inventory | None = None):
    """Project a pinned EventLog window to current authorized read targets.

    Current availability is an observation about that snapshot, not a claim
    that old material was read or may be reused. REREAD invalidates the old
    material; an ABSENT current target is not an instruction to fetch a file.
    Neither the inventory nor this report authorizes a tool call or publication.
    """
    if type(current_access) is not Access:
        return Report("BLOCKED", "current_access_unavailable")
    access = current_access
    if type(current) is not events.Snapshot or Anchor.of(current) != access.window.through:
        return Report("BLOCKED", "current_scope_mismatch")
    if not access.targets:
        return Report("REVIEWED", "selected_targets")
    if type(log) is not events.EventLog:
        return Report("UNKNOWN", "history_unverified")
    try:
        window = _history(log, current, access)
        if window is None:
            return Report("UNKNOWN", "history_unverified")
        before, stream = window
        snapshots = (before, *(event.after for event in stream))
        indexes = tuple(s.index() for s in snapshots)
        changed, affected = set(), set()
        incomplete = not before.complete
        for event in stream:
            delta = events.impact(event.before, event.after)
            changed.update(delta.changed_ids)
            affected.update(delta.observe_ids)
            incomplete |= delta.full_recheck
        records = _prior(access, prior_reads) if access.reference_ids else {}
        allowed = set(access.evidence_ids).union(t.object_id for t in access.targets)
        complete_now = current.complete
        rows = tuple(_row(t, access, records.get(t.object_id), snapshots, indexes, allowed,
                          changed, affected, incomplete, complete_now) for t in access.targets)
        if log.checkpoint != access.checkpoint:
            return Report("UNKNOWN", "history_unverified")
        return Report("REVIEWED", "selected_targets", rows)
    except (KeyError, ValueError, RecursionError):
        return Report("UNKNOWN", "history_unverified")
