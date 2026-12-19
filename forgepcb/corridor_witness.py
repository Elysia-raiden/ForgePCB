"""Z16: compare two fixed local envelope captures at approved access sections.

The per-section reservation uses the existing rectangular separation basis,
not Euclidean copper clearance. Available width never joins two sections,
chooses a route, proves contact, or says anything about the rest of the board.
"""
from dataclasses import asdict, dataclass
import re
from typing import Callable

from . import placement_review as geometry
from .project import digest
from .route_review import Native
from .source_checks import Source


def _id(value):
    return type(value) is str and bool(value.strip()) and value == value.strip()


def _ids(values, *, empty=False):
    return (type(values) is tuple and (empty or bool(values)) and all(_id(x) for x in values)
            and len(set(values)) == len(values))


def _sha(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


@dataclass(frozen=True)
class Scope:
    project_id: str
    parent_revision: str
    parent_sha256: str
    task_id: str
    coordinate_ref: str
    stackup_ref: str
    layers: tuple[str, ...]
    window: geometry.Rect  # Explicit local rectangle in the approved nm frame.

    def __post_init__(self):
        if (not all(_id(x) for x in (self.project_id, self.parent_revision, self.task_id,
                                    self.coordinate_ref, self.stackup_ref)) or not _sha(self.parent_sha256)
                or not _ids(self.layers) or type(self.window) is not geometry.Rect):
            raise ValueError("requires an independently scoped local parent and window")


@dataclass(frozen=True, repr=False)
class Aperture:
    """One independently specified neighbor's entrance/exit section and clearance.

    For travel along x measure the contiguous free y interval, and vice
    versa. The entire given short slab is reserved along its travel axis.
    Its minimum width is not a proposed route or a reachability proof.
    """

    id: str
    neighbor: str
    mouth: str
    layer: str
    section: geometry.Rect
    travel_axis: str
    required_nm: int
    clearance_nm: int  # Rectangular halo, not a measured material clearance.
    source: Source

    def __post_init__(self):
        if (not all(_id(x) for x in (self.id, self.neighbor, self.layer))
                or self.mouth not in ("entry", "exit") or self.travel_axis not in ("x", "y")
                or type(self.section) is not geometry.Rect or type(self.source) is not Source
                or type(self.required_nm) is not int or self.required_nm <= 0
                or type(self.clearance_nm) is not int or self.clearance_nm < 0):
            raise ValueError("requires an explicit local access section and width/clearance rule")


@dataclass(frozen=True, repr=False)
class Permit:
    """Caller-held current read decision for one exact local native excerpt.

    Completeness is independently granted for *this window*, not inferred
    from the delivered set. The issuer changes epoch on replacement or regrant.
    """

    candidate: str
    source: Source
    objects: tuple[str, ...]
    complete: bool
    epoch: str

    def __post_init__(self):
        if (not _id(self.candidate) or type(self.source) is not Source or not _ids(self.objects)
                or type(self.complete) is not bool or not _id(self.epoch)):
            raise ValueError("requires an exact current local capture permit")


@dataclass(frozen=True, repr=False)
class Authority:
    scope: Scope
    apertures: tuple[Aperture, ...]
    permits: tuple[Permit, ...]


@dataclass(frozen=True)
class Query:
    scope: Scope
    candidates: tuple[str, str]
    apertures: tuple[str, ...]


def capture_fingerprint(scope: Scope, candidate: str, native: Native) -> str:
    """Trusted intake binds a local Native excerpt, not a board or a permit."""
    if type(scope) is not Scope or type(native) is not Native or not _id(candidate):
        raise ValueError("requires a fixed local native excerpt")
    return digest(["forgepcb.corridor-capture/1", asdict(scope), candidate, native.fingerprint])


@dataclass(frozen=True, order=True)
class Obstacle:
    object_id: str
    interval_nm: tuple[int, int]  # Clipped, clearance-expanded occupation on the measuring axis.


@dataclass(frozen=True)
class Section:
    aperture: str
    neighbor: str
    mouth: str
    layer: str
    axis: str
    required_nm: int
    clearance_nm: int
    state: str  # AVAILABLE_IN_ENVELOPE / BLOCKED_IN_ENVELOPE / UNKNOWN
    reason: str
    axis_span_nm: tuple[int, int] | None = None  # Only within the authorized section support.
    retained_width_nm: int | None = None  # Largest contiguous interval, never sum of disconnected slots.
    free_intervals_nm: tuple[tuple[int, int], ...] = ()
    obstacles: tuple[Obstacle, ...] = ()


@dataclass(frozen=True)
class Candidate:
    candidate: str
    sections: tuple[Section, ...]


@dataclass(frozen=True)
class Report:
    status: str  # OBSERVED / INCOMPLETE / UNKNOWN; not engineering approval.
    candidates: tuple[Candidate, ...] = ()
    outside_window: str = "UNKNOWN"


def _lookup(values, cls, key, wanted):
    if type(values) is not tuple:
        return {}
    selected, duplicate = {}, set()
    for value in values:
        if type(value) is cls:
            ident = getattr(value, key)
            if ident in wanted:
                if ident in selected:
                    duplicate.add(ident)
                selected[ident] = value
    return {ident: value for ident, value in selected.items() if ident not in duplicate}


def _authority(query, current):
    try:
        state = current()
        if (type(state) is not Authority or type(state.scope) is not Scope
                or state.scope != query.scope):
            return None
        sections = _lookup(state.apertures, Aperture, "id", query.apertures)
        if (sections.keys() != set(query.apertures) or any(
                a.source.revision != query.scope.parent_revision or a.layer not in query.scope.layers
                for a in sections.values())):
            return None
        permits = _lookup(state.permits, Permit, "candidate", query.candidates)
        return tuple(sections[key] for key in sorted(sections)), permits
    except Exception:
        # A provider error is not evidence of a hidden candidate or a
        # constraint's absence. Never expose exception text here.
        return None


def _expanded(rect, gap):
    return geometry.Rect(rect.x0-gap, rect.y0-gap, rect.x1+gap, rect.y1+gap)


def _interval(rect, axis):
    return (rect.y0, rect.y1) if axis == "y" else (rect.x0, rect.x1)


def _free(low, high, blocked):
    cursor, result = low, []
    for start, end in sorted(blocked):
        if start > cursor:
            result.append((cursor, start))
        cursor = max(cursor, end)
    if cursor < high:
        result.append((cursor, high))
    return tuple(result)


def _measure(scope, aperture, shapes, complete):
    box, gap = aperture.section, aperture.clearance_nm
    axis = "y" if aperture.travel_axis == "x" else "x"
    args = (aperture.id, aperture.neighbor, aperture.mouth, aperture.layer, axis, aperture.required_nm, gap)
    if geometry._inset(scope.window, _expanded(box, gap)) < 0:
        # Even an empty in-window list cannot prove a clearance halo beyond
        # the authorized window. Don't consult candidate objects for this gate.
        return Section(*args, "UNKNOWN", "section_support_outside_window")

    low, high = _interval(box, axis)
    blocked = []
    for item in shapes:
        if aperture.layer not in item.layers:
            continue
        expanded = _expanded(item.envelope, gap)
        # Existing placement envelope separation uses a signed integer axis
        # distance. Halo contact with no positive overlap consumes no width.
        if geometry._gap(geometry.Box(box, None), geometry.Box(expanded, None)) >= 0:
            continue
        start, end = _interval(expanded, axis)
        clipped = max(low, start), min(high, end)
        if clipped[0] < clipped[1]:
            blocked.append(Obstacle(item.object_id, clipped))
    obstacles = tuple(sorted(blocked))
    if not complete:
        return Section(*args, "UNKNOWN", "local_inventory_incomplete",
                       axis_span_nm=(low, high), obstacles=obstacles)
    free = _free(low, high, tuple(o.interval_nm for o in obstacles))
    widest = max((end-start for start, end in free), default=0)
    state = "AVAILABLE_IN_ENVELOPE" if widest >= aperture.required_nm else "BLOCKED_IN_ENVELOPE"
    return Section(*args, state, "local_rectangular_reservation", (low, high), widest, free, obstacles)


def _candidate(scope, permit, apertures, native):
    if (type(native) is not Native
            or (native.project_id, native.revision, native.coordinate_ref, native.stackup_ref)
            != (scope.project_id, permit.source.revision, scope.coordinate_ref, scope.stackup_ref)
            or native.revision == scope.parent_revision):
        return None
    # Don't hash a broader inventory or use a supplied shape outside the
    # selected authorized excerpt to assume verified coverage.
    if {s.object_id for s in native.shapes} != set(permit.objects):
        return None
    if any(not set(s.layers) <= set(scope.layers) or geometry._inset(scope.window, s.envelope) < 0
           for s in native.shapes):
        return None  # No partial clipping or derived claim from an out-of-window candidate.
    if capture_fingerprint(scope, permit.candidate, native) != permit.source.sha256:
        return None
    complete = native.complete and permit.complete
    return Candidate(permit.candidate, tuple(_measure(scope, a, native.shapes, complete) for a in apertures))


def compare(query: Query, *, current: Callable[[], Authority | None],
            load: Callable[[Permit], Native | None]) -> Report:
    """Inspect the two explicitly named authorized local captures separately.

    The loader receives only current, requested permits; the caller supplies
    actual local excerpts already selected from authorized facts. A report
    contains no parent/checkpoint, raw path, permission or outside geometry.
    Recheck current choices before and after reading and before publication.
    Callers needing atomicity must serialize their local authority/archive;
    this observes read boundaries but does not lock or issue permissions.
    """
    if (type(query) is not Query or type(query.scope) is not Scope or not _ids(query.candidates)
            or len(query.candidates) != 2 or not _ids(query.apertures)
            or not callable(current) or not callable(load)):
        return Report("UNKNOWN")
    initial = _authority(query, current)
    if initial is None:
        return Report("UNKNOWN")
    apertures, permits = initial

    def fence():
        latest = _authority(query, current)
        if latest is None or latest[0] != apertures:
            permits.clear()
        else:
            for key in tuple(permits):
                if latest[1].get(key) != permits[key]:
                    del permits[key]

    results = {}
    for key in query.candidates:
        fence()
        permit = permits.get(key)
        if permit is not None:
            try:
                capture = load(permit)
            except Exception:
                # Archive errors may contain private native file labels.
                continue
            try:
                fence()
                if key in permits:
                    result = _candidate(query.scope, permit, apertures, capture)
                    if result is not None:
                        results[key] = result
            except (AttributeError, KeyError, TypeError, ValueError, OSError, RuntimeError, OverflowError):
                continue
    fence()
    known = tuple(results[key] for key in query.candidates if key in results and key in permits)
    if not known:
        return Report("UNKNOWN")
    complete = len(known) == 2 and all(row.state != "UNKNOWN" for c in known for row in c.sections)
    return Report("OBSERVED" if complete else "INCOMPLETE", known)
