"""Z04: check a selected window; never select, expand permission, or infer copper.

The control plane independently binds the task target, fact rows and any
physical/explicit corridor evidence. Existing Snapshot and Trace values
provide dependency and physical facts, not permission or connectivity.
"""
from bisect import bisect_left
from collections import deque
from dataclasses import asdict, dataclass
from operator import attrgetter
import re

from .event_native import PadEnd, Trace
from .events import Fact, Snapshot
from .project import digest
from .source_checks import Source


def _id(x):
    return type(x) is str and bool(x.strip()) and x == x.strip()


def _sha(x):
    return type(x) is str and re.fullmatch(r"[0-9a-f]{64}", x) is not None


def _unique(values, valid):
    if type(values) is not tuple or not all(valid(x) for x in values) or len(set(values)) != len(values):
        raise ValueError("需要明确、无重复的授权范围")


def _pair(x):
    return type(x) is tuple and len(x) == 2 and all(_id(i) for i in x) and x[0] != x[1]


@dataclass(frozen=True)
class Scope:
    project_id: str
    revision: str
    domain: str
    task_id: str

    def __post_init__(self):
        if (not all(_id(v) for v in (self.project_id, self.revision, self.task_id))
                or self.domain not in ("logical", "native")):
            raise ValueError("需要固定工程、修订、域及任务")


@dataclass(frozen=True)
class Window:
    scope: Scope
    selected: tuple[str, ...]

    def __post_init__(self):
        if type(self.scope) is not Scope:
            raise ValueError("窗口须有独立固定的任务域")
        _unique(self.selected, _id)


@dataclass(frozen=True)
class Target:
    """Independent task intent. Requesting an edge does not prove it."""

    roots: tuple[str, ...]
    physical: tuple[str, ...] = ()  # exact copper facts to verify
    corridors: tuple[tuple[str, str], ...] = ()  # consumer -> required corridor

    def __post_init__(self):
        _unique(self.roots, _id)
        _unique(self.physical, _id)
        _unique(self.corridors, _pair)
        if not self.roots or not set(self.physical) <= set(self.roots):
            raise ValueError("目标须独立显式声明；物理源须是任务根")


def fact_fingerprint(fact: Fact):
    """Pin the current value. The authority separately pins visible edges."""
    if type(fact) is not Fact:
        raise ValueError("需要已验 Snapshot 的真实事实")
    return digest(["forgepcb.window-fact/1", fact.object_id, fact.value_ref])


def trace_fingerprint(trace: Trace):
    """Pin an authoritative typed physical-index row, not a display key."""
    if type(trace) is not Trace:
        raise ValueError("需要实际物理索引的线铜记录")
    return digest(["forgepcb.window-trace/1", asdict(trace)])


@dataclass(frozen=True, repr=False)
class FactPermit:
    """An approved Fact value and its independently approved outgoing edges."""

    object_id: str
    sha256: str
    dependencies: tuple[str, ...] = ()
    # An independent permission/evidence of complete dependency visibility,
    # not inferred from the absence of visible edges.
    complete_dependencies: bool = False

    def __post_init__(self):
        if (not _id(self.object_id) or not _sha(self.sha256)
                or type(self.complete_dependencies) is not bool):
            raise ValueError("需要精确事实及依赖覆盖证据")
        _unique(self.dependencies, _id)


@dataclass(frozen=True, repr=False)
class TracePermit:
    """Independent join from an exact copper Fact to the actual capture row.

    Only the explicitly approved endpoint and reference-layer claims are
    enumerated; this does not grant every endpoint on the trace or net.
    """
    object_id: str
    fact_sha256: str
    trace_sha256: str
    endpoints: tuple[PadEnd, ...] = ()
    reference_layers: tuple[str, ...] = ()
    complete_endpoints: bool = False
    complete_references: bool = False

    def __post_init__(self):
        if (not _id(self.object_id) or not all(_sha(x) for x in (self.fact_sha256, self.trace_sha256))
                or any(type(x) is not bool for x in (self.complete_endpoints, self.complete_references))):
            raise ValueError("需要独立绑定当前线铜及物理索引")
        _unique(self.endpoints, lambda x: type(x) is PadEnd)
        _unique(self.reference_layers, _id)


@dataclass(frozen=True, repr=False)
class Corridor:
    """An independently approved current direction/host, not a copper link."""

    scope: Scope
    consumer: str
    support: str
    consumer_sha256: str
    support_sha256: str
    source: Source

    def __post_init__(self):
        if (type(self.scope) is not Scope or not _pair((self.consumer, self.support))
                or not all(_sha(x) for x in (self.consumer_sha256, self.support_sha256))
                or type(self.source) is not Source or self.source.revision != self.scope.revision):
            raise ValueError("需要当前工况下显式且定向的走廊关系")

    def fingerprint(self):
        return digest(["forgepcb.window-corridor/1", asdict(self)])


@dataclass(frozen=True, repr=False)
class Access:
    """This invocation's independent, current authority; no issuance here."""

    scope: Scope
    target: Target
    facts: tuple[FactPermit, ...]
    traces: tuple[TracePermit, ...] = ()
    corridor_sha256s: tuple[str, ...] = ()

    def __post_init__(self):
        if type(self.scope) is not Scope or type(self.target) is not Target:
            raise ValueError("需要授权任务与独立目标")
        _unique(self.facts, lambda x: type(x) is FactPermit)
        _unique(self.traces, lambda x: type(x) is TracePermit)
        _unique(self.corridor_sha256s, _sha)
        objects = {x.object_id for x in self.facts}
        have_traces = {x.object_id for x in self.traces}
        if (len(objects) != len(self.facts) or len(have_traces) != len(self.traces)
                or not have_traces <= objects or self.traces and self.scope.domain != "native"):
            raise ValueError("授权事实或物理记录歧义、跨域或越界")


@dataclass(frozen=True, order=True)
class Omission:
    object_id: str
    needed_by: str
    basis: str
    pin: str = ""


@dataclass(frozen=True, order=True)
class Gap:
    at: str
    kind: str


@dataclass(frozen=True)
class Report:
    status: str  # OMISSIONS / UNKNOWN / COVERED_IN_SCOPE / BLOCKED
    omissions: tuple[Omission, ...] = ()
    gaps: tuple[Gap, ...] = ()


def _at(snapshot, key):
    # Snapshot already sorts facts by stable ID. Key lookup does not
    # enumerate the rest of the net/board or hash a global Snapshot.
    i = bisect_left(snapshot.facts, key, key=attrgetter("object_id"))
    if i < len(snapshot.facts):
        row = snapshot.facts[i]
        if type(row) is Fact and row.object_id == key:
            return row
    return None


def _has(sorted_values, value):
    if sorted_values is None:
        return False
    i = bisect_left(sorted_values, value)
    return i < len(sorted_values) and sorted_values[i] == value


def check(snapshot: Snapshot, window: Window, *, current_access: Access | None,
          traces: dict[str, Trace] | None = None,
          corridors: dict[tuple[str, str], Corridor] | None = None) -> Report:
    """Verify a caller's selection using only current authorized facts.

    The supplied mappings are keyed excerpts of the existing physical
    capture or independent corridor inventory. Pinned values must come
    from a trusted verifier, not be generated from a submitted window.
    Hidden objects are not traversed or counted. A producer who has not
    independently confirmed complete visibility cannot obtain a complete
    answer by dropping rows. No contents, digests or write rights escape.
    """
    if (type(snapshot) is not Snapshot or type(window) is not Window or type(current_access) is not Access
            or current_access.scope != window.scope
            or (snapshot.project_id, snapshot.revision, snapshot.snapshot_kind) !=
            (window.scope.project_id, window.scope.revision, window.scope.domain)):
        return Report("BLOCKED")
    access = current_access
    permits = {p.object_id: p for p in access.facts}
    selected = set(window.selected)
    if (not selected <= permits.keys() or not set(access.target.roots) <= permits.keys()
            or not all(owner in permits for owner, _ in access.target.corridors)):
        return Report("BLOCKED")
    physical = {} if type(traces) is not dict else traces
    shared = {} if type(corridors) is not dict else corridors
    trace_scope = {p.object_id: p for p in access.traces}
    corridor_pins = set(access.corridor_sha256s)
    omissions, gaps = set(), set()
    facts = {}
    todo = deque()
    visited = set()

    def fact(object_id):
        grant = permits.get(object_id)
        if grant is None:
            return None
        if object_id not in facts:
            row = _at(snapshot, object_id)
            facts[object_id] = row if row is not None and fact_fingerprint(row) == grant.sha256 else None
        return facts[object_id]

    def need(key, owner, basis, pin=""):
        if fact(key) is None:
            gaps.add(Gap(owner, basis + "_unverified"))
            return False
        if key not in selected:
            omissions.add(Omission(key, owner, basis, pin))
        todo.append(key)
        return True

    def walk():
        while todo:
            key = todo.popleft()
            if key in visited:
                continue
            visited.add(key)
            deps, permit = facts[key].depends_on, permits[key]
            expected = permit.dependencies
            if (not permit.complete_dependencies or deps is None or len(expected) != len(deps)
                    or not all(dep in permits and _has(deps, dep) for dep in expected)):
                gaps.add(Gap(key, "dependency_coverage_unknown"))
            # Even malformed/unrelated edges in a submitted snapshot cannot
            # extend the independent approved edge list for this fact.
            for dep in expected:
                if dep in permits:
                    if _has(deps, dep):
                        need(dep, key, "snapshot_dependency")
                    else:
                        gaps.add(Gap(key, "snapshot_dependency_unverified"))

    for key in access.target.roots:
        need(key, key, "target")
    walk()

    for key in access.target.physical:
        grant = trace_scope.get(key)
        if (grant is None or snapshot.snapshot_kind != "native" or key not in visited
                or grant.fact_sha256 != permits[key].sha256):
            gaps.add(Gap(key, "physical_index_unverified"))
            continue
        row = physical.get(key)
        if (type(row) is not Trace or "copper/" + row.copper_id != key
                or trace_fingerprint(row) != grant.trace_sha256):
            gaps.add(Gap(key, "physical_index_unverified"))
            continue

        if (not grant.complete_endpoints or row.terminals is None
                or tuple(sorted(grant.endpoints)) != row.terminals):
            gaps.add(Gap(key, "endpoint_coverage_unknown"))
        for end in grant.endpoints:
            # Terminal relation is proved from the exact physical record;
            # needing the placement doesn't declare the net's other ends.
            endpoint = "placement/" + end.component_id
            if endpoint not in permits:
                gaps.add(Gap(key, "endpoint_coverage_unknown"))
            elif _has(row.terminals, end):
                need(endpoint, key, "physical_endpoint", end.pin)
            else:
                gaps.add(Gap(key, "physical_endpoint_unverified"))

        if (not grant.complete_references or row.reference_layers is None
                or tuple(sorted(grant.reference_layers)) != row.reference_layers):
            gaps.add(Gap(key, "reference_coverage_unknown"))
        for layer in grant.reference_layers:
            layer_key = "layer/" + layer
            if layer_key not in permits:
                gaps.add(Gap(key, "reference_coverage_unknown"))
            elif _has(row.reference_layers, layer):
                need(layer_key, key, "reference_layer")
            else:
                gaps.add(Gap(key, "reference_layer_unverified"))
        if "layer/" + row.layer_id in permits:
            need("layer/" + row.layer_id, key, "signal_layer")
        else:
            gaps.add(Gap(key, "signal_layer_unverified"))
    walk()

    # Only named directions of this independent task are checked. Target
    # intent and overlapping geometry can never supply a corridor witness.
    # A support fact isn't a second corridor request.
    before_shared = set(visited)
    for owner, support in access.target.corridors:
        relation = shared.get((owner, support)) if owner in before_shared and support in permits else None
        if (type(relation) is not Corridor or (relation.consumer, relation.support) != (owner, support)
                or relation.scope != access.scope or relation.consumer_sha256 != permits[owner].sha256
                or relation.support_sha256 != permits[support].sha256
                or relation.fingerprint() not in corridor_pins or fact(support) is None):
            gaps.add(Gap(owner, "corridor_unverified"))
            continue
        need(support, owner, "explicit_corridor")
    walk()

    status = "OMISSIONS" if omissions else "UNKNOWN" if gaps else "COVERED_IN_SCOPE"
    return Report(status, tuple(sorted(omissions)), tuple(sorted(gaps)))
