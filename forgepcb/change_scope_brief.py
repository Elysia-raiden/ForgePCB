"""Read-only window review over committed impact and the historical lock gate.

A controller independently pins an exact event and normalized lock inputs, and
explicitly authorizes processing their *complete* inventories. Presentation is
narrower: only granted stable targets and explicitly visible graph nodes may
appear. Without full processing authority don't open a view or an event log;
preflight on a redacted InterfaceView is not equivalent to the actual lock gate.
No raw sources, contract contents, digests, or write permits are returned.
"""
from dataclasses import asdict, dataclass, field, replace
from hashlib import sha256
import re
from typing import Callable

from . import boundary, events, identity_history, impact_trace, interface_locks as locks
from .event_inputs import NativeReadback
from .event_native import PhysicalReadback
from .project import digest


@dataclass(frozen=True)
class Scope:
    project: str
    parent_revision: str
    revision: str
    domain: str
    event_id: str
    mode: str
    window: str


@dataclass(frozen=True)
class Query:
    scope: Scope
    reader: str
    targets: tuple[str, ...]


@dataclass(frozen=True, repr=False)
class EventAccess:
    epoch: str
    checkpoint: str
    event_hash: str
    targets: tuple[str, ...]
    visible: tuple[str, ...]
    change_scope: tuple[str, ...]  # Authorized engineering *fact* change set, not write permission.
    edge_limit: int = 16
    trace_captures: bool = False  # Separate right to open both complete normalized physical captures.


@dataclass(frozen=True)
class Link:
    """Independent native stable-object to historical lock key correspondence.

    `subject` is the historical persistent ID for component edits and pins;
    for net/page/copper it is the stable ID in that domain. `pin` is an exact
    physical string (e.g. 01 vs 1); display references never take part.
    """
    target: str
    kind: str
    subject: str
    instance: tuple[str, ...] = ()
    pin: str | None = None


@dataclass(frozen=True, repr=False)
class LockAccess:
    epoch: str
    event_hash: str
    inputs_hash: str
    targets: tuple[str, ...]
    write_scope: tuple[str, ...]
    links: tuple[Link, ...]


@dataclass(frozen=True, repr=False)
class Access:
    scope: Scope
    reader: str
    now: int
    event: EventAccess | None = None
    lock: LockAccess | None = None
    write_permit: locks.WritePermit | None = field(default=None, repr=False)


@dataclass(frozen=True, repr=False)
class PhysicalPair:
    """Already normalized physical captures from the authorized event archive."""
    before: PhysicalReadback
    after: PhysicalReadback


@dataclass(frozen=True, repr=False)
class LockInputs:
    before: locks.InterfaceView
    after: locks.InterfaceView
    contract: locks.LockSet
    limits: boundary.Boundary
    history: identity_history.History
    candidate: identity_history.Revision
    migrations: tuple[identity_history.Migration, ...] = ()
    require: tuple[tuple[str, str], ...] = ()

    def fingerprint(self):
        """Controller-side seal for verified normalized inputs; does not issue approval."""
        return digest(["change-scope-lock-inputs-v1", self.before.fingerprint(), self.after.fingerprint(),
                       self.contract.scope_hash(self.after, trusted_migrations=self.migrations),
                       self.candidate.fingerprint(), asdict(self.history.head), asdict(self.limits),
                       self.require])


@dataclass(frozen=True)
class Edge:
    source: str
    consumer: str
    sides: tuple[str, ...]


@dataclass(frozen=True)
class Impact:
    change: str  # CHANGED / UNCHANGED / UNKNOWN
    observation: str  # RECHECK / NOT_NEEDED / UNKNOWN
    outside_fact_scope: bool | None = None
    basis: str = "unavailable"
    temporal_support: str | None = None
    edges: tuple[Edge, ...] = ()


@dataclass(frozen=True)
class Lock:
    kind: str
    pin: str | None
    state: str  # CHANGED / UNCHANGED / VIOLATION / UNKNOWN
    approved_edit: bool | None = None
    violations: tuple[str, ...] = ()
    event_binding: str = "UNKNOWN"  # MATCHED / PARTIAL / MISMATCH / UNKNOWN


@dataclass(frozen=True)
class Row:
    object_id: str
    impact: Impact | None = None
    locks: tuple[Lock, ...] | None = None


@dataclass(frozen=True)
class Brief:
    rows: tuple[Row, ...] = ()
    authorizes_execution: bool = False


_COMPONENT = {"pin": "component", "device": "component", "pose": "placement",
              "ref": "symbol", "binding": "symbol"}
_OTHER = {"page_name": "page", "net": "net", "net_name": "net", "copper": "copper"}
_UNKNOWN = Impact("UNKNOWN", "UNKNOWN")


def _label(x):
    return type(x) is str and bool(x) and x == x.strip()


def _ids(xs):
    return type(xs) is tuple and all(_label(x) for x in xs) and len(set(xs)) == len(xs)


def _sha(x):
    return type(x) is str and re.fullmatch(r"[0-9a-f]{64}", x) is not None


def _access(query, current):
    try:
        a = current()
        if (type(a) is Access and type(a.scope) is Scope
                and all(_label(v) for v in vars(a.scope).values()) and a.scope == query.scope
                and type(a.reader) is str and a.reader == query.reader and type(a.now) is int and a.now >= 0):
            return a
    except Exception:
        pass
    return None


def _event_right(a):
    return (type(a) is EventAccess and _label(a.epoch) and _sha(a.checkpoint) and _sha(a.event_hash)
            and _ids(a.targets) and _ids(a.visible) and _ids(a.change_scope)
            and set(a.targets) <= set(a.visible) and set(a.change_scope) <= set(a.visible)
            and type(a.edge_limit) is int and a.edge_limit >= 0 and type(a.trace_captures) is bool)


def _lock_right(a):
    return (type(a) is LockAccess and _label(a.epoch) and _sha(a.event_hash) and _sha(a.inputs_hash)
            and _ids(a.targets) and _ids(a.write_scope) and set(a.write_scope) <= set(a.targets)
            and type(a.links) is tuple and all(_link_shape(l) for l in a.links))


def _load(loader, authority):
    try:
        return loader(authority)
    except Exception:
        # The loader's errors can contain undisclosed sources.
        return None


def _event(scope, right, log, targets):
    if type(log) is not events.EventLog or log.checkpoint != right.checkpoint:
        return None, {}
    event = next((e for e in log.events if e.event_id == scope.event_id), None)
    if (event is None or log.head(scope.domain) != event.after
            or (event.before.project_id, event.before.revision, event.after.revision,
                event.before.snapshot_kind) != (scope.project, scope.parent_revision, scope.revision, scope.domain)
            or sha256(event.dumps().encode("utf-8")).hexdigest() != right.event_hash):
        return None, {}
    delta = events.impact(event.before, event.after, whitelist=right.change_scope)
    outside = set(delta.outside_whitelist)
    trace = impact_trace.explain(event, event.before, event.after, trusted_event_sha256=right.event_hash,
                                 targets=targets, visible_ids=right.visible, limit=len(targets),
                                 edge_limit=right.edge_limit)
    mapped = {}
    for row in trace.rows:
        if row.outcome == "not_in_event":
            mapped[row.object_id] = _UNKNOWN
            continue
        if row.outcome == "not_affected":
            mapped[row.object_id] = Impact("UNCHANGED", "NOT_NEEDED", False, "no_dependency")
            continue
        if row.outcome == "changed":
            mapped[row.object_id] = Impact("CHANGED", "RECHECK", row.object_id in outside, "fact_changed")
        elif row.witness is None:
            # Don't disclose hidden gaps, nodes, their number, or path length.
            mapped[row.object_id] = Impact("UNCHANGED", "RECHECK", False, "relationship_unavailable")
        else:
            w = row.witness
            mapped[row.object_id] = Impact("UNCHANGED", "RECHECK", False, "dependency_witness",
                                          w.temporal_support, tuple(Edge(
                                              e.source_id, e.consumer_id, tuple(l.side for l in e.evidence))
                                              for e in w.edges))
    return event, mapped


def _link_shape(link):
    return (type(link) is Link and all(_label(k) for k in (link.target, link.kind, link.subject))
            and type(link.instance) is tuple and all(_label(i) for i in link.instance)
            and (link.pin is None or _label(link.pin)))


def _link(link):
    if not _link_shape(link) or ((link.kind == "pin") != (link.pin is not None)):
        return False
    if link.kind in _COMPONENT:
        family = _COMPONENT[link.kind]
    elif link.kind in _OTHER and not link.instance:
        family = _OTHER[link.kind]
    else:
        return False
    # Corroborate the explicit correspondence using NativeReadback's public
    # stable namespace. Do not parse a label to *discover* a correspondence.
    return link.target == f"{family}/{link.subject}"


def _bound_link(link, data, members):
    if link.kind in _COMPONENT:
        return (link.instance, link.subject) in members
    group = {"page_name": (data.before.logical.pages, data.after.logical.pages),
             "net": (data.before.logical.nets, data.after.logical.nets),
             "net_name": (data.before.logical.nets, data.after.logical.nets),
             "copper": (data.before.copper, data.after.copper)}[link.kind]
    return all(link.subject in side for side in group)


def _lock_row(link, checked, writable, contract):
    if link.kind == "pin":
        pin = next((p for p in checked["pins"] if (tuple(p["instance"]), p["persistent_id"], p["pin"]) ==
                    (link.instance, link.subject, link.pin)), None)
        if pin is None:
            return Lock("pin", None, "UNKNOWN")
        failures = tuple(f"pin_contract_{side}" for side in ("before", "after") if pin[side] != pin["expected"])
        return Lock("pin", link.pin, "VIOLATION" if failures else "UNCHANGED", violations=failures)
    change = next((c for c in checked["changes"] if (c["kind"], tuple(c["instance"]), c["object_id"]) ==
                   (link.kind, link.instance, link.subject)), None)
    if change is None:
        return Lock(link.kind, None, "UNCHANGED")
    reasons = []
    if change["whitelisted"] is not True:
        reasons.append("outside_lock_scope")
    if not writable:
        reasons.append("outside_write_window")
    if (link.kind == "net" and "external_net_signal" in checked["blockers"]
            and change["before"]["signal"] != change["after"]["signal"]
            and any(pin.net_id == link.subject for pin in contract.intent.pinout.values())):
        reasons.append("external_net_signal")
    if "write_forbidden" in checked["blockers"]:
        reasons.append("write_forbidden")
    approved = (writable and change["whitelisted"] is True and checked["permission"] == "COMPARABLE"
                and checked["permit_status"] == "CURRENT")
    return Lock(link.kind, None, "VIOLATION" if reasons else "CHANGED", approved, tuple(reasons))


def _fact(index, key, value_ref, depends_on):
    row = index.get(key)
    if row is None or row.depends_on is None or row.value_ref == "missing":
        return "UNKNOWN"
    return ("MATCHED" if (row.value_ref, row.depends_on) == (value_ref, tuple(sorted(depends_on)))
            else "MISMATCH")


def _all_sides(states):
    states = tuple(states)
    if "MISMATCH" in states:
        return "MISMATCH"
    return "MATCHED" if states and all(s == "MATCHED" for s in states) else "UNKNOWN"


def _native_component(index, pid, part):
    nets = {"net/" + pin.net_id for pin in part.pins.values() if pin.state == "connected"}
    pins = {number: asdict(pin) for number, pin in part.pins.items()}
    return _fact(index, f"component/{pid}", digest([part.package, pins]), nets)


@dataclass(frozen=True)
class _Side:
    view: locks.InterfaceView
    index: dict
    components: dict  # (instance, persistent) -> actual native component in this side's lock view


def _side(view, snapshot, mappings, field):
    parts = {(p.instance, p.native_id): p for p in view.logical.components}
    persistent = {(tuple(m["instance"]), m["persistent_id"]): parts[tuple(m["instance"]), m[field]]
                  for m in mappings}
    return _Side(view, snapshot.index(), persistent)


def _net_side(side, link, change, name):
    # net/<id> is only a display name fact. For electrical membership,
    # corroborate the full set via each source component's native pin table.
    # A missing fact cannot be read as a disconnected pin.
    if len(side.components) != len(side.view.logical.components):
        return "UNKNOWN"
    name_status = _fact(side.index, link.target, digest(side.view.logical.nets[link.subject]), ())
    members = _all_sides(_native_component(side.index, pid, part)
                         for (_, pid), part in side.components.items())
    states = [name_status, members]
    if change is not None:
        actual = tuple(sorted((path, pid, number)
                              for (path, pid), part in side.components.items()
                              for number, pin in part.pins.items()
                              if pin.state == "connected" and pin.net_id == link.subject))
        if actual != change[name]["endpoints"]:
            states.append("MISMATCH")
    return _all_sides(states)


def _trace_pair(raw, event, history, preview):
    if type(raw) is not PhysicalPair or any(type(v) is not PhysicalReadback for v in (raw.before, raw.after)):
        return None
    try:
        sources = tuple((capture, book, snap, snap.index().get("physical-readback"))
                        for capture, book, snap in ((raw.before, history, event.before),
                                                    (raw.after, preview, event.after)))
        if sources[0][3] is None or raw.after.parent_sha256 != sources[0][3].value_ref:
            return None
        for capture, book, snapshot, mark in sources:
            if (mark is None or mark.depends_on != ()
                    or NativeReadback(book, book.head, capture, mark.value_ref).snapshot() != snapshot):
                return None
        return raw
    except (AttributeError, KeyError, TypeError, ValueError):
        return None


def _copper_binding(link, sides, pair):
    if pair is None or not sides or pair.before.traces is None or pair.after.traces is None:
        return "UNKNOWN"
    captures = (pair.before, pair.after)
    traces = tuple(next((t for t in capture.traces if t.copper_id == link.subject), None)
                   for capture in captures)
    if any(trace is None for trace in traces):
        return "MISMATCH"  # Full physical source explicitly lacks this trace.
    copper = tuple(side.view.copper[link.subject] for side in sides)
    if any((t.net_id, t.layer_id) != (c.net_id, c.layer) for t, c in zip(traces, copper)):
        return "MISMATCH"
    # Both APIs share net and physical layer, but Copper's geometry, hole,
    # region and connectivity are opaque signatures, not a documented Trace
    # encoding. Don't claim approval when any unsupported field changed in
    # either source, or when native terminals/refs aren't fully observed.
    x, y = traces
    old, new = copper
    if (any(t.terminals is None or t.reference_layers is None for t in traces)
            or any(c.stack is None for c in captures)
            or tuple(l.layer_id for l in captures[0].stack.layers) !=
               tuple(l.layer_id for l in captures[1].stack.layers)
            or (x.width_nm, x.vertices_nm, x.terminals, x.reference_layers) !=
               (y.width_nm, y.vertices_nm, y.terminals, y.reference_layers)
            or (old.region, old.geometry, old.hole, old.connectivity) !=
               (new.region, new.geometry, new.hole, new.connectivity)):
        return "PARTIAL"
    return "MATCHED"


def _binding(link, sides, changes, pair):
    if sides is None:
        return "UNKNOWN"
    change = changes.get((link.kind, link.instance, link.subject))
    if link.kind == "copper":
        return _copper_binding(link, sides, pair)
    if link.kind == "net":
        result = _all_sides(_net_side(s, link, change, name) for s, name in zip(sides, ("before", "after")))
        # Event values do not record external signal roles/mode/voltage.
        if result == "MATCHED" and change and change["before"]["signal"] != change["after"]["signal"]:
            return "PARTIAL"
        return result
    key = link.instance, link.subject
    evidence = []
    for side in sides:
        if link.kind in ("page_name", "net_name"):
            labels = side.view.logical.pages if link.kind == "page_name" else side.view.logical.nets
            evidence.append(_fact(side.index, link.target, digest(labels[link.subject]), ()))
            continue
        part = side.components.get(key)
        if part is None or (link.kind == "pin" and link.pin not in part.pins):
            return "UNKNOWN"
        component = f"component/{link.subject}"
        if link.kind == "pose":
            pose = side.view.poses[part.instance, part.native_id]
            evidence.append(_fact(side.index, link.target, digest(asdict(pose)), (component,)))
        elif link.kind in ("ref", "binding"):
            evidence.append(_fact(side.index, link.target, digest([part.ref, part.native_id, sorted(part.aliases)]),
                                  (component, f"page/{part.page_id}")))
        else:  # Device/package or external pin correspondence.
            evidence.append(_native_component(side.index, link.subject, part))
    result = _all_sides(evidence)
    if result == "MATCHED" and (link.kind == "pin" or (link.kind == "device" and change and any(
            change["before"][k] != change["after"][k] for k in ("model", "pin_map", "assembly")))):
        return "PARTIAL"
    return result


def _join_lock(local, relation):
    # Keep a true, independently checked violation scoped to the lock arm.
    # Do not present it as an observed cross-source violation when binding is
    # incomplete, and never transfer an approval over that gap.
    if relation == "MISMATCH" and not local.violations:
        return Lock(local.kind, local.pin, "UNKNOWN", event_binding=relation)
    return replace(local, event_binding=relation, approved_edit=(
        local.approved_edit if relation == "MATCHED" else None))


def _active_permit(value, now):
    # Liveness only. Exact edit scope and provenance still belong to the lock gate.
    if (type(value) is locks.WritePermit and value.revoked is False
            and type(value.parent) is identity_history.Head
            and type(value.parent.generation) is int and value.parent.generation >= 1
            and _label(value.parent.project_id) and _label(value.parent.version) and _sha(value.parent.digest)
            and value.operation is boundary.Operation.WRITE and _sha(value.scope_hash)
            and all(_label(s) for s in (value.mode, value.source, value.decider))
            and all(type(t) is int and t >= 0 for t in (value.granted_at, value.expires_at))
            and value.granted_at <= now < value.expires_at):
        return value
    return None


class _Current:
    """Keep only the original authority, and never revive an observed loss."""

    def __init__(self, query, resolver, start):
        self.query, self.resolver = query, resolver
        self.now = start.now
        self.event = start.event if _event_right(start.event) else None
        self.captures = self.event is not None and self.event.trace_captures
        self.lock = start.lock if query.scope.domain == "native" and _lock_right(start.lock) else None
        self.permit = _active_permit(start.write_permit, self.now)
        self.live = True

    def check(self):
        if not self.live:
            return False
        a = _access(self.query, self.resolver)
        if a is None or a.now < self.now:
            self.live = False
            self.event = self.lock = self.permit = None
            self.captures = False
            return False
        self.now = a.now
        if self.event is not None and (not _event_right(a.event)
                or replace(a.event, trace_captures=self.event.trace_captures) != self.event):
            self.event = None
        # Losing just the raw-capture right does not erase independently admitted event facts.
        self.captures = self.captures and self.event is not None and a.event.trace_captures
        if self.lock is not None and (not _lock_right(a.lock) or a.lock != self.lock):
            self.lock = None
        if self.permit is not None and _active_permit(a.write_permit, self.now) != self.permit:
            self.permit = None
        return True


def _lock_inputs(scope, right, data):
    return (scope.domain == "native" and type(data) is LockInputs
            and type(data.before) is locks.InterfaceView and type(data.after) is locks.InterfaceView
            and type(data.contract) is locks.LockSet and type(data.candidate) is identity_history.Revision
            and type(data.history) is identity_history.History and type(data.limits) is boundary.Boundary
            and (data.history.head.project_id, data.before.revision, data.after.revision, data.before.mode,
                 data.after.mode) == (scope.project, scope.parent_revision, scope.revision, scope.mode, scope.mode)
            and data.fingerprint() == right.inputs_hash)


def _joint_preview(live, data, event):
    """Prove the source relation, not the lock arm's own permission or result."""
    try:
        preview, admission = data.history.advance(data.candidate, trusted_migrations=data.migrations)
        if not live.check() or live.event is None or live.lock is None:
            return None, False
        if not admission["recorded"]:
            return None, False
        corroborated = True
        for snap, head in ((event.before, data.history.head), (event.after, preview.head)):
            fact = snap.index().get("identity-head")
            if fact is None or fact.depends_on != () or not _sha(fact.value_ref):
                corroborated = False
            elif fact.value_ref != head.digest:
                return None, True  # A verified identity stamp contradicts a verified local head.
        if corroborated:
            return preview, False
    except (AttributeError, KeyError, TypeError, ValueError):
        # Missing proof is not contradictory evidence.
        pass
    return None, False


def _local_locks(right, live, data, targets):
    checked = locks.preflight(data.before, data.after, data.contract, data.limits, history=data.history,
                             candidate=data.candidate, now=live.now, permit=live.permit,
                             trusted_migrations=data.migrations, require=data.require)
    if not live.check() or live.lock is None or not checked["pins"]:
        return {}, None  # Global incomplete preflight never proves an unchanged lock.
    maps = checked["identity"]["mappings"]
    members = {(tuple(r["instance"]), r["persistent_id"]) for r in maps}
    result = {}
    for target in targets:
        links = tuple(l for l in right.links if l.target == target)
        if (not links or any(not _link(l) or not _bound_link(l, data, members) for l in links)
                or len(links) != len(set(links))):
            continue
        result[target] = tuple((l, _lock_row(l, checked, target in right.write_scope, data.contract))
                               for l in sorted(links, key=lambda l: (l.kind, l.pin or "")))
    return result, checked


def _relations(data, event, preview, captures, checked, local, targets):
    sides = (_side(data.before, event.before, checked["identity"]["mappings"], "native_id"),
             _side(data.after, event.after, checked["identity"]["mappings"], "after_id"))
    pair = _trace_pair(captures, event, data.history, preview)
    changes = {(c["kind"], tuple(c["instance"]), c["object_id"]): c for c in checked["changes"]}
    return {link: _binding(link, sides, changes, pair)
            for target in targets for link, _ in local.get(target, ())}


def read(query: Query, *, current: Callable[[], Access | None],
         load_event: Callable[[EventAccess], events.EventLog | None],
         load_locks: Callable[[LockAccess], LockInputs | None],
         load_captures: Callable[[EventAccess], PhysicalPair | None] | None = None) -> Brief:
    """An absent/expired disclosure grant yields no object or hash from that arm.

    `None` on an arm is unestablished; it never means no observed dependency or
    no violation. `approved_edit` is only an exact edit on a currently approved
    scope whose comparable *changed* facts match the exact event on both
    sides, not a passed whole operation. A separately scoped whole capture
    may establish a limited layer/net trace correspondence. Verification of
    one arm survives unavailable evidence on the other. A source conflict
    gates joint presentation, not independently authorized computation. Both
    sources need independent processing authority before loading. The controller
    must serialize publication if it needs a cross-service atomic guarantee.
    """
    if (type(query) is not Query or type(query.scope) is not Scope or not _label(query.reader)
            or not all(_label(s) for s in vars(query.scope).values()) or not _ids(query.targets)):
        return Brief()
    start = _access(query, current)
    if start is None:
        return Brief()
    live = _Current(query, current, start)
    ea, la = live.event, live.lock
    et = tuple(sorted(set(query.targets) & set(ea.targets))) if ea else ()
    lt = tuple(sorted(set(query.targets) & set(la.targets))) if la else ()
    log = _load(load_event, ea) if et else None
    if not live.check():
        return Brief()
    data = _load(load_locks, la) if lt and live.lock is not None else None
    if not live.check():
        return Brief()
    event, effects = None, {}
    try:
        if et and live.event is not None:
            event, effects = _event(query.scope, ea, log, et)
    except (AttributeError, KeyError, TypeError, ValueError):
        pass
    # Event proof computation can outlast the separate raw-capture grant.
    if not live.check():
        return Brief()

    shared = tuple(sorted(set(et) & set(lt)))
    local, relations = {}, {}
    checked = preview = None
    conflict = False
    try:
        if lt and live.lock is not None and _lock_inputs(query.scope, la, data):
            if shared and event is not None and live.event is not None:
                preview, conflict = _joint_preview(live, data, event)
                # Different declared event pins never authorize correspondence.
                # Only independently established contradictory heads, not a pin
                # disagreement by itself, can suppress a shared lock row.
                if ea.event_hash != la.event_hash:
                    preview = None
            if live.check() and live.lock is not None:
                local, checked = _local_locks(la, live, data, lt)
    except (AttributeError, KeyError, TypeError, ValueError):
        pass

    if checked is not None and preview is not None and live.event is not None and live.lock is not None:
        captures = None
        if (live.captures and callable(load_captures)
                and any(link.kind == "copper" for target in shared for link, _ in local.get(target, ()))):
            captures = _load(load_captures, ea)
            if not live.check():
                return Brief()
        if live.event is not None and live.lock is not None:
            try:
                relations = _relations(data, event, preview, captures if live.captures else None,
                                       checked, local, shared)
            except (AttributeError, KeyError, TypeError, ValueError):
                pass  # Do not erase local evidence when comparison cannot be completed.
    if not live.check():
        return Brief()

    def present(target):
        proof = local.get(target)
        if proof is None or (conflict and target in shared and live.event is not None):
            return None  # Two live but incompatible sources cannot be presented as a joined row.
        return tuple(_join_lock(
            replace(fact, approved_edit=False)
            if fact.approved_edit is True and live.permit is None else fact,
            relations.get(link, "UNKNOWN")
            if live.event is not None and (link.kind != "copper" or live.captures) else "UNKNOWN")
            for link, fact in proof)

    # Preserve only the surviving arm, and discard joins that depended on lost
    # authority. New or restored rights cannot revive an earlier proof.
    event_targets = set(et) if live.event is not None else set()
    lock_targets = set(lt) if live.lock is not None else set()
    return Brief(tuple(Row(target, effects.get(target, _UNKNOWN) if target in event_targets else None,
                           present(target) if target in lock_targets else None)
                       for target in sorted(event_targets | lock_targets)))
