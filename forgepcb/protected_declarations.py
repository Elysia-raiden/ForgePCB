"""One local, read-only plan check over a complete set of native declarations.

A trusted plan owner declares intent before the synthetic output exists and
links that controlled operation's output independently of observation. A
retention owner publishes both current sides and that link in one sample.
Neither capability, saved originals nor member diagnostics are request data.
"""
from dataclasses import asdict, dataclass, replace
from functools import lru_cache
import json
from pathlib import Path

from . import client_netlists, client_values, native_files as nf
from . import native_poses, native_value_readback as v2, nets, project_host
from . import saved_symbol_pins as saved
from .constraints import scaled_integer
from .value_change import PageExternalSource, _number


_SUFFIX = ("page.external", "Value")
_ERRORS = nf._ERRORS + (IndexError,)
_VIEW = "checkpoint_page_external_set"


@dataclass(frozen=True, repr=False)
class Plan:
    project_id: str
    parent_tail: str
    target: tuple[str, str, str]
    before: tuple[str, str | None]
    after: tuple[str, str | None]
    protected: tuple[tuple[str, str, str], ...]


@dataclass(frozen=True, repr=False)
class Member:
    target: client_values.Target
    source: PageExternalSource
    pins: tuple[tuple[str, str], ...]


@dataclass(frozen=True, repr=False)
class Side:
    anchor: v2.Anchor
    originals: v2.Originals
    members: tuple[Member, ...]


@dataclass(frozen=True, repr=False, eq=False)
class Association:
    """Opaque, live in-process link; equality of reconstructed data is insufficient."""


@dataclass(frozen=True, repr=False)
class Sample:
    before: Side
    after: Side
    association: Association


@dataclass(frozen=True, repr=False)
class Finding:
    """Only the trusted local owner may inspect the located member or evidence role."""
    status: str
    reason: str | None = None
    member: tuple[str, str, str] | None = None
    evidence: str | None = None


class _Unavailable(ValueError):
    def __init__(self, reason):
        self.reason = reason
        super().__init__(reason)


def _need(ok, reason="coverage_unverified"):
    if not ok:
        raise _Unavailable(reason)


def _key(value):
    return (type(value) is tuple and len(value) == 3
            and all(map(nf._label, value)) and value[1:] == _SUFFIX)


def _value(value):
    return (type(value) is tuple and len(value) == 2 and type(value[0]) is str
            and (nf._label(value[1]) if value[0] == "LITERAL" else
                 value[0] in {"NO_ROW", "MISSING", "NULL", "EMPTY"} and value[1] is None))


def _plan(plan):
    _need(type(plan) is Plan and nf._label(plan.project_id) and v2._sha(plan.parent_tail)
          and _key(plan.target) and _value(plan.before) and _value(plan.after)
          and plan.before != plan.after and type(plan.protected) is tuple
          and bool(plan.protected) and all(map(_key, plan.protected))
          and len(set(plan.protected)) == len(plan.protected)
          and plan.target not in plan.protected, "plan_unverified")
    return replace(plan, protected=tuple(sorted(plan.protected)))


def _root_pin(anchor):
    reason = "association_unverified"
    _need(type(anchor) is v2.Anchor and type(anchor.root) is type(Path("."))
          and anchor.root.is_absolute() and ".." not in anchor.root.parts
          and type(anchor.root_entity) is tuple and len(anchor.root_entity) == 3
          and all(type(n) is int for n in anchor.root_entity) and anchor.root_entity[1] > 0
          and v2._sha(anchor.tail) and (anchor.parent_tail is None or v2._sha(anchor.parent_tail))
          and type(anchor.original_pins) is tuple and len(anchor.original_pins) == 6
          and all(map(v2._sha, anchor.original_pins)), reason)
    _need(anchor.root == anchor.root.resolve(strict=True)
          and nf._ident(anchor.root.lstat()) == anchor.root_entity, reason)
    return (anchor.root, anchor.root_entity, anchor.tail, anchor.parent_tail, anchor.original_pins)


class _Operation:
    """One plan, one independently linked result, one observation binding."""

    def __init__(self, host, previous, plan):
        self._host = host
        self._previous = previous
        self._prior = previous.cut, previous.key
        self._roots = previous.root, host.root
        self._plan = plan
        self._link = None
        self._bound = self._withdrawn = False
        self._inspect = None

    def link(self, before_anchor, after_anchor):
        """Call from the trusted operation holder, not from a captured response."""
        host, previous = self._host, self._previous
        cut, key = self._prior
        reason = "association_unverified"
        _need(host._declaration_operation is self and host._observation_epoch == 0 and not host.closed
              and (previous.root, host.root) == self._roots and not self._withdrawn
              and self._link is None and not previous.closed and previous.cut is cut
              and previous.key == key and cut.current(), reason)
        a, b = _root_pin(before_anchor), _root_pin(after_anchor)
        _need((a[0], b[0]) == self._roots and a[1] != b[1]
              and a[2] == self._plan.parent_tail and b[2] != a[2] and b[3] == a[2], reason)
        link = Association()
        self._link = link, (a, b)
        return link

    def withdraw(self):
        """The independent owner can irrevocably withdraw this operation."""
        self._withdrawn = True

    def inspect(self):
        """Current owner-only explanation, subject to the same release fence."""
        return self._inspect() if self._inspect is not None else Finding("UNVERIFIED", "holder_unverified")


def prepare(host, previous, plan):
    plan = _plan(plan)
    _need(type(host) is project_host.ProjectHost and type(previous) is project_host.ProjectHost
          and not host.closed and not previous.closed and host._observation_epoch == 0 and host.cut is None
          and host._declaration_operation is None and previous.cut is not None and host.parent_root == previous.root
          and previous.cut.files.entry.parent == previous.root
          and host.root != previous.root and host.root.parent.resolve(strict=True) == host.root.parent
          and not host.root.exists() and not host.root.is_symlink() and previous.cut.current(), "plan_unverified")
    operation = _Operation(host, previous, plan)
    host._declaration_operation = operation
    return operation


@dataclass(frozen=True, repr=False)
class _Rebuilt:
    anchor: v2.Anchor
    native: object
    members: dict
    page_frame: bytes
    exports: tuple
    export_frames: tuple
    reply: dict
    ticket: tuple


def _json(raw):
    # Don't equate false, 0 and 0.0 in metadata. Mapping order is not a change.
    return json.loads(raw, object_pairs_hook=nets.unique_object, parse_int=_number,
                      parse_float=_number, parse_constant=client_netlists._invalid)


def _presented(raw, scope):
    # Raw pins are still exact. For comparison, table map order and page
    # instance enumeration are immaterial; other fields remain part of the set.
    first, second, reply = raw
    exports = tuple(client_netlists._read(data, scope.project_id)[2] for data in (first, second))
    frames = (_json(first), _json(second))
    reply = _json(reply)
    page = reply["value"]
    page["rows"] = sorted(page["rows"], key=lambda row: row["uid"])
    del page["text"]   # exact mirror checked by client_part; compare it as its own table
    return exports, frames, reply


def _row_metadata(lines, line):
    if line is None:
        return None
    raw_header, raw_body = lines[line - 1].rstrip(b"\r\n").split(b"||", 1)
    _need(raw_body.endswith(b"|"))
    header, body = _json(raw_header), _json(raw_body[:-1])
    del header["id"]
    body.pop("value", None)
    return header, body


def _reconstruct(side, cut, key, plan):
    _need(type(side) is Side and type(side.anchor) is v2.Anchor
          and type(side.members) is tuple and len(side.members) == 1 + len(plan.protected))
    common = side.anchor
    candidates = side.members
    _need(all(type(m) is Member and type(m.target) is client_values.Target
              and type(m.source) is PageExternalSource and nf._label(m.target.persistent_id)
              for m in candidates))
    keys = {(m.target.persistent_id, *_SUFFIX): m for m in candidates}
    _need(keys.keys() == {plan.target, *plan.protected})
    target = keys[plan.target]
    _need(common.target == target.target and common.source == target.source and common.pins == target.pins)
    # This cache belongs to one side of one holder sample. Only reuse
    # successful section parsing for the same ordered file names, exact newly
    # read bytes and roles. Both document orders are used by the readers.
    # Keep every stamped read, cut check and per-member ownership/evidence check.
    @lru_cache(maxsize=2)
    def read_sections(documents, declared):
        return tuple((kind, doc, file, line, bytes(raw))
                     for kind, doc, file, line, raw in saved._sections(documents, dict(declared)))

    sides = {}
    witness, target_evidence = v2._rebuild(common, side.originals, cut=cut, collection=True,
                                           read_sections=read_sections)
    scope = target.target.scope
    head = target.target.head
    _need(scope.observation_id == key, "holder_unverified")
    _need(scope.project_id == plan.project_id, "plan_unverified")
    bound = witness.native.history.bindings(head)
    _need(len(bound) == len(keys) and not any(row["instance"] for row in bound)
          and {(row["persistent_id"], row["native_id"]) for row in bound} ==
              {(m.target.persistent_id, m.target.uid) for m in candidates})
    physical = witness.native.physical
    _need(physical.stack is not None and physical.traces is not None
          and {row.component_id for row in physical.placements} == {k[0] for k in keys})

    # Source record and local ids must be bijective, not a shared alias to a
    # row or a hidden extra instance in the saved page/board.
    root = common.root
    roles = dict(common.files)
    page = project_host._bytes(root, roles["page"], cut.stamps[roles["page"]])
    board = project_host._bytes(root, roles["board"], cut.stamps[roles["board"]])
    documents = ((roles["page"], page), (roles["board"], board))
    sections = {doc: section for section in client_values._saved_sections(documents, scope, read_sections)
                if (doc := section[1]) in {scope.page, scope.document}}
    for doc, every in ((scope.page, {m.target.page_local for m in candidates}),
                       (scope.document, {m.target.board_local for m in candidates})):
        ids = [h["id"] for _, h, _ in saved._rows(sections[doc]) if h["type"] == "COMPONENT"]
        _need(len(ids) == len(every) == len(keys) and set(ids) == every)
    rows = saved._rows(sections[scope.page])
    locals_on_page = {m.target.page_local for m in candidates}
    _need(all(b is not None and (h["type"] != "ATTR" or b.get("key") != "Value"
          or b.get("parentId") in locals_on_page) for _, h, b in rows), "ownership_unverified")
    poses = native_poses._saved(native_poses._records(board, scope.document))
    native_parts = client_values._roster(witness.native.history, target.target)
    _need(set(poses) == {row[0] for row in native_parts.values()})
    by_id = {row.component_id: row.pose for row in physical.placements}
    by_uid = {uid: pose for uid, pose in poses.values()}
    _need(len(by_uid) == len(keys))
    for stable, member in keys.items():
        x, y, angle, layer, _ = by_uid[member.target.uid]
        pose = by_id[stable[0]]
        _need((scaled_integer(format(x, "f"), "mil"), scaled_integer(format(y, "f"), "mil"), angle,
               {1: "front", 2: "back"}.get(layer)) ==
              (pose.x_nm, pose.y_nm, pose.angle_mdeg, pose.face))
    locators = set()
    lines = page.splitlines(keepends=True)
    for stable, member in sorted(keys.items()):
        member_target = member.target
        _need((member_target.scope, member_target.head, member_target.parent) ==
              (scope, head, target.target.parent))
        if member.source.record_id is not None:
            _need(member.source.record_id not in locators)
            locators.add(member.source.record_id)
        anchor = replace(common, target=member_target, source=member.source, pins=member.pins)
        if stable == plan.target:
            # An equal target Member may still contain an ill-typed witness.
            v2._shape(anchor, side.originals)
            site, evidence = witness, target_evidence
        else:
            site, evidence = v2._rebuild(anchor, side.originals, cut=cut, collection=True,
                                         read_sections=read_sections)
        _need(site.key == stable)
        sides[stable] = member, site, evidence, _row_metadata(lines, site.line)
    holes = {site.line for _, site, _, _ in sides.values() if site.line is not None}
    _need(len(holes) == len(locators))
    frame = b"".join(row for n, row in enumerate(lines, 1) if n not in holes)
    exports, frames, reply = _presented(side.originals.replies, scope)
    # Freeze checked models and exact retained bytes, not caller-owned equality.
    ticket = asdict(common), asdict(side.originals), tuple(asdict(keys[k]) for k in sorted(keys))
    return _Rebuilt(common, witness.native, sides, frame, exports, frames, reply, ticket)


def _find(a, b, plan):
    x, y = a.anchor, b.anchor
    l, r = x.target, y.target
    _need(a.members.keys() == b.members.keys() and l.scope.page == r.scope.page
          and l.scope.document == r.scope.document
          and tuple(sorted(x.files)) == tuple(sorted(y.files)) and x.protected == y.protected)
    _need(x.root != y.root and x.root_entity != y.root_entity and x.tail == plan.parent_tail
          and y.parent_tail == x.tail and y.tail != x.tail and r.parent == l.head
          and r.head.generation == l.head.generation + 1
          and b.native.physical.parent_sha256 == a.native.expected_physical_sha256, "lineage_unverified")
    _need((x.authority_holder, x.authority_epoch, x.original_holder) ==
          (y.authority_holder, y.authority_epoch, y.original_holder), "holder_unverified")

    def record_owners(side):
        return {site.record_id: k for k, (_, site, _, _) in side.members.items() if site.record_id is not None}

    before_owners, after_owners = map(record_owners, (a, b))
    _need(all(before_owners[record] == after_owners[record] for record in
              before_owners.keys() & after_owners.keys()), "ownership_unverified")

    def ownership(member):
        t = member.target
        return (t.uid, t.page_local, t.board_local, t.device, t.symbol, member.source.file, member.pins)

    def change(key, why):
        return Finding("BLOCKED", "target_mismatch" if key == plan.target else "protected_conflict", key, why)

    review = None
    observed = None
    # Read the values per stable key, separately for both client tables and
    # both saved documents. A cross-table agreement is never a baseline.
    for k in (*plan.protected, plan.target):
        m, u, ev, fields = a.members[k]
        n, v, ev2, fields2 = b.members[k]
        _need(ownership(m) == ownership(n), "ownership_unverified")
        lhs, rhs = (u.state, u.literal), (v.state, v.literal)
        if lhs != rhs and k != plan.target:
            return change(k, "saved_page_value")
        if k == plan.target:
            observed = lhs, rhs
        if fields != fields2 and not (
                k == plan.target and (fields is None or fields2 is None)
                and u.plain_row and v.plain_row):
            return change(k, "saved_page_row_metadata")
        for first, second, why in ((ev.board.external, ev2.board.external, "saved_board_value"),
                                   (ev.board.inline, ev2.board.inline, "saved_board_inline"),
                                   (ev.board.definition, ev2.board.definition, "saved_device_definition")):
            if first.declaration != second.declaration:
                return change(k, why)
        for left, right, role in zip(a.exports, b.exports, ("schematic_export", "board_export"), strict=True):
            before_props, after_props = left[m.target.uid], right[n.target.uid]
            if client_netlists._value(before_props) != client_netlists._value(after_props):
                return change(k, role + "_value")
        row_present = u.line is not None and v.line is not None
        if (row_present and (u.record_id, u.line) != (v.record_id, v.line)
                or (ev.board.external.origin, ev.board.external.line) !=
                   (ev2.board.external.origin, ev2.board.external.line)):
            review = review or Finding("UNVERIFIED", "source_review", k, "row_locator")
    if observed != (plan.before, plan.after) and not (
            review is not None and observed[0] == observed[1] == plan.before):
        return change(plan.target, "planned_transition")

    if a.page_frame != b.page_frame:
        return Finding("BLOCKED", "unexplained_change", evidence="saved_page_frame")
    files = dict(x.files)
    sa = a.members[plan.target][1]
    sb = b.members[plan.target][1]
    af, bf = dict(sa.file_hashes), dict(sb.file_hashes)
    if any(af[files[k]] != bf[files[k]] for k in x.protected if k != "board"):
        return Finding("BLOCKED", "unexplained_change", evidence="protected_originals")
    if a.export_frames != b.export_frames or a.reply != b.reply:
        return Finding("BLOCKED", "unexplained_change", evidence="client_originals")
    audit = {"identity-head", "physical-readback"}
    if (tuple(f for f in a.native.snapshot().facts if f.object_id not in audit) !=
            tuple(f for f in b.native.snapshot().facts if f.object_id not in audit)):
        return Finding("BLOCKED", "unexplained_change", evidence="native_facts")
    if af[files["board"]] != bf[files["board"]]:
        return Finding("BLOCKED", "unexplained_change", evidence="saved_board_frame")
    return review or Finding("REFERENCE_ONLY")


def _reply(finding):
    if finding.status == "REFERENCE_ONLY":
        return dict(status="REFERENCE_ONLY", scope=_VIEW, plan_match=True,
                    full_recheck_required=True, effective_value="UNVERIFIED",
                    engineering_approval=False, authorizes_write=False, authorizes_dispatch=False)
    if finding.status == "STALE":
        return {"status": "STALE"}
    return dict(status=finding.status, reason=finding.reason)


def bind(host, previous, operation, sample):
    """Take one current joint snapshot at registration, ingress and release."""
    _need(type(operation) is _Operation and operation._host is host and operation._previous is previous
          and host._declaration_operation is operation and not operation._bound and not operation._withdrawn
          and not host.closed and not previous.closed and host.cut is not None and host._observation_epoch == 1
          and host.parent_root == previous.root and host._checkpoint_value_set is None
          and callable(sample), "holder_unverified")
    cut, key = host.cut, host.key
    old_cut, old_key = operation._prior
    operation._bound = True
    pinned = opening_denied = None
    retired = busy = False

    def current():
        return (not retired and not operation._withdrawn and not host.closed and not previous.closed
                and host._checkpoint_value_set is read and host.key == key and host.cut is cut
                and previous.key == old_key and previous.cut is old_cut and host.parent_root == previous.root
                and (previous.root, host.root) == operation._roots
                and cut.files.entry.parent == host.root and old_cut.files.entry.parent == previous.root
                and cut.current() and old_cut.current())

    def take():
        _need(current(), "holder_unverified")
        try:
            value = sample()
        except Exception:
            raise _Unavailable("holder_unverified") from None
        _need(current() and type(value) is Sample and operation._link is not None
              and type(value.association) is Association and value.association is operation._link[0],
              "association_unverified")
        _need(type(value.before) is Side and type(value.after) is Side)
        a, b = value.before, value.after
        _need((_root_pin(a.anchor), _root_pin(b.anchor)) == operation._link[1], "association_unverified")
        try:
            old, new = (_reconstruct(side, held, session, operation._plan) for side, held, session
                        in ((a, old_cut, old_key), (b, cut, key)))
            finding = _find(old, new, operation._plan)
        except v2.Gap as issue:
            reason = "ownership_unverified" if str(issue) == "record_unverified" else "coverage_unverified"
            raise _Unavailable(reason) from None
        _need(current(), "holder_unverified")
        target = new.anchor.target
        return (old.ticket, new.ticket), (target.scope.page, target.page_local), finding

    def stop():
        nonlocal retired
        retired = True
        return Finding("STALE"), None

    def probe(selection=None):
        nonlocal busy
        if busy or not current():
            return stop()
        if opening_denied is not None:
            return opening_denied, None
        busy = True
        try:
            try:
                entry = take()
            except _ERRORS:
                return stop()
            if entry[0] != pinned:
                return stop()
            _, target, finding = entry
            if selection is not None and selection != target:
                return Finding("UNVERIFIED", "target_unverified"), None

            def retained():
                nonlocal busy
                if busy:
                    stop()
                    return False
                busy = True
                try:
                    try:
                        if take()[0] == entry[0]:
                            return True
                    except _ERRORS:
                        pass
                    stop()
                    return False
                finally:
                    busy = False

            return finding, retained
        finally:
            busy = False

    def read(document, local_id):
        if not nf._label(document) or not nf._label(local_id):
            return _reply(Finding("UNVERIFIED", "target_unverified")), None
        finding, retained = probe((document, local_id))
        return _reply(finding), retained

    def detail():
        finding, retained = probe()
        return Finding("STALE") if retained is not None and not retained() else finding

    host._checkpoint_value_set = read
    busy = True
    try:
        try:
            pinned, _, _ = take()
        except _Unavailable as issue:
            opening_denied = Finding("UNVERIFIED", issue.reason)
        except _ERRORS:
            opening_denied = Finding("UNVERIFIED", "coverage_unverified")
    finally:
        busy = False
    if not current():
        if host._checkpoint_value_set is read:
            host._checkpoint_value_set = None
        _need(False, "holder_unverified")
    operation._inspect = detail
