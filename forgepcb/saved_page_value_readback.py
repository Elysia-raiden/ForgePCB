"""An in-process reader for a complete, currently held synthetic page pair.

The holder grants access independently of the host observations. This reader
does not install a host request handler, create a grant, or decide whether an
observed change was allowed. The existing v2 reader rebuilds each saved row.
"""

from dataclasses import asdict, dataclass
from hashlib import sha256
import json
from os import fspath

from . import client_values, native_files as nf, native_value_readback as v2, project_host
from . import saved_symbol_pins as saved


_ERRORS = nf._ERRORS + (IndexError, StopIteration)


@dataclass(frozen=True, repr=False)
class Side:
    originals: v2.Originals
    anchors: tuple[v2.Anchor, ...]


@dataclass(frozen=True, repr=False)
class Pair:
    before: Side
    after: Side


class _Denied(ValueError):
    pass


def _need(ok, reason):
    if not ok:
        raise _Denied(reason)


def _common(anchor):
    target = anchor.target
    return (anchor.root, anchor.root_entity, anchor.root_ref, anchor.tail, anchor.parent_tail,
            tuple(sorted(anchor.files)), anchor.protected, anchor.physical_pin, anchor.physical_parent,
            anchor.physical_source, anchor.original_pins, anchor.authority_holder, anchor.original_holder,
            anchor.authority_epoch, target.scope, target.head, target.parent)


def _ownership(anchor):
    target = anchor.target
    return (target.uid, target.persistent_id, target.page_local, target.board_local, target.device,
            target.symbol, target.scope.page, target.scope.document, anchor.source.file, anchor.instance)


def _page_coverage(cut, common, rows):
    """Require the full live page roster and map only direct ATTR ownership."""
    files = dict(common.files)
    scope = common.target.scope
    inputs = tuple((files[role], project_host._bytes(common.root, files[role], cut.stamps[files[role]]))
                   for role in ("page", "board"))
    page, = (s for s in saved._sections(inputs, {scope.page: "SCH_PAGE", scope.document: "PCB"})
             if s[:2] == ("SCH_PAGE", scope.page))
    _need(page[2] == files["page"], "page_scope_unverified")
    by_local = {anchor.target.page_local: (anchor.target.uid, site) for anchor, site in rows.values()}
    _need(len(by_local) == len(rows), "ownership_unverified")
    components, uids, sources = set(), {}, {}
    for number, header, body in saved._rows(page):
        if header["type"] == "COMPONENT":
            _need(header["id"] in by_local and header["id"] not in components, "ownership_unverified")
            components.add(header["id"])
        elif header["type"] == "ATTR" and body.get("key") in ("Unique ID", "Value"):
            local = body.get("parentId")
            _need(type(local) is str and local in by_local, "ownership_unverified")
            if body["key"] == "Unique ID":
                _need(local not in uids and body.get("value") == by_local[local][0], "ownership_unverified")
                uids[local] = body["value"]
            else:
                _need(local not in sources, "ownership_unverified")
                sources[local] = (header["id"], number)
    _need(components == uids.keys() == by_local.keys(), "coverage_unverified")
    for local, (_, site) in by_local.items():
        wanted = None if site.state == "NO_ROW" else (site.record_id, site.line)
        _need(sources.get(local) == wanted, "record_unverified")


def _side(sample, owner, cut, key):
    _need(type(sample) is Side and type(sample.originals) is v2.Originals
          and type(sample.anchors) is tuple and bool(sample.anchors), "holder_unverified")
    rows = {}
    common = None
    for anchor in sample.anchors:
        _need(type(anchor) is v2.Anchor and type(anchor.target) is client_values.Target, "holder_unverified")
        target = anchor.target
        _need(anchor.root == owner.root and target.scope.observation_id == key
              and target.scope.fingerprint == cut.fingerprint, "holder_unverified")
        # Rebuild the full originals and the exact external Value from the
        # live stamped files; no declaration value is supplied by the holder.
        site = v2.rebuild(anchor, sample.originals, cut=cut)
        if common is None:
            common = anchor
        _need(_common(anchor) == _common(common), "holder_unverified")
        _need(site.key == (target.persistent_id, "page.external", "Value")
              and target.persistent_id not in rows, "ownership_unverified")
        rows[target.persistent_id] = (anchor, site)
    native = next(iter(rows.values()))[1].native
    eligible = {r["persistent_id"]: r["native_id"] for r in native.history.bindings(common.target.head)}
    _need(eligible == {k: a.target.uid for k, (a, _) in rows.items()}, "coverage_unverified")
    _page_coverage(cut, common, rows)
    return common, rows, native


def _pair(sample, previous, host, cuts, keys):
    _need(type(sample) is Pair, "holder_unverified")
    a, before, old = _side(sample.before, previous, cuts[0], keys[0])
    b, after, new = _side(sample.after, host, cuts[1], keys[1])
    left, right = a.target, b.target
    _need(a.root != b.root and a.root_entity != b.root_entity and a.tail != b.tail
          and b.parent_tail == a.tail and right.parent == left.head
          and right.head.generation == left.head.generation + 1
          and new.physical.parent_sha256 == old.expected_physical_sha256
          and json.loads(new.history.dumps())["records"][:-1] == json.loads(old.history.dumps())["records"],
          "lineage_unverified")
    _need(left.scope.project_id == right.scope.project_id and tuple(sorted(a.files)) == tuple(sorted(b.files))
          and before.keys() == after.keys()
          and (a.authority_holder, a.original_holder, a.authority_epoch)
          == (b.authority_holder, b.original_holder, b.authority_epoch), "holder_unverified")
    for k, (prior, old_site) in before.items():
        now, new_site = after[k]
        _need(_ownership(prior) == _ownership(now), "ownership_unverified")
        _need(old_site.record_id is None or new_site.record_id is None
              or old_site.record_id == new_site.record_id, "record_unverified")
    # Only the attestation digest survives this invocation; no old Value or
    # retained original bytes are kept in the returned reader.
    identity = [[asdict(rows[k][0]) for k in sorted(rows)] for rows in (before, after)]
    pin = sha256(json.dumps(identity, sort_keys=True, ensure_ascii=False, allow_nan=False,
                            separators=(",", ":"), default=fspath).encode("utf-8")).hexdigest()
    return before, after, pin


def _reference(anchor, site):
    target = anchor.target
    return dict(project=target.scope.project_id, fingerprint=target.scope.fingerprint, checkpoint=anchor.tail,
                logical_version=target.head.version, root_ref=anchor.root_ref, root_entity=anchor.root_entity,
                document=target.scope.page, persistent_id=target.persistent_id, uid=target.uid,
                local_id=target.page_local, state=site.state, literal=site.literal,
                source=dict(file=anchor.source.file, sha256=dict(site.file_hashes)[anchor.source.file],
                            record_id=site.record_id, line=site.line))


def bind(previous, host, *, current):
    """Return an in-process selection over an independently held pair.

    The caller supplies the authority callback and Anchor/Originals, not a
    declared value. No raw input is accepted from a host request. Once stale,
    this reader cannot move to a different observation or resume.
    """
    if (type(previous) is not project_host.ProjectHost or type(host) is not project_host.ProjectHost
            or previous is host or not callable(current)):
        raise ValueError("two real managed observations and an independent holder are required")
    cuts, keys = (previous.cut, host.cut), (previous.key, host.key)
    roots = previous.root, host.root
    blocked = retired = busy = False

    def attached():
        return (not retired and not previous.closed and not host.closed and all(c is not None for c in cuts)
                and all(type(k) is str and k for k in keys) and roots[0] == host.parent_root
                and (previous.root, host.root) == roots and previous.cut is cuts[0] and host.cut is cuts[1]
                and (previous.key, host.key) == keys)

    def live():
        return (attached() and all(c.files.entry.parent == r and c.current()
                                   for c, r in zip(cuts, roots, strict=True)))

    def take():
        _need(live(), "holder_unverified")
        try:
            held = current()
        except Exception:
            raise _Denied("holder_unverified") from None
        _need(live(), "holder_unverified")
        read = _pair(held, previous, host, cuts, keys)
        _need(live() and all(nf._ident(root.lstat()) == next(iter(side.values()))[0].root_entity
                             for side, root in zip(read[:2], roots, strict=True)), "holder_unverified")
        return read

    def stale():
        nonlocal retired
        retired = True
        return {"status": "STALE"}

    busy = True
    try:
        # Do not retain opening rows in the closure.
        pin = take()[2]
    except _ERRORS:
        blocked = True
    finally:
        busy = False

    def read(persistent_id):
        nonlocal busy
        if busy or not attached():
            return stale()
        if blocked:
            return {"status": "UNVERIFIED", "reason": "independent_originals_unverified"}
        busy = True
        try:
            before, after, admitted = take()
            if retired or admitted != pin:
                return stale()
            selected = type(persistent_id) is str and persistent_id in before
            reply = (dict(status="REFERENCE_ONLY", scope="saved_page_external_value_pair",
                          before=_reference(*before[persistent_id]), after=_reference(*after[persistent_id]),
                          effective_value="UNVERIFIED", engineering_approval=False,
                          authorizes_write=False, authorizes_dispatch=False)
                     if selected else {"status": "UNVERIFIED", "reason": "target_unverified"})
            if take()[2] != admitted or retired:
                return stale()
            return reply
        except _ERRORS:
            return stale()
        finally:
            busy = False

    return read
