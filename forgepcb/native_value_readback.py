"""Isolated read-only v2 reconstruction. No Workspace or event writer uses it."""
from dataclasses import asdict, dataclass
from hashlib import sha256
import json
from pathlib import Path
import re

from . import client_netlists, client_values, native_files as nf, nets, project, project_host
from . import saved_symbol_pins as saved
from . import transaction_inputs as wire
from .event_inputs import NativeReadback
from .source_checks import Source
from .value_change import PageExternalSource, _number


_FORMAT = "forgepcb.native-readback/2"
_V1 = {"history", "expected", "physical", "expected_physical_sha256"}
_ROOT_TYPE = type(Path("."))
_ROLE = "page.external"
_FIELD = "Value"
_PAGE_ROWS = {"DOCHEAD", "META", "CANVAS", "COMPONENT", "ATTR", "WIRE", "LINE"}


class Gap(ValueError):
    """A bounded missing/incorrect witness code, never a partial declaration."""


def _need(test, reason):
    if not test:
        raise Gap(reason)


def _sha(v):
    return type(v) is str and re.fullmatch(r"[0-9a-f]{64}", v) is not None


def _hash(raw):
    return sha256(raw).hexdigest()


@dataclass(frozen=True, repr=False)
class Anchor:
    """Independent, in-process expectations, not accepted off the request wire."""

    root: Path
    root_entity: tuple[int, int, int]
    root_ref: str
    tail: str
    parent_tail: str | None
    target: client_values.Target
    source: PageExternalSource
    files: tuple[tuple[str, str], ...]
    protected: tuple[str, ...]
    full_coverage: bool
    physical_pin: str
    physical_parent: str | None
    physical_source: Source
    original_pins: tuple[str, ...]  # checkpoint, identity, physical, schematic, PCB, page reply
    authority_holder: str
    original_holder: str
    authority_epoch: str
    instance: tuple[str, ...]
    pins: tuple[tuple[str, str], ...]
    purpose: str = "synthetic-only"


@dataclass(frozen=True, repr=False)
class Originals:
    checkpoint: bytes
    identity: bytes
    physical: bytes
    replies: tuple[bytes, bytes, bytes]
    holder: str


@dataclass(frozen=True, repr=False)
class Sample:
    """Trusted owner jointly publishes current authorization and retained bytes."""

    anchor: Anchor
    originals: Originals
    package: str  # private v2 input only; not sent through stdio


@dataclass(frozen=True, repr=False)
class PairSample:
    """Both complete sides from one current in-process owner sample."""

    before: Sample
    after: Sample


@dataclass(frozen=True, repr=False)
class Site:
    package: str
    native: NativeReadback
    key: tuple[str, str, str]
    state: str
    literal: str | None
    line: int | None
    record_id: str | None
    residual: str
    row_fields: str | None
    plain_row: bool
    file_hashes: tuple[tuple[str, str], ...]


def _shape(anchor, held):
    _need(type(anchor) is Anchor and type(held) is Originals, "missing_independent_witness")
    _need(type(anchor.purpose) is str and anchor.purpose == "synthetic-only"
          and anchor.full_coverage is True,
          "coverage_unverified")
    _need(type(anchor.instance) is tuple and not anchor.instance and type(anchor.pins) is tuple
          and len(anchor.pins) > 0 and all(type(row) is tuple and len(row) == 2
                                        and all(nf._label(value) for value in row) for row in anchor.pins)
          and anchor.pins == tuple(sorted(dict(anchor.pins).items())), "independent_pin_scope_unverified")
    _need(all(nf._label(v) for v in (anchor.root_ref, anchor.authority_holder, anchor.original_holder,
                                    anchor.authority_epoch)) and anchor.authority_holder != anchor.original_holder
          and type(held.holder) is str and held.holder == anchor.original_holder, "source_unverified")
    _need(type(anchor.root) is _ROOT_TYPE and anchor.root.is_absolute() and ".." not in anchor.root.parts
          and type(anchor.root_entity) is tuple and len(anchor.root_entity) == 3
          and all(type(n) is int for n in anchor.root_entity) and anchor.root_entity[1] > 0,
          "root_unverified")
    _need(_sha(anchor.tail) and (anchor.parent_tail is None or _sha(anchor.parent_tail))
          and type(anchor.target) is client_values.Target and type(anchor.source) is PageExternalSource
          and _sha(anchor.physical_pin) and (anchor.physical_parent is None or _sha(anchor.physical_parent))
          and type(anchor.physical_source) is Source, "anchor_unverified")
    # A frozen data class is not a runtime schema for its nested values.
    # Apply the exact model contracts even on a re-supplied sample.
    target = anchor.target
    _need(type(target.scope) is client_netlists.Scope, "target_unverified")
    try:
        target.scope.__post_init__()
        target.__post_init__()
        for head in (target.head, target.parent):
            if head is not None:
                _need(type(head.project_id) is str and type(head.version) is str, "anchor_model_unverified")
        anchor.source.__post_init__()
        anchor.physical_source.__post_init__()
    except ValueError:
        raise Gap("anchor_model_unverified") from None
    _need(type(anchor.files) is tuple and all(type(f) is tuple and len(f) == 2
          and nf._label(f[0]) and nf._relative(f[1]) for f in anchor.files), "coverage_unverified")
    files = dict(anchor.files)
    _need(len(files) == len(anchor.files) == len(set(files.values()))
          and {"entry", "page", "board"} <= files.keys()
          and anchor.source.file == files["page"], "coverage_unverified")
    _need(type(anchor.protected) is tuple and all(type(s) is str for s in anchor.protected)
          and tuple(sorted(set(anchor.protected))) == anchor.protected
          and set(files) - {"page"} <= set(anchor.protected) <= files.keys(), "protection_unverified")
    _need(type(held.replies) is tuple and len(held.replies) == 3, "missing_originals")
    raw = (held.checkpoint, held.identity, held.physical, *held.replies)
    _need(type(anchor.original_pins) is tuple and len(anchor.original_pins) == len(raw)
          and all(_sha(pin) for pin in anchor.original_pins)
          and all(type(v) is bytes and 0 < len(v) <= nf._FILE_LIMIT for v in raw)
          and tuple(map(_hash, raw)) == anchor.original_pins, "originals_unverified")
    return files


def _page_projection(cut, anchor, evidence, read_sections=None):
    """Locate the exact original row, not a state/digest from an earlier comparison."""
    scope = anchor.target.scope
    page, = cut.files.pages
    rel = page.relative_to(anchor.root).as_posix()
    _need(rel == anchor.source.file, "page_scope_unverified")
    raw = project_host._bytes(anchor.root, rel, cut.stamps[rel])
    board = cut.files.pcb.relative_to(anchor.root).as_posix()
    _need(_hash(raw) == evidence.page.sha256, "page_original_unverified")
    documents = ((rel, raw), (board, project_host._bytes(anchor.root, board, cut.stamps[board])))
    page, = (section for section in client_values._saved_sections(documents, scope, read_sections)
             if section[:2] == ("SCH_PAGE", scope.page))
    hits = []
    for line, head, body in saved._rows(page):
        kind = head["type"]
        _need(kind in _PAGE_ROWS and type(body) is dict, "page_coverage_unverified")
        if kind == "ATTR" and body.get("parentId") == anchor.target.page_local and body.get("key") == _FIELD:
            hits.append((line, head, body))
    _need(evidence.page.inline.state == "MISSING", "representation_ambiguous")
    _need(len(hits) <= 1, "duplicate_external")
    if not hits:
        _need(anchor.source.record_id is None and evidence.page.external.state == "NO_ROW", "absence_unverified")
        return "NO_ROW", None, None, _hash(raw), None, True
    (line, head, body), = hits
    _need(head["id"] == anchor.source.record_id and line == evidence.page.external.line, "record_unverified")
    found = client_netlists._value({_FIELD: body["value"]} if "value" in body else {})
    _need(found["state"] == evidence.page.external.state, "declaration_unverified")
    rest = sha256()
    for number, item in enumerate(raw.splitlines(keepends=True), 1):
        if number != line:
            rest.update(item)
        else:
            raw_header, raw_body = item.rstrip(b"\r\n").split(b"||", 1)
            _need(raw_body.endswith(b"|"), "record_unverified")
            opts = dict(object_pairs_hook=nets.unique_object, parse_int=_number, parse_float=_number,
                        parse_constant=client_netlists._invalid)
            fields = json.loads(raw_body[:-1].decode("utf-8"), **opts)
            header = json.loads(raw_header.decode("utf-8"), **opts)
            # A moved/replaced id is a locator change, but other metadata on
            # this exact row (including tickets and numeric spelling) is not.
            del header["id"]
            fields.pop("value", None)
            row_fields = project.canonical((header, fields))
            plain = set(header) == {"type", "ticket"} and set(fields) == {"parentId", "key"}
    return found["state"], found.get("text"), line, rest.hexdigest(), row_fields, plain


def rebuild(anchor, held, *, cut=None):
    """Rebuild one side from its own pinned originals; no current session needed."""
    return _rebuild(anchor, held, cut=cut)[0]


def _rebuild(anchor, held, *, cut, collection=False, read_sections=None):
    try:
        files = _shape(anchor, held)
        root = anchor.root
        _need(root == root.resolve(strict=True) and nf._ident(root.lstat()) == anchor.root_entity, "root_unverified")
        cut = project_host._Cut.capture(root) if cut is None else cut
        _need(cut.files.entry.parent == root and cut.fingerprint == anchor.target.scope.fingerprint
              and set(cut.hashes) == set(files.values())
              and (files["entry"], files["page"], files["board"]) ==
                  (cut.files.entry.name, cut.files.pages[0].relative_to(root).as_posix(),
                   cut.files.pcb.relative_to(root).as_posix()), "file_scope_unverified")
        record = json.loads(held.checkpoint, object_pairs_hook=nets.unique_object)
        _need(type(record) is dict and set(record) == {"created", "files", "fingerprint", "name", "parent",
              "revision", "task"} and record["revision"] == anchor.tail and record["parent"] == anchor.parent_tail
              and record["fingerprint"] == cut.fingerprint and record["files"] == cut.hashes
              and project.digest({k: v for k, v in record.items() if k != "revision"}) == anchor.tail,
              "checkpoint_unverified")
        target = anchor.target
        history = held.identity.decode("utf-8")
        physical = json.loads(held.physical, object_pairs_hook=nets.unique_object)
        native = wire.decode(NativeReadback, dict(history=history, expected=asdict(target.head),
                            physical=physical, expected_physical_sha256=anchor.physical_pin))
        parent = asdict(target.parent) if target.parent else None
        _need(native.observation()["parent"] == parent and native.physical.source == anchor.physical_source
              and native.physical.parent_sha256 == anchor.physical_parent
              and (anchor.parent_tail is None) == (target.parent is None), "lineage_unverified")
        roster = client_values._roster(native.history, target)
        _need(tuple(sorted(roster[target.uid][2].items())) == anchor.pins, "independent_pin_scope_unverified")
        if collection:
            # L14 verifies that the same current roster owns both client exports
            # and every peer page identity. The V2 row projection still checks
            # the supplied member's exact external source below.
            evidence, _ = client_values._capture_replacement(
                cut, target, held.replies, roster, native.history, read_sections=read_sections)
        else:
            evidence = client_values._capture(cut, target, held.replies, roster,
                                              page_external=(anchor.source.file, anchor.source.record_id))
        state, literal, line, residual, row_fields, plain = _page_projection(cut, anchor, evidence, read_sections)
        _need(cut.current() and nf._ident(root.lstat()) == anchor.root_entity, "cut_stale")
    except Gap:
        raise
    except nf._ERRORS + (IndexError,):
        raise Gap("originals_or_mapping_unverified") from None
    key = target.persistent_id, _ROLE, _FIELD
    # This wire representation is private held evidence, never a host response.
    value = {"state": state} if literal is None else {"state": state, "text": literal}
    packet = project.canonical(dict(format=_FORMAT, native=wire.encode(native),
        declaration=dict(key=key, instance=anchor.instance, pins=anchor.pins, value=value, coverage="complete_direct_external",
            checkpoint=anchor.tail, checkpoint_parent=anchor.parent_tail, root_ref=anchor.root_ref,
            root_entity=anchor.root_entity, anchor_holder=anchor.authority_holder, authority_epoch=anchor.authority_epoch,
            page=target.scope.page, board=target.scope.document, local_id=target.page_local, uid=target.uid,
            source=dict(file=anchor.source.file, record=anchor.source.record_id, line=line),
            files=sorted(anchor.files), protected=anchor.protected,
            originals=anchor.original_pins, holder=anchor.original_holder)))
    return Site(packet, native, key, state, literal, line, anchor.source.record_id, residual, row_fields, plain,
                tuple(sorted(cut.hashes.items()))), evidence


def decode(text, *, anchor=None, held=None, cut=None):
    """Strict private dispatch. A rejected tagged package never falls back to V1."""
    if type(text) is not str or not 0 < len(text) <= nf._FILE_LIMIT:
        raise Gap("wire_shape_unverified")
    try:
        doc = wire.parse(text)
    except nf._ERRORS:
        raise Gap("wire_shape_unverified") from None
    _need(type(doc) is dict, "wire_shape_unverified")
    if "format" not in doc:
        _need(set(doc) == _V1, "wire_shape_unverified")
        return wire.decode(NativeReadback, doc)
    _need(doc["format"] == _FORMAT and set(doc) == {"format", "native", "declaration"}, "wire_format_unverified")
    site = rebuild(anchor, held, cut=cut)
    _need(text == site.package, "package_not_independently_rebuilt")
    return site


def _paired(sample):
    _need(type(sample) is PairSample and type(sample.before) is Sample and type(sample.after) is Sample
          and type(sample.before.anchor) is Anchor and type(sample.after.anchor) is Anchor, "joint_pair_unverified")
    return sample.before, sample.after


def compare(sample, *, cuts=(None, None)):
    """Rebuild both complete sides before comparing; no event or persistent state."""
    left, right = _paired(sample)
    a = _site(left, cuts[0], "same_v2_format_required")
    b = _site(right, cuts[1], "same_v2_format_required")
    return _compare_sites(left, right, a, b)


def _compare_sites(left, right, a, b):
    before, after = left.anchor, right.anchor
    l, r = before.target, after.target
    _need(a.key == b.key and l.head.project_id == r.head.project_id and
          (l.scope.page, l.scope.document, l.uid, l.page_local, l.board_local, l.device, l.symbol) ==
          (r.scope.page, r.scope.document, r.uid, r.page_local, r.board_local, r.device, r.symbol)
          and tuple(sorted(before.files)) == tuple(sorted(after.files))
          and before.protected == after.protected and before.source.file == after.source.file,
          "pair_scope_unverified")
    _need(before.root != after.root and before.root_entity != after.root_entity
          and before.tail != after.tail and after.parent_tail == before.tail
          and r.head.generation == l.head.generation + 1 and r.parent == l.head
          and b.native.physical.parent_sha256 == a.native.expected_physical_sha256,
          "adjacent_lineage_unverified")
    af, bf = dict(a.file_hashes), dict(b.file_hashes)
    files = dict(before.files)
    _need(all(af[files[k]] == bf[files[k]] for k in before.protected), "protected_original_changed")
    _need(a.residual == b.residual, "unexplained_page_change")
    _need(a.row_fields == b.row_fields or
          ((a.row_fields is None or b.row_fields is None) and a.plain_row and b.plain_row),
          "unexplained_external_row_change")
    # Only declaration evidence is reviewed here. Native audit changes are
    # expected; no other identity/physical facts may be quietly absorbed.
    audit = {"identity-head", "physical-readback"}
    _need(tuple(f for f in a.native.snapshot().facts if f.object_id not in audit) ==
          tuple(f for f in b.native.snapshot().facts if f.object_id not in audit), "unexplained_native_change")
    _need(left.originals.replies == right.originals.replies, "unexplained_client_original_change")
    change = (a.state, a.literal) != (b.state, b.literal)
    source = (a.record_id, a.line, before.original_holder, before.authority_holder) != (
              b.record_id, b.line, after.original_holder, after.authority_holder)
    return dict(status="REFERENCE_ONLY", scope="checkpoint_page_external_pair_v2", before_state=a.state,
                after_state=b.state, declaration_changed=change, source_changed=source,
                source_review_required=source, effective_value="UNVERIFIED", authorizes_write=False,
                authorizes_dispatch=False, engineering_approval=False)


def _site(side, cut, reason):
    result = decode(side.package, anchor=side.anchor, held=side.originals, cut=cut)
    _need(type(result) is Site, reason)
    return result


def _single_reply(site):
    return dict(status="REFERENCE_ONLY", scope="checkpoint_page_external_v2",
                declaration_state=site.state, effective_value="UNVERIFIED",
                authorizes_write=False, authorizes_dispatch=False, engineering_approval=False)


def bind_checkpoint(host, sample, previous=None):
    """Install a synthetic holder in the existing host checkpoint reader."""
    if (type(host) is not project_host.ProjectHost or host.closed or host.cut is None
            or host._checkpoint_value is not None or not callable(sample)):
        raise ValueError("需要当期原生观察及独立声明持有者")
    cut, key = host.cut, host.key
    paired = previous is not None
    if paired and (type(previous) is not project_host.ProjectHost or previous.closed or previous.cut is None
                   or previous is host or host.parent_root != previous.root
                   or previous.cut is cut):
        raise ValueError("需要不同的前侧观察及同次持有者")
    old_cut, old_key = (previous.cut, previous.key) if paired else (None, None)
    pinned = None
    opening_denied = None
    retired = busy = False

    def attached():
        return (not retired and not host.closed and host.cut is cut and host.key == key
                and host.root == cut.files.entry.parent and host._checkpoint_value is read
                and (not paired or (not previous.closed and previous.cut is old_cut and previous.key == old_key
                    and previous.root == old_cut.files.entry.parent and host.parent_root == previous.root)))

    def current():
        return attached() and cut.current() and (not paired or old_cut.current())

    def take():
        # Registration, ingress and release all traverse the same checked
        # contract. Raw Sample equality is not evidence (True == 1).
        if not current():
            return None
        try:
            value = sample()
        except Exception:
            return None
        if not current():
            return None
        try:
            admission = checked(value)
        except Gap:
            raise
        except nf._ERRORS + (IndexError,):
            raise Gap("originals_or_mapping_unverified") from None
        return admission if current() else None

    def checked(value):
        if paired:
            sides = _paired(value)
            cuts = old_cut, cut
            sessions = (previous.root, old_key), (host.root, key)
            reason = "same_v2_format_required"
        else:
            _need(type(value) is Sample, "holder_unverified")
            sides, cuts, sessions = (value,), (cut,), ((host.root, key),)
            reason = "wire_format_unverified"
        sites = tuple(_site(side, side_cut, reason) for side, side_cut in zip(sides, cuts))
        anchors = tuple(side.anchor for side in sides)
        _need(all((a.root, a.target.scope.observation_id) == session
                  for a, session in zip(anchors, sessions)), "holder_unverified")
        answer = _compare_sites(*sides, *sites) if paired else _single_reply(sites[0])
        a = anchors[-1]
        # The typed anchor fields are now known primitives and model types;
        # detach them from the holder objects. Original bytes are immutable.
        ticket = tuple((asdict(w.anchor), w.originals.checkpoint, w.originals.identity,
                        w.originals.physical, w.originals.replies, w.package) for w in sides)
        return ticket, (a.target.scope.page, a.target.page_local), answer

    def stale():
        nonlocal retired
        retired = True
        return {"status": "STALE"}, None

    def read(document, local_id):
        nonlocal busy
        if busy or not current():
            return stale()
        if opening_denied is not None:
            # A rejected registration has no grant to restore. The holder
            # must register afresh on a new observation.
            return {"status": "UNVERIFIED", "reason": opening_denied}, None
        busy = True
        try:
            try:
                entry = take()
            except Gap:
                return stale()
            if entry is None or entry[0] != pinned:
                return stale()
            _, target, reply = entry
            if (document, local_id) != target:
                return {"status": "UNVERIFIED", "reason": "target_unverified"}, None

            def retained():
                nonlocal busy
                if busy:
                    stale()
                    return False
                busy = True
                try:
                    try:
                        final = take()
                    except Gap:
                        final = None
                    if final is not None and final[0] == entry[0]:
                        return True
                    stale()
                    return False
                finally:
                    busy = False

            return reply, retained
        finally:
            busy = False

    host._checkpoint_value = read
    busy = True
    try:
        opening = take()
    except Gap as issue:
        opening = None
        opening_denied = str(issue)
    finally:
        busy = False
    if not current() or (opening is None and opening_denied is None):
        if host._checkpoint_value is read:
            host._checkpoint_value = None
        raise ValueError("声明持有者与当前观察不符")
    if opening is not None:
        pinned = opening[0]
