"""Owner-only comparison of one declaration across adjacent saved checkpoints.

The owner attests the mapping of checkpoint tokens to identity heads, both
original pairs, their disclosure rights and the protected set in one sample.
This is a handoff on a single trusted controller, not a lease or a commit.
"""
from dataclasses import dataclass, field
from hashlib import sha256
import json
from pathlib import Path

from . import checkpoint_change as checkpoints, client_netlists, client_part, client_values
from . import native_files, nets, project_host, saved_symbol_pins as saved


@dataclass(frozen=True)
class PageInline:
    """An independently specified page COMPONENT.attrs.Value edit. None means no key."""
    before: str | None
    after: str | None

    def __post_init__(self):
        if (self.before == self.after
                or not all(v is None or native_files._label(v) for v in (self.before, self.after))):
            raise ValueError("需要明确且不同的原值和目标值，缺键与空值不能互换")


def _attribute(raw):
    if (type(raw) is not bytes or not 0 < len(raw) <= native_files._FILE_LIMIT
            or len(raw.splitlines()) != 1):
        raise ValueError("需要一行完整的预期属性")
    record = raw.rstrip(b"\r\n")
    header, body = record.split(b"||", 1)
    if not body.endswith(b"|"):
        raise ValueError("属性边界不明")
    head = json.loads(header.decode("utf-8"), object_pairs_hook=nets.unique_object)
    row = json.loads(body[:-1].decode("utf-8"), object_pairs_hook=nets.unique_object,
                     parse_int=_number, parse_float=_number, parse_constant=client_netlists._invalid)
    if (type(head) is not dict or head.keys() != {"id", "type", "ticket"} or head["type"] != "ATTR"
            or not native_files._reference_key(head["id"]) or type(head["ticket"]) is not int or head["ticket"] < 1
            or type(row) is not dict or row.get("key") != "Value"
            or not native_files._reference_key(row.get("parentId")) or not native_files._label(row.get("value"))):
        raise ValueError("需要直接附属于页实例的非空 Value 属性")
    # The typed comparison keeps number spellings; the locality check needs native integers.
    if not client_part._local_value_page(json.loads(body[:-1].decode("utf-8"))):
        raise ValueError("不支持非局部属性")
    value = row.pop("value")
    return row["parentId"], value, (header, row, raw[len(record):])


@dataclass(frozen=True)
class PageAttribute:
    """Exact physical ATTR records. A missing side means no row, not a null value."""
    line: int
    before: bytes | None = field(repr=False)
    after: bytes | None = field(repr=False)
    owner: str = field(init=False, repr=False)

    def __post_init__(self):
        rows = [_attribute(b) for b in (self.before, self.after) if b is not None]
        if type(self.line) is not int or self.line < 1 or not rows:
            raise ValueError("需指定行号和至少一份属性原件")
        owner, value, protected = rows[0]
        if len(rows) == 2:
            _, new_value, new_protected = rows[1]
            if value == new_value or protected != new_protected:
                raise ValueError("计划只允许替换同一条属性的值")
        object.__setattr__(self, "owner", owner)


@dataclass(frozen=True)
class Grant:
    checkpoints: checkpoints.Pair
    before: client_values.Target
    after: client_values.Target
    inline: PageInline | None = None
    attribute: PageAttribute | None = None


def _valid(grant):
    if (type(grant) is not Grant or not checkpoints._valid(grant.checkpoints)
            or (grant.inline is not None and type(grant.inline) is not PageInline)
            or type(grant.before) is not client_values.Target or type(grant.after) is not client_values.Target):
        return False
    pair = grant.checkpoints
    left, right = grant.before, grant.after
    if grant.attribute is not None and (type(grant.attribute) is not PageAttribute
                                        or grant.inline is not None or grant.attribute.owner != left.page_local):
        return False
    for target, files, key in ((left, pair.before, pair.previous_id), (right, pair.after, pair.observation_id)):
        if (target.scope.observation_id != key or target.scope.fingerprint != files.anchor.fingerprint
                or target.head.project_id != files.anchor.project_id):
            return False
    # Only compare a stable target. Equal IDs do not imply equal definitions.
    return (left.head == right.parent and left.scope.page == right.scope.page
            and left.scope.document == right.scope.document and left.uid == right.uid
            and left.persistent_id == right.persistent_id and left.page_local == right.page_local
            and left.board_local == right.board_local and left.device == right.device and left.symbol == right.symbol)


def _documents(cut, scope):
    root = cut.files.entry.parent
    entry = cut.files.entry.name
    documents = ((key, project_host._bytes(root, key, stamp)) for key, stamp in cut.stamps.items()
                 if Path(key).suffix.lower() in (".esch2", ".epcb2"))
    return client_netlists.matches_documents(scope, entry, project_host._bytes(root, entry, cut.stamps[entry]),
                                             documents)


def _delta(files, grant, before, after):
    # Do not hand off literal values, individual digests or private file paths.
    changes = {"lines": [], "origins": [], "declarations": []}
    for side in ("page", "board"):
        for kind in ("inline", "external", "definition", "export"):
            a = getattr(getattr(before, side), kind)
            b = getattr(getattr(after, side), kind)
            for key in ("line", "origin", "declaration"):
                if getattr(a, key) != getattr(b, key):
                    changes[key + "s"].append(f"{side}.{kind}")
    return dict(files, scope="checkpoint_value_declarations", observation_id=grant.checkpoints.observation_id,
                effective_value="UNVERIFIED", **changes)


def _number(text):
    # Distinguish false, 0, 0.0 and long literals. JSON cannot supply tuples.
    return ("number", text)


def _masked_page(cut, evidence, expected):
    """Compare the original bytes outside the body, and typed fields inside it."""
    root = cut.files.entry.parent
    page, = cut.files.pages
    key = page.relative_to(root).as_posix()
    raw = project_host._bytes(root, key, cut.stamps[key])
    if sha256(raw).hexdigest() != evidence.page.sha256:
        raise ValueError("原理图量值依据不符")
    lines = raw.splitlines(keepends=True)
    index = evidence.page.inline.line - 1
    header, payload = lines[index].split(b"||", 1)
    body = payload.rstrip(b"\r\n")
    if not body.endswith(b"|"):
        raise ValueError("目标记录边界不明")
    # The same bytes and location have already passed the strict paired reader.
    component = json.loads(body[:-1].decode("utf-8"), object_pairs_hook=nets.unique_object,
                           parse_int=_number, parse_float=_number)
    attrs = component["attrs"]
    matches = "Value" not in attrs if expected is None else attrs.get("Value") == expected
    attrs.pop("Value", None)
    # Bind the boundary as well as the bytes: no other empty record can act as the hole.
    start = sum(len(lines[i]) for i in range(index)) + len(header) + 2
    view = memoryview(raw)
    frame = (key, sha256(view[:start]).digest(), sha256(view[start + len(body) - 1:]).digest())
    remaining = {name: h for name, h in cut.hashes.items() if name != key}
    return matches, component, frame, remaining


def _inline_review(cuts, sides, plan):
    old = _masked_page(cuts[0], sides[0], plan.before)
    new = _masked_page(cuts[1], sides[1], plan.after)
    differences = []
    if not old[0]:
        differences.append("before_value")
    if not new[0]:
        differences.append("after_value")
    for name, a, b in zip(("component_fields", "page_records", "other_files"), old[1:], new[1:]):
        if a != b:
            differences.append(name)
    return {"differences": differences}


def _attribute_cut(cut, evidence):
    root = cut.files.entry.parent
    page, = cut.files.pages
    key = page.relative_to(root).as_posix()
    raw = project_host._bytes(root, key, cut.stamps[key])
    if sha256(raw).hexdigest() != evidence.page.sha256:
        raise ValueError("原理图量值依据不符")
    number = evidence.page.external.line
    found = None
    rest = sha256()
    for n, row in enumerate(raw.splitlines(keepends=True), 1):
        if n == number:
            found = row
        else:
            rest.update(row)
    return number, found, (key, rest.digest()), {name: h for name, h in cut.hashes.items() if name != key}


def _attribute_review(cuts, sides, plan):
    differences, frames, others = [], [], []
    for cut, evidence, side in zip(cuts, sides, ("before", "after")):
        number, found, frame, other = _attribute_cut(cut, evidence)
        if found != getattr(plan, side) or number is not None and number != plan.line:
            differences.append(side + "_record")
        frames.append(frame)
        others.append(other)
    if frames[0] != frames[1]:
        differences.append("page_records")
    if others[0] != others[1]:
        differences.append("other_files")
    return {"differences": differences}


def _bind_pair(host, previous, before, after, current, available):
    cuts, grant = checkpoints._registration(host, previous, current)
    if not _valid(grant):
        raise ValueError("相邻声明的目标、观察或身份不符")
    targets = grant.before, grant.after
    rosters = client_values._roster(before, grant.before), client_values._roster(after, grant.after)
    sessions = previous, host

    def attached():
        return available() and all(session._client_nets is None and session._client_board == target.scope.document
                                   for session, target in zip(sessions, targets))

    def permission():
        live = current()
        return grant.checkpoints if _valid(live) and live == grant else None

    check_files = checkpoints._reader(host, previous, cuts, grant.checkpoints, permission, attached)
    if not attached() or not all(_documents(cut, target.scope) for cut, target in zip(cuts, targets)):
        raise ValueError("页板文档与检查点不符")
    return cuts, grant, rosters, check_files


def bind(host, previous, before, after, *, current, read_before, read_after):
    """Bind two histories to fresh callbacks without enabling a JSON operation.

    Use dedicated observations without standalone client-netlist registrations.
    current() supplies one Grant or None. Each provider returns the two ordered
    exports and complete page reply for its own cut. Never accept cached previews.
    A stale reader is permanently retired, without retiring a successor session.
    """
    if type(host) is not project_host.ProjectHost or not all(map(callable, (current, read_before, read_after))):
        raise ValueError("需要当前工程与两侧独立原件")
    retired = reading = False
    cuts, grant, rosters, check_files = _bind_pair(host, previous, before, after, current, lambda: not retired)
    targets = grant.before, grant.after

    def stale():
        nonlocal retired
        retired = True
        return {"status": "STALE"}

    def review():
        nonlocal reading
        if retired or reading:
            return stale()
        reading = True
        try:
            files, retained = check_files()
            if retained is None or not retained():
                return stale()
            sides = []
            for cut, target, roster, read in zip(cuts, targets, rosters, (read_before, read_after)):
                try:
                    raw = read()
                except Exception:
                    # A provider failure must not leak the other side or the file delta.
                    return {"status": "UNVERIFIED"} if retained() else stale()
                if not retained():
                    return stale()
                try:
                    sides.append(client_values._capture(cut, target, raw, roster))
                except native_files._ERRORS + (IndexError,):
                    return {"status": "UNVERIFIED"} if retained() else stale()
            result = _delta(files, grant, *sides)
            try:
                if grant.inline is not None:
                    result["inline_review"] = _inline_review(cuts, sides, grant.inline)
                elif grant.attribute is not None:
                    result["attribute_review"] = _attribute_review(cuts, sides, grant.attribute)
            except native_files._ERRORS + (IndexError,):
                return {"status": "UNVERIFIED"} if retained() else stale()
            return result if retained() else stale()
        finally:
            reading = False

    return review


@dataclass(frozen=True, repr=False)
class PageExternalSource:
    """An owner's exact page file and ATTR ID; None is an explicit no-row claim."""

    file: str
    record_id: str | None

    def __post_init__(self):
        if (not native_files._relative(self.file) or not self.file.lower().endswith(".esch2")
                or self.record_id is not None and not native_files._reference_key(self.record_id)):
            raise ValueError("需要明确的页文件和属性记录")


@dataclass(frozen=True, repr=False)
class PageExternalGrant:
    pair: Grant
    before: PageExternalSource
    after: PageExternalSource


@dataclass(frozen=True, repr=False)
class PageExternalSample:
    """One jointly sampled grant and both ordered sets of three retained originals."""

    authorization: PageExternalGrant
    before: tuple[bytes, bytes, bytes]
    after: tuple[bytes, bytes, bytes]


@dataclass(frozen=True)
class _PageExternalBinding:
    """Private point-in-time comparison; no literal, source digest or write grant."""

    before_state: str
    after_state: str
    declaration_changed: bool
    record_changed: bool
    line_changed: bool
    protected_changes: tuple[str, ...]


def _valid_sample(sample, replacement):
    if type(sample) is not PageExternalSample or type(sample.authorization) is not PageExternalGrant:
        return False
    permitted = sample.authorization
    pair = permitted.pair
    if not _valid(pair) or pair.inline is not None or (pair.attribute is not None) != replacement:
        return False
    for source, files, raw in ((permitted.before, pair.checkpoints.before, sample.before),
                               (permitted.after, pair.checkpoints.after, sample.after)):
        if (type(source) is not PageExternalSource or source.file not in {f.key for f in files.visible}
                or type(raw) is not tuple or len(raw) != 3
                or not all(type(b) is bytes and 0 < len(b) <= native_files._FILE_LIMIT for b in raw)):
            return False
    if replacement:
        plan = pair.attribute
        if plan.before is None or plan.after is None or permitted.before.file != permitted.after.file:
            return False
        ident = json.loads(plan.before.split(b"||", 1)[0])["id"]  # PageAttribute already validates both headers.
        if permitted.before.record_id != ident or permitted.after.record_id != ident:
            return False
    return True


def bind_page_external(host, previous, before, after, *, sample):
    """Internal page.external reader; failed reads permanently retire this reader.

    A trusted in-process holder publishes the current access and all six original
    byte strings as one immutable sample (or None), not unrelated reads composed
    by this function. The opening authorization stays pinned; each call confirms
    its original bytes on both sides of the checkpoint fence. There is no lease,
    effective value, event, write authorization or request-JSON operation.
    """
    return _bind_joint(host, previous, before, after, sample, False, _external_comparison, None)


def _external_comparison(cuts, grant, rosters, originals, pinned, files):
    a, b = (client_values._capture(cut, target, raw, roster,
                                   page_external=(source.file, source.record_id)).page.external
            for cut, target, raw, roster, source in zip(cuts, (grant.before, grant.after), originals,
                                                         rosters, (pinned.before, pinned.after)))
    return _PageExternalBinding(a.state, b.state, a.declaration != b.declaration,
                                a.origin != b.origin, a.line != b.line, tuple(files["protected_changes"]))


def _bind_joint(host, previous, before, after, sample, replacement, inspect, stale):
    if type(host) is not project_host.ProjectHost or not callable(sample):
        raise ValueError("需要当前工程与联合原件持有者")
    pinned = originals = None
    retired = reading = False

    def current():
        nonlocal pinned, originals
        try:
            live = sample()
        except Exception:
            return None
        if not _valid_sample(live, replacement):
            return None
        if pinned is None:
            pinned = live.authorization
        if live.authorization != pinned:
            return None
        if reading:
            raw = live.before, live.after
            if originals is None:
                originals = raw
            elif originals != raw:
                return None
        return pinned.pair

    cuts, grant, rosters, check_files = _bind_pair(host, previous, before, after, current, lambda: not retired)

    def stop():
        nonlocal retired
        retired = True
        return stale

    def read():
        nonlocal reading, originals
        if retired or reading:
            return stop()
        reading = True
        try:
            files, retained = check_files()
            if retained is None or not retained():
                return stop()
            try:
                result = inspect(cuts, grant, rosters, originals, pinned, files)
            except native_files._ERRORS + (IndexError,):
                return stop()
            if not retained():
                return stop()
            return result
        finally:
            originals = None
            reading = False

    return read


@dataclass(frozen=True)
class _ReplacementReview:
    status: str
    first_blocker: str | None = None
    side: str | None = None
    authorizes_write: bool = field(default=False, init=False)
    actual_save: str = field(default="UNVERIFIED", init=False)
    effective_value: str = field(default="UNVERIFIED", init=False)


def _unverified_page(cut, target, raw, source):
    """Diagnose only an exact, already scoped saved original; never select an owner."""
    scope = target.scope
    if tuple(sha256(part).hexdigest() for part in raw) != scope.hashes + (scope.page_reply_sha256,):
        return "CLIENT_ORIGINAL_UNVERIFIED"
    root = cut.files.entry.parent
    try:
        documents = ((key, project_host._bytes(root, key, stamp)) for key, stamp in cut.stamps.items()
                     if Path(key).suffix.lower() in (".esch2", ".epcb2"))
        page, = (part for part in saved._sections(documents, {scope.page: "SCH_PAGE", scope.document: "PCB"})
                 if part[0:3] == ("SCH_PAGE", scope.page, source.file))
        attributes = sum(h["type"] == "ATTR" and body and body.get("key") == "Value"
                         and body.get("parentId") == target.page_local
                         for _, h, body in saved._rows(page) if body)
    except native_files._ERRORS + (IndexError,):
        return "SAVED_ROW_OR_TICKET_UNVERIFIED"
    return "DUPLICATE_EXTERNAL_VALUE" if attributes > 1 else "SAME_DOMAIN_REFERENCE_UNVERIFIED"


def _replacement_comparison(cuts, grant, rosters, originals, pinned, files, histories):
    frames, others, board_exports, peer_exports = [], [], [], []
    for side, cut, target, roster, raw, source, history in zip(("before", "after"), cuts,
            (grant.before, grant.after), rosters, originals, (pinned.before, pinned.after), histories):
        try:
            evidence, peers = client_values._capture_replacement(cut, target, raw, roster, history)
        except native_files._ERRORS + (IndexError,):
            return _ReplacementReview("UNKNOWN", _unverified_page(cut, target, raw, source), side)
        if cut.files.pages[0].relative_to(cut.files.entry.parent).as_posix() != source.file:
            return _ReplacementReview("UNKNOWN", "PAGE_SOURCE_UNVERIFIED", side)
        if evidence.page.inline.state != "MISSING":
            return _ReplacementReview("BLOCKED", "INLINE_VALUE_COEXISTS", side)
        if evidence.page.external.state != "LITERAL":
            return _ReplacementReview("UNKNOWN", "EXTERNAL_LITERAL_UNVERIFIED", side)
        line, found, frame, other = _attribute_cut(cut, evidence)
        expected = getattr(grant.attribute, side)
        observed_head = json.loads(found.split(b"||", 1)[0], object_pairs_hook=nets.unique_object)
        expected_head = json.loads(expected.split(b"||", 1)[0])
        if observed_head.get("id") != source.record_id:
            return _ReplacementReview("BLOCKED", "RECORD_ID_CHANGED", side)
        ticket = observed_head.get("ticket")
        if type(ticket) is not int or ticket < 1:
            return _ReplacementReview("UNKNOWN", "RECORD_TICKET_UNVERIFIED", side)
        if ticket != expected_head["ticket"]:
            return _ReplacementReview("BLOCKED", "RECORD_TICKET_CHANGED", side)
        if line != grant.attribute.line:
            return _ReplacementReview("BLOCKED", "RECORD_LINE_MOVED", side)
        if found != expected:
            return _ReplacementReview("BLOCKED", "EXACT_RECORD_MISMATCH", side)
        frames.append(frame)
        others.append(other)
        board_exports.append(evidence.board.export.declaration)
        peer_exports.append(peers)
    if frames[0] != frames[1]:
        return _ReplacementReview("BLOCKED", "COLLATERAL_PAGE_CHANGE")
    if files["protected_changes"]:
        return _ReplacementReview("BLOCKED", "PROTECTED_FILE_CHANGED")
    if others[0] != others[1]:
        return _ReplacementReview("BLOCKED", "OTHER_FILE_CHANGED")
    if board_exports[0] != board_exports[1]:
        return _ReplacementReview("BLOCKED", "NON_TARGET_BOARD_REFERENCE_CHANGED")
    before_peers, after_peers = peer_exports
    if any(a.keys() != b.keys() for a, b in zip(before_peers, after_peers)):
        return _ReplacementReview("UNKNOWN", "PEER_EXPORT_COVERAGE_UNVERIFIED")
    # Compare each export across time. Equal schematic and board tables at a
    # given version do not rule out their coordinated change from the parent.
    for a, b, blocker in zip(before_peers, after_peers,
                              ("PEER_SCHEMATIC_DECLARATION_CHANGED", "PEER_BOARD_DECLARATION_CHANGED")):
        if a != b:
            return _ReplacementReview("BLOCKED", blocker)
    return _ReplacementReview("REFERENCE_ONLY")


def bind_page_external_replacement(host, previous, before, after, *, sample):
    """First blocker for an independently planned, existing external Value replacement.

    Only an owner-injected joint PageExternalSample supplies the two exact plan
    rows and retained client bytes. A reference match is not a write-ready
    preflight, editor save, selected/effective value, or a new public operation.
    """
    stale = _ReplacementReview("UNKNOWN", "JOINT_SAMPLE_OR_CUT_UNVERIFIED")

    def inspect(cuts, grant, rosters, originals, pinned, files):
        return _replacement_comparison(cuts, grant, rosters, originals, pinned, files, (before, after))

    try:
        return _bind_joint(host, previous, before, after, sample, True, inspect, stale)
    except native_files._ERRORS + (IndexError,):
        blocked = _ReplacementReview("UNKNOWN", "PAIR_OR_PLAN_UNVERIFIED")
        return lambda: blocked
