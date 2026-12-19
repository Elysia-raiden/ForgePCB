"""Read-only comparison of independently authorized retained native saves.

Raw comparisons refer only to exact bytes, original row numbers and relative
order in selected documents. Reviewed stable object and generation bindings
are supplied independently for each version; display names, line order,
geometry and end-point similarity cannot establish identity here.
"""
from dataclasses import dataclass, field, replace

from . import adapters, board, board_delta, emit, jlc_adapter, original_index, sch_scope, source_locator


@dataclass(frozen=True, order=True)
class Document:
    kind: str
    uid: str


@dataclass(frozen=True)
class Scope:
    project_id: str
    documents: tuple[Document, ...]


@dataclass(frozen=True)
class DocumentPin:
    document: Document
    source: source_locator.Entry = field(repr=False)


@dataclass(frozen=True)
class ObjectPin:
    """Current authoritative mapping, including explicitly reviewed absence.

    tombstone is the last retained deletion's exact (ticket, client) on
    this document/local key, or None if no such deletion is retained. A
    generation token is not derived from the parsed object, location or
    ticket. The authorizer independently checks cross-version continuity.
    logical_uid is needed only for a component's actual logical projection.
    """

    document: Document
    object_id: str
    native_key: str
    kind: str
    generation: str
    present: bool
    tombstone: tuple[int, str] | None = None
    logical_uid: str | None = None


@dataclass(frozen=True)
class VersionPin:
    originals: board_delta.SourceReview = field(repr=False)
    documents: tuple[DocumentPin, ...]
    objects: tuple[ObjectPin, ...]
    # Separately authorized original and exact source used by StaticJLC.
    inventory: adapters.Artifact | None = field(default=None, repr=False)
    inventory_access: source_locator.Entry | None = field(default=None, repr=False)


@dataclass(frozen=True)
class Grant:
    """Current authority, not a receipt, file read request or new permission."""

    scope: Scope
    before: VersionPin
    after: VersionPin


@dataclass(frozen=True)
class RawRow:
    before_line: int | None
    after_line: int | None
    changes: tuple[str, ...]


@dataclass(frozen=True)
class ObjectDelta:
    object_id: str
    kind: str
    status: str
    before_line: int | None
    after_line: int | None
    fields: tuple[str, ...] = ()
    reason: str | None = None


@dataclass(frozen=True)
class DocumentDelta:
    document: Document
    raw_bytes: str = "UNKNOWN"
    row_order: str = "UNKNOWN"
    rows: tuple[RawRow, ...] = ()
    objects: tuple[ObjectDelta, ...] = ()
    business: str = "UNKNOWN"
    gaps: tuple[str, ...] = ()


@dataclass(frozen=True)
class Report:
    status: str = "UNKNOWN"
    documents: tuple[DocumentDelta, ...] = ()
    reasons: tuple[str, ...] = ()
    scope: str = "scoped_saved_records_and_supported_business_fields"
    authorizes_write: bool = False


_INVALID = (ArithmeticError, AttributeError, KeyError, OSError, RecursionError, TypeError, ValueError)
_MAX_BYTES = 16 * 1024 * 1024  # per capture, including the separate pin inventory
_MAX_DOCUMENT_BYTES = 8 * 1024 * 1024
_MAX_LINES = 4096  # exact raw row comparison; never disclose a truncated prefix
_MAX_DOCS = 32
_RECORD_KINDS = {"PCB", "SCH_PAGE"}
_TEXT_FIELDS = ("value", "x", "y")


class _Refusal(ValueError):
    pass


@dataclass(frozen=True)
class _TextSource:
    artifact: adapters.Artifact

    def read_text(self, encoding):
        return self.artifact.text()


@dataclass(frozen=True)
class _DocumentRead:
    ordered: dict
    active: dict
    tombstones: dict
    unresolved: set
    logical_uids: dict
    header_unknown: bool
    client: str
    licensed: original_index.OriginalLocation


def _text(value):
    return type(value) is str and bool(value) and value.strip() == value and value.isprintable()


def _document(value):
    return type(value) is Document and type(value.kind) is str and value.kind in _RECORD_KINDS and _text(value.uid)


def _scope(scope):
    return (type(scope) is Scope and _text(scope.project_id) and type(scope.documents) is tuple
            and 0 < len(scope.documents) <= _MAX_DOCS and all(map(_document, scope.documents))
            and len({doc.uid for doc in scope.documents}) == len(scope.documents))


def _profile(entry):
    root = jlc_adapter._object(entry.text())
    boards, pages = root["profile"]["pcbs"], root["profile"]["sheets"]
    if (root["format"] != "folder" or root["profile"].get("panels") or type(boards) is not dict
            or type(pages) is not dict or len(boards) != 1 or not pages
            or not all(map(_text, (*boards, *pages))) or not boards.keys().isdisjoint(pages)):
        raise ValueError
    return {Document("PCB", uid) for uid in boards} | {Document("SCH_PAGE", uid) for uid in pages}


def _copy_permission(permission):
    if (type(permission) is not original_index.OriginalGrant
            or type(permission.binding) is not original_index.OriginalBinding):
        raise _Refusal("authorization_unavailable")
    return original_index.OriginalGrant(
        permission.binding, permission.first_line, permission.last_line,
        permission.max_lines, permission.max_bytes, permission.allow_bytes)


def _version_permissions(pin, scope):
    """Freeze only the selected line permissions, without touching saved bytes."""
    if (type(pin) is not VersionPin or type(pin.originals) is not board_delta.SourceReview
            or type(pin.documents) is not tuple or len(pin.documents) > _MAX_DOCS
            or type(pin.originals.grants) is not dict):
        raise _Refusal("authorization_unavailable")
    review = pin.originals
    selected, seen = {}, set()
    for doc in pin.documents:
        if (type(doc) is not DocumentPin or not _document(doc.document)
                or doc.document not in scope.documents or doc.document in seen
                or type(doc.source) is not source_locator.Entry
                or type(doc.source.binding) is not original_index.OriginalBinding):
            raise _Refusal("authorization_unavailable")
        seen.add(doc.document)
        key = doc.source.binding.artifact_id
        selected[key] = _copy_permission(review.grants.get(key))
    if seen != set(scope.documents):
        raise _Refusal("authorization_unavailable")
    ranges = tuple((key, line.binding, line.first_line, line.last_line, line.max_lines,
                    line.max_bytes, line.allow_bytes) for key, line in sorted(selected.items()))
    # Inventory bytes are proven during the initial production read, not
    # during permission comparison. The separately reviewed inventory
    # binding is what determines its authority.
    inventory = pin.inventory
    if inventory is not None and type(inventory) is not adapters.Artifact:
        raise _Refusal("authorization_unavailable")
    descriptor = None if inventory is None else (inventory.location, inventory.encoding)
    key = (review.binding, review.frame_scope, review.whole_read, review.manifest,
           pin.documents, pin.objects, pin.inventory_access, descriptor, ranges)
    return replace(pin, originals=replace(review, grants=selected)), key


def _whole_scope(retained, review):
    # Keep the original byte budget before hashing, but do not inspect
    # any byte until the whole-read registry even covers these labels.
    if (type(review.whole_read) is not tuple
            or any(type(e) is not source_locator.Entry
                   or type(e.binding) is not original_index.OriginalBinding for e in review.whole_read)):
        return False
    expected = dict(review.binding.hashes)
    entries = {e.location: e.binding for e in review.whole_read}
    return (len(entries) == len(review.whole_read) == len(retained)
            and {file.location for file in retained} == entries.keys() == expected.keys()
            and all((pin.project_id, pin.revision, pin.sha256)
                    == (review.binding.project_id, review.binding.revision, expected[label])
                    for label, pin in entries.items()))


def _covers(permission, location):
    return (type(location) is original_index.OriginalLocation
            and type(permission) is original_index.OriginalGrant and permission.binding == location.binding
            and permission.first_line <= location.first_line <= location.last_line <= permission.last_line
            and location.last_line - location.first_line + 1 <= permission.max_lines
            and location.length <= permission.max_bytes)


def _disclosure_covered(pin, reviewed):
    return all(_covers(pin.originals.grants.get(row.licensed.binding.artifact_id), row.licensed)
               for row in reviewed.values())


def _bound(observation, pin, scope):
    if (type(pin) is not VersionPin or type(observation) is not adapters.Observation
            or observation.project_id != scope.project_id or observation.scope != jlc_adapter.GEOMETRY
            or observation.profile not in (jlc_adapter.StaticJLC.profile, jlc_adapter.CompositeJLC.profile)
            or observation.status not in ("READ", "UNKNOWN") or observation.action != "read"
            or observation.capability_evidence != observation.profile.evidence_for("read", observation.scope)
            or type(observation.related) is not tuple or len(observation.related) > _MAX_DOCS
            or type(pin.documents) is not tuple or len(pin.documents) != len(scope.documents)
            or type(pin.objects) is not tuple or len(pin.objects) > _MAX_DOCS * _MAX_LINES):
        raise ValueError
    retained = (observation.artifact, *observation.related)
    if (any(type(file) is not adapters.Artifact for file in retained)
            or type(pin.originals) is not board_delta.SourceReview
            or type(pin.originals.binding) is not jlc_adapter.Binding
            or observation.profile.tool_version != pin.originals.binding.editor):
        raise ValueError
    if (observation.project_id, observation.revision) != (pin.originals.binding.project_id,
                                                          pin.originals.binding.revision):
        raise _Refusal("capture_version_mismatch")
    if not _whole_scope(retained, pin.originals):
        raise _Refusal("authorization_unavailable")
    if sum(len(file.raw) for file in retained) > _MAX_BYTES:
        raise ValueError
    try:
        approvals = board_delta._admit_originals(observation, pin.originals)
    except board_delta._Unknown as refusal:
        if refusal.issue["code"] == "original_read_not_authorized":
            raise _Refusal("authorization_unavailable") from None
        raise
    manifest, grants = pin.originals.manifest, pin.originals.grants
    if (type(manifest) is not source_locator.Manifest or type(grants) is not dict
            or (manifest.project_id, manifest.revision) != (observation.project_id, observation.revision)):
        raise _Refusal("authorization_unavailable")
    manifested = {(entry.binding.artifact_id, entry.location): entry for entry in manifest.entries}
    authorities = {entry.location: entry for entry in pin.originals.whole_read}
    by_location = {artifact.location: artifact for artifact in observation.related}
    docs = {}
    for reviewed in pin.documents:
        if (type(reviewed) is not DocumentPin or not _document(reviewed.document)
                or reviewed.document not in scope.documents or reviewed.document in docs
                or type(reviewed.source) is not source_locator.Entry
                or authorities.get(reviewed.source.location) != reviewed.source
                or approvals.get(reviewed.source.location) != reviewed.source.binding
                or reviewed.source.location not in by_location):
            raise ValueError
        source = reviewed.source
        key = source.binding.artifact_id
        permission = grants.get(key)
        if (manifested.get((key, source.location)) != source
                or type(permission) is not original_index.OriginalGrant or permission.binding != source.binding):
            raise _Refusal("authorization_unavailable")
        docs[reviewed.document] = (by_location[source.location], permission)
    if len({file.location for file, _ in docs.values()}) != len(docs):
        raise ValueError
    objects, keys = {}, set()
    for link in pin.objects:
        if (type(link) is not ObjectPin or not _document(link.document) or link.document not in docs
                or not all(map(_text, (link.object_id, link.native_key, link.kind, link.generation)))
                or board.normalized(link.native_key) != link.native_key or type(link.present) is not bool
                or (link.logical_uid is not None and not _text(link.logical_uid))):
            raise ValueError
        key, native = (link.document, link.object_id), (link.document, link.native_key)
        if key in objects or native in keys:
            raise ValueError
        if link.tombstone is not None:
            ticket, client = link.tombstone
            if (type(link.tombstone) is not tuple or type(ticket) is not int
                    or ticket < 0 or not _text(client)):
                raise ValueError
        objects[key] = link
        keys.add(native)
    return docs, objects, _profile(observation.artifact)


def _logical(observation, pin, docs, declared):
    # StaticJLC's complete logical result is indispensable; do not build
    # an expected pin table from those same PAD_NET rows or drop a rejected
    # page to make an otherwise incomplete read look complete.
    inventory, access = pin.inventory, pin.inventory_access
    binding = pin.originals.binding
    if (docs.keys() != declared or len(docs) != len(observation.related)
            or type(inventory) is not adapters.Artifact or type(access) is not source_locator.Entry
            or inventory.location != access.location or access.location in dict(binding.hashes)
            or (access.binding.project_id, access.binding.revision) != (binding.project_id, binding.revision)
            or access.binding.artifact_id in {entry.binding.artifact_id for entry in pin.originals.whole_read}
            or len(inventory.raw) + sum(len(file.raw) for file in (
                observation.artifact, *observation.related)) > _MAX_BYTES
            or access.binding.sha256 != binding.pin_inventory_sha256
            or inventory.sha256 != access.binding.sha256):
        return {}
    actual = adapters.read(jlc_adapter.StaticJLC(binding, observation.related, inventory),
                           observation.artifact, jlc_adapter.LOGICAL,
                           project_id=observation.project_id, revision=observation.revision)
    if actual.status != "READ" or actual.logical is None:
        return {}
    return {(part.page_id, part.native_id): part for part in actual.logical.components if not part.instance}


def _document_rows(file, document, permission):
    # Existing byte-line locator and actual JLC native winner selection.
    if len(file.raw) > _MAX_DOCUMENT_BYTES:
        raise ValueError
    layout = original_index._layout(file.raw, file.encoding)
    if layout is None:
        raise ValueError
    codec, start, width, low = layout
    if (len(file.raw) - start) % width or not original_index._valid_encoding(file.raw, start, codec):
        raise ValueError
    bounds = original_index._line_bounds(file.raw, start, width, low, _MAX_LINES)
    if bounds is None:
        raise ValueError
    # A complete whole-doc byte/order delta needs permission for every
    # position it may expose. Do not compare or leak an ungranted suffix.
    licensed = original_index.locate_original(file, binding=permission.binding, first_line=1,
                                              last_line=len(bounds) - 1, authorization=permission,
                                              limits=original_index.IndexLimits(max_source_lines=_MAX_LINES))
    if licensed.location is None:
        raise ValueError
    evidence = jlc_adapter._Evidence()
    native, selected, _, headers = jlc_adapter._records(file, evidence, read_pad_nets=True, composite=True)
    if native != (document.kind, document.uid) or headers.keys() != {document.uid}:
        raise ValueError
    sequence, = emit.sections(_TextSource(file), document.kind, saved=True)
    if len(sequence) != len(bounds) - 1:
        raise ValueError  # unsupported line framing; never guess original numbers
    raw, rows, tombstones, active, types = {}, {}, {}, {}, {}
    client = sequence[0][1]["client"]
    for index, (head, body) in enumerate(sequence):
        kind = head["type"]
        key = ("document",) if index == 0 else ("record", board.normalized(head["id"]), head["ticket"], client)
        if key in raw or (index != 0 and kind == "DOCHEAD"):
            raise ValueError
        raw[key] = (index + 1, file.raw[bounds[index]:bounds[index + 1]])
        if index:
            rows[index + 1] = (key[1], kind, head, body)
            types.setdefault(key[1], set()).add(kind)
            if body is None:
                tombstones[key[1]] = max(tombstones.get(key[1], (-1, client)), (key[2], client))
    for record in evidence.records:
        number = int(record.locator.rsplit(":", 1)[1])
        key, kind, head, body = rows[number]
        if (key, kind, head["ticket"], client) != (record.native_id, record.kind, record.ticket, record.client):
            raise ValueError
        active[key] = (number, kind, head, body)
    # An ambiguous key must not be treated as absent (even if its older
    # parsed rows happened not to be selected).
    unresolved = (types.keys() - active.keys()) | {key for key, seen in types.items() if len(seen) != 1}
    header, body = sequence[0]
    extra_head = bool(header.keys() - {"type"} or body.keys() - {"docType", "uuid", "client"})
    attr_evidence = jlc_adapter._Evidence()
    attrs = jlc_adapter._attrs(selected, attr_evidence)
    uids = {} if attr_evidence.gaps else {row.source.native_id: attrs[row.source.native_id].get("Unique ID")
                                        for row in selected["COMPONENT"]}
    return _DocumentRead(raw, active, tombstones, unresolved, uids, extra_head, client, licensed.location)


def _raw_delta(old, new):
    common = old.keys() & new.keys()
    a = {key: index for index, key in enumerate(key for key in old if key in common)}
    b = {key: index for index, key in enumerate(key for key in new if key in common)}
    result = []
    for key in old.keys() | new.keys():
        if key not in old:
            result.append(RawRow(None, new[key][0], ("ADDED",)))
        elif key not in new:
            result.append(RawRow(old[key][0], None, ("REMOVED",)))
        else:
            flags = (("REORDERED",) if a[key] != b[key] else ()) + (
                ("BYTES_CHANGED",) if old[key][1] != new[key][1] else ())
            if flags:
                result.append(RawRow(old[key][0], new[key][0], flags))
    return ("UNCHANGED" if a == b else "CHANGED",
            tuple(sorted(result, key=lambda row: (row.before_line or 0, row.after_line or 0))))


def _state(link, doc, logical):
    if link is None:
        return None, None, None, "object_mapping_unavailable"
    found = doc.active.get(link.native_key)
    if (link.native_key in doc.unresolved or doc.tombstones.get(link.native_key) != link.tombstone
            or (found is not None and found[1] != link.kind)
            or link.present != (found is not None and found[3] is not None)):
        return None, None, None, "object_or_generation_unverified"
    if not link.present:
        return None, {}, False, None
    number, kind, header, body = found
    try:
        if kind == "TEXT" and link.document.kind == "SCH_PAGE":
            sch_scope._display_row(kind, body, "selected saved TEXT")
            # emit's row projection uses the ordinary JSON decoder. Limit
            # numeric comparison to exact integers instead of rounding floats.
            values = {key: body[key] for key in _TEXT_FIELDS
                      if key == "value" or type(body[key]) is int}
            unknown = set(body) - set(values) or len(values) != len(_TEXT_FIELDS)
        elif kind == "COMPONENT" and link.document.kind == "SCH_PAGE":
            part = logical[link.document.uid, link.logical_uid]
            if doc.logical_uids.get(link.native_key) != part.native_id:
                raise ValueError
            values = {"logical_uid": part.native_id, "display_ref": part.ref, "package": part.package, "pins": part.pins}
            # Logical fields do not cover other native component properties.
            unknown = bool(body.keys() - {"attrs"}
                           or body.get("attrs", {}).keys() - set(jlc_adapter._SCH_IDENTITY))
        else:
            raise ValueError
        return number, values, bool(unknown or header.keys() - {"type", "id", "ticket"}), None
    except _INVALID:
        return number, None, None, "business_projection_unverified"


def _rebuild(a, b, docs):
    if (a.native_key != b.native_key or a.generation == b.generation
            or b.tombstone is None or docs[0].client != docs[1].client
            or b.tombstone[1] != docs[1].client):
        return False
    ticket = b.tombstone[0]
    if ticket >= docs[1].active[b.native_key][2]["ticket"]:
        return False
    if a.present:
        # Only compare successive events under this *same* document-local
        # key and client. An older compacted tombstone does not prove a
        # new retirement between the reviewed live observations.
        return docs[0].active[a.native_key][2]["ticket"] < ticket
    return a.tombstone == b.tombstone  # previously observed absence of this generation


def _business(key, links, docs, logical) -> tuple[ObjectDelta, str | None]:
    """Return the object result and an independent business coverage gap."""
    a, b = links
    kind = (a or b).kind
    n, x, opaque_a, gap_a = _state(a, docs[0], logical[0])
    m, y, opaque_b, gap_b = _state(b, docs[1], logical[1])
    if a is None or b is None or (gap_a == "object_or_generation_unverified"
                                or gap_b == "object_or_generation_unverified") or a.kind != b.kind:
        gap = "object_or_generation_unverified"
        return ObjectDelta(key, kind, "UNKNOWN", n, m, reason=gap), gap
    projection_gap = ("business_projection_unverified" if gap_a or gap_b else
                      "outside_supported_business_fields" if opaque_a or opaque_b else None)
    if b.present and ((a.present and (a.generation, a.tombstone) != (b.generation, b.tombstone))
                      or (not a.present and a.tombstone is not None)):
        if _rebuild(a, b, docs):
            # This reason is positive evidence for identity, not a coverage
            # gap. Independently missing business fields still limit the review.
            return ObjectDelta(key, kind, "REBUILT", n, m, reason="different_reviewed_generation"), projection_gap
        gap = "generation_continuity_unverified"
        return ObjectDelta(key, kind, "UNKNOWN", n, m, reason=gap), gap
    if gap_a or gap_b:
        return ObjectDelta(key, kind, "UNKNOWN", n, m, reason=projection_gap), projection_gap
    if a.present != b.present:
        status, fields = ("ADDED" if b.present else "REMOVED"), tuple(sorted(x.keys() | y.keys()))
    else:
        fields = tuple(sorted(field for field in x.keys() & y.keys() if x[field] != y[field]))
        status = "CHANGED" if fields else "UNKNOWN" if projection_gap else "UNCHANGED"
    return ObjectDelta(key, kind, status, n, m, fields, projection_gap), projection_gap


def _admitted_documents(sources):
    reviewed = {}
    for key, (file, access) in sources.items():
        try:
            reviewed[key] = _document_rows(file, key, access)
        except _INVALID:
            continue
    return reviewed


def _one(document, first, last, old, new, links, logical):
    # Do not present even byte equality as that document's result unless
    # both whole line sequences are licensed and the ownership is proven.
    if old is None or new is None:
        return DocumentDelta(document, gaps=("document_or_record_sequence_unverified",))
    bytes_state = "UNCHANGED" if first.raw == last.raw else "CHANGED"
    order, raw = _raw_delta(old.ordered, new.ordered)
    ids = {key[1] for mapping in links for key in mapping if key[0] == document}
    assessed = tuple(_business(key, tuple(mapping.get((document, key)) for mapping in links),
                               (old, new), logical) for key in sorted(ids))
    objects = tuple(obj for obj, _ in assessed)
    covered = [{row.native_key for row in mapping.values() if row.document == document} for mapping in links]
    unmapped = any(view.active.keys() - known or view.unresolved for view, known in zip((old, new), covered, strict=True))
    gaps = (("unmapped_or_ambiguous_rows",) if unmapped else ()) + (
        ("uninterpreted_document_header",) if old.header_unknown or new.header_unknown else ())
    # Other object gaps are already exposed as the corresponding reasons.
    # A rebuilt object's reason explains the generation change instead.
    gaps += tuple(sorted({gap for obj, gap in assessed if obj.status == "REBUILT" and gap is not None}))
    business = ("UNKNOWN" if gaps or any(gap is not None for _, gap in assessed) else
                "CHANGED" if any(o.status != "UNCHANGED" for o in objects) else "UNCHANGED")
    return DocumentDelta(document, bytes_state, order, raw, objects, business, gaps)


def compare(before: adapters.Observation, after: adapters.Observation, scope: Scope, *, authorize) -> Report:
    """Review retained observations without reading paths or issuing authority.

    Both sides require current whole-source approval and current disclosure
    permission covering the selected original line sequence, independent of
    the candidate observation. The callback is checked again before release; no
    grants are cached and this is not an atomic external revocation protocol.
    """
    def grant():
        try:
            permitted = authorize(scope)
            if type(permitted) is not Grant or not _scope(permitted.scope) or permitted.scope != scope:
                return None
            a, a_key = _version_permissions(permitted.before, scope)
            b, b_key = _version_permissions(permitted.after, scope)
            return Grant(scope, a, b), (a_key, b_key)
        except Exception:
            return None

    if not _scope(scope):
        return Report(reasons=("scope_unverified",))
    unavailable = Report(reasons=("authorization_unavailable",))
    first = grant()
    if first is None:
        return unavailable
    permit, frozen = first
    old, new = {}, {}
    try:
        a, a_objects, a_declared = _bound(before, permit.before, scope)
        b, b_objects, b_declared = _bound(after, permit.after, scope)
        if before.revision == after.revision:
            raise _Refusal("distinct_versions_required")
        if not set(scope.documents) <= a_declared & b_declared:
            raise ValueError
        old, new = _admitted_documents(a), _admitted_documents(b)
        # Do not let hidden/partial rows influence a public cross-document
        # endpoint projection, even if whole inspection rights were supplied.
        logical = (_logical(before, permit.before, a, a_declared),
                   _logical(after, permit.after, b, b_declared)) if old.keys() == a.keys() and new.keys() == b.keys() else ({}, {})
        docs = tuple(_one(doc, a[doc][0], b[doc][0], old.get(doc), new.get(doc),
                          (a_objects, b_objects), logical) for doc in sorted(scope.documents))
        status = ("UNKNOWN" if any(d.business == "UNKNOWN" for d in docs) else
                  "CHANGED" if any(d.business == "CHANGED" for d in docs) else "UNCHANGED")
        result = Report(status, docs)
    except _Refusal as refusal:
        result = Report(reasons=(str(refusal),))
    except _INVALID:
        result = Report(reasons=("independent_version_or_source_unverified",))
    latest = grant()
    if latest is None or latest[1] != frozen:
        return unavailable
    live, _ = latest
    # Check the actual licensed spans from the first read on both sides.
    # This rechecks values without another index or original read.
    if (not _disclosure_covered(permit.before, old) or not _disclosure_covered(permit.after, new)
            or not _disclosure_covered(live.before, old) or not _disclosure_covered(live.after, new)):
        return unavailable
    return result
