"""Bind a permitted opaque diagnostic to a currently permitted original line."""

from dataclasses import dataclass, field

from . import adapters, jlc_adapter, opaque_impact, original_index, source_locator


@dataclass(frozen=True)
class Origin:
    """Independent native target and genuine, single-document source read.

    The trusted holder supplies a read of the same project entry and target
    Artifact as the diagnostic, with only the target among related artifacts.
    The target's native document and effective record are checked on the
    approved original, not inferred from the diagnostic or the file label.
    The legacy handle does not affect selection or authorize disclosure.
    This is not an issuer, signature, or whole-original/line grant.
    """

    handle: str = field(repr=False)  # legacy lookup metadata, never a public handle
    read: adapters.Observation = field(repr=False)
    entry: source_locator.Entry = field(repr=False)
    document_kind: str = field(repr=False)
    document_id: str = field(repr=False)
    record: adapters.RecordSource = field(repr=False)
    line: int = field(repr=False)


@dataclass(frozen=True)
class WholeRead:
    """Current whole-target permission from the trusted access holder.

    A source manifest entry or a record's line grant cannot substitute for
    this capability on the exact retained source read. The caller retains
    and refreshes it separately from the submitted origin/lookup mapping.
    """

    read: adapters.Observation = field(repr=False)
    entry: source_locator.Entry = field(repr=False)


@dataclass(frozen=True)
class ProjectHost:
    """Current independent ownership review and whole-project-entry read right.

    The trusted holder pins the actual entry and the unique intended target
    for this native UUID/domain on the retained scoped read, irrespective of
    the submitted Origin or diagnostic. This is not a directory or sibling
    document grant. The entry and target bytes must separately agree with it.
    """

    read: adapters.Observation = field(repr=False)
    entry: source_locator.Entry = field(repr=False)
    target: source_locator.Entry = field(repr=False)
    document_kind: str = field(repr=False)
    document_id: str = field(repr=False)


@dataclass(frozen=True)
class Line:
    handle: str  # exact public token released by opaque_impact.review
    number: int


@dataclass(frozen=True)
class Jump:
    status: str
    reason: str
    line: Line | None = None


_UNKNOWN = Jump("UNKNOWN", "source_unavailable")


def _record_key(record):
    if (type(record) is not adapters.RecordSource
            or type(record.ticket) is not int or record.ticket < 0):
        return None
    fields = record.kind, record.native_id, record.locator, record.client
    if not all(type(value) is str and value.strip() for value in fields):
        return None
    return (*fields, record.ticket)


def _exact_record(rows, key):
    if type(rows) is not tuple:
        return False
    # RecordSource's ordinary dataclass equality is not a valid
    # admission rule: e.g. True, 1.0 and Decimal(1) compare equal to 1.
    locator = key[2]
    matches = tuple(row for row in rows if (type(row) is adapters.RecordSource
                    and type(row.locator) is str and row.locator == locator))
    return len(matches) == 1 and _record_key(matches[0]) == key


def _current_diagnostic(request, token, grant):
    if (type(request) is not opaque_impact.Request or type(grant) is not opaque_impact.ReadGrant
            or not opaque_impact._token(token) or request.scope != grant.read_scope):
        return None
    visible, = opaque_impact.review((request,), current_access=(grant,))["items"]
    if not any(item["token"] == token for item in visible["sources"]):
        return None
    return next((item.evidence for item in grant.sources if item.token == token), None)


def _source(request, origin):
    diagnostic = request.observation
    source = origin.read
    binding = origin.entry.binding
    if (type(source) is not adapters.Observation or source.status not in ("READ", "UNKNOWN")
            or (source.project_id, source.revision, source.scope) !=
            (binding.project_id, binding.revision, request.scope)
            or (diagnostic.project_id, diagnostic.revision, diagnostic.scope) !=
            (source.project_id, source.revision, source.scope)
            or source.action != "read" or diagnostic.action != "read"
            or source.profile != diagnostic.profile
            or source.profile not in (jlc_adapter.StaticJLC.profile, jlc_adapter.CompositeJLC.profile)
            or source.capability_evidence != source.profile.evidence_for(source.action, source.scope)
            or source.capability_evidence is None
            or source.artifact is not diagnostic.artifact
            or type(source.related) is not tuple or len(source.related) != 1
            or type(diagnostic.related) is not tuple):
        return None
    original, = source.related
    # An immutable retained handle must be shared by both reads. Do not read,
    # hash, match labels on, or count the other document's originals.
    if (type(original) is not adapters.Artifact or original is source.artifact
            or original.location != origin.entry.location
            or not any(candidate is original for candidate in diagnostic.related)):
        return None
    return original


def _project_owns(original, origin, host, limits):
    if (type(host) is not ProjectHost or host.read is not origin.read
            or type(host.target) is not source_locator.Entry or host.target != origin.entry
            or type(host.entry) is not source_locator.Entry
            or type(host.document_kind) is not str or type(host.document_id) is not str
            or (host.document_kind, host.document_id) != (origin.document_kind, origin.document_id)):
        return False
    target, reviewed = origin.entry.binding, host.entry.binding
    entry = origin.read.artifact
    if (type(entry) is not adapters.Artifact
            or (reviewed.project_id, reviewed.revision) != (target.project_id, target.revision)
            or reviewed.artifact_id == target.artifact_id
            or entry.location != host.entry.location or entry.location == origin.entry.location
            or max(len(entry.raw), len(original.raw)) > limits.max_source_bytes
            or original.sha256 != target.sha256 or entry.sha256 != reviewed.sha256):
        return False
    # Both approved originals must match their exact pins before either
    # is decoded. These are retained bytes, not another disk lookup.
    # The folder profile is an independently pinned original in its own
    # scope. Reuse JLC's exact JSON decoder and documented single-board
    # declarations, without walking the declared sheets or adjacent files.
    root = jlc_adapter._object(entry.text())
    profile = root["profile"]
    boards, sheets = profile["pcbs"], profile["sheets"]
    if (root["format"] != "folder" or profile.get("panels")
            or type(boards) is not dict or len(boards) != 1
            or type(sheets) is not dict or not sheets or not boards.keys().isdisjoint(sheets)):
        return False
    adapters._text(*boards, *sheets)
    expected = boards if host.document_kind == "PCB" else sheets
    return host.document_id in expected


def _native_record(original, origin, fact, record_key):
    record = origin.record
    if (type(fact) not in (adapters.Opaque, adapters.Gap)
            or (fact.native_id, fact.locator) != (record.native_id, record.locator)
            or (type(fact) is adapters.Opaque and fact.kind != record.kind)):
        return False
    evidence = jlc_adapter._Evidence()
    result = jlc_adapter._records(original, evidence, read_pad_nets=origin.read.scope == jlc_adapter.LOGICAL,
                                  composite=True)
    if result is None:
        return False
    doc, _, _, _ = result
    if (doc != (origin.document_kind, origin.document_id)
            or not _exact_record(tuple(evidence.records), record_key)
            or any(o.kind.endswith("/DOCHEAD") or o.reason == "unscoped_native_record" for o in evidence.opaque)):
        return False
    # Only a producer's own exact, line-backed primary-record diagnostic
    # re-attested by the scoped parser can identify a document here. A bare
    # missing-pin locator, an unmatched semantic gap or a library-only opaque
    # descriptor (no effective RecordSource with doc ownership) is insufficient.
    rows = evidence.opaque if type(fact) is adapters.Opaque else evidence.gaps
    return rows.count(fact) == 1


def locate(request: opaque_impact.Request, token: str, *,
           diagnostic_access: opaque_impact.ReadGrant | None = None,
           origin: Origin | None = None,
           whole_read: WholeRead | None = None,
           project_host: ProjectHost | None = None,
           original_access: original_index.OriginalGrant | None = None,
           limits: original_index.IndexLimits = original_index.IndexLimits()) -> Jump:
    """Locate one proven source row without returning bytes, paths or digests.

    The trusted in-process caller supplies *current*, separate authorities:
    the diagnostic grant, whole-target work permission, exact target-line
    authorization, and a separate project host/whole-entry authorization.
    None can be minted from the request or candidate bytes. Revocation is
    represented by withholding the relevant current grant; no previously
    seen approval is refreshed or reused here. Neither entry nor target
    is decoded under a line-only or diagnostic-only grant. Other originals
    are not re-read; this does not attest project-wide inventory completeness.
    """
    if (type(origin) is not Origin or type(origin.entry) is not source_locator.Entry
            or type(origin.document_kind) is not str or origin.document_kind not in ("PCB", "SCH_PAGE")
            or type(project_host) is not ProjectHost
            or type(origin.document_id) is not str or not origin.document_id.strip()
            or type(whole_read) is not WholeRead or whole_read.read is not origin.read
            or whole_read.entry != origin.entry
            or type(original_access) is not original_index.OriginalGrant
            or original_access.binding != origin.entry.binding
            or type(origin.line) is not int or not original_access.first_line <= origin.line <= original_access.last_line
            or type(limits) is not original_index.IndexLimits):
        return _UNKNOWN
    record_key = _record_key(origin.record)
    if record_key is None:
        return _UNKNOWN

    try:
        fact = _current_diagnostic(request, token, diagnostic_access)
        if fact is None:
            return _UNKNOWN
        original = _source(request, origin)
        if (original is None
                or not _exact_record(origin.read.records, record_key)
                or not _exact_record(request.observation.records, record_key)
                or not _project_owns(original, origin, project_host, limits)):
            return _UNKNOWN
        binding = origin.entry.binding
        manifest = source_locator.Manifest(binding.project_id, binding.revision, (origin.entry,))
        result = source_locator.locate(origin.read, origin.record, manifest=manifest,
                                       grants={binding.artifact_id: original_access}, include_bytes=False, limits=limits)
        line = result.location
        if (result.gap is not None or result.content is not None or line is None
                or (line.binding, line.first_line, line.last_line) != (binding, origin.line, origin.line)
                or not _native_record(original, origin, fact, record_key)):
            return _UNKNOWN
        return Jump("LOCATED", "verified_original_line", Line(token, line.first_line))
    except (ArithmeticError, AttributeError, IndexError, KeyError, RecursionError, TypeError, ValueError):
        return _UNKNOWN
