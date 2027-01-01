"""A22: exact local folder-file observation, not a board or client verdict.

Only paths selected by the caller are opened. The optional retained identity
is compared, never derived here or presented as a new grant. The first slice
does not project frame-backed geometry or infer any connectivity.
"""
from collections import Counter
from dataclasses import asdict, dataclass, field, replace
from hashlib import sha256
from pathlib import Path, PurePosixPath
import re
import stat

from . import _device_preserve, jlc_adapter, project, sch_scope
from .pcb_preflight import _ident, _is_link, _read
from .source_checks import Source


IDENTITY_FORMAT = "forgepcb.native-files-identity/1"
INSPECTION_FORMAT = "forgepcb.native-files-inspection/1"
_SUFFIX = {"ENTRY": ".eprj3", "SCHEMATIC": ".esch2", "PCB": ".epcb2"}
_SELECTED_SUFFIX = {**_SUFFIX, "PANEL": ".epan2"}
_PAGE_LIMIT = 32
_FILE_LIMIT = 16 * 1024 * 1024
_SET_LIMIT = 32 * 1024 * 1024
_RECORD_LIMIT = 32 * 1024
_GAP_LIMIT = 40
_DEVICE_REF_LIMIT = 4
_HIDDEN_DEVICE_GROUP_LIMIT = 4
_DEVICE_REF_KEY = re.compile(r'[A-Za-z0-9_.$@-][A-Za-z0-9_.$@:-]{0,179}')
_ERRORS = (OSError, ValueError, TypeError, AttributeError, KeyError, ArithmeticError, RecursionError)
_STRUCTURE_GAPS = {"duplicate_document_uuid", "multiple_primary_documents"}
_EMBEDDED_LIBRARY_TYPES = frozenset(("DEVICE", "FOOTPRINT", "SYMBOL"))
_PRIMARY_DOCUMENT_TYPES = frozenset(("SCH_PAGE", "PCB"))
# DEVICE selection and other document roles have separate trust contracts.
_RETAINABLE_LIBRARY_TYPES = frozenset(("SYMBOL", "FOOTPRINT"))
_UNVERIFIED = ("frame_geometry", "electrical_connectivity", "assembly", "drc", "client_save")


@dataclass(frozen=True)
class NativeFileSet:
    entry: Path
    pages: tuple[Path, ...]
    pcb: Path
    # Explicit, ordinary-only empty panel carrier; never part of retained identity.
    panels: tuple[Path, ...] = ()


@dataclass(frozen=True)
class ExpectedNativeFile:
    relative_path: str
    role: str
    document_id: str | None
    sha256: str


@dataclass(frozen=True)
class NativeFileIdentity:
    project_id: str
    revision: str
    project_name: str
    files: tuple[ExpectedNativeFile, ...]

    def __post_init__(self):
        if (not all(_label(v) for v in (self.project_id, self.revision, self.project_name))
                or type(self.files) is not tuple or not 3 <= len(self.files) <= _PAGE_LIMIT + 2
                or not all(_valid_expected(row) for row in self.files)):
            raise ValueError("invalid retained identity")
        roles = [row.role for row in self.files]
        paths = {row.relative_path.casefold() for row in self.files}
        ids = {row.document_id for row in self.files}
        if roles.count("ENTRY") != 1 or roles.count("PCB") != 1 or roles.count("SCHEMATIC") < 1 or (
                len(paths) != len(self.files) or len(ids) != len(self.files)):
            raise ValueError("invalid retained identity scope")


@dataclass(frozen=True)
class EmbeddedLibraryOccurrence:
    """Independent registration of the declaration present at one source line."""

    carrier: ExpectedNativeFile
    line: int
    source: Source


@dataclass(frozen=True)
class RetainedEmbeddedLibrary:
    """One authority's independently retained original, not a cut-derived digest."""

    document_type: str
    document_id: str
    source: Source
    original: bytes = field(repr=False)
    occurrences: tuple[EmbeddedLibraryOccurrence, ...]


@dataclass(frozen=True)
class EmbeddedLibraryAuthority:
    """Trusted local owner evidence scoped to the exact independently pinned cut.

    This is not a JSON/host grant. Matching file, role and original verifies an
    existing issuer's association; the inspector never issues an association.
    """

    identity: NativeFileIdentity
    declarations: tuple[RetainedEmbeddedLibrary, ...]
    root_entity: tuple[int, ...]
    carrier_entities: tuple[tuple[str, tuple[int, ...]], ...]


@dataclass(frozen=True)
class NativeFile:
    relative_path: str
    role: str
    document_id: str | None
    sha256: str
    data: bytes = field(repr=False)


@dataclass(frozen=True)
class NativeFileSnapshot:
    """Captured bytes for later pure consumers; has no filesystem locators."""
    project_name: str
    entry: NativeFile
    pages: tuple[NativeFile, ...]
    pcb: NativeFile
    observed_fingerprint: str
    matched_identity: NativeFileIdentity | None


@dataclass(frozen=True)
class NativeFileFact:
    relative_path: str
    role: str
    document_id: str | None
    sha256: str
    size_bytes: int


@dataclass(frozen=True)
class NativeDocumentOrigin:
    file: str
    line: int
    record_type: str
    document_type: str | None
    object_id: str | None


@dataclass(frozen=True)
class NativeReferenceOrigin:
    file: str
    line: int
    document_id: str
    document_type: str
    record_type: str
    object_id: str


@dataclass(frozen=True)
class NativeDeviceReference:
    component: NativeReferenceOrigin
    attribute: NativeReferenceOrigin


@dataclass(frozen=True)
class NativeDeviceReferenceDiagnostic:
    state: str
    candidate_total: int
    candidate_omitted: int
    total: int
    omitted: int
    references: tuple[NativeDeviceReference, ...]
    scope: str = "saved_schematic_attr_device"
    selected_library: None = None


@dataclass(frozen=True)
class NativeHiddenDeviceGroup:
    object_id: str
    sources: tuple[NativeDocumentOrigin, ...]
    device_reference: NativeDeviceReferenceDiagnostic
    section_byte_relation: str | None = None


@dataclass(frozen=True)
class NativeHiddenDeviceReferences:
    groups_total: int
    groups_omitted: int
    references_total: int
    references_omitted: int
    items: tuple[NativeHiddenDeviceGroup, ...]
    scope: str = "hidden_shared_device_uuid_candidates"


@dataclass(frozen=True)
class NativeProfileField:
    pointer: str
    expected_type: str
    actual_type: str


@dataclass(frozen=True)
class NativeFilesGap:
    reason: str
    location: str | None
    object_id: str | None
    next_step: str
    severity: str | None = None
    sources: tuple[NativeDocumentOrigin, ...] = ()
    fields: tuple[NativeProfileField, ...] = ()
    conflict_kind: str | None = None
    section_byte_relation: str | None = None
    device_reference: NativeDeviceReferenceDiagnostic | None = None

    def record(self):
        row = asdict(self)
        for key in ("severity", "sources", "fields", "conflict_kind", "section_byte_relation", "device_reference"):
            if not row[key]:
                del row[key]
        return row


@dataclass(frozen=True)
class NativeGapCounts:
    total: int
    omitted: int
    blocking_total: int
    blocking_omitted: int


@dataclass(frozen=True)
class NativeFilesReport:
    state: str
    identity_state: str
    project_name: str | None = None
    expected_project_id: str | None = None
    expected_revision: str | None = None
    observed_fingerprint: str | None = None
    files: tuple[NativeFileFact, ...] = ()
    supported_domains: tuple[str, ...] = ()
    gaps: tuple[NativeFilesGap, ...] = ()
    format: str = INSPECTION_FORMAT
    consumers: dict | None = None
    native_gap_counts: NativeGapCounts | None = None
    duplicate_document_counts: dict | None = None
    hidden_device_references: NativeHiddenDeviceReferences | None = None
    saved_font_diagnostic: dict | None = None

    def record(self):
        output = asdict(self)
        if self.consumers is None:
            output.pop("consumers")
        if self.native_gap_counts is None:
            output.pop("native_gap_counts")
        if self.duplicate_document_counts is None:
            output.pop("duplicate_document_counts")
        if self.hidden_device_references is None:
            output.pop("hidden_device_references")
        else:
            for item in output["hidden_device_references"]["items"]:
                if item["section_byte_relation"] is None:
                    item.pop("section_byte_relation")
        if self.saved_font_diagnostic is None:
            output.pop("saved_font_diagnostic")
        output["gaps"] = tuple(gap.record() for gap in self.gaps)
        return output


class _Stop(ValueError):
    def __init__(self, reason, location=None, object_id=None, next_step="select_explicit_folder_files", **details):
        self.gap = NativeFilesGap(reason, location, object_id, next_step, **details)


def _label(value):
    return (type(value) is str and 1 <= len(value) <= 180 and value.strip() == value
            and not any(ord(c) < 32 or ord(c) == 127 or 0xd800 <= ord(c) <= 0xdfff for c in value))


def _relative(value):
    if not _label(value) or any(c in value for c in ('\\', ':', '<', '>', '"', '|', '*', '?')):
        return False
    path = PurePosixPath(value)
    return (not path.is_absolute() and path.parts and ".." not in path.parts and path.as_posix() == value
            and all(not part.endswith((" ", ".")) for part in path.parts))


def _valid_expected(row):
    return (type(row) is ExpectedNativeFile and type(row.role) is str and row.role in _SUFFIX
            and _relative(row.relative_path) and row.relative_path.lower().endswith(_SUFFIX[row.role])
            and ((row.role == "ENTRY" and row.document_id is None and "/" not in row.relative_path)
                 or (row.role != "ENTRY" and _label(row.document_id)))
            and type(row.sha256) is str and re.fullmatch(r"[0-9a-f]{64}", row.sha256) is not None)


def decode_identity(raw: bytes) -> NativeFileIdentity:
    """Strict JSON for an independent input, not a producer of identity records."""
    if type(raw) is not bytes or not 1 <= len(raw) <= _RECORD_LIMIT:
        raise ValueError("invalid retained identity")
    doc = jlc_adapter._object(jlc_adapter.artifact(raw, location="identity").text())
    if (set(doc) != {"format", "project_id", "revision", "project_name", "files"}
            or doc["format"] != IDENTITY_FORMAT or type(doc["files"]) is not list):
        raise ValueError("invalid retained identity")
    try:
        return NativeFileIdentity(doc["project_id"], doc["revision"], doc["project_name"],
                                  tuple(ExpectedNativeFile(**row) for row in doc["files"]))
    except TypeError:
        raise ValueError("invalid retained identity") from None


def _absolute(path):
    if not isinstance(path, Path) or ".." in path.parts:
        raise _Stop("invalid_selected_path")
    return path.absolute()


def _selected(files):
    if type(files) is not NativeFileSet or type(files.pages) is not tuple or not 1 <= len(files.pages) <= _PAGE_LIMIT:
        raise _Stop("explicit_page_set_required")
    if type(files.panels) is not tuple or len(files.panels) > 1:
        raise _Stop("exactly_one_explicit_panel_supported")
    root = _absolute(files.entry).parent
    result = {}
    for role, path in (("ENTRY", files.entry), ("PCB", files.pcb), *(("SCHEMATIC", p) for p in files.pages),
                       *(("PANEL", p) for p in files.panels)):
        path = _absolute(path)
        if not path.is_relative_to(root):
            raise _Stop("outside_project_folder")
        name = path.relative_to(root).as_posix()
        if not _relative(name) or path.suffix.lower() != _SELECTED_SUFFIX[role]:
            raise _Stop("unexpected_file_kind", name if _relative(name) else None)
        if name.casefold() in {key.casefold() for key in result}:
            raise _Stop("duplicate_selected_path", name)
        result[name] = role
    return root, dict(sorted(result.items()))


def _stamp(root, name, *, limit):
    path = root / name
    parents = {}
    try:
        for parent in reversed(path.parents):
            info = parent.lstat()
            if _is_link(info) or not stat.S_ISDIR(info.st_mode):
                raise _Stop("linked_or_invalid_directory", name)
            parents[parent] = _ident(info)
        info = path.lstat()
        if _is_link(info) or not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise _Stop("linked_or_nonregular_file", name)
        if not 1 <= info.st_size <= limit:
            raise _Stop("file_size_outside_static_scope", name)
    except FileNotFoundError:
        raise _Stop("missing_explicit_file", name) from None
    except OSError:
        raise _Stop("explicit_file_unavailable", name) from None
    return (parents[root], tuple(parents.values()), _ident(info),
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _selected_bytes(root, name, stamp, *, limit):
    try:
        if _stamp(root, name, limit=limit) != stamp:
            raise _Stop("file_set_drifted", name, next_step="reopen_same_complete_file_set")
        raw = _read(root, name, stamp[0])
        if len(raw) != stamp[3] or _stamp(root, name, limit=limit) != stamp:
            raise _Stop("file_set_drifted", name, next_step="reopen_same_complete_file_set")
        return raw
    except _Stop:
        raise
    except (OSError, ValueError):
        raise _Stop("file_set_drifted", name, next_step="reopen_same_complete_file_set") from None


def _profile_fields(doc):
    # Describe only already-parsed entry fields required to be JSON objects.
    # No UUID or semantic equivalence can be inferred from a wrong type.
    if type(doc) is not dict:
        return ()
    kinds = {dict: "object", list: "array", str: "string", bool: "boolean",
             int: "number", type(None): "null"}

    def field(container, key, pointer):
        if key not in container:
            return NativeProfileField(pointer, "object", "missing")
        kind = type(container[key])
        if kind is not dict:
            return NativeProfileField(pointer, "object", kinds.get(kind, "number"))
        return None

    profile = field(doc, "profile", "#/profile")
    if profile is not None:
        return (profile,)
    return tuple(issue for key in ("pcbs", "sheets")
                 if (issue := field(doc["profile"], key, "#/profile/" + key)) is not None)


def _profile_with_selected_panel(entry, *, explicit_panel=False):
    doc = None
    try:
        doc = jlc_adapter._object(jlc_adapter.artifact(entry.data, location=entry.relative_path).text())
        profile = doc["profile"]
        boards, pages = profile["pcbs"], profile["sheets"]
        if (doc["format"] != "folder" or (profile.get("panels") and not explicit_panel) or not _label(doc["name"])
                or type(boards) is not dict or type(pages) is not dict or not 1 <= len(pages) <= _PAGE_LIMIT
                or not all(_label(uid) for uid in (*boards, *pages))):
            raise ValueError
        panels = profile.get("panels") if explicit_panel else {}
        if explicit_panel:
            if type(panels) is not dict or len(panels) != 1:
                raise ValueError
            (panel_id, meta), = panels.items()
            if (not _label(panel_id) or type(meta) is not dict or set(meta) != {"uuid", "title", "zIndex"}
                    or meta["uuid"] != panel_id or not _label(meta["title"]) or meta["zIndex"] is not None):
                raise ValueError
    except _ERRORS:
        fields = _profile_fields(doc)
        location = entry.relative_path + (fields[0].pointer if fields else "")
        raise _Stop("invalid_folder_profile", location, severity="BLOCKING", fields=fields) from None
    if len(boards) != 1:
        next_step = ("select_current_independently_retained_board_and_document_roles"
                     if len(boards) > 1 else "select_explicit_folder_files")
        raise _Stop("exactly_one_declared_pcb_required", entry.relative_path + "#/profile/pcbs",
                    next_step=next_step)
    if boards.keys() & pages.keys() or panels.keys() & (boards.keys() | pages.keys()):
        raise _Stop("duplicate_declared_document_id", entry.relative_path + "#/profile")
    declared = ({("PCB", uid) for uid in boards} | {("SCHEMATIC", uid) for uid in pages}
                | {("PANEL", uid) for uid in panels})
    return doc["name"], declared, panels


def _profile(entry):
    """Keep the existing two-value profile contract for non-PANEL consumers."""
    name, declared, _ = _profile_with_selected_panel(entry)
    return name, declared


def _empty_panel(row, declared):
    """Observe only the evidenced DOCHEAD + singleton META empty-panel grammar.

    The caller's selected bytes are already fenced. No placement, geometry,
    panel references or library/electrical evidence is admitted by this role.
    """
    location = row.relative_path
    try:
        text = jlc_adapter.artifact(row.data, location=location).text()
        lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
        reached = [(line, raw) for line, raw in enumerate(lines, 1) if raw.strip()]
        if len(reached) != 2:
            raise ValueError
        decoded = []
        for line, raw in reached:
            location = f"{row.relative_path}:{line}"
            h, sep, body = raw.partition("||")
            if not sep or (not body.endswith("|") and (line != len(lines) or not body.endswith("}"))):
                raise ValueError
            head, data = jlc_adapter._object(h), jlc_adapter._object(body.removesuffix("|"))
            if type(head.get("ticket")) is not int or head["ticket"] < 0:
                raise ValueError
            decoded.append((head, data))
        (header, doc), (meta_header, meta) = decoded
        location = f"{row.relative_path}:{reached[0][0]}"
        if (set(header) != {"type", "ticket"} or header["type"] != "DOCHEAD"
                or doc.get("docType") != "PANEL" or not _label(doc.get("uuid")) or not _label(doc.get("client"))
                or set(doc) - {"docType", "uuid", "client", "updateTime", "version", "editVersion", "user"}
                or ("updateTime" in doc and (type(doc["updateTime"]) is not int or doc["updateTime"] < 0))
                or any(key in doc and not _label(doc[key]) for key in ("version", "editVersion"))
                or ("user" in doc and (type(doc["user"]) is not dict or set(doc["user"]) != {"uuid"}
                                      or not _label(doc["user"]["uuid"])))):
            raise ValueError
        uid = doc["uuid"]
        if uid not in declared:
            raise _Stop("unexpected_or_duplicate_document", location, uid,
                        "select_matching_declared_document", severity="BLOCKING")
        location = f"{row.relative_path}:{reached[1][0]}"
        if (set(meta_header) != {"type", "ticket", "id"} or meta_header["type"] != "META"
                or meta_header["id"] != "META" or meta_header["ticket"] != header["ticket"]
                or meta != {"title": declared[uid]["title"], "zIndex": None}):
            raise ValueError
        return uid, f"{row.relative_path}:{reached[0][0]}"
    except _Stop:
        raise
    except _ERRORS:
        raise _Stop("invalid_empty_panel_document", location, severity="BLOCKING") from None


def _origin(header):
    domain, uid, where = header
    file, _, line = where.rpartition(":")
    return NativeDocumentOrigin(file, int(line), "DOCHEAD",
                                domain if _label(domain) else None, uid if _label(uid) else None)


def _uuid_conflict_kind(first, second):
    if first.file == second.file:
        return "same_file"
    if None in (first.document_type, second.document_type):
        return "other_document_type"
    if first.document_type != second.document_type:
        return "different_document_type"
    if first.document_type in _EMBEDDED_LIBRARY_TYPES:
        return "shared_embedded_library"
    if first.document_type in _PRIMARY_DOCUMENT_TYPES:
        return "primary_document"
    return "other_document_type"


def _document_conflict(reason, first, second, *, next_step="select_matching_declared_document"):
    sources = _origin(first), _origin(second)
    return NativeFilesGap(reason, second[2], second[1], next_step,
                          severity="BLOCKING", sources=sources,
                          conflict_kind=_uuid_conflict_kind(*sources) if reason == "duplicate_document_uuid"
                          else None)


def _physical_line_starts(artifact):
    data = artifact.raw
    # Exclude the file encoding marker, not any native row or line ending.
    if artifact.encoding != "utf-16":
        yield 3 if artifact.encoding == "utf-8-sig" else 0
        for ending in re.finditer(br"\r\n|\r|\n", data):
            yield ending.end()
        return
    codec = "utf-16-le" if data.startswith(b"\xff\xfe") else "utf-16-be"
    text = artifact.text()
    offset, start = 2, 0
    yield offset
    for ending in re.finditer(r"\r\n|\r|\n", text):
        end = ending.end()
        offset += len(text[start:end].encode(codec))
        start = end
        yield offset


def _original_sections(artifact, reached_dochead_lines):
    # Trust only the existing parser's reached headers for boundaries, not
    # another interpretation of the file. Use original byte slices, including
    # real CR/LF and field order, never decoded or reserialized payloads.
    wanted = set(reached_dochead_lines)
    starts = {}
    for line, offset in enumerate(_physical_line_starts(artifact), 1):
        if line in wanted:
            starts[line] = offset
            if len(starts) == len(wanted):
                break
    if set(starts) != wanted:
        return {}
    view = memoryview(artifact.raw)
    boundaries = (*starts.values(), len(view))
    return {line: view[a:b] for line, a, b in zip(starts, boundaries[:-1], boundaries[1:], strict=True)}


def _group_witnesses(headers):
    # A UUID may have >=3 occurrences. Keep one proof of each observed
    # structural kind, even if the two ends both differ from legacy anchor.
    by_file, by_type, witnesses = {}, {}, {}
    all_origins = tuple(map(_origin, headers))
    anchor = cross_file = other_type = unknown_type = None
    for current in all_origins:
        first = by_file.setdefault(current.file, current)
        if first is not current:
            witnesses.setdefault("same_file", (first, current))
        first = by_type.setdefault(current.document_type, current)
        if first.file != current.file:
            witnesses.setdefault(_uuid_conflict_kind(first, current), (first, current))
        if current.document_type is None:
            unknown_type = unknown_type or current
            continue
        anchor = anchor or current
        if current.file != anchor.file:
            cross_file = cross_file or current
            if current.document_type != anchor.document_type:
                witnesses.setdefault("different_document_type", (anchor, current))
        elif current.document_type != anchor.document_type:
            other_type = other_type or current
    # When all other files share the anchor's type, an alternative on the
    # anchor file can still form an actual cross-file, different-type pair.
    if cross_file and other_type:
        witnesses.setdefault("different_document_type", (other_type, cross_file))
    if unknown_type:
        peer = next((row for file, row in by_file.items() if file != unknown_type.file), None)
        if peer:
            witnesses.setdefault("other_document_type", (unknown_type, peer))
    return {kind: tuple(sorted(pair, key=lambda row: (row.file, row.line))) for kind, pair in witnesses.items()}


def _reference_key(value):
    # This diagnostic cannot emit arbitrary attribute values or path-like ids.
    return type(value) is str and _DEVICE_REF_KEY.fullmatch(value) is not None


def _pristine_page(artifact, first, end):
    # The inspect parser has validated the whole file and returned the
    # original primary boundaries. Its geometry mode coalesces versions.
    # This narrow diagnostic uses only single-generation page rows, as in
    # the saved-page header guard; it never promotes an old ATTR or infers
    # ownership from tickets across distinct keys.
    seen = set()
    try:
        lines = artifact.text().replace("\r\n", "\n").replace("\r", "\n").split("\n")
        for raw in lines[first:end-1 if end is not None else None]:
            if not raw.strip():
                continue
            head, sep, body = raw.partition("||")
            header = jlc_adapter._object(head)
            key = header.get("id")
            if (not sep or not body.removesuffix("|") or header.keys() - sch_scope._HEADER
                    or type(key) is not str or key in seen):
                return False
            seen.add(key)
    except _ERRORS:
        return False
    return True


def _local_page_row(body):
    group = body.get("groupId")
    return (body.get("docType", "SCH_PAGE") == "SCH_PAGE" and not body.get("partitionId")
            and body.get("lineGroup") in (None, "")
            and (group is None or group == "" or type(group) is int and group == 0))


def _compatible_device_label(label, target):
    """A display label or matching writer descriptor never establishes a reference alone."""
    if label is None:
        return True
    if type(label) is not str:
        return False
    if not label.lstrip().startswith(("{", "[")):
        return True
    try:
        fields = _device_preserve._device_name(label, "SCH_PAGE", target)
    except ValueError:
        return False
    # Keep unknown alternatives out of this direct, local ATTR diagnostic.
    return (fields is not None and fields.keys() == {"uuid", "name", "source"}
            and fields["uuid"] == target and fields["source"] == "")


def _direct_device_references(pages, wanted):
    previews, totals = {}, Counter()
    for name, primary, artifact, first, end, records in pages:
        if not _reference_key(primary):
            continue
        components = {row.header["id"]: row for row in records.get("COMPONENT", ())}
        by_parent = {}
        for row in records.get("ATTR", ()):
            value = row.body
            parent = value.get("parentId")
            if (value.get("key") == "Device" and _reference_key(parent)
                    and parent not in sch_scope._PLAIN_ROOTS and parent in components):
                by_parent.setdefault(parent, []).append(row)
        prepared = []
        for parent, attrs in by_parent.items():
            if len(attrs) != 1:
                continue
            attr, = attrs
            part = components[parent]
            target = attr.body.get("value")
            attr_id = attr.header["id"]
            if (not _reference_key(target) or target not in wanted or not _reference_key(attr_id)
                    or attr_id in sch_scope._PLAIN_ROOTS):
                continue
            body = part.body
            embedded = body.get("attrs")
            if (type(embedded) is not dict or embedded.get("Reuse Block")
                    or not _local_page_row(body) or not _local_page_row(attr.body)
                    or body.get("parentId") not in (None, "")
                    or ("Device" in embedded and embedded["Device"] != target)):
                continue
            if not _compatible_device_label(embedded.get("DeviceName"), target):
                continue
            def origin(row):
                return NativeReferenceOrigin(name, int(row.source.locator.rpartition(":")[2]),
                                             primary, "SCH_PAGE", row.source.kind, row.header["id"])
            prepared.append((target, NativeDeviceReference(origin(part), origin(attr))))
        if prepared and _pristine_page(artifact, first, end):
            for target, ref in sorted(prepared, key=lambda item: item[1].attribute.line):
                totals[target] += 1
                bucket = previews.setdefault(target, [])
                if len(bucket) < _DEVICE_REF_LIMIT:
                    bucket.append(ref)
    return previews, totals


def _device_gap(gap):
    return (gap.reason == "duplicate_document_uuid" and gap.conflict_kind == "shared_embedded_library"
            and gap.sources[0].document_type == "DEVICE" and _reference_key(gap.object_id))


def _device_group_origins(doc_groups):
    # Reuse the complete pre-cap UUID observations. A mixed-kind group
    # cannot supply this witness unless two actual DEVICE files are observed.
    result = {}
    for uid, headers in doc_groups.items():
        if not _reference_key(uid):
            continue
        origins = {_origin(header) for header in headers if header[0] == "DEVICE"}
        if not origins:
            continue
        rank = lambda row: (row.file, row.line)
        first = min(origins, key=rank)
        peer = min((row for row in origins if row.file != first.file), key=rank, default=None)
        if peer is not None:
            result[uid] = len(origins), (first, peer)
    return result


def _append_device_references(gaps, pages, doc_groups, compared_device_pairs):
    visible = {gap.object_id for gap in gaps if _device_gap(gap)}
    groups = _device_group_origins(doc_groups)
    if not groups:
        return gaps, None
    # Keep one per-page scan even when a hidden group and a visible group
    # both have references, and withhold ambiguous primary document scopes.
    previews, totals = _direct_device_references((page for page in pages if page[1] not in doc_groups), groups)

    def proof(uid):
        preview = tuple(previews.get(uid, ()))
        total = totals[uid]
        return NativeDeviceReferenceDiagnostic(
            "UNRESOLVED_DUPLICATE" if total else "NO_PROVEN_REFERENCE",
            groups[uid][0], groups[uid][0]-2, total, total-len(preview), preview)

    shown = [replace(gap, device_reference=proof(gap.object_id)) if _device_gap(gap) else gap for gap in gaps]
    hidden = sorted(totals.keys() - visible)
    if not hidden:
        return shown, None
    def hidden_relation(uid):
        # The displayed pair must be the complete, uniquely observed DEVICE
        # group, not merely an equal pair within a larger candidate group.
        headers = doc_groups[uid]
        if len(headers) != 2 or groups[uid][0] != 2 or any(row[0] != "DEVICE" for row in headers):
            return None
        known = compared_device_pairs.get(uid)
        if known is not None and known[0] == groups[uid][1]:
            return known[1]
        return None

    items = tuple(NativeHiddenDeviceGroup(uid, groups[uid][1], proof(uid), hidden_relation(uid))
                  for uid in hidden[:_HIDDEN_DEVICE_GROUP_LIMIT])
    reference_count = sum(totals[uid] for uid in hidden)
    visible_reference_count = sum(len(item.device_reference.references) for item in items)
    summary = NativeHiddenDeviceReferences(len(hidden), len(hidden)-len(items), reference_count,
                                           reference_count-visible_reference_count, items)
    return shown, summary


def _retained_library_groups(authority, identity, name, files, groups, section):
    """Match complete occurrence sets before changing a structural verdict."""
    if (type(authority) is not EmbeddedLibraryAuthority or type(identity) is not NativeFileIdentity
            or authority.identity != identity or identity.project_name != name
            or set(identity.files) != set(files) or type(authority.declarations) is not tuple
            or len(authority.declarations) > _RECORD_LIMIT
            or any(type(row) is not RetainedEmbeddedLibrary or not _label(row.document_id)
                   for row in authority.declarations)):
        return set()
    ids = Counter(row.document_id for row in authority.declarations)
    carriers = {row.relative_path: row for row in files}
    verified, retained_total = set(), 0
    for row in authority.declarations:
        if type(row.original) is bytes:
            retained_total += len(row.original)
            if retained_total > _SET_LIMIT:
                return set()
        headers = groups.get(row.document_id, ())
        if (ids[row.document_id] != 1 or type(row.document_type) is not str
                or row.document_type not in _RETAINABLE_LIBRARY_TYPES
                or type(row.source) is not Source or type(row.original) is not bytes
                or not 0 < len(row.original) <= _FILE_LIMIT
                or sha256(row.original).hexdigest() != row.source.sha256
                or not 2 <= len(headers) <= len(files) - 1
                or type(row.occurrences) is not tuple or len(row.occurrences) != len(headers)):
            continue
        origins = tuple(map(_origin, headers))
        if (len({origin.file for origin in origins}) != len(origins)
                or any(origin.document_type != row.document_type for origin in origins)):
            continue
        supplied = set()
        for occurrence in row.occurrences:
            if (type(occurrence) is not EmbeddedLibraryOccurrence
                    or type(occurrence.carrier) is not ExpectedNativeFile
                    or not _valid_expected(occurrence.carrier)
                    or occurrence.carrier.role not in ("PCB", "SCHEMATIC")
                    or carriers.get(occurrence.carrier.relative_path) != occurrence.carrier
                    or type(occurrence.line) is not int or occurrence.line < 1
                    or type(occurrence.source) is not Source or occurrence.source != row.source):
                break
            supplied.add((occurrence.carrier.relative_path, occurrence.line))
        else:
            if (supplied == {(origin.file, origin.line) for origin in origins}
                    and all(section(origin) == row.original for origin in origins)):
                verified.add(row.document_id)
    return verified


def _inspect_captured(rows, identity, *, library_authority=None):
    entry = next(row for row in rows if row.role == "ENTRY")
    explicit_panel = any(row.role == "PANEL" for row in rows)
    name, declared, panel_declarations = _profile_with_selected_panel(
        entry, explicit_panel=explicit_panel and identity is None)
    observed, headers, structural = set(), {}, True
    parsed, conflicts, blockers, advisory = [], [], [], []
    blocking_total = advisory_total = 0
    duplicate_kinds, embedded_bytes = Counter(), {}
    doc_groups, complete_files, section_cache = {}, {}, {}
    compared_device_pairs = {}
    reference_pages = []
    pending_library_pairs = []

    def section(origin):
        if origin.file not in section_cache:
            original = complete_files.get(origin.file)
            section_cache[origin.file] = {} if original is None else _original_sections(*original)
        return section_cache[origin.file].get(origin.line)

    def duplicate(first, second, *, next_step="select_matching_declared_document"):
        nonlocal structural
        gap = _document_conflict("duplicate_document_uuid", first, second, next_step=next_step)
        kind = gap.conflict_kind
        duplicate_kinds[kind] += 1
        doc_groups.setdefault(second[1], [headers[second[1]]]).append(second)
        if kind == "shared_embedded_library":
            a, b = map(section, gap.sources)
            relation = "NOT_COMPARED" if a is None or b is None else "IDENTICAL" if a == b else "DIFFERENT"
            embedded_bytes.setdefault(gap.sources[0].document_type, Counter())[relation] += 1
            gap = replace(gap, section_byte_relation=relation)
            if (gap.sources[0].document_type == "DEVICE" and relation in ("IDENTICAL", "DIFFERENT")
                    and len(doc_groups[gap.object_id]) == 2):
                compared_device_pairs[gap.object_id] = (
                    tuple(sorted(gap.sources, key=lambda row: (row.file, row.line))), relation)
            if type(library_authority) is EmbeddedLibraryAuthority:
                pending_library_pairs.append(gap)
                return
        structural = False
        diagnostic(gap)

    def diagnostic(gap):
        nonlocal blocking_total, advisory_total
        if gap.severity == "BLOCKING":
            blocking_total += 1
            bucket = conflicts if gap.sources else blockers
        else:
            advisory_total += 1
            bucket = advisory
        if len(bucket) < _GAP_LIMIT:
            bucket.append(gap)
    for row in rows:
        if row is entry:
            parsed.append(row)
            continue
        if row.role == "PANEL":
            try:
                uid, where = _empty_panel(row, panel_declarations)
            except _Stop as stopped:
                structural = False
                diagnostic(stopped.gap)
                parsed.append(row)
                continue
            tag = ("PANEL", uid)
            if tag in observed:
                structural = False
                diagnostic(NativeFilesGap("unexpected_or_duplicate_document", where, uid,
                                          "select_matching_declared_document", severity="BLOCKING"))
            else:
                observed.add(tag)
            current = "PANEL", uid, where
            if uid in headers:
                duplicate(headers[uid], current)
            else:
                headers[uid] = current
            parsed.append(replace(row, document_id=uid))
            continue
        # Reuse the existing native record parser without issuing a Binding
        # from observed bytes or normalizing any geometry. Composite parsing
        # admits the narrow existing primary-header/embedded-library grammar.
        evidence = jlc_adapter._Evidence()
        raw = jlc_adapter.artifact(row.data, location=row.relative_path)
        seen_headers = {}
        try:
            document = jlc_adapter._records(raw, evidence, read_pad_nets=False, composite=True,
                                            observed_headers=seen_headers)
        except _ERRORS:
            evidence.gap("invalid_native_document", row.relative_path)
            document = None
        if document is None:
            structural = False
            parsed.append(row)
        else:
            (domain, uid), records, _, _ = document
            valid_uid = uid if _label(uid) else None
            expected_domain = "SCH_PAGE" if row.role == "SCHEMATIC" else "PCB"
            tag = row.role, valid_uid
            admitted_primary = domain == expected_domain and tag in declared and tag not in observed
            if not admitted_primary:
                structural = False
                diagnostic(NativeFilesGap("unexpected_or_duplicate_document", row.relative_path,
                                          valid_uid, "select_matching_declared_document", severity="BLOCKING"))
            else:
                observed.add(tag)
            parsed.append(replace(row, document_id=valid_uid))
            reached = [where for _, where in seen_headers.values()]
            reached.extend(second[2] for _, _, second in evidence.document_conflicts)
            lines = {int(where.rpartition(":")[2]) for where in reached}
            complete_files[row.relative_path] = raw, lines
            if (admitted_primary and row.role == "SCHEMATIC" and not any(
                    kind == "multiple_primary_documents" or "SCH_PAGE" in (left[0], right[0])
                    for kind, left, right in evidence.document_conflicts)):
                start = int(seen_headers[uid][1].rpartition(":")[2])
                end = min((line for line in lines if line > start), default=None)
                reference_pages.append((row.relative_path, uid, raw, start, end, records))
        # A failed parse still withholds its primary document and snapshot;
        # only already-encountered DOCHEAD origins can explain a conflict.
        for doc_id, (kind, where) in seen_headers.items():
            current = kind, doc_id, where
            if doc_id in headers:
                duplicate(headers[doc_id], current)
            else:
                headers[doc_id] = current
        for reason, first, second in evidence.document_conflicts:
            if reason == "duplicate_document_uuid":
                duplicate(first, second, next_step="review_original_native_record")
            else:
                diagnostic(_document_conflict(reason, first, second, next_step="review_original_native_record"))
        for index, issue in enumerate(evidence.gaps):
            if issue.reason in _STRUCTURE_GAPS:
                structural = False
                continue  # already represented by each actual pair above
            diagnostic(NativeFilesGap(issue.reason, issue.locator, issue.native_id or None,
                                      "review_original_native_record",
                                      severity="BLOCKING" if document is None and index == len(evidence.gaps) - 1
                                      else "ADVISORY"))
    for role, uid in sorted(declared - observed):
        structural = False
        section = {"PCB": "pcbs", "SCHEMATIC": "sheets", "PANEL": "panels"}[role]
        diagnostic(NativeFilesGap("missing_declared_document", entry.relative_path + "#/profile/" + section,
                                  uid, "select_missing_declared_file", severity="BLOCKING"))
    observed_files = tuple(ExpectedNativeFile(row.relative_path, row.role, row.document_id, row.sha256)
                           for row in parsed)
    verified_libraries = _retained_library_groups(
        library_authority, identity, name, observed_files, doc_groups, section) if pending_library_pairs else set()
    for gap in pending_library_pairs:
        if gap.object_id in verified_libraries:
            diagnostic(replace(gap, reason="retained_shared_library_declaration", severity="ADVISORY",
                               next_step="retain_separate_domain_evidence"))
        else:
            structural = False
            diagnostic(gap)
    # Keep known paired blockers ahead of single-sided consequences and
    # ordinary parser notices, including when the earlier file filled the cap.
    gaps = (conflicts + blockers + advisory)[:_GAP_LIMIT]
    hidden_references = None
    # This remains a diagnostic on structural HOLD. When the caller supplied
    # a pinned set, do not additionally present current references from a
    # different cut. No pinned identity is created or accepted here.
    same_cut = identity is None or (identity.project_name == name and set(identity.files) == set(observed_files))
    if same_cut:
        gaps, hidden_references = _append_device_references(gaps, reference_pages, doc_groups, compared_device_pairs)
    duplicate_document_counts = None
    if duplicate_kinds:
        total = duplicate_kinds.total()
        group_counts, first_by_kind = Counter(), {}
        for group in doc_groups.values():
            for kind, sources in _group_witnesses(group).items():
                group_counts[kind] += 1
                first_by_kind.setdefault(kind, tuple(map(asdict, sources)))
        duplicate_document_counts = dict(
            total=total, omitted=total - sum(gap.reason in (
                "duplicate_document_uuid", "retained_shared_library_declaration") for gap in gaps),
            by_kind=dict(duplicate_kinds), groups_by_kind=dict(group_counts), first_by_kind=first_by_kind,
            embedded_by_type={domain: dict(total=counts.total(), identical=counts["IDENTICAL"],
                                          different=counts["DIFFERENT"], not_compared=counts["NOT_COMPARED"])
                              for domain, counts in sorted(embedded_bytes.items())})
        blob_group = doc_groups.get("BLOB", ())
        if same_cut and len(blob_group) >= 2 and all(domain == "BLOB" for domain, _, _ in blob_group):
            origins = tuple(_origin(row) for row in blob_group)
            if len({r.file for r in origins}) >= 2:
                from .saved_blob_diagnostic import diagnose
                duplicate_document_counts["blob_resources"] = diagnose(
                    tuple((r.file, r.line, r.document_type) for r in origins), complete_files)
    native_gap_counts = None
    if (total := blocking_total + advisory_total) > len(gaps):
        native_gap_counts = NativeGapCounts(total, total - len(gaps), blocking_total,
                                            max(0, blocking_total - _GAP_LIMIT))
        gaps.append(NativeFilesGap("additional_gaps_omitted", None, None, "review_original_native_record"))
    facts = tuple(NativeFileFact(row.relative_path, row.role, row.document_id, row.sha256, len(row.data))
                  for row in parsed)
    state, bound, matched = "OBSERVED" if structural else "HOLD", "UNBOUND", None
    if identity is not None:
        bound = "UNVERIFIED"
        if structural:
            retained_files = set(identity.files)
            observed_set = set(observed_files)
            if identity.project_name != name or retained_files != observed_set:
                bound, state = "MISMATCH", "HOLD"
                if identity.project_name != name:
                    gaps.append(NativeFilesGap("retained_project_name_mismatch", entry.relative_path, None,
                                               "select_independently_retained_project"))
                for row in sorted(retained_files - observed_set, key=lambda row: row.relative_path):
                    gaps.append(NativeFilesGap("retained_file_mismatch", row.relative_path, row.document_id,
                                               "select_independently_retained_version"))
                for row in sorted(observed_set - retained_files, key=lambda row: row.relative_path):
                    if not any(item.relative_path == row.relative_path for item in retained_files):
                        gaps.append(NativeFilesGap("unexpected_retained_path", row.relative_path, row.document_id,
                                                   "select_independently_retained_version"))
            else:
                bound, matched = "MATCH", identity
    else:
        gaps.append(NativeFilesGap("independent_identity_not_supplied", None, None,
                                   "compare_independently_retained_identity_if_available"))
    for domain in _UNVERIFIED:
        gaps.append(NativeFilesGap(domain + "_unverified", None, None, "retain_separate_domain_evidence"))
    fingerprint = project.digest({row.relative_path: row.sha256 for row in parsed})
    domains = ("file_bytes", "declared_document_set") if structural else ("file_bytes",)
    report = NativeFilesReport(state, bound, name, matched.project_id if matched else None,
                               matched.revision if matched else None, fingerprint, facts, domains, tuple(gaps),
                               native_gap_counts=native_gap_counts, duplicate_document_counts=duplicate_document_counts,
                               hidden_device_references=hidden_references)
    # The ordinary report includes panel provenance; existing downstream
    # snapshots/retained identity cannot silently omit an admitted role.
    if state != "OBSERVED" or explicit_panel:
        return report, None
    return report, NativeFileSnapshot(name, entry, tuple(r for r in parsed if r.role == "SCHEMATIC"),
                                     next(r for r in parsed if r.role == "PCB"), fingerprint, matched)


def _withheld(expected, issue):
    return NativeFilesReport("HOLD", "UNVERIFIED" if expected else "UNBOUND", gaps=(issue,))


def _capture_native(files, *, exclude=frozenset()):
    root, items = _selected(files)
    stamps = {name: _stamp(root, name, limit=_FILE_LIMIT) for name in items}
    identities = {stamp[2] for stamp in stamps.values()}
    if len(identities) != len(stamps):
        raise _Stop("duplicate_file_identity")
    if identities & exclude:
        raise _Stop("residual_parent_original_alias")
    if sum(stamp[3] for stamp in stamps.values()) > _SET_LIMIT:
        raise _Stop("file_set_size_outside_static_scope")
    rows = []
    for name, role in items.items():
        raw = _selected_bytes(root, name, stamps[name], limit=_FILE_LIMIT)
        rows.append(NativeFile(name, role, None, sha256(raw).hexdigest(), raw))
    return root, stamps, tuple(rows)


def _current_library_scope(authority, stamps):
    """A byte-identical new root or carrier needs its own authority."""
    if type(authority) is not EmbeddedLibraryAuthority:
        return None
    root_entity = next(iter(stamps.values()))[0]
    carriers = tuple(sorted((name, stamp[2]) for name, stamp in stamps.items()))
    if authority.root_entity == root_entity and authority.carrier_entities == carriers:
        return authority
    return None


def _inspect(files, *, expected=None, library_authority=None, _project=None, _observe_capture=None,
             diagnose_saved_font=False):
    """Capture one explicit stable set and its bounded report."""
    if expected is not None and type(expected) is not NativeFileIdentity:
        return _withheld(True, NativeFilesGap("invalid_retained_identity", None, None,
                                             "select_independently_retained_identity")), None
    if (type(files) is NativeFileSet and files.panels and
            (expected is not None or library_authority is not None or _project is not None
             or _observe_capture is not None or diagnose_saved_font)):
        return _withheld(expected is not None, NativeFilesGap("panel_ordinary_observation_only", None, None,
                                                              "retain_separate_domain_evidence",
                                                              severity="BLOCKING")), None
    try:
        root, stamps, rows = _capture_native(files)
        if _observe_capture is not None:
            _observe_capture((root, stamps, rows))
        try:
            scoped = _current_library_scope(library_authority, stamps)
            outcome = (_inspect_captured(rows, expected) if scoped is None else
                       _inspect_captured(rows, expected, library_authority=scoped))
        except _Stop as stopped:
            outcome = _withheld(expected is not None, stopped.gap), None
        report, snapshot = outcome
        if _project is not None and snapshot is not None:
            consumers = _project(snapshot)
            if consumers["geometry"]["state"] == "SCOPED_OBSERVATION":
                report = replace(report, supported_domains=(*report.supported_domains, "frame_geometry_projection"),
                                 gaps=tuple(gap for gap in report.gaps if gap.reason != "frame_geometry_unverified"))
            outcome = replace(report, consumers=consumers), snapshot
        if diagnose_saved_font:
            from .saved_font_projection import diagnose_saved_font as diagnose
            # Diagnostic only, on the already selected PCB bytes. Attach no result
            # unless the original closing fence below (and retained fence, if any) succeeds.
            pcb = next(row for row in rows if row.role == "PCB")
            diagnostic = dict(input="saved_pcb", file=pcb.relative_path, **diagnose(pcb.data, max_rows=8))
            outcome = replace(outcome[0], saved_font_diagnostic=diagnostic), snapshot
        for row in rows:
            key = row.relative_path
            if _selected_bytes(root, key, stamps[key], limit=_FILE_LIMIT) != row.data:
                raise _Stop("file_set_drifted", key, next_step="reopen_same_complete_file_set")
        if any(_stamp(root, name, limit=_FILE_LIMIT) != stamp for name, stamp in stamps.items()):
            raise _Stop("file_set_drifted", next_step="reopen_same_complete_file_set")
        return outcome
    except _Stop as stopped:
        return _withheld(expected is not None, stopped.gap), None


def inspect(files: NativeFileSet, *, expected: NativeFileIdentity | None = None,
            library_authority: EmbeddedLibraryAuthority | None = None,
            diagnose_saved_font: bool = False) -> NativeFilesReport:
    """Observe saved bytes, optionally corroborating a trusted local library registration.

    No authority is inferred from the files. Repeated declarations are not
    removed, and this report does not select a library, prove electrical
    identity, or authorize an editor action.
    """
    return _inspect(files, expected=expected, library_authority=library_authority,
                    diagnose_saved_font=diagnose_saved_font)[0]


def _aux_source(path, *, limit, suffix):
    absolute = _absolute(path)
    root, name = absolute.parent, absolute.name
    if not _relative(name) or absolute.suffix.lower() != suffix:
        raise ValueError("wrong suffix for explicitly selected input")
    return root, name, _stamp(root, name, limit=limit)


def _aux_input(path, *, limit, suffix):
    root, name, stamp = _aux_source(path, limit=limit, suffix=suffix)
    return root, name, stamp, _selected_bytes(root, name, stamp, limit=limit), limit


def _json_input(path, *, limit):
    return _aux_input(path, limit=limit, suffix=".json")


def _still_current(stored):
    root, name, stamp, original, limit = stored
    return _selected_bytes(root, name, stamp, limit=limit) == original


def _captured_assets(capture):
    root, stamps, rows = capture
    return tuple((root, row.relative_path, stamps[row.relative_path], row.data, _FILE_LIMIT) for row in rows)


def _close_captured_inputs(selected, *, verify_payloads):
    # Close every admitted original together. In a current-only cut each
    # payload has already been reread by its local fence; only its final file
    # stamp needs checking after the other inputs' reads. Paired cuts retain
    # their shared closing byte read as well as this final stamp census.
    for stamps_only in ((False, True) if verify_payloads else (True,)):
        for role, asset in selected:
            root, name, stamp, _, limit = asset
            try:
                if (_stamp(root, name, limit=limit) == stamp if stamps_only else _still_current(asset)):
                    continue
            except _ERRORS:
                pass
            raise _Stop("consumer_input_drifted", role, next_step="reopen_same_complete_file_set")


def inspect_retained(files: NativeFileSet, *, identity_path: Path,
                     evidence_path: Path | None = None, pin_inventory_path: Path | None = None,
                     schematic_netlist_path: Path | None = None, pcb_netlist_path: Path | None = None,
                     assembly_intent_path: Path | None = None, pose_observation_path: Path | None = None,
                     pose_reference_path: Path | None = None, assembly_tables: bool = False,
                     table_poses: bool = False, embedded_pads: bool = False,
                     saved_pcb_nets: bool = False, dual_pin_locations: bool = False,
                     pad_compare: tuple[str, ...] = (), crosscheck_pads: bool = False,
                     layer_thickness: bool = False, clearance_inputs: bool = False, saved_clearance: bool = False,
                     board_outline_path: Path | None = None, clearance_rules_path: Path | None = None,
                     saved_copper_path: bool = False, copper_terminals_path: Path | None = None,
                     saved_residual: bool = False, parent_files: NativeFileSet | None = None,
                     parent_identity_path: Path | None = None, residual_relation_path: Path | None = None,
                     residual_intent_path: Path | None = None,
                     verification_report_path: Path | None = None, bom_path: Path | None = None,
                     positions_path: Path | None = None, assembly_bom_path: Path | None = None,
                     assembly_positions_path: Path | None = None,
                     diagnose_saved_font: bool = False, diagnose_multipage_pins: bool = False,
                     _keep_check=None) -> NativeFilesReport:
    """Fence the explicit native and independently retained auxiliary originals."""
    try:
        retained = _json_input(identity_path, limit=_RECORD_LIMIT)
        expected = decode_identity(retained[3])
    except _ERRORS:
        return _withheld(True, NativeFilesGap("invalid_or_unavailable_retained_identity", None, None,
                                             "select_independently_retained_identity"))
    evidence_slots = dict(pin_inventory=pin_inventory_path, schematic_netlist=schematic_netlist_path,
                          pcb_netlist=pcb_netlist_path, assembly_intent=assembly_intent_path,
                          pose_observation=pose_observation_path, pose_reference=pose_reference_path)
    table_slots = dict(zip(("bom.tsv", "positions.tsv", "assembly-bom.tsv", "assembly-positions.tsv"),
                           (bom_path, positions_path, assembly_bom_path, assembly_positions_path)))
    pads_requested = embedded_pads or bool(pad_compare) or crosscheck_pads
    optional_slots = {"board_outline": board_outline_path if embedded_pads or pad_compare or clearance_inputs or saved_clearance else None,
                      "verification_report": verification_report_path if assembly_tables or table_poses else None,
                      "clearance_rules": clearance_rules_path if saved_clearance else None,
                      "copper_terminals": copper_terminals_path if saved_copper_path or saved_residual else None,
                      "residual_relation": residual_relation_path if saved_residual else None,
                      "residual_intent": residual_intent_path if saved_residual else None}
    current_captures, parent_assets, stored = [], (), {}
    if (evidence_path is None and not any(evidence_slots.values()) and
            not (assembly_tables or table_poses or saved_pcb_nets or pads_requested or layer_thickness
                 or clearance_inputs or saved_clearance or saved_copper_path or saved_residual)):
        report, _ = _inspect(files, expected=expected, _observe_capture=current_captures.append,
                             diagnose_saved_font=diagnose_saved_font)
    else:
        unavailable = []
        if evidence_path is None:
            unavailable.append("evidence")
        else:
            for role, path in (("evidence", evidence_path), *evidence_slots.items()):
                if path is None:
                    continue
                try:
                    stored[role] = _json_input(path, limit=_RECORD_LIMIT if role == "evidence" else _FILE_LIMIT)
                except _ERRORS:
                    unavailable.append(role)

        total = sum(asset[2][3] for asset in stored.values())
        if (len({retained[2][2], *(asset[2][2] for asset in stored.values())}) != len(stored) + 1
                or total > _SET_LIMIT):
            unavailable.append("evidence_set")
        from . import native_file_consumers

        table_cache = None
        table_input_gaps = {}
        optional_input_gaps = {}

        def optional_limit(role):
            if role == "residual_intent":
                return 512 * 1024  # Maximum bounded typed intent reader input.
            return _RECORD_LIMIT if role in {"copper_terminals", "residual_relation"} else _FILE_LIMIT

        def capture_optional_inputs():
            # An aliased optional witness is not a valid second source, but
            # it cannot revoke the distinct already selected common original.
            found = {}
            for role, path in optional_slots.items():
                if path is None:
                    continue
                try:
                    found[role] = _aux_source(path, limit=optional_limit(role), suffix=".json")
                except _ERRORS:
                    unavailable.append(role)
            occupied = {retained[2][2], *(asset[2][2] for asset in stored.values())}
            # A new optional role cannot take another explicitly selected
            # original away from an older domain, in either flag order.
            lower_priority = ("residual_intent", "residual_relation", "copper_terminals", "clearance_rules")
            for role in lower_priority:
                if role not in found:
                    continue
                _, name, stamp = found[role]
                if any(stamp[2] == asset[2][2] for other, asset in found.items() if other != role):
                    optional_input_gaps[role] = ("optional_consumer_source_alias", f"{role}/{name}")
                    del found[role]
            counts = Counter(stamp[2] for _, _, stamp in found.values())
            disjoint = {}
            for role, (root, name, stamp) in found.items():
                if stamp[2] in occupied or counts[stamp[2]] != 1:
                    optional_input_gaps[role] = ("optional_consumer_source_alias", f"{role}/{name}")
                else:
                    disjoint[role] = (root, name, stamp)
            for role in lower_priority:
                if (role in disjoint and sum(stamp[3] for _, _, stamp in disjoint.values())
                        + sum(asset[2][3] for asset in stored.values()) > _SET_LIMIT):
                    _, name, _ = disjoint.pop(role)
                    optional_input_gaps[role] = ("optional_consumer_capture_budget_exceeded", f"{role}/{name}")
            if (sum(stamp[3] for _, _, stamp in disjoint.values()) +
                    sum(asset[2][3] for asset in stored.values()) > _SET_LIMIT):
                for role, (_, name, _) in disjoint.items():
                    optional_input_gaps[role] = ("optional_consumer_capture_budget_exceeded", f"{role}/{name}")
                disjoint.clear()
            for role, (root, name, stamp) in disjoint.items():
                limit = optional_limit(role)
                try:
                    payload = _selected_bytes(root, name, stamp, limit=limit)
                except _ERRORS:
                    raise _Stop("consumer_input_drifted", role,
                                next_step="reopen_same_complete_file_set") from None
                stored[role] = root, name, stamp, payload, limit

        def load_tables(allowed_roles):
            nonlocal table_cache
            if table_cache is not None:
                return table_cache
            from .native_file_assembly_reconcile import CapturedAssemblyTable

            explicit = {}
            for role, path in table_slots.items():
                if path is None or role not in allowed_roles:
                    continue
                try:
                    explicit[role] = _aux_source(path, limit=_FILE_LIMIT, suffix=".tsv")
                except _ERRORS:
                    unavailable.append(role)
            occupied = {retained[2][2], *(item[2][2] for item in stored.values())}
            counts = Counter(stamp[2] for _, _, stamp in explicit.values())
            admissible = {}
            for role, (root, name, stamp) in explicit.items():
                if stamp[2] in occupied or counts[stamp[2]] != 1:
                    table_input_gaps[role] = ("assembly_table_role_or_source_unverified", f"{role}/{name}")
                else:
                    admissible[role] = (root, name, stamp)
            if (sum(item[2][3] for item in admissible.values()) +
                    sum(item[2][3] for item in stored.values()) > _SET_LIMIT):
                for role, (_, name, _) in admissible.items():
                    table_input_gaps[role] = ("assembly_table_capture_budget_exceeded", f"{role}/{name}")
                admissible.clear()
            tables = []
            for role, (root, name, stamp) in admissible.items():
                try:
                    original = _selected_bytes(root, name, stamp, limit=_FILE_LIMIT)
                except _ERRORS:
                    raise _Stop("consumer_input_drifted", role,
                                next_step="reopen_same_complete_file_set") from None
                stored[role] = root, name, stamp, original, _FILE_LIMIT
                tables.append(CapturedAssemblyTable(role, f"{role}/{name}", original))
            table_cache = tuple(tables)
            return table_cache

        def residual_projection(snapshot, evidence_raw):
            nonlocal parent_assets
            stop = native_file_consumers.residual_gap
            if evidence_raw is None and (evidence_path is not None or residual_relation_path is not None):
                return stop("explicit_consumer_evidence_unavailable", input="evidence")
            gap = optional_input_gaps.get("residual_relation")
            if gap is not None:
                return stop(gap[0], input="residual_relation", file=gap[1])
            if "residual_relation" in unavailable:
                return stop("residual_relation_input_unavailable", input="residual_relation")
            asset = stored.get("residual_relation")
            original = None if asset is None else (f"residual_relation/{asset[1]}", asset[3])
            relation, error = native_file_consumers.read_residual_relation(snapshot, raw=evidence_raw, relation=original)
            if relation is None:
                return error
            if parent_files is None:
                return stop("explicit_parent_file_set_required", input="parent_native_files")
            if parent_identity_path is None:
                return stop("independent_parent_identity_required", input="parent_identity")

            occupied = {item[2][2] for item in (retained, *stored.values(), *_captured_assets(current_captures[0]))}
            try:
                root, name, stamp = _aux_source(parent_identity_path, limit=_RECORD_LIMIT, suffix=".json")
            except _ERRORS:
                return stop("invalid_or_unavailable_parent_identity", input="parent_identity")
            if stamp[2] in occupied:
                return stop("residual_parent_original_alias", input="parent_identity", file=name)
            try:
                raw_identity = _selected_bytes(root, name, stamp, limit=_RECORD_LIMIT)
            except _ERRORS:
                raise _Stop("consumer_input_drifted", "parent_identity",
                            next_step="reopen_same_complete_file_set") from None
            try:
                expected_parent = decode_identity(raw_identity)
            except _ERRORS:
                return stop("invalid_or_unavailable_parent_identity", input="parent_identity", file=name)
            if expected_parent.project_id != relation.current.project_id:
                return stop("residual_cross_project_unverified", input="parent_identity", file=name)
            if expected_parent.revision != relation.parent.revision:
                return stop("residual_parent_revision_unverified", input="parent_identity", file=name)
            try:
                parent_batch = _capture_native(parent_files, exclude=occupied | {stamp[2]})
                parent_report, parent = _inspect_captured(parent_batch[2], expected_parent)
            except _Stop as failure:
                if failure.gap.reason == "file_set_drifted":
                    raise _Stop("consumer_input_drifted", "parent_native_files",
                                next_step="reopen_same_complete_file_set") from None
                return stop(failure.gap.reason, input="parent_native_files", file=failure.gap.location)
            if parent is None or parent_report.identity_state != "MATCH":
                preferred = {"retained_file_mismatch", "retained_project_name_mismatch", "missing_declared_document",
                             "unexpected_retained_path", "unexpected_or_duplicate_document"}
                detail = next((gap for gap in parent_report.gaps if gap.reason in preferred),
                              parent_report.gaps[0] if parent_report.gaps else None)
                return stop("residual_parent_originals_unverified", input="parent_native_files",
                            file=detail.location if detail else None, cause=detail.reason if detail else None)
            if not relation.parent.matches(parent):
                return stop("residual_parent_cut_unverified", input="residual_relation", file=original[0])
            parent_assets = (("parent_identity", (root, name, stamp, raw_identity, _RECORD_LIMIT)),
                             *(("parent_native_files", item) for item in _captured_assets(parent_batch)))
            terminal = stored.get("copper_terminals")
            terminal_input = None if terminal is None else (f"copper_terminals/{terminal[1]}", terminal[3])
            intent = stored.get("residual_intent")
            intent_input = None if intent is None else (f"residual_intent/{intent[1]}", intent[3])
            return native_file_consumers.project_saved_residual(
                parent, snapshot, relation=relation, raw=evidence_raw, anchor_input=terminal_input,
                anchor_gap=optional_input_gaps.get("copper_terminals") or
                (("copper_terminal_input_unavailable", None) if "copper_terminals" in unavailable else None),
                intent_input=intent_input, intent_gap=optional_input_gaps.get("residual_intent") or
                (("residual_intent_input_unavailable", None) if "residual_intent" in unavailable else None))

        def bounded_projection(snapshot):
            evidence_available = "evidence" not in unavailable and "evidence_set" not in unavailable
            if evidence_available:
                capture_optional_inputs()
            evidence_raw = stored["evidence"][3] if evidence_available else None
            residual = residual_projection(snapshot, evidence_raw) if saved_residual else None
            if not evidence_available:
                scopes = {key: {"state": "UNVERIFIED", "reason": "explicit_consumer_evidence_unavailable"}
                          for key in ("geometry", "endpoints")}
            else:
                scope_inputs = {
                    role: (f"{role}/{asset[1]}", asset[3])
                    for role, asset in stored.items()
                    if role not in {"evidence", "board_outline", "clearance_rules", "copper_terminals",
                                    "residual_relation", "residual_intent"}
                }
                scopes = native_file_consumers.project(
                    snapshot, native_fingerprint=snapshot.observed_fingerprint,
                    identity=snapshot.matched_identity,
                    identity_hashes=tuple((row.relative_path, row.sha256) for row in expected.files),
                    raw=stored["evidence"][3], table_loader=load_tables if (assembly_tables or table_poses) else None,
                    reconcile_tables=assembly_tables, table_poses=table_poses,
                    saved_pcb_nets=saved_pcb_nets, dual_pin_locations=dual_pin_locations,
                    diagnose_multipage_pins=diagnose_multipage_pins, **scope_inputs)
            if residual is not None:
                scopes["saved_residual"] = residual
            if embedded_pads or pad_compare:
                asset = stored.get("board_outline")
                original_outline = None if asset is None else (f"board_outline/{asset[1]}", asset[3])
                pads = native_file_consumers.project_embedded_pads(
                    snapshot, raw=evidence_raw, outline=original_outline, compare=pad_compare)
                scopes["embedded_pads"] = pads
            if crosscheck_pads:
                from .native_file_endpoint_pad_compare import compare

                # Same immutable capture, without borrowing a requirement or
                # an optional input from the selected geometry or local lane.
                cross_pads = native_file_consumers.project_embedded_pads(
                    snapshot, raw=None, outline=None, partial_assignments=True)
                scopes["endpoint_pad_crosscheck"] = compare(snapshot, cross_pads)
            if layer_thickness:
                scopes["layer_thickness"] = native_file_consumers.project_stackup(snapshot, raw=evidence_raw)
            if clearance_inputs or saved_clearance:
                asset = stored.get("board_outline")
                source = None if asset is None else (f"board_outline/{asset[1]}", asset[3])
                if clearance_inputs:
                    scopes["clearance_inputs"] = native_file_consumers.project_clearance_inputs(
                        snapshot, raw=evidence_raw, outline=source)
                if saved_clearance:
                    rule = stored.get("clearance_rules")
                    original = None if rule is None else (f"clearance_rules/{rule[1]}", rule[3])
                    scopes["saved_clearance"] = native_file_consumers.project_saved_clearance(
                        snapshot, raw=evidence_raw, outline=source, rule=original,
                        rule_gap=optional_input_gaps.get("clearance_rules"))
            if saved_copper_path:
                terminal = stored.get("copper_terminals")
                original = None if terminal is None else (f"copper_terminals/{terminal[1]}", terminal[3])
                gap = optional_input_gaps.get("copper_terminals")
                if gap is None and "copper_terminals" in unavailable:
                    gap = ("copper_terminal_input_unavailable", f"copper_terminals/{Path(copper_terminals_path).name}")
                evidence_gap = ("explicit_consumer_evidence_unavailable"
                                if evidence_path is not None and evidence_raw is None else None)
                scopes["saved_copper_path"] = native_file_consumers.project_saved_copper_path(
                    snapshot, raw=evidence_raw, terminal=original, terminal_gap=gap, evidence_gap=evidence_gap)
            report_gap = optional_input_gaps.get("verification_report")
            if report_gap is not None:
                table_input_gaps["verification_report"] = report_gap
            if table_input_gaps:
                for key in ("assembly_tables", "table_poses"):
                    if key in scopes:
                        scopes[key]["capture_input_gaps"] = table_input_gaps.copy()
            outline_gap = optional_input_gaps.get("board_outline")
            if outline_gap is not None and "embedded_pads" in scopes:
                code, locator = outline_gap
                scopes["embedded_pads"]["gaps"] = (
                    {"scope": "board_frame", "code": code, "location": {"path": locator}},
                    *scopes["embedded_pads"].get("gaps", ()))
                for comparison in scopes["embedded_pads"].get("comparisons", {}).values():
                    if comparison["state"] == "UNVERIFIED":
                        comparison["issues"] = (
                            dict(state="UNVERIFIED", code=code, input="board_outline", file=locator),
                            *comparison.get("issues", ()))
            if outline_gap is not None and "clearance_inputs" in scopes:
                code, locator = outline_gap
                lane = scopes["clearance_inputs"]
                lane["gaps"] = (dict(state="UNVERIFIED", code=code, input="board_outline",
                                     file=locator, scope="board_frame"), *lane.get("gaps", ()))
            if unavailable:
                scopes["unavailable_explicit_inputs"] = tuple(sorted(unavailable))
            for role, asset in stored.items():
                try:
                    if _still_current(asset):
                        continue
                except _ERRORS:
                    pass
                raise _Stop("consumer_input_drifted", role, next_step="reopen_same_complete_file_set")
            return scopes

        report, _ = _inspect(files, expected=expected, _project=bounded_projection,
                             _observe_capture=current_captures.append,
                             diagnose_saved_font=diagnose_saved_font)
    try:
        if not _still_current(retained):
            raise ValueError
    except _ERRORS:
        return _withheld(True, NativeFilesGap("retained_identity_drifted", None, None,
                                             "reselect_independently_retained_identity"))
    if report.state == "OBSERVED":
        current_assets = (("identity", retained), *stored.items(),
                          *(("current_native_files", row) for row in _captured_assets(current_captures[0])))
        try:
            selected = (*current_assets, *parent_assets)
            _close_captured_inputs(selected, verify_payloads=bool(parent_assets))
        except _Stop as failure:
            return _withheld(True, failure.gap)
        if _keep_check is not None:
            # Only this request can recheck the exact admitted set. Do not
            # expose source bytes or reopen unrelated optional paths.
            def current():
                try:
                    _close_captured_inputs(selected, verify_payloads=True)
                except _Stop:
                    return False
                return True

            _keep_check(current)
    return report
