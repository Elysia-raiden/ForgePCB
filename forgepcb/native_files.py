"""A22: exact local folder-file observation, not a board or client verdict.

Only paths selected by the caller are opened. The optional retained identity
is compared, never derived here or presented as a new grant. The first slice
does not project frame-backed geometry or infer any connectivity.
"""
from dataclasses import asdict, dataclass, field, replace
from hashlib import sha256
from pathlib import Path, PurePosixPath
import re
import stat

from . import jlc_adapter, project
from .pcb_preflight import _ident, _is_link, _read


IDENTITY_FORMAT = "forgepcb.native-files-identity/1"
INSPECTION_FORMAT = "forgepcb.native-files-inspection/1"
_SUFFIX = {"ENTRY": ".eprj3", "SCHEMATIC": ".esch2", "PCB": ".epcb2"}
_PAGE_LIMIT = 32
_FILE_LIMIT = 16 * 1024 * 1024
_SET_LIMIT = 32 * 1024 * 1024
_RECORD_LIMIT = 32 * 1024
_GAP_LIMIT = 40
_ERRORS = (OSError, ValueError, TypeError, AttributeError, KeyError, ArithmeticError, RecursionError)
_STRUCTURE_GAPS = {"duplicate_document_uuid", "multiple_primary_documents"}
_UNVERIFIED = ("frame_geometry", "electrical_connectivity", "assembly", "drc", "client_save")


@dataclass(frozen=True)
class NativeFileSet:
    entry: Path
    pages: tuple[Path, ...]
    pcb: Path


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
class NativeFilesGap:
    reason: str
    location: str | None
    object_id: str | None
    next_step: str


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

    def record(self):
        return asdict(self)


class _Stop(ValueError):
    def __init__(self, reason, location=None, object_id=None, next_step="select_explicit_folder_files"):
        self.gap = NativeFilesGap(reason, location, object_id, next_step)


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
    root = _absolute(files.entry).parent
    result = {}
    for role, path in (("ENTRY", files.entry), ("PCB", files.pcb), *(("SCHEMATIC", p) for p in files.pages)):
        path = _absolute(path)
        if not path.is_relative_to(root):
            raise _Stop("outside_project_folder")
        name = path.relative_to(root).as_posix()
        if not _relative(name) or path.suffix.lower() != _SUFFIX[role]:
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


def _profile(entry):
    try:
        doc = jlc_adapter._object(jlc_adapter.artifact(entry.data, location=entry.relative_path).text())
        profile = doc["profile"]
        boards, pages = profile["pcbs"], profile["sheets"]
        if (doc["format"] != "folder" or profile.get("panels") or not _label(doc["name"])
                or type(boards) is not dict or type(pages) is not dict or not 1 <= len(pages) <= _PAGE_LIMIT
                or not all(_label(uid) for uid in (*boards, *pages))):
            raise ValueError
    except _ERRORS:
        raise _Stop("invalid_folder_profile", entry.relative_path) from None
    if len(boards) != 1:
        raise _Stop("exactly_one_declared_pcb_required", entry.relative_path + "#/profile/pcbs")
    if boards.keys() & pages.keys():
        raise _Stop("duplicate_declared_document_id", entry.relative_path + "#/profile")
    return doc["name"], {("PCB", uid) for uid in boards} | {("SCHEMATIC", uid) for uid in pages}


def _inspect_captured(rows, identity):
    entry = next(row for row in rows if row.role == "ENTRY")
    name, declared = _profile(entry)
    observed, headers, structural = set(), {}, True
    parsed, gaps = [], []
    for row in rows:
        if row is entry:
            parsed.append(row)
            continue
        # Reuse the existing native record parser without issuing a Binding
        # from observed bytes or normalizing any geometry. Composite parsing
        # admits the narrow existing primary-header/embedded-library grammar.
        evidence = jlc_adapter._Evidence()
        raw = jlc_adapter.artifact(row.data, location=row.relative_path)
        try:
            document = jlc_adapter._records(raw, evidence, read_pad_nets=False, composite=True)
        except _ERRORS:
            evidence.gap("invalid_native_document", row.relative_path)
            document = None
        if document is None:
            structural = False
            parsed.append(row)
        else:
            (domain, uid), _, _, seen_headers = document
            valid_uid = uid if _label(uid) else None
            expected_domain = "SCH_PAGE" if row.role == "SCHEMATIC" else "PCB"
            tag = row.role, valid_uid
            if domain != expected_domain or tag not in declared or tag in observed:
                structural = False
                gaps.append(NativeFilesGap("unexpected_or_duplicate_document", row.relative_path,
                                           valid_uid, "select_matching_declared_document"))
            else:
                observed.add(tag)
            parsed.append(replace(row, document_id=valid_uid))
            for doc_id, (_, where) in seen_headers.items():
                if doc_id in headers:
                    structural = False
                    gaps.append(NativeFilesGap("duplicate_document_uuid", where, doc_id,
                                               "select_matching_declared_document"))
                headers[doc_id] = where
        for issue in evidence.gaps:
            if issue.reason in _STRUCTURE_GAPS:
                structural = False
            if len(gaps) < _GAP_LIMIT:
                gaps.append(NativeFilesGap(issue.reason, issue.locator, issue.native_id or None,
                                           "review_original_native_record"))
            elif len(gaps) == _GAP_LIMIT:
                gaps.append(NativeFilesGap("additional_gaps_omitted", None, None, "review_original_native_record"))
    for role, uid in sorted(declared - observed):
        structural = False
        section = "pcbs" if role == "PCB" else "sheets"
        gaps.append(NativeFilesGap("missing_declared_document", entry.relative_path + "#/profile/" + section,
                                   uid, "select_missing_declared_file"))
    facts = tuple(NativeFileFact(row.relative_path, row.role, row.document_id, row.sha256, len(row.data))
                  for row in parsed)
    state, bound, matched = "OBSERVED" if structural else "HOLD", "UNBOUND", None
    if identity is not None:
        bound = "UNVERIFIED"
        if structural:
            observed_files = {ExpectedNativeFile(row.relative_path, row.role, row.document_id, row.sha256)
                              for row in parsed}
            retained_files = set(identity.files)
            if identity.project_name != name or retained_files != observed_files:
                bound, state = "MISMATCH", "HOLD"
                if identity.project_name != name:
                    gaps.append(NativeFilesGap("retained_project_name_mismatch", entry.relative_path, None,
                                               "select_independently_retained_project"))
                for row in sorted(retained_files - observed_files, key=lambda row: row.relative_path):
                    gaps.append(NativeFilesGap("retained_file_mismatch", row.relative_path, row.document_id,
                                               "select_independently_retained_version"))
                for row in sorted(observed_files - retained_files, key=lambda row: row.relative_path):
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
                               matched.revision if matched else None, fingerprint, facts, domains, tuple(gaps))
    if state != "OBSERVED":
        return report, None
    return report, NativeFileSnapshot(name, entry, tuple(r for r in parsed if r.role == "SCHEMATIC"),
                                     next(r for r in parsed if r.role == "PCB"), fingerprint, matched)


def _withheld(expected, issue):
    return NativeFilesReport("HOLD", "UNVERIFIED" if expected else "UNBOUND", gaps=(issue,))


def _inspect(files, *, expected=None):
    """Capture one explicit stable set and its bounded report."""
    if expected is not None and type(expected) is not NativeFileIdentity:
        return _withheld(True, NativeFilesGap("invalid_retained_identity", None, None,
                                             "select_independently_retained_identity")), None
    try:
        root, items = _selected(files)
        stamps = {name: _stamp(root, name, limit=_FILE_LIMIT) for name in items}
        if len({stamp[2] for stamp in stamps.values()}) != len(stamps):
            raise _Stop("duplicate_file_identity")
        if sum(stamp[3] for stamp in stamps.values()) > _SET_LIMIT:
            raise _Stop("file_set_size_outside_static_scope")
        rows = []
        for name, role in items.items():
            raw = _selected_bytes(root, name, stamps[name], limit=_FILE_LIMIT)
            rows.append(NativeFile(name, role, None, sha256(raw).hexdigest(), raw))
        try:
            outcome = _inspect_captured(tuple(rows), expected)
        except _Stop as stopped:
            outcome = _withheld(expected is not None, stopped.gap), None
        for row in rows:
            key = row.relative_path
            if _selected_bytes(root, key, stamps[key], limit=_FILE_LIMIT) != row.data:
                raise _Stop("file_set_drifted", key, next_step="reopen_same_complete_file_set")
        if any(_stamp(root, name, limit=_FILE_LIMIT) != stamp for name, stamp in stamps.items()):
            raise _Stop("file_set_drifted", next_step="reopen_same_complete_file_set")
        return outcome
    except _Stop as stopped:
        return _withheld(expected is not None, stopped.gap), None


def inspect(files: NativeFileSet, *, expected: NativeFileIdentity | None = None) -> NativeFilesReport:
    """Report exact observed file facts; never include raw bytes or native authority."""
    return _inspect(files, expected=expected)[0]


def inspect_retained(files: NativeFileSet, *, identity_path: Path) -> NativeFilesReport:
    """Also fence the caller's one explicit independent comparison record."""
    try:
        path = _absolute(identity_path)
        root, name = path.parent, path.name
        if not _relative(name) or path.suffix.lower() != ".json":
            raise ValueError
        stamp = _stamp(root, name, limit=_RECORD_LIMIT)
        raw = _selected_bytes(root, name, stamp, limit=_RECORD_LIMIT)
        expected = decode_identity(raw)
    except _ERRORS:
        return _withheld(True, NativeFilesGap("invalid_or_unavailable_retained_identity", None, None,
                                             "select_independently_retained_identity"))
    report = inspect(files, expected=expected)
    try:
        if _selected_bytes(root, name, stamp, limit=_RECORD_LIMIT) != raw:
            raise ValueError
    except _ERRORS:
        return _withheld(True, NativeFilesGap("retained_identity_drifted", None, None,
                                             "reselect_independently_retained_identity"))
    return report
