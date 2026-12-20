"""Bind one independently declared connection objective to two saved terminals.

This path-free consumer neither authenticates a producer nor analyzes copper.
The caller supplies only authorized captured bytes plus independently held
cut, source and digest, and fences selected files and physical aliases.
"""

from dataclasses import asdict, dataclass, field
from hashlib import sha256
import json
import posixpath
import re

from . import board, native_poses
from . import native_file_endpoint_pad_compare as association
from . import native_file_pads, nets
from .native_file_endpoints import _matched_file_cut, read_saved_pcb_endpoints
from .native_files import NativeFile, NativeFileIdentity, NativeFileSnapshot


TERMINALS_FORMAT = "forgepcb.native-files-expected-terminal-pair/1"
_SCOPE = "one_declared_connection_pair_in_saved_pcb"
_STAMP = ("source_id", "project_id", "revision", "native_fingerprint", "pcb_document_id")
_ENDPOINT = ("uid", "pin", "owner_id", "local_pad_id")
_FIELDS = {"format", "intent", "terminals", *_STAMP}
_MAX_BYTES = 8192
_SHA256 = re.compile(r"[0-9a-f]{64}")
_ERRORS = (ValueError, KeyError, TypeError, AttributeError, ArithmeticError, RecursionError)


@dataclass(frozen=True)
class TerminalSource:
    """Other retained role: its descriptor alone is sufficient to detect reuse."""

    source_id: str
    locator: str | None
    sha256: str


@dataclass(frozen=True)
class PinnedExpectedTerminalPair:
    source_id: str
    locator: str
    data: bytes = field(repr=False)
    expected_sha256: str
    project_id: str
    revision: str
    native_fingerprint: str
    pcb_document_id: str


@dataclass(frozen=True)
class TerminalLocator:
    path: str
    line: int
    domain: str
    document: str
    kind: str
    object_id: str


@dataclass(frozen=True)
class BoundTerminal:
    uid: str
    pin: str
    owner_id: str
    local_pad_id: str
    pcb_pad_net: str
    expected_pointer: str
    component_source: TerminalLocator
    pad_net_source: TerminalLocator
    pad_source: TerminalLocator
    uid_sources: tuple[TerminalLocator, ...] = ()


def _label(value):
    return type(value) is str and 0 < len(value) <= 512 and value == value.strip() and value.isprintable()


def _literal(value):
    # No integer conversion, stripping, case folding or Unicode normalization.
    return type(value) is str and 0 < len(value) <= 400 and value.isprintable() and bool(value.strip())


def _hash(value):
    return type(value) is str and _SHA256.fullmatch(value) is not None


def _path_key(value):
    # Only textual aliases here; no file access or assumption of file identity.
    return posixpath.normpath(value.replace("\\", "/")).casefold()


def _issue(code, *, source=None, pointer=None, saved=None, scope=None):
    saved = saved or {}
    return dict(state="UNVERIFIED", code=code, reason=code, input="copper_terminals",
                file=saved.get("path", source), line=saved.get("line"),
                location=saved or dict(path=source, line=None, object_id=None),
                expected_location=dict(path=source, json_pointer=pointer) if source is not None else None,
                identity=scope, next_step="retain_same_cut_expected_terminal_pair")


def _saved_evidence(snapshot):
    """Reuse original-reader validation, including quarantine of partial coverage."""
    saved = read_saved_pcb_endpoints(snapshot)
    embedded = native_file_pads.inspect(snapshot, partial_assignments=True)
    assignments = embedded["assignments"]
    issues = []
    scope = dict(path=snapshot.pcb.relative_path, pcb=snapshot.pcb.document_id, issues=issues)
    left, bad_left = association._index(saved["items"], embedded=False, **scope)
    right, bad_right = association._index(assignments["items"], embedded=True, **scope)
    keys, owners, locals_, broad = association._narrow_blockers(saved, embedded, left, right, issues)
    if assignments["state"] != "OBSERVED":
        partial = association._witnessed_missing(snapshot, assignments.get("issues"), left, right)
        if partial is None:
            broad = True
        else:
            missing, missing_locals, details = partial
            keys.update(missing)
            locals_.update(missing_locals)
            issues.extend(details)
    reasons = (*saved["issues"], *issues)
    if (saved["observed_fingerprint"] != snapshot.observed_fingerprint
            or embedded.get("observed_fingerprint") != snapshot.observed_fingerprint):
        broad = True
    if broad or bad_left or bad_right:
        return {}, {}, reasons, False

    def eligible(rows):
        return {key: row for key, row in rows.items()
                if key not in keys and key[0] not in owners
                and (key[0], row["local_pad_id"]) not in locals_}
    return eligible(left), eligible(right), reasons, True


def _uid_origins(snapshot, owners):
    """Locate the already corroborated UID in embedded or external live attrs."""
    pcb = snapshot.pcb
    original = native_poses._read_saved(pcb.data, pcb.document_id)
    records = original.project(poses=False)
    sources = {owner: [] for owner in owners}
    for owner, uid in owners.items():
        if records["COMPONENT"][owner].get("attrs", {}).get("Unique ID") == uid:
            sources[owner].append(owner)
    for key, row in records["ATTR"].items():
        if row.get("key") == "Unique ID":
            owner = board.normalized(row["parentId"])
            if owner in owners and row["value"] == owners[owner]:
                sources[owner].append(key)
    return {owner: tuple(TerminalLocator(pcb.relative_path, raw.line, "PCB", raw.document, raw.kind, raw.key)
                         for raw in sorted((original.board[key] for key in keys), key=lambda row: row.line))
            for owner, keys in sources.items()}


def read_expected_pair(snapshot: NativeFileSnapshot, *,
                       supplied: PinnedExpectedTerminalPair | None = None,
                       competing_sources: tuple[TerminalSource, ...] = ()
                       ) -> tuple[tuple[BoundTerminal, BoundTerminal] | None, dict]:
    """Return a graph operand only if both distinct terminals are corroborated."""
    result = dict(state="UNVERIFIED", scope=_SCOPE, source=None, terminals=(), issues=(),
                  outside_scope=("copper_connectivity", "clearance", "drc", "manufacturing"))

    def stop(code, *, source=None, pointer=None):
        return None, dict(result, issues=(_issue(code, source=source, pointer=pointer),))

    if supplied is None:
        return stop("INDEPENDENT_EXPECTED_TERMINALS_MISSING")
    if type(snapshot) is not NativeFileSnapshot or type(snapshot.matched_identity) is not NativeFileIdentity:
        return stop("INDEPENDENT_NATIVE_IDENTITY_REQUIRED")
    try:
        files = snapshot.entry, *snapshot.pages, snapshot.pcb
        identity = snapshot.matched_identity
        if (any(type(row) is not NativeFile or type(row.data) is not bytes for row in files)
                or not snapshot.pages or identity.project_name != snapshot.project_name
                or snapshot.entry.role != "ENTRY" or snapshot.pcb.role != "PCB"
                or any(row.role != "SCHEMATIC" for row in snapshot.pages)
                or not _matched_file_cut(snapshot, files)):
            raise ValueError
    except _ERRORS:
        return stop("EXPECTED_TERMINALS_NATIVE_CUT_UNVERIFIED")
    if type(supplied) is not PinnedExpectedTerminalPair or not _label(supplied.locator):
        return stop("EXPECTED_TERMINALS_SOURCE_UNVERIFIED")
    location = supplied.locator

    def reject(code, pointer=None):
        return stop(code, source=location, pointer=pointer)

    if (not all(_label(getattr(supplied, name)) for name in _STAMP)
            or not _hash(supplied.expected_sha256) or type(supplied.data) is not bytes
            or not 0 < len(supplied.data) <= _MAX_BYTES):
        return reject("EXPECTED_TERMINALS_SOURCE_UNVERIFIED")
    if (type(competing_sources) is not tuple or len(competing_sources) > 32
            or any(type(role) is not TerminalSource or not _label(role.source_id)
                   or role.locator is not None and not _label(role.locator)
                   or not _hash(role.sha256) for role in competing_sources)):
        return reject("EXPECTED_TERMINALS_SOURCE_SCOPE_UNVERIFIED")
    path = _path_key(location)
    if (any(path == _path_key(row.relative_path) or supplied.expected_sha256 == row.sha256 for row in files)
            or any(supplied.source_id == role.source_id or supplied.expected_sha256 == role.sha256
                   or role.locator is not None and path == _path_key(role.locator) for role in competing_sources)):
        return reject("EXPECTED_TERMINALS_SOURCE_NOT_DISTINCT")
    if (supplied.project_id, supplied.revision, supplied.native_fingerprint, supplied.pcb_document_id) != (
            identity.project_id, identity.revision, snapshot.observed_fingerprint, snapshot.pcb.document_id):
        return reject("EXPECTED_TERMINALS_CUT_UNVERIFIED")
    if sha256(supplied.data).hexdigest() != supplied.expected_sha256:
        return reject("EXPECTED_TERMINALS_DIGEST_UNVERIFIED")
    try:
        raw = json.loads(supplied.data.decode("utf-8"), object_pairs_hook=nets.unique_object)
    except _ERRORS:
        return reject("EXPECTED_TERMINALS_FORMAT_UNVERIFIED")
    if (type(raw) is not dict or raw.keys() != _FIELDS
            or raw["format"] != TERMINALS_FORMAT or raw["intent"] != "CONNECT"):
        return reject("EXPECTED_TERMINALS_FORMAT_UNVERIFIED")
    for name in _STAMP:
        if raw[name] != getattr(supplied, name):
            return reject("EXPECTED_TERMINALS_DECLARED_SCOPE_UNVERIFIED", "/" + name)
    expected = raw["terminals"]
    if type(expected) is not list or len(expected) != 2:
        return reject("EXPECTED_TERMINALS_PAIR_REQUIRED", "/terminals")
    for i, row in enumerate(expected):
        if (type(row) is not dict or not set(_ENDPOINT) <= row.keys() <= {*_ENDPOINT, "pcb_pad_net"}
                or any(not _literal(row[key]) for key in _ENDPOINT)
                or ("pcb_pad_net" in row and row["pcb_pad_net"] != "" and not _literal(row["pcb_pad_net"]))):
            return reject("EXPECTED_TERMINAL_LITERAL_UNVERIFIED", f"/terminals/{i}")
    a, b = expected
    if any(all(a[key] == b[key] for key in identity_fields) for identity_fields in
           (("uid", "pin"), ("owner_id", "pin"), ("owner_id", "local_pad_id"))):
        return reject("EXPECTED_TERMINALS_NOT_DISTINCT", "/terminals")

    source = dict((key, getattr(supplied, key)) for key in _STAMP)
    result["source"] = dict(source, locator=location, sha256=supplied.expected_sha256)
    left, right, notes, complete_sources = _saved_evidence(snapshot)
    if not complete_sources:
        # Upstream blockers may not belong to either requested endpoint.
        # Keep those locators separate from an endpoint's own provenance.
        result["blocking_saved_sources"] = tuple(
            {key: note.get(key) for key in ("reason", "file", "line", "native_object_id")}
            for note in notes if note.get("file") and note.get("line"))[:8]
    owners = {row["owner_id"]: row["uid"] for row in expected
              if (row["owner_id"], row["pin"]) in left and left[row["owner_id"], row["pin"]]["uid"] == row["uid"]}
    try:
        uid_origins = _uid_origins(snapshot, owners) if owners else {}
    except _ERRORS:
        uid_origins = {}
    bound, issues = [], []
    for i, row in enumerate(expected):
        pointer = f"/terminals/{i}"
        owner, pin = row["owner_id"], row["pin"]
        target = owner, pin
        saved, embedded = left.get(target), right.get(target)
        reason, origin = None, (saved or embedded or {}).get("pad_net_source")
        if saved is None or embedded is None:
            reason = "SAVED_TERMINAL_UNVERIFIED"
            related = [note for note in notes if (note.get("owner_id"), note.get("pin")) == target]
            located = next((note for note in related if note.get("file") and note.get("line")), None)
            if located is not None:
                origin = dict(path=located["file"], line=located["line"], object_id=located.get("native_object_id"))
            if any(note["reason"].startswith("duplicate_") for note in related):
                reason = "SAVED_TERMINAL_AMBIGUOUS"
        elif any(saved[field] != embedded[field] for field in
                 ("component_source", "pad_net_source", "uid", "local_pad_id", "pcb_pad_net")):
            reason = "SAVED_TERMINAL_READERS_DISAGREE"
        elif any(saved[key] != row[key] for key in _ENDPOINT):
            reason = "EXPECTED_TERMINAL_SAVED_IDENTITY_MISMATCH"
        elif not uid_origins.get(owner):
            reason = "SAVED_TERMINAL_UID_SOURCE_UNVERIFIED"
        elif "pcb_pad_net" in row and row["pcb_pad_net"] != saved["pcb_pad_net"]:
            reason = "EXPECTED_TERMINAL_NET_MEMBERSHIP_MISMATCH"
        if reason is not None:
            issues.append(_issue(reason, source=location, pointer=pointer, saved=origin, scope=dict(row)))
            continue
        bound.append(BoundTerminal(**{field: saved[field] for field in _ENDPOINT},
                                   pcb_pad_net=saved["pcb_pad_net"], expected_pointer=pointer,
                                   component_source=TerminalLocator(**saved["component_source"]),
                                   pad_net_source=TerminalLocator(**saved["pad_net_source"]),
                                   pad_source=TerminalLocator(**embedded["pad_source"]),
                                   uid_sources=uid_origins[owner]))
    if len(bound) == 2 and bound[0].pad_net_source == bound[1].pad_net_source:
        return reject("SAVED_TERMINAL_SOURCE_NOT_DISTINCT", "/terminals")
    result["terminals"] = tuple(asdict(row) for row in bound)
    if issues:
        return None, dict(result, issues=tuple(issues))
    return (bound[0], bound[1]), dict(result, state="BOUND")
