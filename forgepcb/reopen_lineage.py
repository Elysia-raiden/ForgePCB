"""Read-only review of a saved native folder and an independently captured reopen.

Use the existing project.snapshot manifest and sealed nets.json contracts. The
session input is the original official `session list` output, not a requested
close/open, a title, or a caller-created 'success' flag. No official output
authenticates itself: the caller authorizes an exact target and independently
fixes the full lists, ordering, owned run, file snapshots, exports, and runtime
marker observations. No path is opened and no action or authority is issued.
"""
from dataclasses import dataclass
from decimal import Decimal
from hashlib import sha256
import json
from pathlib import PurePosixPath, PureWindowsPath
import re

from . import adapters, emit, nets, project, sch_scope


@dataclass(frozen=True)
class Marker:
    page_id: str
    native_id: str
    text: str


@dataclass(frozen=True)
class Target:
    project_id: str
    candidate_id: str
    entry_path: str
    marker_file: str  # one exact native project.snapshot relative key
    marker: Marker


@dataclass(frozen=True)
class Capture:
    manifest: tuple[tuple[str, str], ...]
    page: adapters.Artifact | None
    export: bytes | None
    session_list: bytes | None


@dataclass(frozen=True)
class ListPin:
    """Trusted local collector's strict sequence and exact full list digest."""

    sequence: int
    sha256: str


@dataclass(frozen=True)
class CapturePin:
    """Association independently held for the execution, not derived from its output.

    The collector observed the supplied manifest, export and marker in this
    owned CLI session. It verified the filesystem path (including ownership
    and redirects) and that the list is complete/current in the same host.
    Renderer identity comes from the actual official open observation or
    current session metadata, not the visible window title or session label.
    A historical or partially visible list cannot be used to prove absence.
    """

    listed: ListPin
    session_id: str
    fingerprint: str
    export_sha256: str | None
    observed_marker: Marker | None
    renderer_id: str | int | None = None


@dataclass(frozen=True)
class Grant:
    """Current review scope. Allows reading only the two retained observations."""

    target: Target
    saved: CapturePin
    retirement: ListPin | None
    reopened: CapturePin | None


@dataclass(frozen=True)
class Report:
    """A provenance decision, not an electrical or manufacturing approval.

    Export bytes cover the whole original envelope. Export structure covers
    the two parsed native netlist JSON objects. Their established logical
    facts are those decoded by nets; an uninterpreted change is UNKNOWN
    rather than an inferred electrical difference or equivalence.
    """

    status: str = "UNKNOWN"
    lineage: str = "UNKNOWN"
    file_bytes: str = "UNKNOWN"
    export_bytes: str = "UNKNOWN"
    netlist_semantics: str = "UNKNOWN"
    marker: str = "UNKNOWN"
    reasons: tuple[str, ...] = ()
    authorizes_write: bool = False
    export_structure: str = "UNKNOWN"


@dataclass(frozen=True)
class _ExportEvidence:
    raw: bytes
    structure: tuple
    decoded: tuple
    uninterpreted: tuple


@dataclass(frozen=True)
class _PageBytes:
    raw: bytes

    def read_text(self, encoding):
        return self.raw.decode(encoding, errors="strict")


class _Unknown(ValueError):
    pass


class _Conflict(ValueError):
    pass


_INVALID = (AttributeError, KeyError, TypeError, ValueError, ArithmeticError, RecursionError)
_MAX_RAW = 32 * 1024 * 1024


def _text(value):
    return type(value) is str and bool(value) and value == value.strip() and value.isprintable()


def _sha(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _step(value):
    return type(value) is int and value >= 0


def _renderer(value):
    return _text(value) or type(value) is int and value > 0


def _part(value):
    return (_text(value) and value not in (".", "..") and value.rstrip(" .") == value
            and not any(c in value for c in "/\\:") and not PureWindowsPath(value).is_reserved())


def _path(value):
    """Exact lexical approved path. Never infer physical equality from it."""
    if not _text(value):
        raise _Unknown
    if re.match(r"^[A-Za-z]:[\\/]", value):
        norm = value.replace("\\", "/")
        if not all(_part(part) for part in norm[3:].split("/")):
            raise _Unknown
        # Only slash spelling and the drive letter are normalized. The
        # collector, not this auditor, verifies physical path canonicality.
        return norm[0].upper() + norm[1:]
    if value.startswith("/") and all(_part(part) for part in value[1:].split("/")):
        return value
    raise _Unknown


def _relative(value):
    return _text(value) and all(_part(part) for part in value.split("/"))


def _target(target):
    return (type(target) is Target and _text(target.project_id) and _text(target.candidate_id)
            and _path(target.entry_path).lower().endswith(".eprj3")
            and _relative(target.marker_file) and target.marker_file.lower().endswith(".esch2")
            and type(target.marker) is Marker and all(_text(x) for x in
                (target.marker.page_id, target.marker.native_id, target.marker.text)))


def _raw(data, digest):
    if type(data) is not bytes or not 0 < len(data) <= _MAX_RAW or not _sha(digest):
        raise _Unknown
    if sha256(data).hexdigest() != digest:
        raise _Unknown
    return data


def _reject(token):
    raise _Unknown


def _json(data):
    return json.loads(data, object_pairs_hook=nets.unique_object, parse_float=Decimal, parse_constant=_reject)


def _pin(pin):
    return type(pin) is ListPin and _step(pin.sequence) and _sha(pin.sha256)


def _capture_pin(pin):
    return (type(pin) is CapturePin and _pin(pin.listed) and _text(pin.session_id)
            and _sha(pin.fingerprint))


def _listed(raw, pin):
    if not _pin(pin):
        raise _Unknown
    obj = _json(_raw(raw, pin.sha256))
    if type(obj) is not dict or obj.get("ok") is not True:
        raise _Unknown
    value = obj.get("value")
    # Official list has been exposed directly as a list and under sessions.
    rows = value.get("sessions") if type(value) is dict else value
    if type(rows) is not list:
        raise _Unknown
    result = []
    for row in rows:
        if type(row) is not dict:
            raise _Unknown
        sid = row.get("sessionId", row.get("id"))
        if not _text(sid) or ("id" in row and row["id"] != sid) or "path" not in row:
            raise _Unknown
        origin, path = row.get("origin"), row["path"]
        if origin not in ("cli", "user"):
            raise _Unknown
        path = None if path in ("", None) else _path(path)
        result.append((sid, origin, path, row.get("renderId")))
    return result


def _scope_list(rows, sid, path, renderer):
    found = [row for row in rows if row[0] == sid]
    if not found:
        raise _Unknown
    if len(found) != 1:
        raise _Unknown
    if found[0][:3] != (sid, "cli", path):
        raise _Conflict
    reported = found[0][3]
    if reported is not None and renderer is not None:
        if not _renderer(reported) or type(reported) is not type(renderer):
            raise _Unknown
        if reported != renderer:
            raise _Conflict
    if sum(row[2] == path for row in rows) != 1:
        raise _Conflict
    return rows


def _manifest(capture, pin, path):
    if type(capture) is not Capture or not _capture_pin(pin):
        raise _Unknown
    if type(capture.manifest) is not tuple:
        raise _Unknown
    files = {}
    for entry in capture.manifest:
        if type(entry) is not tuple or len(entry) != 2:
            raise _Unknown
        key, digest = entry
        if (not _relative(key) or not _sha(digest) or key in files
                or PurePosixPath(key).suffix.lower() not in project.EXTENSIONS):
            raise _Unknown
        files[key] = digest
    entries = [key for key in files if key.lower().endswith(".eprj3")]
    if (entries != [path.rsplit("/", 1)[1]]
            or sum(key.lower().endswith(".epcb2") for key in files) != 1
            or not any(key.lower().endswith(".esch2") for key in files)):
        raise _Unknown
    if project.digest(files) != pin.fingerprint:
        raise _Conflict
    return files


def _structure(value):
    if type(value) is dict:
        return "object", tuple((k, _structure(v)) for k, v in sorted(value.items()))
    if type(value) is list:
        return "array", tuple(_structure(v) for v in value)
    if type(value) in (int, Decimal):
        return "number", Decimal(value)
    # In particular JSON true is not JSON 1.
    return type(value).__name__, value


def _component_facts(parts):
    # nets.decode determines the identity and consumes exact pin strings
    # and attributes. The original map index is the producer's container
    # label, not a native identity. Preserve JSON number/boolean typing.
    return _structure({uid: {"ref": part.ref, "pins": part.pins, "attrs": part.attrs}
                       for uid, part in parts.items()})


def _uninterpreted(netlist, parts):
    # Compare, but do not interpret, facts not projected by the existing
    # reader (e.g. a rule definition or an extension field). Align these
    # residuals using the identity already accepted by nets.decode.
    def without(record, known):
        return {k: v for k, v in record.items() if k not in known}

    residual = {}
    for row in netlist["components"].values():
        uid = row["props"]["Unique ID"]
        props = without(row["props"], parts[uid].attrs.keys() | {"Unique ID", "Designator"})
        pins = {}
        for number, pin in row["pinInfoMap"].items():
            extra = without(pin, {"number", "net"})
            if extra:
                pins[number] = extra
        item = without(row, {"props", "pinInfoMap"})
        if item or props or pins:
            residual[uid] = {"entry": item, "props": props, "pins": pins}
    return _structure({"header": without(netlist, {"version", "projectId", "components"}),
                       "components": residual})


def _observation(capture, pin, target):
    data = _raw(capture.export, pin.export_sha256)
    envelope = _json(data)
    sch, pcb, seal = nets.decode(data)
    if not seal or type(seal.get("schema")) is not int or seal["schema"] != 1:
        raise _Unknown
    if seal["fingerprint"] != pin.fingerprint:
        raise _Conflict
    value = envelope["value"]
    pair = value["sch"], value["pcb"]
    if any(net["projectId"] != target.project_id for net in pair):
        raise _Conflict
    parts = sch, pcb
    return _ExportEvidence(data, tuple(_structure(side) for side in pair),
                           tuple(_component_facts(side) for side in parts),
                           tuple(_uninterpreted(raw, decoded) for raw, decoded in zip(pair, parts, strict=True)))


def _marker(capture, pin, target, files):
    marker = target.marker
    page = capture.page
    if type(page) is not adapters.Artifact or page.location != target.marker_file:
        raise _Unknown
    raw = _raw(page.raw, files.get(target.marker_file))
    docs = emit.sections(_PageBytes(raw), "SCH_PAGE", saved=True)
    native = emit._sch_page(docs)
    if emit._page_uuid(native) != marker.page_id:
        raise _Conflict
    current, tickets, tracked = {}, set(), {}
    # Only resolve rows that could represent this text or use its native
    # identity. Other native primitives are not interpreted or attested.
    for header, body in native[1:]:
        sid, kind = header.get("id"), header.get("type")
        if kind != "TEXT" and sid != marker.native_id:
            continue
        ticket = header.get("ticket")
        if (not _text(sid) or not _step(ticket) or "pend" in header or "revoke" in header
                or (sid, ticket) in tickets):
            raise _Unknown
        tickets.add((sid, ticket))
        if sid in tracked and tracked[sid] != kind:
            raise _Conflict
        tracked[sid] = kind
        if sid == marker.native_id and (body is None or kind != "TEXT"):
            raise _Conflict  # no reuse of a deleted or changed marker identity
        if sid not in current or current[sid][0] < ticket:
            current[sid] = ticket, body
    matched = []
    for sid, (_, body) in current.items():
        if body is None:
            continue
        sch_scope._display_row("TEXT", body, "saved text")
        if body["value"] == marker.text:
            matched.append(sid)
    if matched != [marker.native_id]:
        raise _Conflict
    # Disk presence alone does not mean the editor rendered this marker.
    if type(pin.observed_marker) is not Marker:
        raise _Unknown
    if pin.observed_marker != marker:
        raise _Conflict
    return True


def review(target: Target, saved: Capture | None, retirement_list: bytes | None,
           reopened: Capture | None, *, authorize) -> Report:
    """Reconcile two observations and an intervening independent absence check.

    `authorize(target)` supplies a current, independently held Grant (or None).
    It must bind the same scope and candidate, actual capture sequence,
    complete official lists, and runtime observations. A digest makes bytes
    verifiable, not their custody trustworthy. A missing close acknowledgement
    cannot show the reason for the closure; the independently pinned absence
    check, not the acknowledgement, is what the lineage requires.
    """
    def grant():
        try:
            value = authorize(target)
            return value if type(value) is Grant and value.target == target else None
        except Exception:
            return None

    try:
        if not _target(target):
            return Report(reasons=("target_unverified",))
    except _INVALID:
        return Report(reasons=("target_unverified",))
    permit = grant()
    if permit is None:
        return Report(reasons=("authorization_unavailable",))
    path = _path(target.entry_path)
    reasons, conflicts = [], []

    def check(label, operation):
        try:
            return operation()
        except _Conflict:
            conflicts.append(label + "_conflict")
        except _INVALID:
            reasons.append(label + "_unverified")
        return None

    def sight(capture, pin):
        if type(capture) is not Capture or not _capture_pin(pin):
            raise _Unknown
        return _scope_list(_listed(capture.session_list, pin.listed), pin.session_id, path, pin.renderer_id)

    first = check("saved_session", lambda: sight(saved, permit.saved))
    last = check("reopened_session", lambda: sight(reopened, permit.reopened))

    def closed():
        a, middle, b = permit.saved, permit.retirement, permit.reopened
        if first is None or not _pin(middle) or middle.sequence <= a.listed.sequence:
            raise _Unknown
        if last is not None and middle.sequence >= b.listed.sequence:
            raise _Unknown
        between = _listed(retirement_list, middle)
        def old_renderer(raw):
            return (_renderer(a.renderer_id) and type(raw) is type(a.renderer_id)
                    and raw == a.renderer_id)

        if any(sid == a.session_id or entry == path or old_renderer(renderer)
               for sid, _, entry, renderer in between):
            raise _Conflict
        if last is None:
            raise _Unknown
        if (a.session_id == b.session_id
                or any(sid == b.session_id for sid, *_ in (*first, *between))
                or any(sid == a.session_id or old_renderer(renderer)
                       for sid, _, _, renderer in last)):
            raise _Conflict
        if (not _renderer(a.renderer_id) or not _renderer(b.renderer_id)
                or type(a.renderer_id) is not type(b.renderer_id)):
            raise _Unknown
        if a.renderer_id == b.renderer_id or any(
            type(row[3]) is type(b.renderer_id) and row[3] == b.renderer_id
            for row in (*first, *between)
        ):
            raise _Conflict  # changing a session label is not reopening its renderer
        return True

    lineage = check("retirement", closed)
    files_a = check("saved_manifest", lambda: _manifest(saved, permit.saved, path)) if first else None
    files_b = check("reopened_manifest", lambda: _manifest(reopened, permit.reopened, path)) if last else None
    value_a = check("saved_export", lambda: _observation(saved, permit.saved, target)) if files_a else None
    value_b = check("reopened_export", lambda: _observation(reopened, permit.reopened, target)) if files_b else None
    mark_a = check("saved_marker", lambda: _marker(saved, permit.saved, target, files_a)) if files_a else None
    mark_b = check("reopened_marker", lambda: _marker(reopened, permit.reopened, target, files_b)) if files_b else None

    # A refusal after reading must not reveal what otherwise would have matched.
    if grant() != permit:
        return Report(reasons=("authorization_unavailable",))

    def comparison(a, b):
        return "UNKNOWN" if a is None or b is None else "UNCHANGED" if a == b else "CHANGED"

    byte_state = comparison(files_a, files_b)
    export_state = comparison(value_a.raw if value_a else None, value_b.raw if value_b else None)
    export_structure = comparison(value_a.structure if value_a else None, value_b.structure if value_b else None)
    semantic = comparison(value_a.decoded if value_a else None, value_b.decoded if value_b else None)
    if semantic == "UNCHANGED" and value_a.uninterpreted != value_b.uninterpreted:
        semantic = "UNKNOWN"
        reasons.append("netlist_change_outside_verified_projection")
    marker = ("VERIFIED" if mark_a and mark_b else "MISMATCH"
              if any("_marker_conflict" in reason for reason in conflicts) else "UNKNOWN")
    state = ("BLOCKED" if conflicts else "UNKNOWN" if reasons else "CHANGED"
             if "CHANGED" in (byte_state, semantic) else "REOPENED")
    lineage_state = ("VERIFIED" if lineage else "CONTRADICTED"
                     if any(x in conflicts for x in ("saved_session_conflict", "reopened_session_conflict",
                                                     "retirement_conflict")) else "UNKNOWN")
    return Report(status=state, lineage=lineage_state, file_bytes=byte_state,
                  export_bytes=export_state, netlist_semantics=semantic, marker=marker,
                  reasons=tuple(conflicts + reasons), export_structure=export_structure)
