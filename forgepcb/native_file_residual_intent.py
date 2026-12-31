"""Read full, independently retained terminal intent for two native captures.

The host must obtain the two cuts and fixed common scope from a separately
verified parent/current relation, and fence the authorized original reads.
This consumer opens nothing and makes no copper-path or removal decision.
"""

from dataclasses import asdict, dataclass, field
from hashlib import sha256
import json

from . import native_poses, nets
from .native_file_endpoints import _matched_file_cut
from .native_file_expected_terminals import (
    BoundTerminal, TerminalLocator, TerminalSource, _hash, _label, _literal,
    _path_key, _saved_evidence, _uid_origins,
)
from .native_files import NativeFile, NativeFileIdentity, NativeFileSnapshot


INTENT_FORMAT = "forgepcb.native-files-residual-intent/1"
SCOPE = "PCB_TERMINALS"
_STAMP = ("source_id", "project_id", "mode", "variant", "parent_revision", "parent_fingerprint",
          "current_revision", "current_fingerprint")
_ENDPOINT = ("uid", "pin", "owner_id", "local_pad_id")
_PURPOSES = {"ACTIVE", "TESTPOINT", "RESERVED", "PROTECTED", "DISABLED", "UNFITTED", "OTHER", "UNKNOWN"}
_PROTECT = {"TESTPOINT", "RESERVED", "PROTECTED"}
_LINE_PURPOSES = {"ROUTE", "UNKNOWN", *_PROTECT}
_FIELDS = {"format", "scope", "parent", "current", "retirements", *_STAMP}
_MAX_BYTES = 512 * 1024
_MAX_ROWS = 512
_ERRORS = (ValueError, KeyError, TypeError, AttributeError, ArithmeticError, RecursionError)


@dataclass(frozen=True)
class PinnedResidualIntent:
    source_id: str
    locator: str
    data: bytes = field(repr=False)
    expected_sha256: str
    project_id: str
    mode: str
    variant: str
    parent_revision: str
    parent_fingerprint: str
    current_revision: str
    current_fingerprint: str


@dataclass(frozen=True)
class IntentSource:
    source_id: str
    locator: str
    sha256: str


@dataclass(frozen=True)
class TerminalIntent:
    cut: str
    terminal: BoundTerminal
    purpose: str
    reason: str
    locked: bool | None
    source_ref: str

    @property
    def active(self):
        if self.purpose in ("ACTIVE", "TESTPOINT"):
            return True
        if self.purpose in ("DISABLED", "UNFITTED", "OTHER"):
            return False
        return None

    @property
    def protects(self):
        return self.locked is not False or self.purpose in _PROTECT or self.purpose == "UNKNOWN"


@dataclass(frozen=True)
class LineIntent:
    cut: str
    object_id: str
    retain: bool | None
    purpose: str
    reason: str
    locked: bool | None
    source: TerminalLocator
    expected_pointer: str
    source_ref: str

    @property
    def effective_retain(self):
        if self.locked is True or self.retain is True or self.purpose in _PROTECT:
            return True
        if self.locked is False and self.retain is False and self.purpose == "ROUTE":
            return False
        return None


@dataclass(frozen=True)
class RetirementIntent:
    terminal: TerminalIntent
    reason: str
    source_ref: str


@dataclass(frozen=True)
class BoundResidualIntent:
    project_id: str
    mode: str
    variant: str
    parent_revision: str
    parent_fingerprint: str
    current_revision: str
    current_fingerprint: str
    source: IntentSource
    parent: tuple[TerminalIntent, ...]
    current: tuple[TerminalIntent, ...]
    retired: tuple[TerminalIntent, ...]
    protected: tuple[TerminalIntent, ...]
    lines: tuple[LineIntent, ...]
    retirement: RetirementIntent | None


def _issue(code, *, state="UNVERIFIED", cut=None, path=None, pointer=None, native=None, related=None):
    loc = native or dict(path=path, line=None, object_id=None)
    return dict(state=state, code=code, reason=code, input="residual_intent", cut=cut,
                file=loc.get("path"), line=loc.get("line"), location=loc, related=related,
                expected_location=dict(path=path, json_pointer=pointer) if path else None,
                next_step="retain_complete_same_scope_terminal_intent")


def _snapshot_files(snapshot):
    if type(snapshot) is not NativeFileSnapshot or type(snapshot.matched_identity) is not NativeFileIdentity:
        raise ValueError("matched native identity required")
    files = snapshot.entry, *snapshot.pages, snapshot.pcb
    if (any(type(row) is not NativeFile or type(row.data) is not bytes for row in files)
            or not snapshot.pages or snapshot.matched_identity.project_name != snapshot.project_name
            or snapshot.entry.role != "ENTRY" or snapshot.pcb.role != "PCB"
            or any(row.role != "SCHEMATIC" for row in snapshot.pages)
            or not _matched_file_cut(snapshot, files)):
        raise ValueError("unverified native cut")
    return files


def _keys(row):
    uid, pin, owner, local = (row[key] for key in _ENDPOINT)
    return (uid, pin), (owner, pin), (owner, local)


def _identity(term):
    return tuple(getattr(term.terminal, key) for key in _ENDPOINT)


def _lock(body):
    value = body.get("locked")
    return value if type(value) is bool else None


def _declared_rows(value):
    if type(value) is not list or not 0 < len(value) <= _MAX_ROWS:
        return None
    seen = (set(), set(), set())
    result = {}
    for i, row in enumerate(value):
        if (type(row) is not dict or row.keys() != {*_ENDPOINT, "pcb_pad_net", "purpose", "reason"}
                or any(not _literal(row[key]) for key in _ENDPOINT)
                or not (row["pcb_pad_net"] == "" or _literal(row["pcb_pad_net"]))
                or type(row["purpose"]) is not str or row["purpose"] not in _PURPOSES or not _label(row["reason"])):
            return None
        keys = _keys(row)
        if any(key in group for key, group in zip(keys, seen, strict=True)):
            return None
        for key, group in zip(keys, seen, strict=True):
            group.add(key)
        result[keys[1]] = row, i
    return result


def _line_intents(value, *, where, path, snapshot, original):
    """Separate LINE-specific intent: no retention defaults or net joins."""
    rows, issues = [], []
    if type(value) is not list or len(value) > _MAX_ROWS:
        return (), (_issue("RESIDUAL_LINE_INTENT_FORMAT_UNVERIFIED", cut=where, path=path,
                           pointer=f"/{where}/line_intents"),)
    by_id = {}
    duplicates = set()
    for i, item in enumerate(value):
        pointer = f"/{where}/line_intents/{i}"
        if (type(item) is not dict or not _literal(item.get("object_id"))):
            issues.append(_issue("RESIDUAL_LINE_INTENT_FORMAT_UNVERIFIED", cut=where, path=path, pointer=pointer))
            continue
        key = item["object_id"]
        if key in by_id:
            duplicates.add(key)
        else:
            by_id[key] = item, pointer
    for key, (item, pointer) in sorted(by_id.items()):
        saved = original.board.get(key)
        at = (dict(path=snapshot.pcb.relative_path, line=saved.line, kind=saved.kind,
                   document=saved.document, object_id=saved.key, domain="PCB") if saved is not None else None)
        if key in duplicates:
            code = "RESIDUAL_LINE_INTENT_AMBIGUOUS"
        elif (item.keys() != {"object_id", "retain", "purpose", "reason"}
                or item["retain"] is not None and type(item["retain"]) is not bool
                or type(item["purpose"]) is not str or item["purpose"] not in _LINE_PURPOSES
                or not _label(item["reason"])):
            code = "RESIDUAL_LINE_INTENT_FORMAT_UNVERIFIED"
        elif (saved is None or saved.kind != "LINE" or saved.body is None
              or saved.document != snapshot.pcb.document_id or saved.key != key):
            code = "RESIDUAL_LINE_INTENT_SOURCE_UNVERIFIED"
        else:
            line = LineIntent(where, key, item["retain"], item["purpose"], item["reason"], _lock(saved.body),
                              TerminalLocator(**at), pointer, path + "#" + pointer)
            rows.append(line)
            if line.effective_retain is not None:
                continue
            code = "RESIDUAL_LINE_RETENTION_UNVERIFIED"
        issues.append(_issue(code, cut=where, path=path, pointer=pointer, native=at))
    return tuple(rows), tuple(issues)


def _read_cut(snapshot, raw, where, path):
    """Positive coverage: the entire embedded physical PAD roster agrees with saved PAD_NET."""
    result = dict(state="UNVERIFIED", terminals=(), issues=(), line_intents=(), line_issues=())
    pointer = f"/{where}"
    if (type(raw) is not dict or not {"pcb_document_id", "terminals"} <= raw.keys() <=
            {"pcb_document_id", "terminals", "line_intents"} or raw["pcb_document_id"] != snapshot.pcb.document_id):
        result["issues"] = (_issue("RESIDUAL_TERMINAL_BOARD_SCOPE_UNVERIFIED", cut=where, path=path, pointer=pointer),)
        return None, (), result
    declared = _declared_rows(raw["terminals"])
    if declared is None:
        result["issues"] = (_issue("RESIDUAL_TERMINAL_ROSTER_FORMAT_UNVERIFIED", cut=where, path=path,
                                   pointer=pointer + "/terminals"),)
        return None, (), result

    left, right, notes, supported = _saved_evidence(snapshot)
    complete = supported and not notes and left and left.keys() == right.keys() and len(left) <= _MAX_ROWS
    issues = []
    if not complete:
        reasons = tuple(dict(reason=note["reason"], file=note.get("file"), line=note.get("line"),
                             object_id=note.get("native_object_id")) for note in notes[:8])
        issues.append(_issue("RESIDUAL_TERMINAL_SAVED_COVERAGE_UNVERIFIED", cut=where, path=path,
                             pointer=pointer + "/terminals", related=reasons))
    if not supported or not left or len(left) > _MAX_ROWS:
        result["issues"] = tuple(issues)
        return None, (), result
    try:
        original = native_poses._read_saved(snapshot.pcb.data, snapshot.pcb.document_id)
        uid_sources = _uid_origins(snapshot, {row["owner_id"]: row["uid"] for row in left.values()})
    except _ERRORS:
        result["issues"] = (_issue("RESIDUAL_TERMINAL_SAVED_IDENTITY_UNVERIFIED", cut=where, path=path,
                                   pointer=pointer + "/terminals"),)
        return None, (), result

    lines, line_issues = _line_intents(raw.get("line_intents", []), where=where, path=path,
                                      snapshot=snapshot, original=original)
    result.update(line_issues=line_issues,
                  line_intents=tuple(dict(asdict(line), effective_retain=line.effective_retain) for line in lines))
    bound = []
    for key in sorted(left.keys() | declared.keys()):
        observed, embedded = left.get(key), right.get(key)
        expected, index = declared.get(key, (None, None))
        at = (observed or {}).get("pad_net_source")
        where_at = pointer + "/terminals" + (f"/{index}" if index is not None else "")
        reason, state = None, "MISMATCH"
        if observed is not None and (embedded is None or any(observed[field] != embedded[field] for field in
                                        (*_ENDPOINT, "pcb_pad_net", "component_source", "pad_net_source"))
                                     or not uid_sources.get(key[0]) or not _literal(observed["uid"])):
            reason, state = "RESIDUAL_TERMINAL_SAVED_IDENTITY_UNVERIFIED", "UNVERIFIED"
        elif expected is None:
            reason = "RESIDUAL_TERMINAL_SAVED_BUT_UNDECLARED"
        elif observed is None:
            if complete:
                reason = "RESIDUAL_TERMINAL_DECLARED_BUT_NOT_SAVED"
            else:
                reason, state = "RESIDUAL_TERMINAL_DECLARED_PRESENCE_UNVERIFIED", "UNVERIFIED"
        elif any(expected[field] != observed[field] for field in _ENDPOINT):
            reason = "RESIDUAL_TERMINAL_IDENTITY_MISMATCH"
        elif expected["pcb_pad_net"] != observed["pcb_pad_net"]:
            reason = "RESIDUAL_TERMINAL_NET_MEMBERSHIP_MISMATCH"
        if reason is not None:
            issues.append(_issue(reason, state=state, cut=where, path=path, pointer=where_at, native=at,
                                 related={field: expected[field] for field in _ENDPOINT} if expected else None))
            continue
        terminal = BoundTerminal(**{k: observed[k] for k in _ENDPOINT}, pcb_pad_net=observed["pcb_pad_net"],
                                 expected_pointer=where_at,
                                 component_source=TerminalLocator(**observed["component_source"]),
                                 pad_net_source=TerminalLocator(**at), pad_source=TerminalLocator(**embedded["pad_source"]),
                                 uid_sources=uid_sources[key[0]])
        locked = _lock(original.board[key[0]].body)
        bound.append(TerminalIntent(where, terminal, expected["purpose"], expected["reason"], locked,
                                    path + "#" + where_at))
    result["terminals"] = tuple(dict(asdict(item), protects=item.protects, active=item.active) for item in bound)
    if issues:
        shown, omitted = issues, ()
        if len(issues) > 32:
            # Keep genuine hard evidence before unknowns at the preview boundary,
            # preserving the producer's order within each severity.
            ordered = sorted(issues, key=lambda row: row["state"] != "MISMATCH")
            shown, omitted = ordered[:32], ordered[32:]
            result["omitted_by_state"] = {state: sum(row["state"] == state for row in omitted)
                                          for state in ("MISMATCH", "UNVERIFIED")}
        result.update(state="MISMATCH" if any(i["state"] == "MISMATCH" for i in issues) else "UNVERIFIED",
                      issues=tuple(shown), omitted_issues=len(omitted))
        return None, (), result
    result["state"] = "BOUND"
    return tuple(bound), lines, result


def _changes(old, live, retirement, path):
    a, b = ({_identity(term): term for term in items} for items in (old, live))
    lost, added = tuple(sorted(a.keys() - b.keys())), tuple(sorted(b.keys() - a.keys()))
    change, retired, issues = [], [], []
    retirement_key = tuple(retirement[field] for field in _ENDPOINT) if retirement else None
    if retirement_key in b:
        item = b[retirement_key]
        issues.append(_issue("RESIDUAL_RETIREMENT_TERMINAL_STILL_PRESENT", state="MISMATCH", cut="current",
                             path=path, pointer="/retirements/0",
                             native=asdict(item.terminal.pad_net_source)))
    elif retirement_key is not None and retirement_key not in a:
        issues.append(_issue("RESIDUAL_RETIREMENT_PARENT_TERMINAL_UNKNOWN", state="MISMATCH", cut="parent",
                             path=path, pointer="/retirements/0"))

    for key in lost:
        uid, pin, owner, local = key
        term = a[key]
        aliased = any((uid, pin) == cand[:2] or (owner, local) == cand[2:] or
                      (owner, pin) == (cand[2], cand[1]) for cand in added)
        if aliased:
            kind = "REPLACED_OR_REPINNED"
        elif key != retirement_key:
            kind = "ABSENT_WITHOUT_RETIREMENT_INTENT"
        elif len(lost) != 1 or added:
            kind = "RETIREMENT_COMPETING_TERMINAL_CHANGES"
        elif term.purpose in _PROTECT or term.locked is True:
            kind = "RETIREMENT_PROTECTED_TERMINAL"
        elif term.purpose != "ACTIVE" or term.locked is None:
            kind = "RETIREMENT_PRIOR_INTENT_OR_LOCK_UNVERIFIED"
        else:
            kind = "RETIRED"
            retired.append(term)
        change.append(dict(kind=kind, parent=asdict(term.terminal), current=None,
                           retirement=(dict(reason=retirement["reason"], source_ref=path + "#/retirements/0")
                                       if kind == "RETIRED" else None)))
        if kind != "RETIRED":
            issues.append(_issue("RESIDUAL_" + kind, cut="parent", path=path,
                                 pointer="/retirements/0" if key == retirement_key else term.terminal.expected_pointer,
                                 native=asdict(term.terminal.pad_net_source)))
    for key in added:
        change.append(dict(kind="CURRENT_TERMINAL_ADDED", parent=None, current=asdict(b[key].terminal)))
    for key in sorted(a.keys() & b.keys()):
        old, current = a[key], b[key]
        if (old.purpose, old.locked, old.terminal.pcb_pad_net) != (current.purpose, current.locked,
                                                               current.terminal.pcb_pad_net):
            change.append(dict(kind="PRESENT_WITH_CHANGED_INTENT_OR_NET", parent=asdict(old), current=asdict(current)))
    return tuple(change), tuple(retired), tuple(issues)


def _opposite_retained_locators(issues, opposite, *, revision, fingerprint, path):
    """Localize only a complete opposite cut's explicitly retained terminal."""
    if opposite is None:
        return issues
    indexed = {_identity(term): term for term in opposite}
    shown = []
    for issue in issues:
        endpoint = issue.get("related")
        if (issue["code"] == "RESIDUAL_TERMINAL_DECLARED_PRESENCE_UNVERIFIED"
                and type(endpoint) is dict and endpoint.keys() == set(_ENDPOINT)):
            term = indexed.get(tuple(endpoint[key] for key in _ENDPOINT))
            if (term is not None and type(term.locked) is bool
                    and (term.locked is True or term.purpose in _PROTECT)):
                issue = dict(issue, related_locator=dict(
                    cut=term.cut, revision=revision, native_fingerprint=fingerprint,
                    purpose=term.purpose, locked=term.locked,
                    identity={key: getattr(term.terminal, key) for key in _ENDPOINT},
                    location=asdict(term.terminal.pad_net_source),
                    expected_location=dict(path=path, json_pointer=term.terminal.expected_pointer)))
        shown.append(issue)
    return tuple(shown)


def read_terminal_change(parent: NativeFileSnapshot, current: NativeFileSnapshot, *,
                         supplied: PinnedResidualIntent | None = None,
                         competing_sources: tuple[TerminalSource, ...] = ()) -> tuple[BoundResidualIntent | None, dict]:
    """Bind complete known terminals, separately scoped protection, and explicit retirement."""
    result = dict(state="UNVERIFIED", scope=SCOPE, source=None, parent=None, current=None, changes=(), issues=(),
                  outside_scope=("copper_paths", "fragment_candidates", "engineering_edit", "manufacturing"))

    def stop(code, path=None):
        return None, dict(result, issues=(_issue(code, path=path),))

    if supplied is None:
        return stop("INDEPENDENT_RESIDUAL_INTENT_MISSING")
    if type(supplied) is not PinnedResidualIntent or not _label(supplied.locator):
        return stop("RESIDUAL_INTENT_SOURCE_UNVERIFIED")
    path = supplied.locator
    if (not all(_label(getattr(supplied, name)) for name in _STAMP) or not _hash(supplied.expected_sha256)
            or type(supplied.data) is not bytes or not 0 < len(supplied.data) <= _MAX_BYTES):
        return stop("RESIDUAL_INTENT_SOURCE_UNVERIFIED", path)
    if (type(competing_sources) is not tuple or len(competing_sources) > 32
            or any(type(role) is not TerminalSource or not _label(role.source_id)
                   or role.locator is not None and not _label(role.locator)
                   or not _hash(role.sha256) for role in competing_sources)):
        return stop("RESIDUAL_INTENT_SOURCE_SCOPE_UNVERIFIED", path)
    try:
        files = (*_snapshot_files(parent), *_snapshot_files(current))
    except _ERRORS:
        return stop("RESIDUAL_INTENT_NATIVE_CUT_UNVERIFIED", path)
    a, b = parent.matched_identity, current.matched_identity
    if (a.project_id != b.project_id or a.project_id != supplied.project_id or a.revision == b.revision
            or parent.observed_fingerprint == current.observed_fingerprint
            or parent.pcb.document_id != current.pcb.document_id
            or (a.revision, parent.observed_fingerprint, b.revision, current.observed_fingerprint) != (
                supplied.parent_revision, supplied.parent_fingerprint, supplied.current_revision,
                supplied.current_fingerprint)):
        return stop("RESIDUAL_INTENT_RELATION_CUT_UNVERIFIED", path)
    native_alias = any(_path_key(path) == _path_key(row.relative_path) or supplied.expected_sha256 == row.sha256
                       for row in files)
    if (native_alias or any(supplied.source_id == role.source_id or supplied.expected_sha256 == role.sha256
                            or role.locator is not None and _path_key(path) == _path_key(role.locator)
                            for role in competing_sources)):
        return stop("RESIDUAL_INTENT_SOURCE_NOT_DISTINCT", path)
    if sha256(supplied.data).hexdigest() != supplied.expected_sha256:
        return stop("RESIDUAL_INTENT_DIGEST_UNVERIFIED", path)
    try:
        raw = json.loads(supplied.data.decode("utf-8"), object_pairs_hook=nets.unique_object)
    except _ERRORS:
        return stop("RESIDUAL_INTENT_FORMAT_UNVERIFIED", path)
    if (type(raw) is not dict or raw.keys() != _FIELDS or raw["format"] != INTENT_FORMAT or raw["scope"] != SCOPE
            or type(raw["retirements"]) is not list or len(raw["retirements"]) > 1):
        return stop("RESIDUAL_INTENT_FORMAT_UNVERIFIED", path)
    if any(raw[key] != getattr(supplied, key) for key in _STAMP):
        return stop("RESIDUAL_INTENT_DECLARED_SCOPE_UNVERIFIED", path)
    retirement = raw["retirements"][0] if raw["retirements"] else None
    if raw["retirements"] and (type(retirement) is not dict or retirement.keys() != {*_ENDPOINT, "kind", "reason"}
                               or retirement["kind"] != "REMOVED" or not _label(retirement["reason"])
                               or any(not _literal(retirement[k]) for k in _ENDPOINT)):
        return stop("RESIDUAL_RETIREMENT_FORMAT_UNVERIFIED", path)
    source = IntentSource(supplied.source_id, path, supplied.expected_sha256)
    result["source"] = dict(asdict(source), **{key: getattr(supplied, key) for key in _STAMP if key != "source_id"})
    old, old_lines, result["parent"] = _read_cut(parent, raw["parent"], "parent", path)
    live, current_lines, result["current"] = _read_cut(current, raw["current"], "current", path)
    if old is None or live is None:
        state = "MISMATCH" if any(result[cut]["state"] == "MISMATCH" for cut in ("parent", "current")) else "UNVERIFIED"
        old_issues = _opposite_retained_locators(
            result["parent"]["issues"], live, revision=b.revision,
            fingerprint=current.observed_fingerprint, path=path)
        live_issues = _opposite_retained_locators(
            result["current"]["issues"], old, revision=a.revision,
            fingerprint=parent.observed_fingerprint, path=path)
        return None, dict(result, state=state, issues=(*old_issues, *live_issues))

    changes, retired, issues = _changes(old, live, retirement, path)
    if issues:
        state = "MISMATCH" if any(i["state"] == "MISMATCH" for i in issues) else "UNVERIFIED"
        return None, dict(result, state=state, changes=changes, issues=issues)
    bound = BoundResidualIntent(**{key: getattr(supplied, key) for key in _STAMP if key != "source_id"}, source=source,
                                parent=old, current=live, retired=retired,
                                protected=tuple(row for row in (*old, *live) if row.protects),
                                lines=(*old_lines, *current_lines),
                                retirement=(RetirementIntent(retired[0], retirement["reason"], path + "#/retirements/0")
                                            if retired else None))
    return bound, dict(result, state="BOUND", changes=changes)
