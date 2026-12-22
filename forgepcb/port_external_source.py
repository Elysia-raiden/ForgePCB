"""Internal selection of one independently declared external port source.

No caller supplies a cut, a source, or permission. An embedding owner must
already hold the declaration and an independent decision to disclose its
location. This module creates neither decision and exposes no original bytes.
"""
from dataclasses import asdict, dataclass
from hashlib import sha256
import re
from threading import Event
from time import monotonic_ns

from . import configuration_query, port_candidate_dependencies as workspace_read
from .configuration_service import ConfigurationService
from .logical_object_facts import FactCut, _current
from .source_checks import Source
from .transactions import Workspace, WorkspacePinMismatch


_KEY = re.compile(r"[A-Za-z0-9_]{1,128}")
_ENDPOINT = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_./:-]{0,127}")
_MAX_RELATIONS = 128
_MAX_SOURCE_BYTES = 256 * 1024
_MAX_LINES = 8
_UNREAD = ("other_external_relations_unverified", "external_constraint_content_not_interpreted")


@dataclass(frozen=True)
class Selection:
    target: str
    role: str
    external_endpoint: str
    constraint_kind: str
    candidate: str | None = None


@dataclass(frozen=True)
class SourceLocation:
    source: Source
    first_line: int
    last_line: int


@dataclass(frozen=True)
class Declaration:
    workspace_origin: str
    cut: FactCut
    selection: Selection
    location: SourceLocation


@dataclass(frozen=True, repr=False)
class HostObservation:
    """A live, process-local observation, not a declaration or byte grant.

    The owner independently records which exact declarations' locations may
    be disclosed. It sets the one-way retirement event on withdrawal; it
    must not clear that event or reissue the same observation with a later
    deadline. This module does not find or authenticate an owner.
    """

    workspace: Workspace
    workspace_origin: str
    cut: FactCut
    declarations: tuple[Declaration, ...]
    metadata_allowed: tuple[Declaration, ...]
    expires_ns: int
    retired: Event


def _identifier(value):
    return type(value) is str and _KEY.fullmatch(value) is not None


def _valid(selection):
    return (type(selection) is Selection and type(selection.target) is str
            and selection.target.startswith("port/") and _identifier(selection.target[5:])
            and _identifier(selection.role) and _identifier(selection.constraint_kind)
            and type(selection.external_endpoint) is str
            and _ENDPOINT.fullmatch(selection.external_endpoint) is not None
            and (selection.candidate is None or _identifier(selection.candidate)))


def _key(selection):
    return (selection.target, selection.role, selection.external_endpoint, selection.constraint_kind)


def _unknown(reason):
    return dict(state="UNKNOWN", location=None, gaps=(reason, *_UNREAD))


def _live(view):
    return not view.retired.is_set() and monotonic_ns() < view.expires_ns


def _typed_declaration(row):
    # Dataclass equality alone treats True, 1 and 1.0 as the same coordinate.
    # Check both lanes before comparing declarations or terminal observations.
    return (type(row) is Declaration and _valid(row.selection)
            and type(row.cut) is FactCut and type(row.cut.generation) is int
            and type(row.location) is SourceLocation
            and type(row.location.first_line) is int and type(row.location.last_line) is int)


def _observe(workspace, observe):
    if not callable(observe):
        return None
    try:
        view = observe(workspace)  # Deliberately not passed any request field.
    except Exception:
        return None
    if (type(view) is not HostObservation or view.workspace is not workspace
            or type(view.workspace_origin) is not str or view.workspace_origin != workspace.origin
            or type(view.cut) is not FactCut or type(view.cut.pin) is not str
            or not workspace_read._PIN.fullmatch(view.cut.pin)
            or type(view.cut.generation) is not int or type(view.expires_ns) is not int
            or type(view.retired) is not Event or not _live(view)):
        return None
    lanes = (view.declarations, view.metadata_allowed)
    if any(type(rows) is not tuple or len(rows) > _MAX_RELATIONS
           or any(not _typed_declaration(row) for row in rows)
           for rows in lanes):
        return None
    return view


def _declared(view, selection):
    # Even identical duplicates, or one unconditional and one conditional
    # declaration for this same relation, are not a unique current statement.
    matches = [row for row in view.declarations if _key(row.selection) == _key(selection)]
    if len(matches) != 1:
        return None
    row, = matches
    return row if (row.selection == selection and type(row.cut) is FactCut and row.cut == view.cut
                   and type(row.workspace_origin) is str and row.workspace_origin == view.workspace_origin
                   and view.metadata_allowed.count(row) == 1) else None


def _active_role(state, cut, selection):
    view = configuration_query.query(state, target=selection.target)
    if view["status"] != "OK" or view["revision"] != cut.revision or view["generation"] != cut.generation:
        return False
    rows = view["rows"]
    row = rows.get(selection.target)
    if row is None:
        return False
    mode = rows.get("mode/" + cut.mode)
    assigned = row["assignment"]
    if (mode is None or not assigned or mode["resource_state"] == "high_z_required"
            or mode["resource_state"] != assigned["instance"]):
        return False
    declared, effective, role = row["requirements"], row["effective_requirements"], selection.role
    signal = assigned["signals"].get(role)
    return (signal is not None and role in declared["signals"] and role in declared["peer"]
            and signal["net"] == declared["signals"][role] == effective["signals"].get(role)
            and signal["peer"] == declared["peer"][role] == effective["peer"].get(role)
            and (selection.candidate is None or selection.candidate in declared["instances"]))


def _registered_location(task, location):
    if (type(location) is not SourceLocation or type(location.source) is not Source
            or not all(value.isprintable() and len(value) <= 256
                       for value in (location.source.reference, location.source.revision))
            or type(location.first_line) is not int or type(location.last_line) is not int
            or not 1 <= location.first_line <= location.last_line
            or location.last_line - location.first_line + 1 > _MAX_LINES):
        return False
    # No declared "current" version exists when this reference is ambiguous.
    # Never try another reference just because its bytes have the same digest.
    entries = [(source, text) for source, text in task.sources if source.reference == location.source.reference]
    if len(entries) != 1:
        return False
    source, text = entries[0]
    if source != location.source or type(text) is not str or not 0 < len(text) <= _MAX_SOURCE_BYTES:
        return False
    raw = text.encode("utf-8")
    if len(raw) > _MAX_SOURCE_BYTES or sha256(raw).hexdigest() != source.sha256:
        return False
    # Only line geometry is checked here; a locator's meaning is the
    # independent declaration's responsibility. No text search or fallback.
    if "\r" in text.replace("\r\n", ""):
        return False
    return location.last_line <= text.count("\n") + int(not text.endswith("\n"))


def read_location(service: ConfigurationService, selection: Selection, *, observe=None):
    """Return one location from a live independently scoped host observation."""
    if type(service) is not ConfigurationService or not _valid(selection):
        return _unknown("external_selection_invalid")
    try:
        opened = service.database_path.stat()
        with service._workspace() as workspace:
            view = _observe(workspace, observe)
            if view is None:
                return _unknown("independent_external_metadata_unavailable")
            state = workspace.recover(expected=view.cut.pin)
            cut = workspace_read._cut(state)
            if cut != view.cut or state["origin"] != view.workspace_origin:
                return _unknown("external_observation_mismatch")
            declaration = _declared(view, selection)
            if declaration is None:
                return _unknown("external_relation_unverified")
            if not _active_role(state, cut, selection):
                return _unknown("current_port_role_unverified")
            if not _registered_location(state["task"], declaration.location):
                return _unknown("current_external_source_unverified")
            end = _observe(workspace, observe)
            if end is None or end != view:
                return _unknown("external_observation_withdrawn_or_changed")
            if not _current(service, opened, workspace, state):
                return _unknown("external_observation_mismatch")
            if not _live(view):
                return _unknown("external_observation_withdrawn_or_changed")
            return dict(state="LOCATED", location=asdict(declaration.location), gaps=_UNREAD)
    except WorkspacePinMismatch:
        return _unknown("external_observation_mismatch")
    except workspace_read._ERRORS:
        return _unknown("external_location_unverified")
