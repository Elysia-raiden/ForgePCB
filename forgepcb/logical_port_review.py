"""Explicit, source-bound first read of one port's locked pad conflicts."""
from dataclasses import asdict, dataclass
from hashlib import sha256
import json
import re

from . import mode_lock_matrix as matrix
from .configuration_service import ConfigurationService
from .logical_object_facts import FactCut, _blocked, _current, _cut, _READ_ERRORS, _sha
from .nets import unique_object
from .resource_conflicts import PortLock
from .source_checks import Source

_LABEL = re.compile(r"[A-Za-z0-9_]{1,128}")
_MAX_LOCKS = 16
_MAX_ATTEMPTS = 64
_MAX_SOURCE_BYTES = 256 * 1024


def valid_selection(target, mode):
    return (type(target) is str and target.startswith("port/") and _LABEL.fullmatch(target[5:]) is not None
            and type(mode) is str and _LABEL.fullmatch(mode) is not None)


@dataclass(frozen=True, repr=False)
class PortReviewAccess:
    """Independently held source selections and a current, scoped read decision.

    The holder has already verified the meanings of the original lock locator
    and coexistence declaration. The reader verifies their registered identities
    and exact pinned associations, not the prose or firmware.
    """
    workspace: object
    cut: FactCut
    target: str
    mode: str
    requirements_source: Source
    library_source: Source
    locks: tuple[PortLock, ...]
    declaration: matrix.Declaration | None
    authority: matrix.Authority


def _source(source):
    return (type(source) is Source and all(0 < len(text) <= 256 and text.isprintable()
                                           for text in (source.reference, source.revision)))


def _permission(authorize, workspace, cut, target, mode):
    try:
        access = authorize(workspace, cut, target, mode)
    except Exception:
        return None
    if (type(access) is not PortReviewAccess or access.workspace is not workspace or access.cut is not cut
            or (access.target, access.mode) != (target, mode)
            or not _source(access.requirements_source) or not _source(access.library_source)
            or type(access.locks) is not tuple or len(access.locks) > _MAX_LOCKS
            or any(type(lock) is not PortLock for lock in access.locks)
            or len({lock.port for lock in access.locks}) != len(access.locks)
            or (access.declaration is not None and type(access.declaration) is not matrix.Declaration)
            or type(access.authority) is not matrix.Authority):
        return None
    scope = access.authority
    subject = scope.subject
    if ((subject.project_id, subject.revision, subject.scope) != (cut.project_id, cut.revision, "pinmux")
            or scope.max_attempts > _MAX_ATTEMPTS or len(scope.ports) > _MAX_LOCKS or len(scope.windows) != 1
            or scope.windows[0].window.modes != (mode,) or scope.windows[0].window.phase != "STEADY"
            or target[5:] not in {item.port for item in scope.ports}):
        return None
    return access


def _original(task, source):
    if not _source(source):
        return None
    rows = [text for current, text in task.sources if current == source]
    if len(rows) != 1 or type(rows[0]) is not str or not 0 < len(rows[0]) <= _MAX_SOURCE_BYTES:
        return None
    raw = rows[0].encode("utf-8")
    return raw if len(raw) <= _MAX_SOURCE_BYTES and sha256(raw).hexdigest() == source.sha256 else None


def _object(task, source):
    raw = _original(task, source)
    if raw is None:
        return None
    try:
        value = json.loads(raw, object_pairs_hook=unique_object)
    except (ValueError, RecursionError):
        return None
    return value if type(value) is dict else None


def _independent(source, others):
    return all(source.reference != other.reference and source.sha256 != other.sha256 for other in others)


def _unknown(reason):
    return dict(status="UNKNOWN", conflicts=(), gaps=(reason,))


def _locate_port(lock, capabilities, pad, library_source):
    if lock is None:
        return None
    roles = [role for role, mux in capabilities.get(lock.instance, {}).items() if mux["pad"] == pad]
    if len(roles) != 1 or _LABEL.fullmatch(roles[0]) is None:
        return None
    role, = roles
    return dict(port="port/" + lock.port, instance=lock.instance, role=role,
                lock=asdict(lock.source) | {"locator": lock.locator},
                library=asdict(library_source) | {"locator": f"/functions/{lock.instance}/{role}"})


def _review(task, access):
    from .project import digest

    source, library_source = access.requirements_source, access.library_source
    spec, library = _object(task, source), _object(task, library_source)
    scope, declaration = access.authority, access.declaration
    if (spec is None or library is None or not _independent(library_source, (source,))
            or (digest(spec), digest(library)) != (scope.requirements_sha256, scope.library_sha256)):
        return _unknown("resource_basis_unverified")
    grant, = scope.windows
    if (declaration is None or declaration.subject != scope.subject or declaration.window != grant.window
            or declaration.withdrawn or declaration.fingerprint != grant.declaration_sha256
            or not _source(declaration.source) or not _independent(declaration.source, (source, library_source))
            or _original(task, declaration.source) is None):
        return _unknown("mode_declaration_unverified")
    if type(spec.get("modes")) is not dict or type(spec.get("ports")) is not dict:
        return _unknown("active_modes_unverified")
    active, missing = matrix._active(spec, declaration.window)
    if missing:
        return _unknown("active_modes_unverified")
    target = access.target[5:]
    if target not in active:
        return _unknown("target_outside_mode")

    authentic = tuple(lock for lock in access.locks if lock.port in active
                      and _source(lock.source) and 0 < len(lock.locator) <= 256 and lock.locator.isprintable()
                      and _independent(lock.source, (source, library_source, declaration.source))
                      and _original(task, lock.source) is not None)
    visible = matrix._valid_locks(scope, spec, authentic)
    if target not in visible:
        return _unknown("target_lock_unverified")
    # The existing consumer makes the conflict decision for just this grant.
    # No candidate changes or alternative allocation are requested.
    result = matrix.analyze(scope.subject, spec, library, locks=authentic,
                            declarations=(declaration,), authority=scope)
    if len(result["rows"]) != 1:
        return _unknown("resource_evidence_unverified")
    row, = result["rows"]
    gaps = set(row["gaps"])
    if row["reason"] is not None:
        gaps.add(row["reason"])
    witnesses = []
    for clash in row["conflicts"]:
        ports = clash.get("ports", ())
        if clash["resource"] == "pad" and len(ports) == 2 and target in ports:
            peer = ports[1] if ports[0] == target else ports[0]
            if peer != target and peer in visible:
                witnesses.append((clash["pad"], peer))
    endpoints = {port for _, peer in witnesses for port in (target, peer)}
    caps = matrix._read_locked_groups(library, (visible[port] for port in sorted(endpoints)))
    records = []
    for pad, peer in witnesses:
        lhs = _locate_port(visible[target], caps, pad, library_source)
        rhs = _locate_port(visible[peer], caps, pad, library_source)
        if lhs is None or rhs is None:
            gaps.add("target_pad_role_unverified")
        else:
            records.append(dict(pad=pad, target=lhs, peer=rhs))
    if not records:
        gaps.add("target_conflict_unproven")
    return dict(status="CONFLICT" if records else "UNKNOWN", conflicts=tuple(records), gaps=tuple(sorted(gaps)))


def read_port_review(service, target, mode, *, expected_pin, authorize):
    """Release metadata only, while the same current decision can be re-observed."""
    if (type(service) is not ConfigurationService or not valid_selection(target, mode)
            or not _sha(expected_pin) or not callable(authorize)):
        return None
    try:
        opened = service.database_path.stat()
        with service._workspace() as workspace:
            state = workspace.recover(expected=expected_pin)
            if _blocked(state):
                return None
            cut = _cut(state)
            access = _permission(authorize, workspace, cut, target, mode)
            if access is None:
                return None
            result = _review(state["task"], access)
            if _current(service, opened, workspace, state,
                        final_check=lambda: _permission(authorize, workspace, cut, target, mode) == access):
                return result
    except (_READ_ERRORS + (OverflowError,)):
        pass
    return None
