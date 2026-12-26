"""Bind a current logical Workspace to independent local circuit controls."""
from contextlib import closing, contextmanager
from dataclasses import dataclass
import json
from pathlib import Path
import re
import sqlite3
from threading import Lock
from typing import Callable

from .circuit_execution import LocalSolver
from .circuit_runtime import LocalCircuitRuntime, LocalModelArtifact, RuntimeCapability
from .configuration_cli import _anchor, _existing
from .configuration_verification import read_plan
from .context_ledger import Budget, Ledger
from .nets import unique_object
from .project import digest
from .transaction_inputs import Approval, encode, input_digest
from .transactions import Workspace, WorkspacePinMismatch
from .verification_service import RuntimeScope


@dataclass(frozen=True)
class LocalCircuitInputs:
    scene: str
    model_root: Path
    models: tuple[LocalModelArtifact, ...]
    capability: RuntimeCapability
    solver: LocalSolver
    budget: Budget


def _object(value, location, fields):
    if type(value) is not dict or set(value) != set(fields.split()):
        raise ValueError(f"invalid local circuit fields: {location}")
    return value


def _string(value, location):
    if type(value) is not str or not value or value != value.strip() or "\x00" in value:
        raise ValueError(f"invalid local circuit text: {location}")
    return value


def _absolute(value, location):
    path = Path(_string(value, location))
    if not path.is_absolute():
        raise ValueError(f"local circuit path must be absolute: {location}")
    return path


def _reject_number(_):
    # All numbers in this format are integer limits or a capability serial.
    raise ValueError("local circuit controls require integer numbers")


def load_local(path: Path) -> LocalCircuitInputs:
    """Read the operator's JSON, without reading a project or executing a solver."""
    with path.open(encoding="utf-8") as stream:
        raw = json.load(stream, object_pairs_hook=unique_object,
                        parse_float=_reject_number, parse_constant=_reject_number)
    data = _object(raw, "root", "format scene model_root models capability solver budget")
    if data["format"] != "forgepcb.circuit-local/1":
        raise ValueError("unsupported local circuit input format")
    scene = _string(data["scene"], "scene")
    root = _absolute(data["model_root"], "model_root")

    if type(data["models"]) is not list:
        raise ValueError("local circuit models must be a list")
    models = []
    seen = set()
    for source in data["models"]:
        row = _object(source, "models[]", "model_id reference revision path")
        model = LocalModelArtifact(
            _string(row["model_id"], "models[].model_id"),
            _string(row["reference"], "models[].reference"),
            _string(row["revision"], "models[].revision"),
            Path(_string(row["path"], "models[].path")),
        )
        if model.model_id in seen:
            raise ValueError("duplicate local circuit model identity")
        seen.add(model.model_id)
        models.append(model)

    scope_fields = "project domain mode check_id scope checker_version owner"
    probe = _object(data["capability"], "capability", scope_fields + " model_ids serial state")
    if type(probe["model_ids"]) is not list or not probe["model_ids"]:
        raise ValueError("capability model_ids must be a nonempty list")
    ids = tuple(_string(i, "capability.model_ids[]") for i in probe["model_ids"])
    if ids != tuple(sorted(set(ids))):
        raise ValueError("capability model_ids must be unique and sorted")
    scope = RuntimeScope(*(_string(probe[key], f"capability.{key}") for key in scope_fields.split()), ids)
    if scope.domain != "logical":
        raise ValueError("local circuit capability must target the logical domain")
    capability = RuntimeCapability(scope, probe["serial"], probe["state"])

    solver_doc = _object(data["solver"], "solver", "library sha256 max_points")
    solver = LocalSolver(_absolute(solver_doc["library"], "solver.library"), solver_doc["sha256"],
                         solver_doc["max_points"])
    budget = Budget(**_object(data["budget"], "budget",
                              "project pool max_calls max_bytes max_input_tokens max_cost_micros"))
    return LocalCircuitInputs(scene, root, tuple(models), capability, solver, budget)


@dataclass(frozen=True)
class CircuitSession:
    workspace: Workspace
    state: dict
    ledger: Ledger | None
    ledger_path: Path
    runtime: LocalCircuitRuntime | None
    solver: LocalSolver
    observe_scene: Callable[[], str]


class _PinnedWorkspace(Workspace):
    """Keep every service reread within the command's explicit authorization."""

    def __init__(self, connection, origin, pin):
        super().__init__(connection, origin)
        self._pin = pin

    def recover(self, *, expected=None):
        if expected is not None and expected != self._pin:
            raise WorkspacePinMismatch("circuit workspace pin differs from the authorized pin")
        return super().recover(expected=self._pin)

    @contextmanager
    def _claim_guard(self, pin, generation, *, fixed_pin=False):
        if pin != self._pin:
            raise WorkspacePinMismatch("circuit workspace pin differs from the authorized pin")
        _confirm_dispatch_lease(self)
        with super()._claim_guard(pin, generation, fixed_pin=True):
            _confirm_dispatch_lease(self)

            def confirm():
                _guarded_claim_seal(self, pin, generation)
                _confirm_dispatch_lease(self)

            yield confirm


@dataclass(frozen=True)
class _WorkspaceLease:
    workspace: Workspace
    connection: sqlite3.Connection
    path: Path
    origin: str
    identity: tuple[int, int]


_AUDIT_HANDLES: dict[int, _WorkspaceLease] = {}
_DISPATCH_HANDLES: dict[int, _WorkspaceLease] = {}
_WORKSPACE_HANDLES_LOCK = Lock()


def _identity(path):
    stat = path.stat()
    # Windows/other VFSs that do not expose a usable file identity do not
    # get a formal lease. An unavailable identity is not a matching one.
    if stat.st_ino <= 0:
        return None
    return stat.st_dev, stat.st_ino


def _database_path(workspace):
    path, = (row[2] for row in workspace._db.execute("PRAGMA main.database_list") if row[1] == "main" and row[2])
    return Path(path).resolve(strict=True)


def _lease_matches(proof, workspace):
    return (proof is not None and proof.workspace is workspace and proof.connection is workspace._db
            and proof.origin == workspace.origin and _identity(proof.path) == proof.identity
            and _database_path(workspace) == proof.path)


@contextmanager
def _open_workspace_lease(db, anchor, *, pin=None, write=False):
    path = Path(db).resolve(strict=True)
    before = _identity(path)
    with closing(_existing(path, "rw" if write else "ro")) as connection:
        after = _identity(path)
        if before != after:
            raise ValueError("circuit database identity changed while opening its connection")
        workspace = _PinnedWorkspace(connection, anchor, pin) if write else Workspace(connection, anchor)
        if _database_path(workspace) != path or _identity(path) != after:
            raise ValueError("circuit database identity no longer matches the opened connection")
        if after is None:
            if not write:
                raise ValueError("filesystem cannot attest the read-only circuit database identity")
            # Legacy non-controlled CLI runs retain their original path.
            # Formal controlled execution cannot use an unregistered dispatch.
            yield workspace
            return
        proof = _WorkspaceLease(workspace, connection, path, anchor, after)
        registry = _DISPATCH_HANDLES if write else _AUDIT_HANDLES
        with _WORKSPACE_HANDLES_LOCK:
            registry[id(workspace)] = proof
        try:
            yield workspace
        finally:
            with _WORKSPACE_HANDLES_LOCK:
                del registry[id(workspace)]


@contextmanager
def open_circuit_audit_workspace(db, origin):
    """Open a distinct SQLite URI mode=ro observer with a session-scoped lease."""
    with _open_workspace_lease(db, _anchor(Path(origin))) as workspace:
        yield workspace


@contextmanager
def _open_circuit_dispatch_workspace(db, origin, pin, *, write):
    anchor = _anchor(Path(origin))
    if write:
        with _open_workspace_lease(db, anchor, pin=pin, write=True) as workspace:
            yield workspace
    else:
        path = Path(db)
        identity = _identity(path)
        with closing(_existing(path, "ro")) as connection:
            # Keep the same connection from before pinned recovery until the
            # report is ready. A task-only edit need not change any event.
            version = connection.execute("PRAGMA main.data_version").fetchone()
            yield _PinnedWorkspace(connection, anchor, pin)
            if (_anchor(Path(origin)) != anchor or identity is None or _identity(path) != identity
                    or connection.in_transaction or version is None
                    or connection.execute("PRAGMA main.data_version").fetchone() != version):
                raise WorkspacePinMismatch("电路只读会话期间工作区已变更或无法核实")


def _confirm_dispatch_lease(workspace):
    with _WORKSPACE_HANDLES_LOCK:
        proof = _DISPATCH_HANDLES.get(id(workspace))
        if proof is not None and not _lease_matches(proof, workspace):
            raise ValueError("the circuit dispatch database identity moved")


def bind_circuit_audit_workspace(dispatch, audit, *, require_read_only=False):
    """Match independently opened and still-live actual dispatch and mode=ro leases."""
    if type(dispatch) not in (Workspace, _PinnedWorkspace) or type(audit) is not Workspace:
        raise ValueError("exact read-only circuit audit Workspace required")
    if dispatch.origin != audit.origin:
        raise ValueError("audit Workspace origin differs from the dispatch Workspace")
    if require_read_only or type(dispatch) is _PinnedWorkspace:
        with _WORKSPACE_HANDLES_LOCK:
            writer = _DISPATCH_HANDLES.get(id(dispatch))
            reader = _AUDIT_HANDLES.get(id(audit))
            if (writer is None or reader is None or writer.connection is reader.connection
                    or (writer.origin, writer.path, writer.identity) != (reader.origin, reader.path, reader.identity)
                    or not _lease_matches(writer, dispatch) or not _lease_matches(reader, audit)):
                raise ValueError("formal circuit audit needs matching live dispatch and mode=ro database leases")
        return
    if dispatch is not audit and not _database_path(dispatch).samefile(_database_path(audit)):
        raise ValueError("audit must use the independently read connection to the same Workspace database")


def _read_claim_seal(workspace):
    return workspace._db.execute("SELECT tail, log, checkpoint FROM main.forge_seal").fetchone()


def _guarded_claim_seal(dispatch, pin, generation):
    """Compare with the witness of the already-held guard, without reopening it."""
    witness = dispatch._claim_witness
    if (not dispatch._db.in_transaction or witness is None or witness.blockers
            or (witness.pin, witness.generation) != (pin, generation)
            or _read_claim_seal(dispatch) != witness.seal):
        raise WorkspacePinMismatch("the guarded circuit claim witness changed")
    return witness.seal


def confirm_circuit_claim_audit(dispatch, audit, pin, generation, *, require_read_only=False):
    """Check the same already-open dispatch/audit leases and fixed tail before reserve."""
    bind_circuit_audit_workspace(dispatch, audit, require_read_only=require_read_only)
    if _read_claim_seal(audit) != _guarded_claim_seal(dispatch, pin, generation):
        raise WorkspacePinMismatch("the independent audit does not see the guarded circuit claim")
    bind_circuit_audit_workspace(dispatch, audit, require_read_only=require_read_only)


def approved_logical_head(state):
    """Find the real committed approval for the live logical revision."""
    logical = state["inputs"].get("logical")
    confirmed = state["configuration_confirmation"]
    if logical is None or confirmed is None:
        return False
    for version in reversed(state["versions"]):
        event = version["event"]
        if event is None or event.after.snapshot_kind != "logical":
            continue
        approval = state["decisions"].get(event.operation_id)
        return (type(approval) is Approval
                and event.sequence > confirmed["event"]["sequence"]
                and event.after == logical.snapshot()
                and state["outcomes"].get(event.operation_id) == "COMMITTED"
                and approval.pin == version["parent_pin"]
                and approval.target == input_digest(logical)
                and event.cause_id == digest(encode(approval)))
    return False


def _open_ledger(path, budget, *, write, create, allow_missing):
    try:
        current = path.resolve(strict=True)
    except FileNotFoundError:
        if allow_missing and not path.is_symlink():
            return None, path.resolve()
        if not create:
            raise
        # Existing paths (including raced creation or a broken link) are never
        # replaced. Ledger.create itself performs an exclusive file creation.
        ledger = Ledger.create(path, budget)
        return ledger, path.resolve(strict=True)
    if not current.is_file():
        raise ValueError("circuit ledger must be a file")
    if write:
        return Ledger(current, budget), current

    # This SI2b Ledger has no mode option, and the service requires its exact
    # type. Bind its connection URI before using the original audit path;
    # mode=ro prevents writes even if a query accidentally reaches _reserve.
    ledger = Ledger.__new__(Ledger)
    ledger.budget = budget
    ledger._uri = current.as_uri() + "?mode=ro"
    ledger.audit()
    return ledger, current


@contextmanager
def open_session(db, origin, pin, local, ledger_path, *, write=False, create_ledger=False,
                 audit_only=False, allow_missing_ledger=False):
    """Only an authorized run may acquire write intent or use a writable ledger."""
    if type(local) is not LocalCircuitInputs:
        raise ValueError("independent local circuit inputs required")
    if type(pin) is not str or not re.fullmatch(r"[0-9a-f]{64}", pin):
        raise ValueError("trusted workspace pin required")
    if (create_ledger and not write) or (audit_only and write):
        raise ValueError("circuit queries cannot open or create a writable ledger")
    if allow_missing_ledger and (write or audit_only):
        raise ValueError("only circuit status may allow a missing ledger")

    # Workspace._claim_guard requires actual SQLite write intent (a zero-row
    # UPDATE), so that a competing writer cannot change the checked parent.
    with _open_circuit_dispatch_workspace(db, origin, pin, write=write) as workspace:
        state = workspace.recover()
        if state["configuration_confirmation"] is None or "logical" not in state["inputs"]:
            raise ValueError("confirmed logical workspace required")
        project = state["task"].project_id
        if local.budget.project != project or local.capability.scope.project != project:
            raise ValueError("local circuit capability or budget does not match the workspace project")

        if write:
            if not approved_logical_head(state):
                raise ValueError("current_approved_logical_revision_required")
            if state["blockers"] or read_plan(state)["status"] != "PLANNED":
                raise ValueError("current_circuit_plan_required")

        def observe_scene():
            return local.scene

        def observe_capability(scope):
            return local.capability if local.capability.scope == scope else None

        runtime = None if audit_only else LocalCircuitRuntime(
            project, local.model_root, observe_capability, models=local.models)
        def open_ledger():
            return _open_ledger(Path(ledger_path), local.budget, write=write, create=create_ledger,
                                allow_missing=allow_missing_ledger)

        if create_ledger:
            # Recover built the witness for the unaltered approval and plan.
            # Hold the Workspace writer lock while rechecking that same witness
            # and opening/creating the independent Ledger. This serializes
            # Workspace edits against creation, not crash recovery across DBs.
            with workspace._claim_guard(pin, state["task"].generation):
                ledger, current = open_ledger()
        else:
            ledger, current = open_ledger()
        yield CircuitSession(workspace, state, ledger, current, runtime, local.solver, observe_scene)
