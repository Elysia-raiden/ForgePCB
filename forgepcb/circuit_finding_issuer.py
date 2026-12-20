"""Isolated controller for genuine circuit admissions, not a production dispatcher.

The control database is the independent trusted checkpoint/journal. Only the
designated controller may write it; the archive and index replicas confer no
authority. Authenticating that controller/store and external notification
delivery are deployment responsibilities, not provided by this module.
"""
from contextlib import closing, contextmanager
from dataclasses import asdict, dataclass
from hashlib import sha256
import os
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from threading import Lock

from .circuit_execution import CircuitExecution, CircuitRunControl
from .circuit_session import bind_circuit_audit_workspace, confirm_circuit_claim_audit
from .circuit_finding_history import Authority, FORMAT, _context_index, _original, _project, read_history
from .circuit_inspect import _evidence_summary, _read_record, _settlement_receipt, _sha
from .context_ledger import Ledger
from .project import canonical, digest
from .transaction_inputs import parse
from .transactions import Workspace, WorkspacePinMismatch
from .verification_service import ConfiguredClaim, ConfiguredClaimRefused, ContinuousVerification

_SCHEMA = """
CREATE TABLE control (origin TEXT NOT NULL, ledger_uri TEXT NOT NULL, budget_sha TEXT NOT NULL,
 epoch INTEGER NOT NULL, published_epoch INTEGER, witness TEXT);
CREATE TABLE attempts (operation TEXT PRIMARY KEY, pin TEXT NOT NULL, scope TEXT NOT NULL,
 phase TEXT NOT NULL, job TEXT UNIQUE, seq INTEGER UNIQUE, hot TEXT, record TEXT, UNIQUE(pin, scope));
CREATE TABLE links (operation TEXT PRIMARY KEY, job TEXT UNIQUE, grant TEXT NOT NULL);
CREATE TABLE notices (identity TEXT PRIMARY KEY, payload TEXT NOT NULL);
"""
_UNAVAILABLE = (AttributeError, KeyError, OSError, OverflowError, RecursionError,
                sqlite3.Error, StopIteration, TypeError, ValueError)


def _text(value):
    return type(value) is str and bool(value) and value == value.strip() and "\0" not in value


def _budget_sha(ledger):
    return digest(asdict(ledger.budget))


def _ledger_location(ledger):
    return ledger._uri.removesuffix("?mode=ro").removesuffix("?mode=rw")


def _hold(reason):
    return dict(state="HOLD", verdict="UNKNOWN", open_findings=None, closed_findings=None, archive=None,
                reason=reason, authorizes_dispatch=False, authorizes_engineering_release=False)


def _locations(control, artifacts, replicas):
    control = Path(control)
    artifacts = Path(artifacts).resolve(strict=True)
    replicas = Path(replicas).resolve(strict=True)
    if (not artifacts.is_dir() or not replicas.is_dir() or control.is_symlink()
            or artifacts.is_relative_to(replicas) or replicas.is_relative_to(artifacts)):
        raise ValueError("separate control, artifact and replica stores are required")
    control = control.parent.resolve(strict=True) / control.name
    if control.is_relative_to(artifacts) or control.is_relative_to(replicas):
        raise ValueError("control store cannot be inside an archive or index replica")
    return control, artifacts, replicas


@contextmanager
def _transaction(path, *, write=False):
    with closing(sqlite3.connect(path.as_uri() + ("?mode=rw" if write else "?mode=ro"),
                                 uri=True, timeout=10)) as db:
        db.row_factory = sqlite3.Row
        db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
        try:
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise


def _binding(db, origin, ledger):
    row, = db.execute("SELECT * FROM control")
    if (row["origin"], row["ledger_uri"], row["budget_sha"]) != (
            origin, _ledger_location(ledger), _budget_sha(ledger)):
        raise ValueError("control store belongs to a different Workspace or Ledger")
    return row


def _workspace(workspace, pin):
    if type(workspace) is not Workspace or not _sha(pin):
        raise ValueError("an independently pinned Workspace is required")
    state = workspace.recover(expected=pin)
    if state["blockers"] or state["configuration_confirmation"] is None:
        raise ValueError("Workspace is not configured at this cut")
    return state


def _cut(db, state, audit, *, proposed=None):
    if db.execute("SELECT 1 FROM attempts WHERE phase <> 'COMPLETE'").fetchone():
        raise ValueError("an attempted run still needs reconciliation")
    records = [parse(row["record"]) for row in db.execute("SELECT record FROM attempts ORDER BY seq")]
    links = {row["job"]: parse(row["grant"]) for row in db.execute("SELECT * FROM links")}
    if proposed is not None:
        links[proposed.job_id] = asdict(proposed)
    for record in records:
        link = links.get(record["job_id"])
        if link:
            record["recheck"] = {key: link[key] for key in ("source_job_id", "finding_id", "repair_event_id")}
    return dict(format=FORMAT, origin=state["origin"], workspace_pin=state["pin"],
                ledger_checkpoint=audit["checkpoint"], records=records)


def _index_filename(sha):
    return sha + ".finding-history.json"


def _write_replica(folder, sha, wire):
    target = folder / _index_filename(sha)
    with TemporaryDirectory(dir=folder, prefix=".finding-cut-") as scratch:
        draft = Path(scratch) / "draft"
        with draft.open("xb") as stream:
            stream.write(wire)
            stream.flush()
            os.fsync(stream.fileno())
        try:
            os.link(draft, target)
        except FileExistsError:
            if target.is_symlink() or target.read_bytes() != wire:
                raise ValueError("existing replica does not match the trusted cut") from None
        if os.name != "nt":
            directory = os.open(folder, os.O_RDONLY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)


@dataclass(frozen=True)
class IssuedCut:
    origin: str
    workspace_pin: str
    control_epoch: int
    index_sha256: str
    ledger_checkpoint: str


def read_issued_history(workspace, ledger, artifacts, index_directory, *,
                        control_path, expected_origin, expected_pin, include_cut=False, include_recheck_proof=False):
    """Read a cut exclusively from an independently supplied, read-only control store."""
    try:
        if (type(ledger) is not Ledger or type(workspace) is not Workspace
                or workspace.origin != expected_origin or not _sha(expected_origin)):
            return _hold("issue_history_authority_unavailable")
        control, archives, replicas = _locations(control_path, artifacts, index_directory)
        with _transaction(control) as db:
            slot = _binding(db, expected_origin, ledger)
            pending = db.execute("SELECT 1 FROM attempts WHERE phase <> 'COMPLETE'").fetchone()
        if pending or slot["witness"] is None or slot["epoch"] != slot["published_epoch"]:
            return _hold("issue_history_external_cut_unavailable")
        authority = Authority(**parse(slot["witness"]))
        if (authority.origin, authority.workspace_pin) != (expected_origin, expected_pin):
            return _hold("issue_history_external_cut_mismatch")
        replica = replicas / _index_filename(authority.index_sha256)
        try:
            # Exact name comes only from the independent control store.
            # Separate paths or equal contents say nothing about file identity.
            if replica.is_symlink() or replica.resolve(strict=True) != replica or control.samefile(replica):
                return _hold("issue_history_replica_alias")
        except FileNotFoundError:
            return _hold("issue_history_original_missing")
        if include_recheck_proof and not include_cut:
            return _hold("issue_history_review_requires_trusted_cut")
        answer = read_history(workspace, ledger, archives, replica, authority=authority,
                              include_recheck_proof=include_recheck_proof)
        with _transaction(control) as db:
            again = _binding(db, expected_origin, ledger)
            if dict(again) != dict(slot) or db.execute("SELECT 1 FROM attempts WHERE phase <> 'COMPLETE'").fetchone():
                return _hold("issue_history_external_cut_moved")
        if include_cut and answer["state"] == "VERIFIED_HISTORY":
            cut = IssuedCut(authority.origin, authority.workspace_pin, slot["epoch"],
                            authority.index_sha256, authority.ledger_checkpoint)
            return answer | dict(trusted_cut=cut)
        return answer
    except _UNAVAILABLE:
        return _hold("issue_history_authority_unavailable")


def read_complete_admission(workspace, ledger, artifacts, index_directory, *,
                            control_path, expected_origin, expected_pin, operation, job_id):
    """Read exact allocator COMPLETE evidence; never issue a new trust grant."""
    unavailable = dict(state="HOLD", currently_accepted=False, authorizes_dispatch=False)
    try:
        if (type(ledger) is not Ledger or type(workspace) is not Workspace
                or workspace.origin != expected_origin or not _sha(expected_origin)
                or not _text(operation) or not _sha(job_id)):
            return unavailable
        control, archives, _ = _locations(control_path, artifacts, index_directory)

        def read():
            with _transaction(control) as db:
                bound = dict(_binding(db, expected_origin, ledger))
                row, = db.execute("SELECT * FROM attempts WHERE operation=? AND job=? AND phase='COMPLETE'",
                                  (operation, job_id))
            return bound, dict(row)

        before, entry = read()
        state, audit = _workspace(workspace, expected_pin), ledger.audit()
        record, hot = parse(entry["record"]), parse(entry["hot"])
        rows = {row["operation"]: row for row in audit["rows"] if row["role"] == "verification"}
        original = _original(state, _context_index(state), {}, rows, archives, record)
        if ((record["job_id"], record["sequence"], record["disposition"], record["observed_pin"]) !=
                (job_id, entry["seq"], hot["disposition"], hot["observed_pin"])
                or (entry["pin"], entry["scope"]) != (hot["claim_pin"], hot["scope"])
                or (entry["pin"], entry["scope"]) != (original["summary"]["workspace_pin"], original["scope"][2])
                or original["summary"]["task_generation"] != hot["task_generation"]
                or original["result"].input_hash != hot["input_hash"]
                or (hot["domain"], hot["check_id"], hot["scope"], tuple(hot["roots"])) != original["scope"][:4]
                or hot["version"] != original["rule"]["validator_version"]
                or hot["ledger_row"] != rows[digest(job_id)]
                or hot["response_hash"] != rows[digest(job_id)]["response_hash"]
                or not _sha(hot["ledger_checkpoint"])):
            return unavailable
        _workspace(workspace, expected_pin)
        epoch = before["epoch"]
        if type(epoch) is not int or epoch < 0 or ledger.audit() != audit or read() != (before, entry):
            return unavailable
        current = (record["disposition"], hot["claim_pin"], hot["observed_pin"], hot["task_generation"]) == (
            "ACCEPTED", expected_pin, expected_pin, state["task"].generation)
        return unavailable | dict(
            state="CURRENT_ADMISSION" if current else "ARCHIVE", currently_accepted=current,
            origin=expected_origin, job_id=job_id, admission_order=entry["seq"],
            observed_pin=hot["observed_pin"], claim_pin=hot["claim_pin"], task_generation=hot["task_generation"],
            domain=hot["domain"], check_id=hot["check_id"], scope=hot["scope"], roots=tuple(hot["roots"]),
            checker_version=hot["version"], input_hash=hot["input_hash"], control_epoch=epoch,
            ledger_checkpoint=audit["checkpoint"],
            hot_ledger_checkpoint=hot["ledger_checkpoint"], response_hash=hot["response_hash"],
            evidence_sha256=record["evidence_sha256"], settlement_sha256=record["settlement_sha256"],
            hot=hot, record=record)
    except _UNAVAILABLE:
        return unavailable


@dataclass(frozen=True)
class RecheckGrant:
    """Separately authorized, exact Finding-to-current-job association, not a run grant."""

    operation: str
    origin: str
    workspace_pin: str
    domain: str
    check_id: str
    scope: str
    roots: tuple[str, ...]
    source_job_id: str
    finding_id: str
    repair_event_id: str
    job_id: str

    def __post_init__(self):
        if (not all(_text(item) for item in (self.operation, self.domain, self.check_id, self.scope))
                or not all(_sha(item) for item in (
                    self.origin, self.workspace_pin, self.source_job_id, self.finding_id,
                    self.repair_event_id, self.job_id))
                or type(self.roots) is not tuple or not self.roots or not all(map(_text, self.roots))):
            raise ValueError("exact external recheck grant required")


class _ControlledRun(CircuitRunControl):
    """Hold the independent journal across the real claim/finish decisions."""

    def __init__(self, service, controller, operation, dispatch_workspace, audit_workspace, ledger, constraint,
                 require_read_only):
        super().__init__(constraint)
        self._real, self._controller, self._operation = service, controller, operation
        self._dispatch_workspace, self._audit_workspace, self._ledger = dispatch_workspace, audit_workspace, ledger
        self._require_read_only = require_read_only

    def _check_observer(self):
        bind_circuit_audit_workspace(self._dispatch_workspace, self._audit_workspace,
                                     require_read_only=self._require_read_only)

    def before_reserve(self, pin, generation):
        if pin != self.constraint.pin:
            raise ConfiguredClaimRefused("reserve guard does not own the authorized pin")
        confirm_circuit_claim_audit(self._dispatch_workspace, self._audit_workspace, pin, generation,
                                    require_read_only=self._require_read_only)

    def confirm_observed_tail(self, hot):
        """Revalidate the observed tail, not the old authorization of a late job."""
        self._check_observer()
        pin = hot["observed_pin"]
        if not _sha(pin) or hot["claim_pin"] != self.constraint.pin:
            raise ValueError("the receipt lost its authorized and observed tail binding")
        observed = self._audit_workspace.recover(expected=pin)
        if (observed["pin"] != pin or observed["task"].generation < hot["task_generation"]
                or (hot["disposition"] == "ACCEPTED" and (pin != self.constraint.pin
                    or observed["task"].generation != hot["task_generation"]))):
            raise ValueError("the receipt observation no longer owns this Workspace tail")
        self._check_observer()

    @contextmanager
    def claiming(self):
        try:
            self._check_observer()
        except _UNAVAILABLE as error:
            raise ConfiguredClaimRefused("read-only audit lease lost before reserve") from error
        with _transaction(self._controller.control, write=True) as db:
            _binding(db, self._audit_workspace.origin, self._ledger)
            attempt, = db.execute("SELECT * FROM attempts WHERE operation=?", (self._operation,))
            if attempt["phase"] != "STARTED" or (attempt["pin"], attempt["scope"]) != (
                    self.constraint.pin, self.constraint.scope):
                raise ValueError("attempt does not own the controlled claim")

            def observe(ticket):
                if ticket is None:
                    return
                job_id, _ = ticket
                binding = self._real.get(job_id).request.binding
                original_pin, _ = self._real.claim_boundary(job_id)
                if ((original_pin, binding.snapshot.snapshot_kind, binding.scope) != (
                        attempt["pin"], "logical", attempt["scope"]) or not self.constraint.entered_reserve_guard):
                    raise ValueError("real ticket lacks the exact authorized reserve guard")
                db.execute("UPDATE attempts SET phase='CLAIMED', job=? WHERE operation=?",
                           (job_id, self._operation))
                db.execute("UPDATE control SET epoch=epoch+1")

            yield observe

    @contextmanager
    def finishing(self):
        with _transaction(self._controller.control, write=True) as db:
            _binding(db, self._audit_workspace.origin, self._ledger)
            attempt, = db.execute("SELECT * FROM attempts WHERE operation=?", (self._operation,))
            if attempt["phase"] != "CLAIMED":
                raise ValueError("attempt does not own a finish observation")
            job_id = attempt["job"]
            original_pin, generation = self._real.claim_boundary(job_id)
            binding = self._real.get(job_id).request.binding

            def observe(actual_job, receipt, disposition):
                # This independent, read-only observation cannot feed the live
                # runner's authorization or new candidate selection.
                self._check_observer()
                latest = self._audit_workspace.recover()
                audit = self._ledger.audit()
                row, = (row for row in audit["rows"] if row["operation"] == digest(job_id))
                if ((actual_job, original_pin, binding.scope) != (job_id, attempt["pin"], attempt["scope"])
                        or binding.snapshot.snapshot_kind != "logical"
                        or row["state"] != "RETURNED" or row["response_hash"] != digest(asdict(receipt))
                        or (disposition == "ACCEPTED" and latest["pin"] != original_pin)):
                    raise ValueError("actual admission context is no longer provable")
                next_seq, = db.execute("SELECT COALESCE(MAX(seq), 0) + 1 FROM attempts").fetchone()
                hot = dict(disposition=disposition, observed_pin=latest["pin"], claim_pin=original_pin,
                           task_generation=generation, domain=binding.snapshot.snapshot_kind,
                           scope=binding.scope, roots=binding.roots, check_id=binding.check_id,
                           version=binding.checker_version, input_hash=receipt.input_hash,
                           ledger_checkpoint=audit["checkpoint"], ledger_row=row, response_hash=row["response_hash"])
                db.execute("UPDATE attempts SET phase='OBSERVED', seq=?, hot=? WHERE operation=?",
                           (next_seq, canonical(hot), self._operation))

            yield observe


class CircuitFindingController:
    """Only for the isolated, operator-provisioned runner; no CLI binding is made."""

    def __init__(self, control_path, artifacts, index_directory, *, origin, ledger):
        if type(ledger) is not Ledger or not _sha(origin):
            raise ValueError("independent controller binding required")
        self.control, self.artifacts, self.replicas = _locations(control_path, artifacts, index_directory)
        self._origin, self._ledger = origin, ledger
        self._lock, self._live, self._runners, self._workspaces = Lock(), set(), set(), set()
        with _transaction(self.control) as db:
            _binding(db, origin, ledger)

    @classmethod
    def create(cls, control_path, artifacts, index_directory, *, origin, ledger):
        control, _, _ = _locations(control_path, artifacts, index_directory)
        if type(ledger) is not Ledger or not _sha(origin):
            raise ValueError("independent controller binding required")
        control.touch(mode=0o600, exist_ok=False)
        with _transaction(control, write=True) as db:
            for statement in _SCHEMA.split(";"):
                if statement.strip():
                    db.execute(statement)
            db.execute("INSERT INTO control VALUES (?, ?, ?, 0, NULL, NULL)",
                       (origin, _ledger_location(ledger), _budget_sha(ledger)))
        return cls(control, artifacts, index_directory, origin=origin, ledger=ledger)

    @staticmethod
    def _previous(db, operation, pin, scope):
        old = db.execute("SELECT * FROM attempts WHERE operation=?", (operation,)).fetchone()
        if old is not None:
            if (old["pin"], old["scope"]) != (pin, scope) or old["phase"] != "COMPLETE":
                return dict(state="HOLD", reason="issue_attempt_unresolved")
            return dict(state="REPLAY", job_id=old["job"], admission_order=old["seq"])
        return None

    def _start(self, operation, pin, scope):
        with self._lock, _transaction(self.control, write=True) as db:
            _binding(db, self._origin, self._ledger)
            previous = self._previous(db, operation, pin, scope)
            if previous:
                return previous
            incomplete = {r["operation"] for r in db.execute("SELECT operation FROM attempts WHERE phase <> 'COMPLETE'")}
            if incomplete - self._live:
                return dict(state="HOLD", reason="issue_attempt_unresolved")
            observed = {digest(r["job"]) for r in db.execute("SELECT job FROM attempts WHERE job IS NOT NULL")}
            billed = {r["operation"] for r in self._ledger.audit()["rows"] if r["role"] == "verification"}
            if billed != observed:
                return dict(state="HOLD", reason="issue_ledger_inventory_unresolved")
            if db.execute("SELECT 1 FROM attempts WHERE pin=? AND scope=?", (pin, scope)).fetchone():
                return dict(state="HOLD", reason="issue_attempt_scope_already_used")
            db.execute("INSERT INTO attempts VALUES (?, ?, ?, 'STARTED', NULL, NULL, NULL, NULL)",
                       (operation, pin, scope))
        return None

    def _drop_unclaimed(self, operation):
        with _transaction(self.control, write=True) as db:
            changed = db.execute(
                "DELETE FROM attempts WHERE operation=? AND phase='STARTED' AND job IS NULL", (operation,)).rowcount
            if changed != 1:
                raise ValueError("clean refusal cannot clear an observed claim")

    def run_once(self, runner, *, operation, expected_pin, scope, audit_workspace=None, include_run=False):
        """Observe the existing authorized run; idempotent per operation and scope.

        The CLI envelope is opt-in. The ordinary envelope is kept for the
        isolated API. A claimed job can be returned while issue_state is HOLD,
        but that is not permission to re-run or promote its current verdict.
        """
        if not all(map(_text, (operation, scope))) or not _sha(expected_pin) or type(runner) is not CircuitExecution:
            raise ValueError("exact explicit circuit run required")
        workspace, ledger = runner._workspace, runner._ledger
        audit_workspace = workspace if audit_workspace is None else audit_workspace
        bind_circuit_audit_workspace(workspace, audit_workspace, require_read_only=include_run)
        real = runner.service
        if (workspace.origin != self._origin or ledger is not self._ledger or runner._artifacts != self.artifacts
                or type(real) is not ContinuousVerification or not real.configuration_bound):
            raise ValueError("runner does not belong to the independent controller")

        def result(summary, run=None, *, safe=False):
            if not include_run:
                return summary
            raw = run or {}
            state = summary["state"]
            job = summary.get("job_id") or raw.get("job_id")
            complete = state not in ("HOLD", "REPLAY") and job is not None
            return summary | dict(job_id=job, gap=raw.get("gap", ""), execution_state=raw.get("state"),
                                  issue_state="COMPLETE" if complete else state,
                                  issue_reason=summary.get("reason"), safe_to_clear_marker=safe,
                                  admission_locator=dict(origin=self._origin, operation=operation, job_id=job)
                                  if (complete or state == "REPLAY") and job else None)

        workspace_ids = {id(workspace), id(audit_workspace)}
        with self._lock:
            if operation in self._live or id(runner) in self._runners or workspace_ids & self._workspaces:
                return result(dict(state="HOLD", reason="issue_attempt_in_progress"))
            self._live.add(operation)
            self._runners.add(id(runner))
            self._workspaces.update(workspace_ids)
        run = None
        try:
            with _transaction(self.control) as db:
                _binding(db, self._origin, self._ledger)
                previous = self._previous(db, operation, expected_pin, scope)
            if previous:
                return result(previous)
            try:
                _workspace(audit_workspace, expected_pin)
                selected = real.configured_candidate(real.sync(expected=expected_pin), scope=scope)
            except WorkspacePinMismatch:
                return result(dict(state="HOLD", reason="issue_authorized_pin_not_current"), safe=True)
            if selected is None:
                return result(dict(state="HOLD", reason="issue_exact_scope_not_ready"), safe=True)
            previous = self._start(operation, expected_pin, scope)
            if previous:
                return result(previous)
            constraint = ConfiguredClaim(expected_pin, scope, expected_job_id=selected.job_id)
            listener = _ControlledRun(real, self, operation, workspace, audit_workspace, ledger, constraint,
                                      include_run)
            try:
                run = runner.run_one(control=listener)
            except (ConfiguredClaimRefused, WorkspacePinMismatch):
                if constraint.entered_reserve_guard:
                    raise
                self._drop_unclaimed(operation)
                return result(dict(state="HOLD", reason="issue_claim_refused_before_reserve"), safe=True)
            if (not constraint.entered_reserve_guard and run["job_id"] is None
                    and run["state"] in ("NO_CLAIM", "UNAVAILABLE")):
                self._drop_unclaimed(operation)
                return result(dict(state="HOLD", reason="issue_claim_refused_before_reserve"), run, safe=True)
            return result(self._complete(operation, run, listener), run)
        except _UNAVAILABLE:
            return result(dict(state="HOLD", reason="issue_attempt_unresolved"), run)
        finally:
            with self._lock:
                self._live.discard(operation)
                self._runners.discard(id(runner))
                self._workspaces.difference_update(workspace_ids)

    def _complete(self, operation, run, listener):
        with _transaction(self.control, write=True) as db:
            attempt, = db.execute("SELECT * FROM attempts WHERE operation=?", (operation,))
            if attempt["phase"] != "OBSERVED" or (run["job_id"], run["state"]) != (
                    attempt["job"], parse(attempt["hot"])["disposition"]):
                return dict(state="HOLD", reason="issue_finish_unverified")
            job, hot, seq = attempt["job"], parse(attempt["hot"]), attempt["seq"]
            listener.confirm_observed_tail(hot)
            name = digest(job) + ".json"
            settlement_name = digest(job) + ".settlement.json"
            original = _read_record(self.artifacts, name)
            settlement = _read_record(self.artifacts, settlement_name)
            # Canonical records are checked against both the actual hot outcome
            # and original Ledger response, never used to choose the outcome.
            summary, receipt, _ = _evidence_summary(original, hot["ledger_row"], job, self._ledger.budget.project, name)
            if (_settlement_receipt(settlement, hot["ledger_row"], job, name) != receipt
                    or settlement["evidence_file"] != name or settlement["state"] != hot["disposition"]
                    or (summary["workspace_pin"], summary["task_generation"], receipt.scope, receipt.input_hash) != (
                        hot["claim_pin"], hot["task_generation"], hot["scope"], hot["input_hash"])
                    or canonical(asdict(receipt)) != canonical(asdict(run["receipt"]))):
                raise ValueError("hot outcome has no matching originals")
            record = dict(sequence=seq, job_id=job, disposition=hot["disposition"], observed_pin=hot["observed_pin"],
                          evidence_sha256=sha256(canonical(original).encode()).hexdigest(),
                          settlement_sha256=sha256(canonical(settlement).encode()).hexdigest(), recheck=None)
            db.execute("UPDATE attempts SET phase='COMPLETE', record=? WHERE operation=?", (canonical(record), operation))
            # Failure here rolls back only the local COMPLETE promotion, not
            # the earlier real settlement. These are checks, not cross-DB atomicity.
            listener.confirm_observed_tail(hot)
            return dict(state=hot["disposition"], job_id=job, admission_order=seq)

    def _snapshot(self, db, workspace, pin, *, proposed=None):
        _binding(db, self._origin, self._ledger)
        if workspace.origin != self._origin:
            raise ValueError("authority cannot leave its Workspace")
        state, audit = _workspace(workspace, pin), self._ledger.audit()
        index = _cut(db, state, audit, proposed=proposed)
        view = _project(state, audit, index, self.artifacts)
        _workspace(workspace, pin)
        if self._ledger.audit() != audit:
            raise ValueError("budget cut moved")
        return index, view

    def authorize_recheck(self, workspace, grant):
        """The trusted controller explicitly authorizes exactly one evidence association."""
        if type(grant) is not RecheckGrant or grant.origin != self._origin or grant.domain != "logical":
            return dict(state="HOLD", reason="issue_recheck_scope_unverified")
        try:
            with _transaction(self.control, write=True) as db:
                old = db.execute("SELECT grant FROM links WHERE operation=?", (grant.operation,)).fetchone()
                if old:
                    return dict(state="REPLAY" if old["grant"] == canonical(asdict(grant)) else "HOLD")
                if db.execute("SELECT 1 FROM links WHERE job=?", (grant.job_id,)).fetchone():
                    return dict(state="HOLD", reason="issue_recheck_already_bound")
                target, = db.execute("SELECT pin, scope, hot FROM attempts WHERE phase='COMPLETE' AND job=?",
                                     (grant.job_id,))
                hot = parse(target["hot"])
                if ((target["pin"], hot["observed_pin"], target["scope"], hot["domain"], hot["check_id"],
                     tuple(hot["roots"]), hot["disposition"]) !=
                        (grant.workspace_pin, grant.workspace_pin, grant.scope, grant.domain, grant.check_id,
                         grant.roots, "ACCEPTED")):
                    raise ValueError("new recheck grant does not cover a currently admitted job")
                _, (open_items, _, _) = self._snapshot(db, workspace, grant.workspace_pin)
                item, = (item for item in open_items if (
                    item["domain"], item["check_id"], item["scope"], tuple(item["roots"]),
                    item["source_job_id"], item["finding_id"]) == (
                    grant.domain, grant.check_id, grant.scope, grant.roots, grant.source_job_id, grant.finding_id))
                _, (_, closed, _) = self._snapshot(db, workspace, grant.workspace_pin, proposed=grant)
                if not any(row["source_job_id"] == item["source_job_id"] and row["finding_id"] == item["finding_id"]
                           and row["rechecked_by"] == grant.job_id for row in closed):
                    raise ValueError("no exact authorized closure")
                db.execute("INSERT INTO links VALUES (?, ?, ?)", (grant.operation, grant.job_id, canonical(asdict(grant))))
                db.execute("UPDATE control SET epoch=epoch+1")
                return dict(state="RECORDED")
        except _UNAVAILABLE:
            return dict(state="HOLD", reason="issue_recheck_scope_unverified")

    def publish(self, workspace, *, expected_pin):
        """Publish a replica then independently seal its authority; either gap is HOLD."""
        try:
            with _transaction(self.control, write=True) as db:
                index, (open_items, closed, _) = self._snapshot(db, workspace, expected_pin)
                wire = canonical(index).encode("utf-8")
                sha = sha256(wire).hexdigest()
                _write_replica(self.replicas, sha, wire)
                _workspace(workspace, expected_pin)
                if self._ledger.audit()["checkpoint"] != index["ledger_checkpoint"]:
                    return _hold("issue_history_external_cut_moved")
                slot = _binding(db, self._origin, self._ledger)
                authority = Authority(self._origin, expected_pin, index["ledger_checkpoint"], sha)
                if slot["published_epoch"] != slot["epoch"] or slot["witness"] != canonical(asdict(authority)):
                    for label, rows in (("open", [*open_items, *closed]), ("closed", closed)):
                        for row in rows:
                            payload = dict(event=label, finding_id=row["finding_id"], scope=row["scope"],
                                           source_job_id=row["source_job_id"],
                                           rechecked_by=row["rechecked_by"] if label == "closed" else None)
                            key = digest(payload)
                            db.execute("INSERT OR IGNORE INTO notices VALUES (?, ?)", (key, canonical(payload)))
                    db.execute("UPDATE control SET published_epoch=epoch, witness=?", (canonical(asdict(authority)),))
                return dict(state="PUBLISHED", index_sha256=sha, ledger_checkpoint=index["ledger_checkpoint"])
        except _UNAVAILABLE:
            return _hold("issue_history_publication_incomplete")

    def notices(self):
        """Read the idempotent local outbox; this module never sends external notifications."""
        with _transaction(self.control) as db:
            _binding(db, self._origin, self._ledger)
            return tuple(parse(row["payload"]) for row in db.execute("SELECT payload FROM notices ORDER BY rowid"))
