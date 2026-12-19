"""Read-only scoped adapter receipts from an independent A03 control cut.

Proven originals are not automatically current evidence. Only an independently
pinned validity document can authorize visibility at the verifier's given tick.
This module issues neither validity authority nor dispatch or release rights.
"""
from dataclasses import dataclass
from pathlib import Path

from . import circuit_evidence, rule_inputs
from .circuit_finding_history import (
    Authority, _context_index, _exact_keys, _load_bytes, _MAX_INDEX_BYTES, _original, _project,
)
from .circuit_finding_issuer import (
    _binding, _index_filename, _locations, _text, _transaction, _UNAVAILABLE, _workspace,
)
from .circuit_inspect import _MAX_RECORD_BYTES, _sha
from .configuration_verification import dispatch_inputs
from .context_ledger import Ledger
from .project import digest
from .receipts import CheckResult
from .transaction_inputs import parse
from .transactions import Workspace
from .verification_queue import from_activation


VALIDITY_FORMAT = "forgepcb.rc-receipt-validity/1"


def _tick(value):
    return type(value) is int and value >= 0


@dataclass(frozen=True)
class ReceiptTarget:
    """Expected task generation, distinct from an individual queue's counter."""

    domain: str
    check_id: str
    version: str
    scope: str
    mode: str
    task_generation: int
    input_hash: str
    roots: tuple[str, ...]

    def __post_init__(self):
        if (not all(map(_text, (self.domain, self.check_id, self.version, self.scope, self.mode)))
                or not _tick(self.task_generation) or not self.task_generation or not _sha(self.input_hash)
                or type(self.roots) is not tuple or not self.roots or not all(map(_text, self.roots))):
            raise ValueError("exact RC receipt target required")


@dataclass(frozen=True)
class VerifierClock:
    """Separately trusted verifier time, never inferred from an index."""

    domain: str
    tick: int

    def __post_init__(self):
        if not _text(self.domain) or not _tick(self.tick):
            raise ValueError("independent verifier clock and exact tick required")


@dataclass(frozen=True)
class ReceiptCut:
    origin: str
    workspace_pin: str
    control_epoch: int
    index_sha256: str
    ledger_checkpoint: str


@dataclass(frozen=True)
class ObservedReceipt:
    record_id: str
    job_id: str
    acceptance_order: int
    result: CheckResult
    target: ReceiptTarget
    cut: ReceiptCut
    queue_generation: int
    operation: str
    claim_sha256: str
    acceptance_ledger_checkpoint: str
    response_sha256: str
    evidence_sha256: str
    settlement_sha256: str
    waveform_sha256: str | None


def _hold(reason, *, observed=(), cut=None, validity="UNASSERTED"):
    return dict(state="HOLD", verdict="UNKNOWN", reason=reason, validity=validity, observed=observed, cut=cut,
                current_receipts=(), evaluated_at=None, validity_witness_sha256=None,
                authorizes_dispatch=False, authorizes_engineering_release=False)


def _control(control, origin, ledger):
    with _transaction(control) as db:
        slot = dict(_binding(db, origin, ledger))
        pending = db.execute("SELECT 1 FROM attempts WHERE phase <> 'COMPLETE'").fetchone()
        if pending or slot["witness"] is None or slot["epoch"] != slot["published_epoch"]:
            raise ValueError("no committed independent cut")
        records = tuple((row["job"], row["seq"], row["hot"], row["record"]) for row in db.execute(
            "SELECT job, seq, hot, record FROM attempts ORDER BY seq"))
    return slot, records


def _match_target(state, target):
    task = state["task"]
    if ((target.domain, target.check_id, target.version, target.task_generation, target.mode) !=
            ("logical", circuit_evidence.CHECK_ID, circuit_evidence.VERSION, task.generation, task.mode)):
        return False
    report, catalog, controls = dispatch_inputs(state)
    if report["status"] != "PLANNED":
        return False
    logical = state["inputs"]["logical"]
    compiled = rule_inputs.precheck(logical, catalog)
    rows = [row for row in compiled["activations"] if (
        row["check_id"], row["validator_version"], row["scope"], row["input_hash"],
        row["fragment_id"], row["applicability"], row["execution"], compiled["mode"]) == (
        target.check_id, target.version, target.scope, target.input_hash,
        "case", "APPLICABLE", "READY", target.mode)]
    return len(rows) == 1 and from_activation(logical.snapshot(), task.generation, compiled, rows[0],
                                              **controls[target.check_id]).binding.roots == target.roots


def _observations(state, audit, index, archives, trusted, target, cut):
    _project(state, audit, index, archives)  # Check the entire cut, including coverage of the Ledger.
    if len(index["records"]) != len(trusted):
        raise ValueError("replica is not the complete controller index")
    contexts, plans, out = _context_index(state), {}, []
    rows = {row["operation"]: row for row in audit["rows"] if row["role"] == "verification"}
    for record, (job_id, seq, hot, entry) in zip(index["records"], trusted, strict=True):
        if (record["job_id"], record["sequence"], record | {"recheck": None}) != (job_id, seq, parse(entry)):
            raise ValueError("replica entry is not the controller's observation")
        if (record["disposition"], record["observed_pin"]) != ("ACCEPTED", cut.workspace_pin):
            continue
        original = _original(state, contexts, plans, rows, archives, record)
        if original["scope"] != (target.domain, target.check_id, target.scope, target.roots, target.mode):
            continue
        job = original["job"]
        operation = digest(job)
        row, hot = rows[operation], parse(hot)
        result = original["result"]
        data = _load_bytes(archives / (operation + ".json"), record["evidence_sha256"], _MAX_RECORD_BYTES)
        claim = data["evidence"]["claim"]
        if ((claim["workspace_pin"], claim["task_generation"], claim["version"], claim["input_hash"]) !=
                (cut.workspace_pin, target.task_generation, target.version, target.input_hash)
                or (hot["claim_pin"], hot["observed_pin"], hot["task_generation"], hot["disposition"],
                    hot["domain"], hot["check_id"], hot["version"], hot["scope"], tuple(hot["roots"]),
                    hot["input_hash"], hot["ledger_row"], hot["response_hash"]) != (
                    cut.workspace_pin, cut.workspace_pin, target.task_generation, "ACCEPTED", target.domain,
                    target.check_id, target.version, target.scope, target.roots, target.input_hash, row, row["response_hash"])
                or result.input_hash != target.input_hash or not _sha(hot["ledger_checkpoint"])):
            raise ValueError("current admission provenance is unverified")
        wave = original["summary"]["waveform"]
        out.append(ObservedReceipt(
            digest(["forgepcb.rc-acceptance/1", cut.origin, job]), job, seq, result, target, cut,
            claim["generation"], operation, row["page_hash"], hot["ledger_checkpoint"],
            row["response_hash"], record["evidence_sha256"], record["settlement_sha256"],
            wave["sha256"] if wave is not None else None))
    # Do not deduplicate by result equality, verdict, source files, or scope.
    return tuple(out)


def _validity(path, expected_sha, clock, cut, observed, *, control_path, replica, archives):
    if not all(value is not None for value in (path, expected_sha, clock)):
        return "rc_validity_unasserted"
    if not _sha(expected_sha) or type(clock) is not VerifierClock:
        return "rc_validity_authority_mismatch"
    path = Path(path)
    if (path.is_symlink() or path.samefile(control_path) or path.samefile(replica)
            or path.resolve(strict=True).is_relative_to(archives)
            or path.resolve(strict=True).is_relative_to(replica.parent)):
        return "rc_validity_path_alias"
    control = _load_bytes(path, expected_sha, _MAX_INDEX_BYTES)
    _exact_keys(control, "format origin workspace_pin control_epoch index_sha256 clock_domain records")
    if (type(control["control_epoch"]) is not int or type(control["records"]) is not list
            or (control["format"], control["origin"], control["workspace_pin"], control["control_epoch"],
                control["index_sha256"], control["clock_domain"]) != (
                VALIDITY_FORMAT, cut.origin, cut.workspace_pin, cut.control_epoch, cut.index_sha256, clock.domain)):
        return "rc_validity_authority_mismatch"
    rows = {}
    for row in control["records"]:
        _exact_keys(row, "record_id accepted_at valid_from expires_at no_expiry")
        identity, accepted, start, end, permanent = (row[k] for k in (
            "record_id", "accepted_at", "valid_from", "expires_at", "no_expiry"))
        if (not _sha(identity) or identity in rows or not _tick(accepted) or not _tick(start)
                or accepted > start or type(permanent) is not bool
                or (end is not None if permanent else not _tick(end) or end <= start)):
            return "rc_validity_authority_mismatch"
        rows[identity] = row
    if rows.keys() != {record.record_id for record in observed}:
        return "rc_validity_records_unmatched"
    if any(clock.tick < row["valid_from"] for row in rows.values()):
        return "rc_validity_not_yet_effective"
    if any(row["expires_at"] is not None and clock.tick >= row["expires_at"] for row in rows.values()):
        return "rc_validity_expired"
    return None


def read_current_rc(workspace, ledger, artifacts, index_directory, *, control_path, expected_origin,
                    expected_pin, target, validity_file=None, expected_validity_sha256=None, clock=None):
    """Verify current scoped originals, with independent validity or diagnostic-only HOLD."""
    try:
        if (type(workspace) is not Workspace or type(ledger) is not Ledger or type(target) is not ReceiptTarget
                or not _sha(expected_origin) or workspace.origin != expected_origin):
            return _hold("rc_history_authority_unavailable")
        control, archives, replicas = _locations(control_path, artifacts, index_directory)
        slot, trusted = _control(control, expected_origin, ledger)
        authority = Authority(**parse(slot["witness"]))
        if (authority.origin, authority.workspace_pin) != (expected_origin, expected_pin):
            return _hold("rc_history_cut_mismatch")
        replica = replicas / _index_filename(authority.index_sha256)
        if replica.is_symlink() or replica.resolve(strict=True) != replica or control.samefile(replica):
            return _hold("rc_history_replica_alias")
        state, audit = _workspace(workspace, expected_pin), ledger.audit()
        if audit["checkpoint"] != authority.ledger_checkpoint or not _tick(slot["epoch"]):
            return _hold("rc_history_cut_mismatch")
        if not _match_target(state, target):
            return _hold("rc_target_mismatch")
        cut = ReceiptCut(expected_origin, expected_pin, slot["epoch"], authority.index_sha256, audit["checkpoint"])
        index = _load_bytes(replica, authority.index_sha256, _MAX_INDEX_BYTES)
        observed = _observations(state, audit, index, archives, trusted, target, cut)
        try:
            reason = _validity(validity_file, expected_validity_sha256, clock, cut, observed,
                               control_path=control, replica=replica, archives=archives)
        except _UNAVAILABLE:
            reason = "rc_validity_authority_mismatch"
        # Recheck all current boundaries even on a diagnostic-only return.
        try:
            now = _workspace(workspace, expected_pin)
            stable = (now["checkpoint"] == state["checkpoint"] and ledger.audit() == audit
                      and _control(control, expected_origin, ledger) == (slot, trusted))
        except _UNAVAILABLE:
            stable = False
        if not stable:
            return _hold("rc_history_cut_moved")
        if not observed:
            return _hold("rc_current_original_unavailable", cut=cut)
        if reason:
            return _hold(reason, observed=observed, cut=cut,
                         validity="UNASSERTED" if reason == "rc_validity_unasserted" else "REJECTED")
        return _hold(None, observed=observed, cut=cut, validity="ASSERTED") | dict(
            state="VERIFIED_CURRENT", current_receipts=observed,
            evaluated_at=clock, validity_witness_sha256=expected_validity_sha256)
    except FileNotFoundError:
        return _hold("rc_history_original_missing")
    except _UNAVAILABLE + (IndexError, RuntimeError):
        return _hold("rc_history_authority_unavailable")
