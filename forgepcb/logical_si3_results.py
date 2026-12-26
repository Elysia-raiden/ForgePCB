"""Bounded display input for a trusted local host's already-issued SI3 evidence.

The host authorizes the complete existing SI3 verifier input independently
of the UI/CLI request; scopes below limit disclosure, not disk I/O. A grant
is not a path, exported JSON, cursor, or permission to run. This module uses
the existing cold full-check for overall panels and typed cold readers for
individual current originals. A verified scoped receipt neither depends
on nor changes the project gate. No solver is run or check scheduled.
"""
from dataclasses import asdict, dataclass as record
from pathlib import Path
import re
import sqlite3
from types import SimpleNamespace

from . import (
    check_plan, circuit_evidence, circuit_full_check, configuration_verification, rule_inputs, timing_obligation,
)
from .circuit_current_receipts import ObservedReceipt, ReceiptTarget, VerifierClock, read_current_rc
from .circuit_session import _open_ledger, load_local
from .configuration_service import ConfigurationService, _anchor
from .project import digest
from .receipts import CheckResult, assess_evidence
from .timing_admission import TimingAdmission, read_head as read_timing_head
from .verification_queue import from_activation
from .transactions import Workspace, WorkspacePinMismatch


_HASH = re.compile(r"[a-f0-9]{64}")
_ID = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_./:+-]{0,179}")
_CODE = re.compile(r"[A-Za-z0-9_]{1,120}")
_LIMIT = 16
_ERRORS = (OSError, sqlite3.Error, TypeError, ValueError, AttributeError, KeyError,
           OverflowError, RecursionError)


def _sha(value):
    return type(value) is str and _HASH.fullmatch(value) is not None


def _id(value):
    return type(value) is str and _ID.fullmatch(value) is not None


def _code(value):
    return value if type(value) is str and _CODE.fullmatch(value) else None


def _natural(value):
    return type(value) is int and value >= 0


@record(frozen=True)
class Cut:
    origin: str
    project_id: str
    pin: str
    revision: str
    generation: int
    mode: str
    event_checkpoint: str


@record(frozen=True, order=True)
class CheckScope:
    check_id: str
    scope: str
    mode: str

    def __post_init__(self):
        if not all(map(_id, (self.check_id, self.scope, self.mode))):
            raise ValueError("exact check, scope and mode required")


@record(frozen=True)
class RCWindow:
    scope: str
    path: Path
    sha256: str

    def __post_init__(self):
        if not _id(self.scope) or not isinstance(self.path, Path) or not self.path.is_absolute() or not _sha(self.sha256):
            raise ValueError("independently fixed RC window required")


@record(frozen=True, repr=False)
class FullCheckInputs:
    local: Path
    ledger: Path
    artifacts: Path
    finding_control: Path
    finding_index: Path
    frontier_store: Path | None = None
    frontier_owner: Path | None = None
    frontier_seal: Path | None = None
    frontier_timing_input: Path | None = None
    timing_evidence: Path | None = None
    timing_authority: Path | None = None
    timing_edge_source: Path | None = None
    rc_windows: tuple[RCWindow, ...] = ()
    verifier_clock_domain: str | None = None
    verifier_tick: int | None = None

    def __post_init__(self):
        required = (self.local, self.ledger, self.artifacts, self.finding_control, self.finding_index)
        if (any(p is None for p in required)
                or any(not isinstance(p, Path) or not p.is_absolute() for p in self.paths())
                or type(self.rc_windows) is not tuple or len(self.rc_windows) > _LIMIT
                or any(type(w) is not RCWindow for w in self.rc_windows)
                or len({w.scope for w in self.rc_windows}) != len(self.rc_windows)
                or (self.verifier_clock_domain is None) != (self.verifier_tick is None)
                or (self.verifier_clock_domain is not None and
                    (not _id(self.verifier_clock_domain) or not _natural(self.verifier_tick)))):
            raise ValueError("fixed read-only SI3 input set required")

    def paths(self):
        return tuple(value for name, value in vars(self).items()
                     if name not in ("rc_windows", "verifier_clock_domain", "verifier_tick") and value is not None)

    def arguments(self, service, pin):
        options = {name: value for name, value in vars(self).items() if name != "rc_windows"}
        return SimpleNamespace(db=service.database_path, origin=service.origin_path, pin=pin,
                               rc_window=[(w.scope, w.path, w.sha256) for w in self.rc_windows], **options)


@record(frozen=True, repr=False)
class Access:
    workspace: Workspace
    workspace_database: Path
    cut: Cut
    inputs: FullCheckInputs
    scopes: tuple[CheckScope, ...]
    show_overall: bool = False

    def __post_init__(self):
        if (type(self.workspace) is not Workspace or not isinstance(self.workspace_database, Path)
                or not self.workspace_database.is_absolute() or type(self.cut) is not Cut
                or type(self.inputs) is not FullCheckInputs or type(self.scopes) is not tuple
                or not 1 <= len(self.scopes) <= _LIMIT or any(type(s) is not CheckScope for s in self.scopes)
                or len(set(self.scopes)) != len(self.scopes) or type(self.show_overall) is not bool):
            raise ValueError("independent current SI3 display scope required")


@record(frozen=True)
class Panel:
    state: str
    reason: str | None = None
    gate: str | None = None
    evidence_state: str | None = None


@record(frozen=True)
class Observation:
    target: CheckScope
    object_id: str | None
    planned_execution: str | None
    applicability: str | None
    admission: str
    verdict: str | None
    evidence_record: str | None
    gap: str | None
    next_action: str


@record(frozen=True)
class Recheck:
    job_id: str
    workspace_pin: str
    repair_event_id: str


@record(frozen=True)
class HistoricalFinding:
    target: CheckScope
    object_id: str
    finding_id: str
    origin_pin: str
    origin_generation: int
    source_job_id: str | None
    cause: str | None
    severity: str | None
    recheck: Recheck | None


@record(frozen=True)
class ResultsView:
    state: str
    reason: str | None = None
    cut: Cut | None = None
    plan: Panel | None = None
    history: Panel | None = None
    current: Panel | None = None
    review: Panel | None = None
    rows: tuple[Observation, ...] = ()
    historical_failures: tuple[HistoricalFinding, ...] = ()
    gaps: tuple[str, ...] = ()
    omitted_failures: int = 0
    read_only: bool = True
    authorizes_dispatch: bool = False
    authorizes_hardware: bool = False
    authorizes_freeze: bool = False
    authorizes_release: bool = False


def _cut(state):
    logical = state["inputs"].get("logical")
    if set(state["inputs"]) != {"logical"} or logical is None or state["active_operation"] is not None:
        return None
    if set(state["blockers"]) & {"initialization_pending", "parent_drift", "readback_required"}:
        return None
    task = state["task"]
    if logical.project_id != task.project_id or logical.stackup.scope.mode != task.mode:
        return None
    return Cut(state["origin"], task.project_id, state["pin"], logical.revision, task.generation,
               task.mode, state["checkpoint"])


def _authorized(workspace, callback):
    if not callable(callback):
        return None
    try:
        grant = callback(workspace)
        return grant if type(grant) is Access and grant.workspace is workspace else None
    except Exception:
        return None


def _file_stamp(path):
    resolved = path.resolve(strict=True)
    info = resolved.stat()
    return resolved, info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _sqlite_sidecars(path):
    stamps = []
    for suffix in ("-wal", "-journal"):
        sidecar = path.with_name(path.name + suffix)
        try:
            stamps.append(_file_stamp(sidecar))
        except FileNotFoundError:
            stamps.append(None)
    return tuple(stamps)


def _stamp(service, inputs):
    paths = (service.database_path, service.origin_path, *inputs.paths(), *(w.path for w in inputs.rc_windows))
    stamps = tuple(_file_stamp(path) for path in paths)
    if len({(item[1], item[2]) for item in stamps}) != len(stamps):
        raise ValueError("observed and authority roles alias")
    return stamps, tuple(_sqlite_sidecars(path.resolve(strict=True)) for path in (
        service.database_path, inputs.ledger, inputs.finding_control, inputs.frontier_store) if path is not None)


def _key(row):
    if type(row) is not dict:
        return None
    items = row.get("check_id"), row.get("scope"), row.get("mode")
    return CheckScope(*items) if all(map(_id, items)) else None


def _held(reason):
    return ResultsView("UNVERIFIED", reason)


@record(frozen=True)
class _ScopedProof:
    admission: str = "UNVERIFIED"
    verdict: str | None = None
    evidence_record: str | None = None
    gap: str | None = "current_original_unverified"


def _original(cut, key, row, receipt, record_id):
    if (type(receipt) is not CheckResult or not _sha(record_id)
            or not _id(row["object_id"]) or not _sha(row["input_hash"])):
        return _ScopedProof(gap="scoped_receipt_binding_unverified")
    evidence = assess_evidence(receipt, revision=cut.revision, key=(key.check_id, key.scope),
                               input_hash=row["input_hash"])
    if (evidence.validity == "STALE" or any(
            finding.mode != key.mode or row["object_id"] not in finding.objects for finding in receipt.findings)):
        return _ScopedProof(gap="scoped_receipt_binding_unverified")
    if (evidence.effective_verdict not in ("PASS", "FAIL")
            or evidence.validity != "VALID" or evidence.coverage != "COMPLETE"):
        return _ScopedProof("VERIFIED_CURRENT", gap=_code(evidence.reason) or "scoped_receipt_verdict_unverified")
    return _ScopedProof("VERIFIED_CURRENT", evidence.effective_verdict, record_id, None)


def _rc_proof(args, workspace, cut, key, row, request, ledger):
    forbidden = (args.finding_index, args.artifacts)
    control = circuit_full_check._external(args.finding_control, (args.db, args.origin, args.local, args.ledger),
                                          forbidden)
    window = next(((path, sha) for scope, path, sha in args.rc_window if scope == key.scope), None)
    if window is None or args.verifier_clock_domain is None or args.verifier_tick is None:
        return _ScopedProof(gap="rc_validity_unasserted")
    path, sha = window
    # Resolve as a separate external witness; the typed reader then checks
    # the independently supplied hash, scope, index cut and validity window.
    circuit_full_check._external(path, (args.db, args.origin, args.local, args.ledger, control,
                                 args.timing_evidence, args.timing_authority, args.timing_edge_source,
                                 args.frontier_store, args.frontier_owner, args.frontier_seal,
                                 args.frontier_timing_input), forbidden)
    target = ReceiptTarget("logical", key.check_id, row["validator_version"], key.scope,
                           key.mode, cut.generation, request.input_hash, request.binding.roots)
    if row["object_id"] not in target.roots:
        return _ScopedProof(gap="scoped_receipt_binding_unverified")
    result = read_current_rc(workspace, ledger, args.artifacts.resolve(strict=True),
                             args.finding_index.resolve(strict=True), control_path=control,
                             expected_origin=cut.origin, expected_pin=cut.pin, target=target,
                             validity_file=path, expected_validity_sha256=sha,
                             clock=VerifierClock(args.verifier_clock_domain, args.verifier_tick))
    if result["state"] != "VERIFIED_CURRENT":
        return _ScopedProof(gap=_code(result["reason"]) or "rc_current_original_unverified")
    originals = result["current_receipts"]
    if len(originals) != 1:
        return _ScopedProof(gap="scoped_receipt_ambiguous")
    item, = originals
    if (type(item) is not ObservedReceipt or item.target != target or item.cut != result["cut"]
            or (item.cut.origin, item.cut.workspace_pin) != (cut.origin, cut.pin)):
        return _ScopedProof(gap="scoped_receipt_binding_unverified")
    return _original(cut, key, row, item.result, item.record_id)


def _timing_mark(trusted):
    source = trusted.authority.store_path
    return _file_stamp(source), _sqlite_sidecars(source)


def _timing_stable(trusted, expected):
    # Verify the retained external head as well as the actual SQLite store
    # and its sidecars, bracketing the potentially nontrivial cold journal read.
    try:
        return (_timing_mark(trusted) == expected
                and read_timing_head(authority=trusted.authority, expected_head=trusted.head) == trusted.head
                and _timing_mark(trusted) == expected)
    except _ERRORS:
        return False


def _timing_boundary(args):
    from .circuit_frontier_binding import _read_input, read_timing_input
    from .circuit_frontier_issuer import Owner

    gap = "timing_control_boundary_unverified"
    claimed = args.frontier_timing_input is not None or args.timing_edge_source is not None
    if args.frontier_owner is None:
        return None, gap if claimed else None
    roles = (args.db, args.origin, args.ledger, args.local, args.finding_control, args.frontier_store,
             args.frontier_seal, args.timing_evidence, args.timing_authority, args.timing_edge_source,
             *(path for _, path, _ in args.rc_window))
    directories = (args.finding_index, args.artifacts)
    try:
        path = circuit_full_check._external(args.frontier_owner, (*roles, args.frontier_timing_input), directories)
        owner = _read_input(path, Owner)
        if owner.timing is None and not claimed:
            return None, None
        trusted = read_timing_input(args.frontier_timing_input, owner, (*roles, path), directories)
        initial = _timing_mark(trusted)
        return ((trusted, initial), None) if _timing_stable(trusted, initial) else (None, gap)
    except _ERRORS:
        return None, gap


def _timing_proof(args, workspace, cut, key, row, activation, timing_boundary):
    if timing_boundary is None:
        return _ScopedProof(gap="timing_independent_hot_control_missing")
    trusted, initial = timing_boundary
    # The existing cold verifier reruns the deterministic comparisons against
    # the independently retained edge and live issuer; no timing observation is written.
    result = circuit_full_check._timing(args, workspace, cut.origin)
    accepted = result.get("_review_timing_admission")
    if (result.get("state") != "VERIFIED_CURRENT_INPUT" or type(accepted) is not TimingAdmission):
        return _ScopedProof(gap=_code(result.get("reason")) or "timing_current_original_unverified")
    identity = (cut.origin, cut.project_id, cut.pin, cut.revision, cut.generation, cut.mode, cut.event_checkpoint)
    t = accepted.cut
    if ((t.origin, t.project_id, t.workspace_pin, t.revision, t.task_generation, t.mode, t.event_checkpoint) != identity
            or t.domain != "logical" or accepted.activation != activation
            or (t.snapshot_sha256, t.catalog_sha256) != (activation.snapshot_hash, activation.catalog_hash)
            or accepted.result != result["receipt"] or type(accepted.result) is not CheckResult
            or accepted.result_sha256 != digest(asdict(accepted.result))
            or (result.get("scope") or {}).get("object_id") != row["object_id"]
            or result.get("_review_timing_boundary") != (trusted.authority.store_id, trusted.authority.clock_domain,
                                                         trusted.head, trusted.as_of, initial[0][1:3])
            or _timing_mark(trusted) != initial):
        return _ScopedProof(gap="scoped_receipt_binding_unverified")
    return _original(cut, key, row, accepted.result, accepted.record_id)


def _scoped_proofs(args, workspace, state, cut, plan, catalog, execution, visible, timing_boundary):
    """Use typed current authorities; never promote a plan, inventory or global gate."""
    if plan["status"] != "PLANNED":
        return {}
    design = state["inputs"]["logical"]
    compiled = rule_inputs.precheck(design, catalog)
    if compiled["mode"] != cut.mode:
        return {}
    proofs, ledger = {}, None
    for key in sorted(visible):
        expected = [row for row in plan["obligations"] if row.get("domain") == "logical"
                    and _key(row["target"]) == key]
        candidates = [(row, check_plan.activation_key(compiled, row, generation=cut.generation))
                      for row in compiled["activations"] if row["check_id"] == key.check_id
                      and row["scope"] == key.scope and row["domain"] == "logical"]
        if len(expected) != 1 or len(candidates) != 1:
            continue
        obligation, = expected
        (row, activation), = candidates
        if (asdict(activation) != obligation["target"] or obligation["object_id"] != row["object_id"]
                or (row["execution"], row["applicability"]) != ("READY", "APPLICABLE")):
            continue
        try:
            if key.check_id == circuit_evidence.CHECK_ID:
                if ledger is None:
                    ledger, _ = _open_ledger(args.ledger, load_local(args.local).budget,
                                             write=False, create=False, allow_missing=False)
                request = from_activation(design.snapshot(), cut.generation, compiled, row, **execution[key.check_id])
                proofs[key] = _rc_proof(args, workspace, cut, key, row, request, ledger)
            elif key.check_id == timing_obligation.CHECK_ID:
                proofs[key] = _timing_proof(args, workspace, cut, key, row, activation, timing_boundary)
        except _ERRORS:
            # The original for one visible scope cannot supply or erase
            # independent evidence for a different applicable activation.
            proofs[key] = _ScopedProof(gap="scoped_receipt_inputs_unverified")
    return proofs


def _observation(key, cut, plan, proofs):
    candidates = [row for row in plan.get("obligations") or ()
                  if row.get("domain") == "logical" and _key(row["target"]) == key
                  and row["target"].get("generation") == cut.generation]
    if len(candidates) != 1:
        return Observation(key, None, None, None, "UNVERIFIED", None, None,
                           "current_scope_missing_or_ambiguous", "inspect_current_plan")
    row, = candidates
    proof = proofs.get(key, _ScopedProof())
    next_action = ("inspect_verified_violation" if proof.verdict == "FAIL" else
                   "inspect_verified_scope" if proof.verdict == "PASS" else "inspect_current_evidence")
    return Observation(key, row["object_id"] if _id(row.get("object_id")) else None,
                       _code(row.get("execution")), _code(row.get("applicability")), proof.admission,
                       proof.verdict, proof.evidence_record, proof.gap, next_action)


def _history_at_current_seal(frontier, cut):
    # This binding can only be emitted by the real full-check read of typed
    # issuer-owned history. A nested diagnostic alone is not source evidence.
    binding = dict(origin=cut.origin, workspace_pin=cut.pin, event_checkpoint=cut.event_checkpoint,
                   purpose="HISTORICAL_ONLY")
    if (frontier.get("status") != "HOLD" or frontier.get("reason") != circuit_full_check._MISSING_CURRENT_TIMING
            or frontier.get("history_at_seal_binding") != binding):
        return None
    archive = frontier["history_at_seal"]
    report = archive["review_inventory"]
    position = report["cut"]
    gap = archive.get("first_evidence_gap") or {}
    if (report["state"] != "VERIFIED"
            or (position["workspace_pin"], position["generation"], position["revision"], position["domain"]) !=
               (cut.pin, cut.generation, cut.revision, "logical")
            or (gap.get("generation"), gap.get("sequence"), gap.get("reason")) !=
               (cut.generation, position["sequence"], "positive_coverage_missing_or_failed")):
        return None
    # Use only fully verified earlier cuts, not a partially prepared current
    # report. Keep previously verified rechecks historical as well.
    def identity(row):
        return row["workspace_pin"], row["generation"]

    complete = {identity(row) for row in archive["cuts"] if row["generation"] < cut.generation
                and row["evidence_status"] in ("VERIFIED_FAILURE", "VERIFIED_PASS")}
    return dict(verified_failures=[row for row in archive["verified_failures"] if identity(row) in complete],
                verified_rechecks=[row for row in archive["verified_rechecks"] if identity(row) in complete])


def _history(frontier, visible):
    failures = []
    links = frontier.get("verified_rechecks", ())
    for row in frontier.get("verified_failures", ()):
        key = _key(row)
        if (key not in visible or row.get("domain") != "logical" or not _id(row.get("object_id"))
                or not _sha(row.get("workspace_pin")) or not _sha(row.get("finding_id"))
                or not _natural(row.get("generation"))):
            continue
        job = row.get("job_id") if _sha(row.get("job_id")) else None
        closed = [link for link in links if job is not None and
                  (link.get("source_job_id"), link.get("finding_id"), link.get("check_id"), link.get("scope")) ==
                  (job, row["finding_id"], key.check_id, key.scope) and
                  all(_sha(link.get(name)) for name in ("job_id", "workspace_pin", "repair_event_id"))]
        recheck = None
        if len(closed) == 1:
            match, = closed
            recheck = Recheck(match["job_id"], match["workspace_pin"], match["repair_event_id"])
        failures.append(HistoricalFinding(key, row["object_id"], row["finding_id"], row["workspace_pin"],
                                          row["generation"], job, _code(row.get("cause")),
                                          _code(row.get("severity")), recheck))
    return tuple(failures[:_LIMIT]), max(0, len(failures) - _LIMIT)


def _project(cut, plan, report, visible, overview, proofs, timing_gap):
    frontier = (report.get("parts") or {}).get("frontier") or {}
    current = report.get("current_full_rule_stage") or {}
    review = report["review_eligibility"]
    if timing_gap is not None:
        proofs = proofs | {key: _ScopedProof(gap=timing_gap) for key in visible
                           if key.check_id == timing_obligation.CHECK_ID}
    rows = tuple(_observation(key, cut, plan, proofs) for key in sorted(visible))
    # A previously green combined view is not evidence across an independent
    # timing-store change. Only independently verified scoped RC rows survive.
    historical_only = None
    failures, omitted = (), 0
    if timing_gap is None:
        if frontier.get("frontier_provenance") == "INDEPENDENT_ISSUER_SEAL":
            failures, omitted = _history(frontier, visible)
        elif current.get("state") == review.get("state") == "HOLD":
            historical_only = _history_at_current_seal(frontier, cut)
            if historical_only is not None:
                failures, omitted = _history(historical_only, visible)
    gaps = {row.gap for row in rows if row.gap}
    if timing_gap is not None and overview:
        gaps.add(timing_gap)
    if omitted:
        gaps.add("more_authorized_historical_failures")
    hidden = Panel("WITHHELD", "project_summary_not_authorized")
    plan_panel = Panel(_code(plan.get("status")) or "UNKNOWN", _code(plan.get("reason")), _code(plan.get("gate")))
    history_panel = Panel(_code(frontier.get("status")) or "UNKNOWN", _code(frontier.get("reason")),
                          evidence_state="VERIFIED_HISTORICAL_FAILURES" if historical_only is not None and failures
                          else _code(frontier.get("history_evidence_status")))
    current_panel = Panel(_code(current.get("state")) or "UNKNOWN", _code(current.get("reason")),
                          _code(current.get("gate")))
    review_panel = Panel(_code(review.get("state")) or "UNKNOWN", _code(review.get("reason")))
    if timing_gap is not None:
        history_panel = review_panel = Panel("HOLD", timing_gap)
        current_panel = Panel("HOLD", timing_gap, "UNKNOWN")
    return ResultsView("CURRENT_VIEW", cut=cut, plan=plan_panel if overview else hidden,
                       history=history_panel if overview else hidden, current=current_panel if overview else hidden,
                       review=review_panel if overview else hidden, rows=rows, historical_failures=failures,
                       gaps=tuple(sorted(gaps)), omitted_failures=omitted)


def read(service: ConfigurationService, *, expected_pin, authorize=None, target=None) -> ResultsView:
    """Read a scoped view from the same real Workspace and terminal host grant."""
    if (type(service) is not ConfigurationService or not _sha(expected_pin)
            or target is not None and type(target) is not CheckScope):
        return _held("invalid_si3_read_request")
    if not callable(authorize):
        return _held("si3_authority_unavailable")
    try:
        with service._workspace() as workspace:
            db = workspace._db
            version, = db.execute("PRAGMA main.data_version").fetchone()
            grant = _authorized(workspace, authorize)
            if grant is None:
                return _held("si3_authority_unavailable")
            if not service.database_path.samefile(grant.workspace_database):
                return _held("si3_workspace_binding_unverified")
            if target is not None and target not in grant.scopes:
                return _held("si3_scope_not_authorized")
            state = workspace.recover(expected=expected_pin)
            cut = _cut(state)
            if cut is None or grant.cut != cut or type(grant.cut.generation) is not int:
                return _held("si3_cut_mismatch")
            initial = _stamp(service, grant.inputs)
            plan, catalog, execution = configuration_verification.dispatch_inputs(state)
            if _authorized(workspace, authorize) != grant:
                return _held("si3_authority_changed")
            args = grant.inputs.arguments(service, expected_pin)
            # Always capture the named, independently owner-bound D3 store
            # before producing any overview, even when no timing row is visible
            # or its later typed current proof has no valid receipt.
            timing_boundary, timing_gap = _timing_boundary(args)
            report = circuit_full_check.command(args)
            if (report.get("pin"), report.get("generation")) != (cut.pin, cut.generation):
                return _held("si3_evidence_cut_unverified")
            if report.get("authorizes_dispatch") is not False or report.get("authorizes_release") is not False:
                return _held("si3_read_boundary_unverified")
            visible = grant.scopes if target is None else (target,)
            proofs = _scoped_proofs(args, workspace, state, cut, plan, catalog, execution, visible, timing_boundary)
            if _cut(workspace.recover(expected=expected_pin)) != cut:
                return _held("si3_storage_or_cut_moved")
            if timing_boundary is not None and not _timing_stable(*timing_boundary):
                timing_gap = "timing_control_storage_or_head_moved"
            if _stamp(service, grant.inputs) != initial or _anchor(service.origin_path) != cut.origin:
                return _held("si3_storage_or_cut_moved")
            if timing_boundary is not None and timing_gap is None:
                trusted, initial_timing = timing_boundary
                try:
                    still_bound = _timing_mark(trusted) == initial_timing
                except _ERRORS:
                    still_bound = False
                if not still_bound:
                    timing_gap = "timing_control_storage_or_head_moved"
            # After actual Workspace and backing-store reads, project only
            # in memory and then recheck the independent host authorization.
            view = _project(cut, plan, report, visible, grant.show_overall and target is None, proofs, timing_gap)
            if _authorized(workspace, authorize) != grant:
                return _held("si3_authority_changed")
            # The host can return the same grant after another connection
            # advances the task or revokes timing. Check only identity and
            # version witnesses here, never reopen business rows after grant.
            if timing_boundary is not None and timing_gap is None:
                trusted, initial_timing = timing_boundary
                if _timing_mark(trusted) != initial_timing:
                    return _held("si3_storage_or_cut_moved")
            if (_stamp(service, grant.inputs) != initial or _anchor(service.origin_path) != cut.origin
                    or workspace._db is not db or db.in_transaction
                    or db.execute("PRAGMA main.data_version").fetchone() != (version,)):
                return _held("si3_storage_or_cut_moved")
            return view
    except WorkspacePinMismatch:
        return _held("si3_workspace_pin_mismatch")
    except _ERRORS:
        return _held("si3_evidence_unverified")
