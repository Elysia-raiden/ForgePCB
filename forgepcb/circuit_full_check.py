"""Isolated read-only dispatch for trusted SI3 evidence; never authorizes work."""

from contextlib import closing
from dataclasses import asdict, is_dataclass
from pathlib import Path
from hashlib import sha256
import re
import sqlite3

from .configuration_cli import _anchor, _existing
from .transactions import Workspace, WorkspacePinMismatch


_INPUT_ERRORS = (OSError, ValueError, TypeError, KeyError, AttributeError,
                 sqlite3.Error, RecursionError, ImportError)
_SHA256 = re.compile(r"[0-9a-f]{64}")
_MISSING_CURRENT_TIMING = "frontier_manual_required_receipt_missing"


def add_frontier_reader_args(p):
    p.add_argument("--frontier-store", type=Path, help="已存在的独立历史封存库")
    p.add_argument("--frontier-owner", type=Path, help="独立历史发行身份原件")
    p.add_argument("--frontier-seal", type=Path, help="由独立持有者固定的历史封存证明")
    from .circuit_frontier_binding import add_timing_arg
    add_timing_arg(p)


def add_arguments(p):
    add_frontier_reader_args(p)
    p.add_argument("--timing-evidence", type=Path, help="待验时序报告及原件")
    p.add_argument("--timing-authority", type=Path, help="外部独立登记的可信 Source（规范 JSON）")
    p.add_argument("--timing-edge-source", type=Path,
                   help="独立控制者固定的边沿原件 Source（含定位、版本、摘要）")
    p.add_argument("--rc-window", action="append", nargs=3, default=[], metavar=("SCOPE", "PATH", "SHA256"),
                   help="独立控制者的某作用域时效原件及其包外摘要，可按 scope 重复提供")
    p.add_argument("--verifier-clock-domain", help="独立核验钟的域")
    p.add_argument("--verifier-tick", type=int, help="独立核验钟下固定的读取时点")


def _blocked(reason):
    return dict(state="HOLD", status="HOLD", verdict="UNKNOWN", reason=reason,
                authorizes_dispatch=False, authorizes_release=False)


def _read(path):
    with path.open("rb") as stream:
        raw = stream.read(16 * 1024 * 1024 + 1)
    if len(raw) > 16 * 1024 * 1024:
        raise ValueError("sealed input exceeds reader limit")
    return raw


def _external(path, other_paths, forbidden_dirs=()):
    current = path.resolve(strict=True)
    if not current.is_file():
        raise ValueError("external authority must be a previously existing file")
    if any(other and current.samefile(other.resolve(strict=True)) for other in other_paths):
        raise ValueError("authority and observed file alias")
    if any(current.is_relative_to(d.resolve(strict=True)) for d in forbidden_dirs):
        raise ValueError("authority nested within observed directory")
    return current


def _frontier(args, workspace, origin, *, recheck_cut=None):
    required = (args.frontier_store, args.frontier_owner, args.frontier_seal)
    timing_input = getattr(args, "frontier_timing_input", None)
    if not any((*required, timing_input)):
        return _blocked("frontier_archive_missing")
    if not all(required):
        return _blocked("frontier_external_seal_required")
    from .circuit_frontier_audit import Evidence, audit_workspace
    from .circuit_frontier_binding import _read_input, read_timing_input
    from .circuit_frontier_issuer import FrontierIssuer, Owner, Seal
    from .circuit_session import _open_ledger, load_local

    control_paths = (args.db, args.origin, args.ledger, args.local,
                     args.finding_control, getattr(args, "timing_authority", None),
                     getattr(args, "timing_evidence", None), getattr(args, "timing_edge_source", None))
    forbidden = tuple(p for p in (args.finding_index, args.artifacts) if p is not None)
    store, owner_path, sealed = (
        _external(p, (*control_paths, *(q for q in required if p != q)), forbidden) for p in required)
    if len({store, owner_path, sealed}) != 3:
        return _blocked("frontier_external_roles_alias")
    owner = _read_input(owner_path, Owner)
    seal = _read_input(sealed, Seal)
    if owner.origin != origin or seal.authority.origin != origin or seal.authority.workspace_pin != args.pin:
        return _blocked("frontier_external_seal_binding_mismatch")
    ledger, _ = _open_ledger(args.ledger, load_local(args.local).budget,
                             write=False, create=False, allow_missing=False)
    requires_manual = getattr(owner, "timing", None) is not None
    try:
        timing = read_timing_input(timing_input, owner, (*control_paths, store, owner_path, sealed),
                                   forbidden, allow_unasserted=True)
    except _INPUT_ERRORS:
        return _blocked("frontier_timing_control_inputs_unverified") | dict(manual_required=requires_manual)
    recheck = {}
    if recheck_cut is not None:
        from .circuit_frontier_audit import RecheckAuthority
        control = _external(args.finding_control, (args.db, args.origin, args.local, args.ledger),
                            (args.finding_index, args.artifacts))
        recheck["recheck_authority"] = RecheckAuthority(ledger, args.artifacts.resolve(strict=True),
            args.finding_index.resolve(strict=True), control, recheck_cut)
    timing_identity = None if timing is None else _identity(timing.authority.store_path)
    issued = FrontierIssuer(store, owner=owner).read_evidence(
        workspace, ledger, seal=seal, **({} if timing is None else {"timing": timing}))
    if timing_identity is not None and _identity(timing.authority.store_path) != timing_identity:
        return _blocked("frontier_timing_control_file_moved") | dict(manual_required=True)
    if issued["state"] != "VERIFIED_INPUT":
        blocked = _blocked(issued.get("reason", "frontier_unverified")) | dict(
            manual_required=requires_manual, manual_gaps=issued.get("manual_gaps", ()))
        historical = issued.get("historical_evidence")
        if historical is not None:
            # Keep the diagnostic distinct from current evidence. Only an
            # ordinary missing receipt on a live timing source can also expose
            # independently verified historical rows on this exact new seal.
            blocked["history_at_seal"] = audit_workspace(workspace, expected_pin=args.pin, evidence=historical, **recheck)
            if (requires_manual and timing is not None and type(historical) is Evidence
                    and historical.authority == seal.authority and blocked["reason"] == _MISSING_CURRENT_TIMING
                    and blocked["manual_gaps"] and all(gap["reason"] == _MISSING_CURRENT_TIMING
                                                       for gap in blocked["manual_gaps"])):
                blocked["history_at_seal_binding"] = dict(
                    origin=seal.authority.origin, workspace_pin=seal.authority.workspace_pin,
                    event_checkpoint=seal.event_checkpoint, purpose="HISTORICAL_ONLY")
        return blocked
    result = audit_workspace(workspace, expected_pin=args.pin, evidence=issued["evidence"], **recheck)
    return result | dict(frontier_provenance="INDEPENDENT_ISSUER_SEAL",
                         issuer_head=_wire_value(seal.head), ledger_checkpoint=seal.ledger_checkpoint,
                         receipt_rejections=issued["rejected"],
                         historical_pending=issued.get("historical_pending", []),
                         manual_admissions=issued.get("manual_admissions", ()),
                         manual_required=requires_manual, _timing_store_identity=timing_identity)


def _finding(args, workspace, origin, *, review=False):
    if not all((args.local, args.ledger, args.artifacts, args.finding_index, args.finding_control)):
        return _blocked("finding_external_checkpoint_or_originals_missing")
    from .circuit_session import _open_ledger, load_local
    from .circuit_finding_issuer import read_issued_history

    control = _external(args.finding_control, (args.db, args.origin, args.local, args.ledger),
                        (args.finding_index, args.artifacts))
    budget = load_local(args.local).budget
    ledger, _ = _open_ledger(args.ledger, budget, write=False, create=False, allow_missing=False)
    return read_issued_history(workspace, ledger, args.artifacts.resolve(strict=True),
                               args.finding_index.resolve(strict=True),
                               control_path=control, expected_origin=origin, expected_pin=args.pin, include_cut=True,
                               **({"include_recheck_proof": True} if review else {}))


def _timing(args, workspace, _origin):
    if args.timing_evidence is None:
        return _blocked("timing_evidence_missing")
    if args.timing_authority is None:
        return _blocked("timing_external_registration_missing")
    from .source_checks import Source
    from .transaction_inputs import decode, parse
    from .timing_obligation import current_stage_input, decode_evidence

    authority = _external(args.timing_authority,
                          (args.db, args.origin, args.timing_evidence, args.frontier_seal, args.frontier_owner, args.frontier_store))
    source = decode(Source, parse(_read(authority).decode("utf-8", errors="strict")))
    raw = _read(args.timing_evidence)
    evidence = decode_evidence(raw)
    projected = current_stage_input(workspace, expected_pin=args.pin, anchor_source=source, **evidence) | dict(
        anchor_source=source, edge_original_sha256=sha256(raw).hexdigest())
    edge_path = getattr(args, "timing_edge_source", None)
    if edge_path is None:
        # Preserve the already-accepted A04 interface; it proves byte identity
        # at the seal, not a separately supplied edge Source identity.
        return projected
    if (args.frontier_timing_input is None or args.frontier_owner is None
            or args.frontier_store is None or args.frontier_seal is None):
        return projected | dict(state="HOLD", verdict="UNKNOWN",
                                reason="timing_independent_hot_control_missing", receipt=None)
    from .circuit_frontier_binding import _read_input, read_timing_input
    from .circuit_frontier_issuer import Owner
    from .timing_admission import TimingClock, verify_current_admission

    observed_roles = (args.db, args.origin, args.ledger, args.local, args.finding_control,
                      args.frontier_store, args.frontier_seal, args.timing_evidence, authority)
    forbidden = tuple(p for p in (args.finding_index, args.artifacts) if p is not None)
    owner_path = _external(args.frontier_owner, (*observed_roles, args.frontier_timing_input, edge_path),
                           forbidden)
    edge_file = _external(edge_path, (*observed_roles, args.frontier_timing_input, owner_path), forbidden)
    edge = decode(Source, parse(_read(edge_file).decode("utf-8", errors="strict")))
    trusted = read_timing_input(args.frontier_timing_input, _read_input(owner_path, Owner),
                               (*observed_roles, owner_path, edge_file), forbidden)
    timing_identity = _identity(trusted.authority.store_path)
    attested = verify_current_admission(
        workspace, authority=trusted.authority, expected_head=trusted.head, expected_pin=args.pin,
        clock=TimingClock(trusted.authority.clock_domain, trusted.as_of), anchor_source=source,
        edge_source=edge, edge_bytes=raw)
    if _identity(trusted.authority.store_path) != timing_identity:
        return projected | dict(state="HOLD", verdict="UNKNOWN",
                                reason="timing_independent_control_file_moved", receipt=None)
    if attested.get("state") != "VERIFIED_CURRENT":
        return projected | dict(state="HOLD", verdict="UNKNOWN",
                                reason=attested.get("reason") or "timing_hot_admission_unverified",
                                receipt=None)
    observation = attested.get("observation")
    if observation is None or attested.get("receipt") != projected.get("receipt"):
        return projected | dict(state="HOLD", verdict="UNKNOWN",
                                reason="timing_hot_admission_result_mismatch", receipt=None)
    return projected | dict(independent_edge_source=edge, independent_observation=observation.record_id,
                            _review_timing_admission=observation,
                            _review_timing_boundary=(trusted.authority.store_id, trusted.authority.clock_domain,
                                                     trusted.head, trusted.as_of, timing_identity))


def _manual_admission(timing, frontier, pin):
    from .project import digest

    activation = _wire_value(timing.get("activation"))
    matches = []
    for entry in _wire_value(frontier.get("manual_admissions", ())):
        if entry.get("activation") == activation:
            matches.append(entry)
    if len(matches) != 1:
        return None
    one = matches[0]
    if timing.get("independent_observation") is not None and (
            one.get("source_record_id") != timing["independent_observation"]
            or one.get("edge_source") != _wire_value(timing.get("independent_edge_source"))):
        return None
    if (one.get("workspace_pin") != pin
            or one.get("anchor_source") != _wire_value(timing.get("anchor_source"))
            or (one.get("edge_source") or {}).get("sha256") != timing.get("edge_original_sha256")
            or one.get("result_sha256") != digest(asdict(timing["receipt"]))):
        return None
    return one


def _combined(args, workspace, state, origin, historical, timing, *, frontier):
    """Only typed originals with common provenance may enter the actual full stage."""
    from . import rule_inputs
    from .configuration_verification import dispatch_inputs
    from .circuit_evidence import CHECK_ID as RC_CHECK
    from .receipts import CheckResult
    from .verification_queue import from_activation

    def held(reason, *, stage=None, marks=(), references=()):
        return dict(state="HOLD", gate="UNKNOWN" if stage is None else stage["gate"],
                    reason=reason, stage=stage, rc=marks, _review_rc_references=tuple(references))

    if not all((args.local, args.ledger, args.artifacts, args.finding_index, args.finding_control)):
        return held("rc_external_checkpoint_or_originals_missing")
    from .circuit_current_receipts import ObservedReceipt, ReceiptTarget, VerifierClock, read_current_rc
    from .circuit_session import _open_ledger, load_local

    report, catalog, execution = dispatch_inputs(state)
    if report["status"] != "PLANNED":
        return held("current_configuration_plan_unverified")
    design = state["inputs"]["logical"]
    full_input = rule_inputs.precheck(design, catalog)
    task = state["task"]
    if full_input["mode"] != task.mode:
        return held("current_rule_mode_mismatch")

    controls = {}
    for scope, path, sha in args.rc_window:
        if scope in controls or not _SHA256.fullmatch(sha):
            return held("rc_validity_arguments_invalid")
        controls[scope] = Path(path), sha
    clock = None
    if args.verifier_clock_domain is not None or args.verifier_tick is not None:
        clock = VerifierClock(args.verifier_clock_domain, args.verifier_tick)
    rows = tuple(row for row in full_input["activations"] if row["check_id"] == RC_CHECK
                 and row["applicability"] != "NOT_APPLICABLE"
                 and (row["hard"] or row["scope"] in controls))
    if not rows or set(controls) - {r["scope"] for r in rows}:
        return held("exact_current_rc_activation_missing")
    control = _external(args.finding_control, (args.db, args.origin, args.local, args.ledger),
                        (args.finding_index, args.artifacts))
    ledger, _ = _open_ledger(args.ledger, load_local(args.local).budget,
                             write=False, create=False, allow_missing=False)
    compare_cut = historical.get("trusted_cut")
    results, receipts, current_rc_originals, current_cut = [], [], [], None
    references = []
    current_rc_complete = True
    for row in rows:
        request = from_activation(design.snapshot(), task.generation, full_input, row, **execution[row["check_id"]])
        target = ReceiptTarget("logical", row["check_id"], row["validator_version"], row["scope"],
                               task.mode, task.generation, request.input_hash, request.binding.roots)
        window, expected_sha = controls.get(row["scope"], (None, None))
        supplied_window = window
        if window is not None:
            window = _external(window, (args.db, args.origin, args.local, args.ledger, control,
                                        args.timing_evidence, args.timing_authority, args.frontier_seal, args.frontier_owner, args.frontier_store),
                               (args.finding_index, args.artifacts))
        readback = read_current_rc(workspace, ledger, args.artifacts.resolve(strict=True),
                                   args.finding_index.resolve(strict=True), control_path=control,
                                   expected_origin=origin, expected_pin=args.pin, target=target,
                                   validity_file=window, expected_validity_sha256=expected_sha, clock=clock)
        mark = _rc_mark(target, readback)
        results.append(mark)
        if readback["state"] != "VERIFIED_CURRENT":
            current_rc_complete = False
            continue
        cut = _wire_value(readback["cut"])
        if current_cut is not None and cut != current_cut:
            return held("current_rc_cut_changed_during_full_check", marks=results)
        if compare_cut is not None and cut != _wire_value(compare_cut):
            return held("current_rc_cut_differs_from_finding_history", marks=results)
        current_cut = cut
        originals = readback["current_receipts"]
        if (compare_cut is not None and originals and readback["validity"] == "ASSERTED"
                and readback["validity_witness_sha256"] == expected_sha and readback["evaluated_at"] == clock
                and all(type(item) is ObservedReceipt and item.cut == readback["cut"] and item.target == target
                        and _SHA256.fullmatch(item.job_id) for item in originals)):
            references.append((target, supplied_window, window, expected_sha, clock, readback["cut"], originals))
        for item in originals:
            if item.target != target or type(item.result) is not CheckResult:
                return held("current_rc_original_binding_mismatch", marks=results)
            receipts.append(item.result)  # duplicates remain visible to the full stage
            current_rc_originals.append(item)
            if item.result.execution == "ERROR" and item.waveform_sha256 is None:
                mark.setdefault("execution_errors", []).append(dict(
                    job_id=item.job_id, reason=item.result.gap, waveform="MISSING",
                    evidence_sha256=item.evidence_sha256, settlement_sha256=item.settlement_sha256))

    timing_receipt = timing.get("receipt")
    manual = None
    uses_independent_timing = (frontier.get("manual_required") is True
                               or getattr(args, "frontier_timing_input", None) is not None)
    if type(timing_receipt) is CheckResult:
        current = timing.get("cut") or {}
        binding = report["binding"]
        identity = dict(origin=origin, workspace_pin=args.pin, event_checkpoint=state["checkpoint"],
                        project_id=task.project_id, revision=design.revision, domain="logical",
                        mode=task.mode, generation=task.generation,
                        snapshot_sha256=binding["snapshot_sha256"], catalog_sha256=binding["catalog_sha256"])
        if any(current.get(key) != value for key, value in identity.items()):
            return held("current_timing_original_binding_mismatch", marks=results)
        if uses_independent_timing:
            manual = _manual_admission(timing, frontier, args.pin)
            if manual is None:
                stage = rule_inputs.stage_full(design, catalog, receipts=tuple(receipts))
                return held("current_manual_admission_unverified", stage=stage, marks=results, references=references)
        receipts.append(timing_receipt)
    stage = rule_inputs.stage_full(design, catalog, receipts=tuple(receipts))
    if not current_rc_complete or timing_receipt is None:
        return held("current_original_coverage_incomplete", stage=stage, marks=results, references=references)
    if compare_cut is None:
        return held("finding_history_cut_not_independently_comparable", stage=stage, marks=results)
    if stage["gate"] != "READY" or report["uncovered_required_checks"]:
        return held("current_full_rule_gate_blocked", stage=stage, marks=results, references=references)
    if manual is None:
        return held("current_manual_not_independently_admitted", stage=stage, marks=results, references=references)
    return dict(state="VERIFIED", gate="READY", reason=None, stage=stage, rc=results,
                externally_verified_cut=current_cut, manual_admission=manual,
                _review_rc_originals=tuple(current_rc_originals), _review_rc_references=tuple(references))


def _current_reference_jobs(args, workspace, origin, current):
    """Corroborate a common read-only cut for the displayed reference set."""
    from .circuit_current_receipts import _control, read_current_rc
    from .circuit_finding_history import _load_bytes, _MAX_INDEX_BYTES
    from .circuit_session import _open_ledger, load_local

    retained = current.get("_review_rc_references", ())
    if not retained:
        return {}
    try:
        control = _external(args.finding_control, (args.db, args.origin, args.local, args.ledger),
                            (args.finding_index, args.artifacts))
        ledger, _ = _open_ledger(args.ledger, load_local(args.local).budget,
                                 write=False, create=False, allow_missing=False)
        artifacts, index = args.artifacts.resolve(strict=True), args.finding_index.resolve(strict=True)
        separate_from = (args.db, args.origin, args.local, args.ledger, control, args.timing_evidence,
                         args.timing_authority, args.frontier_seal, args.frontier_owner, args.frontier_store)

        def stamp(supplied, window):
            live = _external(supplied, separate_from, (index, artifacts))
            if live != window:
                raise ValueError("RC validity source moved")
            info = live.stat()
            if not info.st_ino:
                raise ValueError("RC validity file identity is unavailable")
            return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)

        authority = _control(control, origin, ledger)
        checkpoint = ledger.audit()["checkpoint"]
        ready = {}
        for target, supplied, window, sha, clock, cut, originals in retained:
            try:
                stamp(supplied, window)
            except _INPUT_ERRORS:
                continue
            checked = read_current_rc(workspace, ledger, artifacts, index, control_path=control,
                                      expected_origin=origin, expected_pin=args.pin, target=target,
                                      validity_file=window, expected_validity_sha256=sha, clock=clock)
            if checked["cut"] != cut or cut.ledger_checkpoint != checkpoint:
                return {}  # The common cut no longer establishes the earlier rows.
            if (checked["state"] == "VERIFIED_CURRENT" and checked["validity"] == "ASSERTED"
                    and checked["validity_witness_sha256"] == sha and checked["evaluated_at"] == clock
                    and checked["current_receipts"] == originals):
                ready[target.scope] = (supplied, window, sha, tuple(item.job_id for item in originals))

        # The per-scope reads above are sequential. After all of them, verify
        # the actual window set again and bracket one common observation with
        # file identities. A changed window retires only its own scope.
        stable = {}
        for scope, (supplied, window, sha, jobs) in ready.items():
            try:
                before = stamp(supplied, window)
                _load_bytes(window, sha, _MAX_INDEX_BYTES)
                if stamp(supplied, window) == before:
                    stable[scope] = supplied, window, before, jobs
            except _INPUT_ERRORS:
                continue
        if ledger.audit()["checkpoint"] != checkpoint or _control(control, origin, ledger) != authority:
            return {}
        shown = {}
        for scope, (supplied, window, before, jobs) in stable.items():
            try:
                if stamp(supplied, window) == before:
                    shown[scope] = jobs
            except _INPUT_ERRORS:
                continue
        return shown
    except _INPUT_ERRORS:
        return {}


def _rc_mark(target, readback):
    """Keep original scope/status and a private, bounded software observation.

    Neither an observed result nor an independently valid current reference is
    an actual electrical measurement.  The terminal publication gate still owns
    the decision to display any current job references.
    """
    from .circuit_current_receipts import ObservedReceipt, ReceiptCut, ReceiptTarget
    from .receipts import CheckResult, assess_evidence

    mark = dict(scope=target.scope, state=readback["state"], validity=readback["validity"],
                reason=readback["reason"], observed_count=len(readback["observed"]))
    cut, observed = readback["cut"], readback["observed"]
    if (type(target) is not ReceiptTarget or type(cut) is not ReceiptCut
            or type(observed) is not tuple):
        return mark
    if (mark["state"] == "VERIFIED_CURRENT" and
            (mark["validity"] != "ASSERTED" or readback["current_receipts"] != observed)):
        return mark
    rows = []
    for item in observed:
        if (type(item) is not ObservedReceipt or item.target != target or item.cut != cut
                or type(item.result) is not CheckResult or not _SHA256.fullmatch(item.job_id)):
            return mark
        evidence = assess_evidence(item.result, key=(target.check_id, target.scope),
                                   input_hash=target.input_hash)
        if evidence.validity == "STALE":
            return mark
        rows.append((item.job_id, evidence.reported_verdict, evidence.effective_verdict))
    mark["_software_observations"] = tuple(rows)
    return mark


def _software_projection(row, jobs):
    """A bounded result projection, not another validity or release check."""
    observed = row.get("_software_observations", ())
    kind = "UNKNOWN"
    if observed and len(observed) == row["observed_count"]:
        if (row["state"] == "VERIFIED_CURRENT" and row["validity"] == "ASSERTED"
                and jobs and tuple(jobs) == tuple(item[0] for item in observed)):
            kind = "CURRENT_REFERENCE"
        elif row["state"] == "HOLD" and not jobs:
            kind = "OBSERVED_ONLY"
    if kind == "UNKNOWN":
        observed = ()
    reported = tuple(item[1] for item in observed)
    effective = tuple(item[2] for item in observed)
    distinct = set(effective)
    observed_verdict = effective[0] if len(distinct) == 1 and effective[0] in ("PASS", "FAIL") else "UNKNOWN"
    return dict(kind="SOFTWARE_SIMULATION", state=kind, observed_verdict=observed_verdict,
                current_verdict=observed_verdict if kind == "CURRENT_REFERENCE" else "UNKNOWN",
                reported_verdicts=reported, effective_verdicts=effective,
                actual_measurement=dict(state="UNKNOWN", reason="software_result_is_not_actual_measurement"))


def _public_rc(rows, references):
    visible = []
    for row in rows:
        jobs = references.get(row["scope"], ())
        if "execution_errors" in row:
            # Both public projections use the same terminal per-scope source set.
            errors = [error for error in row["execution_errors"] if error["job_id"] in jobs]
            row = {key: value for key, value in row.items() if key != "execution_errors"}
            if errors:
                row["execution_errors"] = errors
        if not jobs and row["state"] == "VERIFIED_CURRENT":
            row = row | dict(state="HOLD", validity="UNASSERTED", observed_count=0,
                             reason="rc_reference_publication_unverified")
        software = _software_projection(row, jobs)
        row = {key: value for key, value in row.items() if key != "_software_observations"}
        visible.append(row | dict(
            execution="NOT_RUN", software_result=software,
            current_reference=dict(state="DIRECT_REFERENCE" if jobs else "UNKNOWN", source_job_ids=jobs)))
    return visible


def _wire_value(value):
    if is_dataclass(value) and not isinstance(value, type):
        return _wire_value(asdict(value))
    if isinstance(value, dict):
        return {k: _wire_value(v) for k, v in value.items()}
    if isinstance(value, (tuple, list)):
        return [_wire_value(v) for v in value]
    return value


def _identity(path):
    info = path.stat()
    if not info.st_ino:
        raise ValueError("physical file identity is unavailable")
    return info.st_dev, info.st_ino


def _database_files(args):
    # File identity, not the pathname or equal bytes, makes these independent
    # physical stores. Old no-frontier diagnostics still work without a store.
    paths = (args.db, args.ledger, args.finding_control, args.frontier_store)
    if any(path.is_symlink() for path in paths if path is not None):
        raise ValueError("independent database paths must not be symbolic links")
    identities = tuple(_identity(path) for path in paths if path is not None)
    if len(identities) != len(set(identities)):
        raise ValueError("independent database roles share a physical file")
    return identities


def _review_status(reason=None, *, closure=None):
    return dict(state="ELIGIBLE" if reason is None else "HOLD", reason=reason,
                read_only=True, authorizes_dispatch=False, authorizes_hardware=False,
                authorizes_freeze=False, authorizes_release=False, closure=closure)


def _without_review_internals(part):
    return {key: value for key, value in part.items() if not key.startswith("_review_")}


def _public_frontier(frontier):
    """Never print one-sided failed incremental content as validated evidence."""
    shown = frontier.copy()
    shown.pop("_timing_store_identity", None)
    archive = shown.get("history_at_seal")
    if type(archive) is dict:
        shown["history_at_seal"] = _public_frontier(archive)
    compared = shown.get("review_inventory")
    if type(compared) is not dict or compared.get("state") != "HOLD":
        return shown
    actual = compared.get("incremental")
    if type(actual) is not list or not actual:
        return shown
    # Only the prefix through the last successfully matched cut can be shown.
    # Any pending/unmatched input is described by the bounded first difference.
    cut = compared.get("cut")
    keys = ("workspace_pin", "generation", "sequence", "event_id")
    prefix = []
    if type(cut) is dict and all(key in cut for key in keys):
        last = next((i for i, panel in enumerate(actual)
                     if type(panel) is dict and all(panel.get(key) == cut[key] for key in keys)), None)
        if last is not None:
            prefix = actual[:last+1]
    if len(prefix) != len(actual):
        shown["review_inventory"] = compared | dict(
            incremental=prefix, unmatched_incremental_withheld=True)
    return shown


def _review_closure(args, workspace, frontier, history, current, timing):
    from .circuit_recheck_gate import review_closure

    return review_closure(workspace, expected_pin=args.pin, frontier=frontier,
                          history=history, current=current, timing=timing)


def _review_inventory_complete(inventory, through):
    """Require compared engineering cuts, not merely equal totals or empty tables."""
    if (type(inventory) is not dict or inventory.get("state") != "VERIFIED"
            or "first_difference" not in inventory or inventory["first_difference"] is not None
            or type(inventory.get("full")) is not list or not inventory["full"]
            or type(inventory.get("incremental")) is not list or not inventory["incremental"]
            or type(inventory.get("not_compared")) is not list
            or type(inventory.get("cut")) is not dict):
        return False
    cut_keys = ("workspace_pin", "generation", "sequence", "revision", "domain", "event_id")
    if any(inventory["cut"].get(key) != through.get(key) for key in cut_keys[:4]):
        return False
    if (not all(type(panel) is dict for panel in (*inventory["full"], *inventory["incremental"]))
            or len(inventory["full"]) != len(inventory["incremental"])):
        return False
    for actual, retained in zip(inventory["full"], inventory["incremental"]):
        if (actual.get("source") != "WORKSPACE_STAGE_FULL"
                or retained.get("source") != "SEALED_COMMITTED_REPLAY"
                or any(actual.get(key) != retained.get(key) for key in cut_keys)
                or type(actual.get("items")) is not list or not actual["items"]
                or actual["items"] != retained.get("items")
                or not _SHA256.fullmatch(retained.get("original_sha256") or "")):
            return False
    # One seed exists only because it has no engineering predecessor. Each
    # other non-compared cut must name the next actual compared event/pin.
    baseline, compared = [], {(row["workspace_pin"], row["event_id"]) for row in inventory["full"]}
    for row in inventory["not_compared"]:
        if type(row) is not dict:
            return False
        if row.get("reason") == "baseline_without_predecessor":
            if type(row.get("full")) is not dict or not row["full"].get("items"):
                return False
            baseline.append(row["full"])
        elif (row.get("reason") != "registration_for_next_commit"
              or (row.get("next_commit_pin"), row.get("next_commit_event_id")) not in compared):
            return False
    if len(baseline) != 1 or any(inventory["full"][-1].get(key) != inventory["cut"].get(key) for key in cut_keys):
        return False
    def admitted_original(item, bounds):
        if (type(item) is not dict or type(item.get("verified_margin")) is not int
                or item.get("unit") not in bounds):
            return False
        verdict = {"VERIFIED_PASS": "PASS", "VERIFIED_FAILURE": "FAIL"}.get(item.get("coverage_state"))
        rows = item.get("originals")
        if verdict is None or type(rows) is not list or len(rows) != 1 or type(rows[0]) is not dict:
            return False
        original = rows[0]
        return (original.get("coverage") == "COMPLETE" and original.get("verdict") == verdict
                and original.get("input_hash") == item.get("input_hash")
                and all(type(original.get(key)) is str and _SHA256.fullmatch(original[key])
                        for key in ("record_id", "result_sha256", "input_hash")))

    def covered_with_margin(panel):
        items, bounds = panel.get("items"), panel.get("worst_margin_by_unit")
        return (type(items) is list and bool(items) and type(bounds) is dict and bool(bounds)
                and all(admitted_original(item, bounds) for item in items))

    margins = inventory.get("worst_margin_by_unit")
    return (type(margins) is dict and bool(margins)
            and all(covered_with_margin(row) for row in (*baseline, *inventory["full"], *inventory["incremental"])))


def _review_candidate(args, workspace, state, origin, parts, current):
    frontier, finding, timing = (parts[name] for name in ("frontier", "finding", "timing"))
    history_state = frontier.get("history_evidence_status")
    if (frontier.get("frontier_provenance") != "INDEPENDENT_ISSUER_SEAL"
            or history_state not in ("COMPLETE", "COMPLETE_WITH_FAILURES")
            or "first_evidence_gap" not in frontier or frontier["first_evidence_gap"] is not None):
        return _review_status("review_history_incomplete")
    expected_history_status = "VERIFIED_HISTORY" if history_state == "COMPLETE" else "HOLD"
    passed_through = frontier.get("verified_through")
    if (frontier.get("status") != expected_history_status or type(passed_through) is not dict
            or (passed_through.get("workspace_pin"), passed_through.get("generation"),
                passed_through.get("sequence")) != (args.pin, state["task"].generation, len(state["events"]))):
        return _review_status("review_historical_tail_unverified")
    if not _review_inventory_complete(frontier.get("review_inventory"), passed_through):
        return _review_status("review_full_and_incremental_inventory_unverified")
    if (current.get("state") != "VERIFIED" or current.get("gate") != "READY"
            or not current.get("_review_rc_originals")
            or type(current.get("manual_admission")) is not dict
            or timing.get("_review_timing_admission") is None
            or timing.get("_review_timing_boundary") is None):
        return _review_status("review_current_originals_unverified")
    if finding.get("state") != "VERIFIED_HISTORY" or type(finding.get("open_findings")) not in (list, tuple):
        return _review_status("review_findings_unverified")
    try:
        proof = _finding(args, workspace, origin, review=True)
        if _wire_value(_without_review_internals(proof)) != _wire_value(finding):
            return _review_status("review_independent_history_changed")
        closure = _review_closure(args, workspace, frontier, proof, current, timing)
        if (type(closure) is not dict or closure.get("state") != "VERIFIED"
                or closure.get("unresolved") not in ([], ())):
            reason = closure.get("reason") if type(closure) is dict else None
            return _review_status(reason or "review_historical_closure_unverified", closure=closure)
    except _INPUT_ERRORS:
        return _review_status("review_independent_closure_unavailable")
    # The cold closure auditor owns matching. The composition still checks
    # that neither side's typed occurrence list dropped or double-used an item.
    observed = closure.get("occurrences")
    linked = closure.get("closed")
    failures = frontier.get("verified_failures")
    if (type(failures) is not list or type(observed) not in (tuple, list) or type(linked) not in (tuple, list)
            or len(observed) != len(failures) or len(linked) != len(failures)
            or any(type(row) is not dict or type(row.get("occurrence_id")) is not str or not row["occurrence_id"]
                   for row in (*observed, *linked))):
        return _review_status("review_failure_occurrences_not_exactly_covered", closure=closure)
    source_set = {row["occurrence_id"] for row in observed}
    if len(source_set) != len(observed) or source_set != {row["occurrence_id"] for row in linked}:
        return _review_status("review_failure_occurrences_not_exactly_covered", closure=closure)
    if finding["open_findings"]:
        return _review_status("review_findings_still_open", closure=closure)
    return _review_status(closure=closure)


def _composed_cut(args, workspace, origin, parts, current, *, review=None):
    """Check the common cut at the end of a prospective positive composition."""
    from .circuit_session import _open_ledger, load_local
    cut = _wire_value(current.get("externally_verified_cut"))
    if type(cut) is not dict or cut != _wire_value(parts["finding"].get("trusted_cut")):
        return "finding_and_current_cut_mismatch"
    checkpoint = cut.get("ledger_checkpoint")
    if (type(checkpoint) is not str or not _SHA256.fullmatch(checkpoint)
            or parts["frontier"].get("ledger_checkpoint") != checkpoint):
        return "frontier_and_current_ledger_cut_mismatch"
    try:
        ledger, _ = _open_ledger(args.ledger, load_local(args.local).budget,
                                 write=False, create=False, allow_missing=False)
        before = ledger.audit()
        latest_finding = _finding(args, workspace, origin, **({"review": True} if review is not None else {}))
        if review is not None and getattr(args, "frontier_timing_input", None) is None:
            return "review_manual_control_cut_unverified"
        if getattr(args, "frontier_timing_input", None) is not None:
            final_frontier = _frontier(args, workspace, origin, recheck_cut=latest_finding.get("trusted_cut"))
            final_timing = _timing(args, workspace, origin)
            expected_status = ("VERIFIED_HISTORY" if review is None else parts["frontier"].get("status"))
            if (final_frontier.get("status") != expected_status
                    or final_frontier.get("issuer_head") != parts["frontier"].get("issuer_head")
                    or final_frontier.get("ledger_checkpoint") != checkpoint
                    or final_frontier.get("_timing_store_identity") != parts["frontier"].get("_timing_store_identity")
                    or final_timing.get("receipt") is None
                    or _manual_admission(final_timing, final_frontier, args.pin)
                       != current.get("manual_admission")):
                return "shared_manual_or_frontier_cut_moved"
            if review is not None:
                # For the extra qualification reread the exact independent
                # history, both inventories and every current original, not
                # merely READY or the old history status.
                if (_wire_value(final_frontier) != _wire_value(parts["frontier"])
                        or _wire_value(_without_review_internals(latest_finding)) != _wire_value(parts["finding"])
                        or _wire_value(final_timing) != _wire_value(parts["timing"])):
                    return "review_same_cut_evidence_changed"
                stable_state = workspace.recover(expected=args.pin)
                final_current = _combined(args, workspace, stable_state, origin, latest_finding, final_timing,
                                          frontier=final_frontier)
                if _wire_value(final_current) != _wire_value(current):
                    return "review_current_originals_changed"
                closure = _review_closure(args, workspace, final_frontier, latest_finding, final_current, final_timing)
                if _wire_value(closure) != _wire_value(review["closure"]):
                    return "review_closure_changed"
                # Check newer control epochs/admissions after the cross-checks.
                # Keeping one stable ledger or file name is not enough when
                # an authority can independently revoke or relink evidence.
                if (_wire_value(_finding(args, workspace, origin, review=True)) != _wire_value(latest_finding)
                        or _wire_value(_timing(args, workspace, origin)) != _wire_value(final_timing)):
                    return "review_authority_changed_after_composition"
        if (latest_finding.get("state") != "VERIFIED_HISTORY"
                or _wire_value(latest_finding.get("trusted_cut")) != cut
                or before["checkpoint"] != checkpoint or ledger.audit() != before):
            return "shared_control_or_ledger_cut_moved"
    except _INPUT_ERRORS:
        return "shared_control_or_ledger_cut_unverified"
    return None


def _command(args):
    try:
        if not _SHA256.fullmatch(args.pin):
            return _blocked("workspace_external_pin_invalid")
        try:
            identities = _database_files(args)
        except (OSError, ValueError):
            return _blocked("shared_database_roles_unverified")
        origin = _anchor(_external(args.origin, (args.db,)))
        with closing(_existing(args.db, "ro")) as connection:
            workspace = Workspace(connection, origin)
            start = workspace.recover(expected=args.pin)
            if any(set(frame["inputs"]) != {"logical"} for frame in start.get("versions", ())):
                # Do not project an empty finding list from a logical reader
                # when the engineering history includes an unsupported domain.
                try:
                    again = workspace.recover(expected=args.pin)
                    if (again["pin"], again["checkpoint"], again["task"].generation) != (
                            start["pin"], start["checkpoint"], start["task"].generation):
                        return _blocked("workspace_head_moved")
                except WorkspacePinMismatch:
                    return _blocked("workspace_head_moved")
                return _blocked("mixed_domain_history_unsupported")
            parts = {}
            for name, fn in (("finding", _finding), ("timing", _timing), ("frontier", _frontier)):
                try:
                    extra = dict(recheck_cut=parts["finding"].get("trusted_cut")) if name == "frontier" else {}
                    parts[name] = fn(args, workspace, origin, **extra)
                except _INPUT_ERRORS:
                    parts[name] = _blocked(name + "_inputs_or_bindings_unverified")
            try:
                current = _combined(args, workspace, start, origin, parts["finding"], parts["timing"],
                                    frontier=parts["frontier"])
            except _INPUT_ERRORS:
                current = dict(state="HOLD", gate="UNKNOWN", reason="current_bindings_unverified", stage=None, rc=[])
            # No promotion based solely on a stable Workspace pin: budget and
            # control may advance independently without an engineering edit.
            eligible = (parts["frontier"].get("status") == "VERIFIED_HISTORY"
                        and parts["frontier"].get("frontier_provenance") == "INDEPENDENT_ISSUER_SEAL"
                        and parts["finding"].get("state") == "VERIFIED_HISTORY"
                        and parts["finding"].get("open_findings") in ([], ())
                        and current.get("state") == "VERIFIED")
            if eligible:
                reason = _composed_cut(args, workspace, origin, parts, current)
            elif (parts["frontier"].get("history_evidence_status") == "COMPLETE_WITH_FAILURES"
                    and current.get("state") == "VERIFIED"):
                reason = "verified_historical_failures_retained"
            else:
                reason = "si3_verified_inputs_incomplete"
            try:
                review = _review_candidate(args, workspace, start, origin, parts, current)
            except _INPUT_ERRORS:
                review = _review_status("review_inputs_unverified")
            if review["state"] == "ELIGIBLE":
                moved = (reason if eligible and reason is not None else
                         _composed_cut(args, workspace, origin, parts, current, review=review))
                if moved is not None:
                    review = _review_status(moved)
            reference_jobs = _current_reference_jobs(args, workspace, origin, current)
            try:
                end = workspace.recover(expected=args.pin)
            except WorkspacePinMismatch:
                # Keep the existing strict result wording; distinguish a
                # disqualified known move on the independent review lane.
                return _blocked("workspace_origin_or_pin_unverified") | dict(
                    review_eligibility=_review_status("review_workspace_head_moved"))
            try:
                if _database_files(args) != identities:
                    return _blocked("shared_database_file_moved")
            except (OSError, ValueError):
                return _blocked("shared_database_file_moved")
            if (end["pin"], end["task"].generation, end.get("checkpoint")) != (
                    start["pin"], start["task"].generation, start.get("checkpoint")):
                return _blocked("workspace_head_moved")
    except _INPUT_ERRORS:
        return _blocked("workspace_origin_or_pin_unverified")

    # Positive composition means verified coverage and no open blocker on the
    # same pinned read; it never changes a gate, issues a receipt, or grants runs.
    complete = reason is None
    parts["frontier"] = _public_frontier(parts["frontier"])
    parts["timing"] = _without_review_internals(parts["timing"])
    current = _without_review_internals(current)
    current["rc"] = _public_rc(current["rc"], reference_jobs)
    state = "VERIFIED" if complete else "HOLD"
    return _wire_value(dict(state=state, status=state, verdict="UNKNOWN",
                            reason=reason,
                            pin=start["pin"], generation=start["task"].generation, parts=parts,
                            current_full_rule_stage=current, review_eligibility=review,
                            authorizes_dispatch=False, authorizes_release=False))


def command(args):
    answer = _command(args)
    if "review_eligibility" not in answer:
        answer["review_eligibility"] = _review_status(answer["reason"])
    return answer
