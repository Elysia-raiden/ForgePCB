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
    from .circuit_frontier_audit import audit_workspace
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
            # This is a diagnostic projection of an older seal, never a
            # current timing admission or a raw archival byte payload.
            blocked["history_at_seal"] = audit_workspace(workspace, expected_pin=args.pin, evidence=historical, **recheck)
        return blocked
    result = audit_workspace(workspace, expected_pin=args.pin, evidence=issued["evidence"], **recheck)
    return result | dict(frontier_provenance="INDEPENDENT_ISSUER_SEAL",
                         issuer_head=_wire_value(seal.head), ledger_checkpoint=seal.ledger_checkpoint,
                         receipt_rejections=issued["rejected"],
                         historical_pending=issued.get("historical_pending", []),
                         manual_admissions=issued.get("manual_admissions", ()),
                         manual_required=requires_manual, _timing_store_identity=timing_identity)


def _finding(args, workspace, origin):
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
                               control_path=control, expected_origin=origin, expected_pin=args.pin, include_cut=True)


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
    attested = verify_current_admission(
        workspace, authority=trusted.authority, expected_head=trusted.head, expected_pin=args.pin,
        clock=TimingClock(trusted.authority.clock_domain, trusted.as_of), anchor_source=source,
        edge_source=edge, edge_bytes=raw)
    if attested.get("state") != "VERIFIED_CURRENT":
        return projected | dict(state="HOLD", verdict="UNKNOWN",
                                reason=attested.get("reason") or "timing_hot_admission_unverified",
                                receipt=None)
    observation = attested.get("observation")
    if observation is None or attested.get("receipt") != projected.get("receipt"):
        return projected | dict(state="HOLD", verdict="UNKNOWN",
                                reason="timing_hot_admission_result_mismatch", receipt=None)
    return projected | dict(independent_edge_source=edge, independent_observation=observation.record_id)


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

    def held(reason, *, stage=None, marks=()):
        return dict(state="HOLD", gate="UNKNOWN" if stage is None else stage["gate"],
                    reason=reason, stage=stage, rc=marks)

    if not all((args.local, args.ledger, args.artifacts, args.finding_index, args.finding_control)):
        return held("rc_external_checkpoint_or_originals_missing")
    from .circuit_current_receipts import ReceiptTarget, VerifierClock, read_current_rc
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
    results, receipts, current_cut = [], [], None
    current_rc_complete = True
    for row in rows:
        request = from_activation(design.snapshot(), task.generation, full_input, row, **execution[row["check_id"]])
        target = ReceiptTarget("logical", row["check_id"], row["validator_version"], row["scope"],
                               task.mode, task.generation, request.input_hash, request.binding.roots)
        window, expected_sha = controls.get(row["scope"], (None, None))
        if window is not None:
            window = _external(window, (args.db, args.origin, args.local, args.ledger, control,
                                        args.timing_evidence, args.timing_authority, args.frontier_seal, args.frontier_owner, args.frontier_store),
                               (args.finding_index, args.artifacts))
        readback = read_current_rc(workspace, ledger, args.artifacts.resolve(strict=True),
                                   args.finding_index.resolve(strict=True), control_path=control,
                                   expected_origin=origin, expected_pin=args.pin, target=target,
                                   validity_file=window, expected_validity_sha256=expected_sha, clock=clock)
        results.append(dict(scope=target.scope, state=readback["state"], validity=readback["validity"],
                            reason=readback["reason"], observed_count=len(readback["observed"])))
        if readback["state"] != "VERIFIED_CURRENT":
            current_rc_complete = False
            continue
        cut = _wire_value(readback["cut"])
        if current_cut is not None and cut != current_cut:
            return held("current_rc_cut_changed_during_full_check", marks=results)
        if compare_cut is not None and cut != _wire_value(compare_cut):
            return held("current_rc_cut_differs_from_finding_history", marks=results)
        current_cut = cut
        for item in readback["current_receipts"]:
            if item.target != target or type(item.result) is not CheckResult:
                return held("current_rc_original_binding_mismatch", marks=results)
            receipts.append(item.result)  # duplicates remain visible to the full stage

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
                return held("current_manual_admission_unverified", stage=stage, marks=results)
        receipts.append(timing_receipt)
    stage = rule_inputs.stage_full(design, catalog, receipts=tuple(receipts))
    if not current_rc_complete or timing_receipt is None:
        return held("current_original_coverage_incomplete", stage=stage, marks=results)
    if compare_cut is None:
        return held("finding_history_cut_not_independently_comparable", stage=stage, marks=results)
    if stage["gate"] != "READY" or report["uncovered_required_checks"]:
        return held("current_full_rule_gate_blocked", stage=stage, marks=results)
    if manual is None:
        return held("current_manual_not_independently_admitted", stage=stage, marks=results)
    return dict(state="VERIFIED", gate="READY", reason=None, stage=stage, rc=results,
                externally_verified_cut=current_cut, manual_admission=manual)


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


def _composed_cut(args, workspace, origin, parts, current):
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
        latest_finding = _finding(args, workspace, origin)
        if getattr(args, "frontier_timing_input", None) is not None:
            final_frontier = _frontier(args, workspace, origin, recheck_cut=latest_finding.get("trusted_cut"))
            final_timing = _timing(args, workspace, origin)
            if (final_frontier.get("status") != "VERIFIED_HISTORY"
                    or final_frontier.get("issuer_head") != parts["frontier"].get("issuer_head")
                    or final_frontier.get("ledger_checkpoint") != checkpoint
                    or final_frontier.get("_timing_store_identity") != parts["frontier"].get("_timing_store_identity")
                    or final_timing.get("receipt") is None
                    or _manual_admission(final_timing, final_frontier, args.pin)
                       != current.get("manual_admission")):
                return "shared_manual_or_frontier_cut_moved"
        if (latest_finding.get("state") != "VERIFIED_HISTORY"
                or _wire_value(latest_finding.get("trusted_cut")) != cut
                or before["checkpoint"] != checkpoint or ledger.audit() != before):
            return "shared_control_or_ledger_cut_moved"
    except _INPUT_ERRORS:
        return "shared_control_or_ledger_cut_unverified"
    return None


def command(args):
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
            end = workspace.recover(expected=args.pin)
            try:
                if _database_files(args) != identities:
                    return _blocked("shared_database_file_moved")
            except (OSError, ValueError):
                return _blocked("shared_database_file_moved")
            if end["pin"] != start["pin"] or end["task"].generation != start["task"].generation:
                return _blocked("workspace_head_moved")
    except _INPUT_ERRORS:
        return _blocked("workspace_origin_or_pin_unverified")

    # Positive composition means verified coverage and no open blocker on the
    # same pinned read; it never changes a gate, issues a receipt, or grants runs.
    complete = reason is None
    parts["frontier"].pop("_timing_store_identity", None)
    state = "VERIFIED" if complete else "HOLD"
    return _wire_value(dict(state=state, status=state, verdict="UNKNOWN",
                            reason=reason,
                            pin=start["pin"], generation=start["task"].generation, parts=parts,
                            current_full_rule_stage=current,
                            authorizes_dispatch=False, authorizes_release=False))
