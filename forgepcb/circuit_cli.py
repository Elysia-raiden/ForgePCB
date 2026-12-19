"""Process boundary for one explicitly authorized run of configured local RC."""

import os
from pathlib import Path
import re
import sqlite3


_JOB_ID = re.compile(r"[0-9a-f]{64}")


def add_parser(commands):
    parser = commands.add_parser("circuit", help="查看、执行或对账已审电路的本机 RC 求解")
    actions = parser.add_subparsers(dest="circuit_action", required=True)
    for name, help_text in (
        ("status", "只读检查当前计划、运行端和预算"),
        ("run", "显式授权一次本机求解"),
        ("evidence", "只读对账指定作业和波形索引"),
        ("full-check", "从可信固定切点只读核验完整规则覆盖"),
    ):
        action = actions.add_parser(name, help=help_text)
        action.add_argument("--db", type=Path, required=True, help="config 使用的已有工作区")
        action.add_argument("--origin", type=Path, required=True, help="独立工作区锚点")
        action.add_argument("--pin", required=True, help="独立核过的当前工作区尾针")
        action.add_argument("--local", type=Path, required=True, help="操作者的独立本机配置 JSON")
        action.add_argument("--ledger", type=Path, required=True, help="同工程固定的本机预算账本")
        action.add_argument("--artifacts", type=Path, required=True, help="已有的专用证据目录")
        if name in ("run", "status"):
            action.add_argument("--scope", help="当前可信计划中唯一的精确作用域")
        if name in ("run", "evidence", "full-check"):
            action.add_argument("--finding-control", type=Path, help="独立已存在的控制检查点")
            action.add_argument("--finding-index", type=Path, help="与控制点分离的签收索引目录")
        if name == "full-check":
            from .circuit_full_check import add_arguments
            add_arguments(action)
        if name == "run":
            from .circuit_frontier_binding import add_admission_args
            add_admission_args(action)
            action.add_argument("--authorize-run", action="store_true", help="只授权这一条命令发起一次求解")
            action.add_argument("--create-ledger", action="store_true", help="仅在账本不存在时显式创建")
        elif name == "evidence":
            from .circuit_full_check import add_frontier_reader_args
            add_frontier_reader_args(action)
            action.add_argument("--job-id", required=True, help="运行回执中的 job_id")


def _jobs(report):
    return [dict(state=job.state, reason=job.reason, check_id=job.request.binding.check_id,
                 scope=job.request.binding.scope, input_hash=job.request.input_hash,
                 runtime_gaps=job.request.runtime_gaps, missing_inputs=job.request.missing)
            for job in report["jobs"]]


def _attempt_path(session, revision, job):
    from .project import digest

    # The ledger file is per pool. Do not key on the process-local job ID,
    # caller-chosen artifact location, current availability, or a task-only rebind.
    path = session.ledger_path
    key = digest([path.name, session.workspace.origin, revision, job["check_id"], job["scope"]])
    return path.with_name(f"forgepcb-circuit-{key}.attempt")


def _already_attempted(marker):
    # An empty or incomplete locator after process interruption still blocks a run.
    if not marker.exists() and not marker.is_symlink():
        return None
    job_id = None
    if marker.is_file() and not marker.is_symlink():
        with marker.open("rb") as stream:
            candidate = stream.read(66).decode("ascii", errors="replace").removesuffix("\n")
        if _JOB_ID.fullmatch(candidate):
            job_id = candidate
    return dict(state="ALREADY_ATTEMPTED", verdict="UNKNOWN", job_id=job_id,
                reason="reconcile_existing_attempt", attempt_file=marker.name)


def _controlled_dispatch(args, session, runner, artifacts, scope):
    """Prepare an explicitly provisioned control route before any attempt marker."""
    from .circuit_finding_issuer import CircuitFindingController
    from .circuit_frontier_binding import capture_run, run_binding, verify_run
    from .circuit_full_check import _external
    from .circuit_session import open_circuit_audit_workspace
    from .project import digest

    control = _external(args.finding_control, (args.db, args.origin, args.local, args.ledger),
                        (args.finding_index, artifacts))
    controller = CircuitFindingController(control, artifacts, args.finding_index,
                                          origin=session.workspace.origin, ledger=session.ledger)
    operation = digest(["forgepcb.circuit-control-operation/1", session.workspace.origin, args.pin, scope])
    frontier = run_binding(args)
    if frontier is not None:
        with open_circuit_audit_workspace(args.db, args.origin) as audit_workspace:
            checked = verify_run(frontier, args, audit_workspace, session.ledger, controller)
        if checked["state"] != "VERIFIED_OPEN":
            raise ValueError("independent frontier is not open on this exact run pin")

    def dispatch():
        with open_circuit_audit_workspace(args.db, args.origin) as audit_workspace:
            if frontier is not None:
                checked = verify_run(frontier, args, audit_workspace, session.ledger, controller)
                if checked["state"] != "VERIFIED_OPEN":
                    return dict(state="HOLD", reason="frontier_preclaim_cut_unverified", job_id=None,
                                safe_to_clear_marker=True)
            outcome = controller.run_once(runner, operation=operation, expected_pin=args.pin, scope=scope,
                                          audit_workspace=audit_workspace, include_run=True)
            if frontier is not None:
                outcome |= dict(frontier_capture=capture_run(
                    frontier, args, outcome, audit_workspace, session.ledger, controller, operation))
            return outcome
    return dispatch


def _controlled_evidence(args, session, artifacts, answer):
    from .circuit_finding_issuer import read_issued_history
    from .circuit_full_check import _blocked, _database_files, _external, _frontier, _wire_value
    from .circuit_session import open_circuit_audit_workspace

    frontier_requested = any(getattr(args, key, None) for key in
                             ("frontier_store", "frontier_owner", "frontier_seal", "frontier_timing_input"))
    shared = None
    try:
        files = _database_files(args) if frontier_requested else None
        control = _external(args.finding_control, (args.db, args.origin, args.local, args.ledger),
                            (args.finding_index, artifacts))
        with open_circuit_audit_workspace(args.db, args.origin) as audit_workspace:
            issued = read_issued_history(audit_workspace, session.ledger, artifacts, args.finding_index,
                                         control_path=control, expected_origin=session.workspace.origin,
                                         expected_pin=args.pin, include_cut=True)
            if frontier_requested:
                try:
                    cut = issued.get("trusted_cut")
                    historical = _frontier(args, audit_workspace, session.workspace.origin, recheck_cut=cut)
                    last = read_issued_history(
                        audit_workspace, session.ledger, artifacts, args.finding_index,
                        control_path=control, expected_origin=session.workspace.origin,
                        expected_pin=args.pin, include_cut=True)
                    last_frontier = (_frontier(args, audit_workspace, session.workspace.origin,
                                                 recheck_cut=last.get("trusted_cut"))
                                     if getattr(args, "frontier_timing_input", None) is not None else historical)
                    if (cut is None or cut != last.get("trusted_cut")
                            or historical != last_frontier or historical.get("frontier_provenance") != "INDEPENDENT_ISSUER_SEAL"
                            or cut.ledger_checkpoint != historical.get("ledger_checkpoint")
                            or session.ledger.audit()["checkpoint"] != cut.ledger_checkpoint
                            or _database_files(args) != files):
                        shared = _blocked("shared_frontier_or_ledger_cut_unverified")
                    else:
                        shared = dict(state="VERIFIED_CUT", ledger_checkpoint=cut.ledger_checkpoint,
                                      issuer_head=historical["issuer_head"], historical_status=historical["status"],
                                      authorizes_dispatch=False, authorizes_release=False)
                except (OSError, ValueError, TypeError, KeyError, sqlite3.Error):
                    shared = _blocked("shared_frontier_or_ledger_cut_unverified")
        session.workspace.recover(expected=args.pin)
    except (OSError, ValueError, TypeError, sqlite3.Error):
        issued = dict(state="HOLD", verdict="UNKNOWN", reason="issue_history_control_binding_unverified")
    if frontier_requested:
        if shared is None or shared["state"] != "VERIFIED_CUT" or issued["state"] != "VERIFIED_HISTORY":
            return _wire_value(dict(state="HOLD", verdict="UNKNOWN", job_id=answer["job_id"],
                                    reason="shared_recheck_boundary_unverified", original_evidence=answer,
                                    issued_history=issued, shared_checkpoint=shared))
        answer = answer | dict(shared_checkpoint=shared)
    if issued["state"] != "VERIFIED_HISTORY":
        return _wire_value(answer | dict(state="HOLD", verdict="UNKNOWN", issued_history=issued))
    return _wire_value(answer | {"issued_history": issued})


def _run(session, runner, report, jobs, marker, artifacts, *, dispatch=None):
    from .circuit_inspect import inspect_evidence
    from .transactions import WorkspacePinMismatch

    prior = _already_attempted(marker) if marker is not None else None
    if prior is not None:
        return prior
    if not session.solver.current():
        return dict(state="UNAVAILABLE", verdict="UNKNOWN", job_id=None,
                    reason="solver_library_missing_or_changed")
    if report["blockers"] or not any(job["state"] == "QUEUED" for job in jobs):
        return dict(state="NO_CLAIM", verdict="UNKNOWN", job_id=None, reason="no_eligible_job")

    # Exclusive publication precedes the attempt, including its durable ledger
    # reservation. If execution escapes without proving no claim, never retry it.
    try:
        stream = marker.open("xb")
    except FileExistsError:
        return _already_attempted(marker) or dict(state="ALREADY_ATTEMPTED", verdict="UNKNOWN",
                                                job_id=None, reason="concurrent_attempt")
    try:
        with stream:
            stream.flush()
            os.fsync(stream.fileno())
            if os.name != "nt":
                # Persist the marker name as well as its contents before claiming.
                directory = os.open(marker.parent, os.O_RDONLY)
                try:
                    os.fsync(directory)
                finally:
                    os.close(directory)
            result = runner.run_one() if dispatch is None else dispatch()
            job_id = result["job_id"]
            if job_id is not None:
                stream.write((job_id + "\n").encode("ascii"))
                stream.flush()
                os.fsync(stream.fileno())
    except WorkspacePinMismatch:
        if dispatch is None:
            marker.unlink()  # The original configured claim boundary proved no budget was held.
        # With the controlled path only the trusted envelope can prove cleanliness.
        raise
    if dispatch is not None:
        issue = {k: result[k] for k in ("issue_state", "issue_reason", "admission_order",
                                        "admission_locator", "execution_state", "frontier_capture") if k in result}
        if job_id is None and result.get("safe_to_clear_marker") is True:
            marker.unlink()
            return {"verdict": "UNKNOWN"} | result
        frontier = result.get("frontier_capture")
        if (job_id is None or result.get("issue_state") != "COMPLETE" or result.get("state") != "ACCEPTED"
                or frontier is not None and frontier.get("state") != "CAPTURED"):
            # An unresolved, stale, or replayed source job is not current PASS evidence.
            return dict(state="HOLD", verdict="UNKNOWN", job_id=job_id, reason="controlled_admission_unverified",
                        attempt_file=marker.name) | issue
    else:
        issue = {}
    if job_id is None and result["state"] == "UNAVAILABLE":
        marker.unlink()  # The runner checks the solver before asking for a claim.
        return result
    if job_id is None and result["state"] == "NO_CLAIM":
        # The configured queue returns no ticket both when no reservation was
        # made and when a possible reservation requires reconciliation.
        try:
            blockers = runner.service.sync()["blockers"]
        except (OSError, ValueError, sqlite3.Error):
            pass  # If the state cannot be checked, keep the marker for audit.
        else:
            if "claim_reconciliation_required" not in blockers:
                marker.unlink()
                return result
    if job_id is None:
        return dict(state="INCOMPLETE", verdict="UNKNOWN", job_id=None,
                    reason="reconcile_existing_attempt", attempt_file=marker.name)
    try:
        state = session.workspace.recover()
    except (OSError, ValueError, sqlite3.Error):
        return dict(state="INCOMPLETE", verdict="UNKNOWN", job_id=job_id,
                    reason="pinned_workspace_no_longer_readable", execution_state=result["state"],
                    gap=result["gap"], attempt_file=marker.name) | issue
    return inspect_evidence(state, session.ledger, artifacts, job_id) | dict(
        execution_state=result["state"], gap=result["gap"], attempt_file=marker.name) | issue


def command(args):
    action = args.circuit_action
    if action == "full-check":
        from .circuit_full_check import command as check
        return check(args)
    # Earlier direct command callers have the same defaults as argparse for
    # the new opt-in control flags, without changing their dispatch semantics.
    finding_control = getattr(args, "finding_control", None)
    finding_index = getattr(args, "finding_index", None)
    if action in ("run", "evidence") and bool(finding_control) != bool(finding_index):
        raise ValueError("必须同时提供独立控制检查点与签收索引")
    if action == "run" and finding_control is None and any(
            getattr(args, key, None) for key in ("frontier_store", "frontier_owner", "frontier_head")):
        raise ValueError("签收捕获必须使用独立受控签收")
    selected = getattr(args, "scope", None)
    if (selected is not None and (type(selected) is not str or not selected or selected != selected.strip()
                                  or len(selected) > 512 or not selected.isprintable())):
        raise ValueError("要求规范的精确作用域")
    if action == "run" and not args.authorize_run:
        raise ValueError("本机运行需要显式 --authorize-run")
    if action == "run" and selected is not None and finding_control is None:
        raise ValueError("精确作用域运行须同时提供独立签收控制检查点与索引")
    if action == "evidence" and not _JOB_ID.fullmatch(args.job_id):
        raise ValueError("job_id 必须是运行回执中的 64 位小写十六进制标识")
    if action == "evidence" and finding_control is None and any(
            getattr(args, key, None) for key in
            ("frontier_store", "frontier_owner", "frontier_seal", "frontier_timing_input")):
        raise ValueError("跨证据复查必须使用独立受控签收")

    from .circuit_session import approved_logical_head, load_local, open_session

    artifacts = args.artifacts.resolve(strict=True)
    if not artifacts.is_dir():
        raise ValueError("证据目录必须已存在")
    local = load_local(args.local)
    with open_session(args.db, args.origin, args.pin, local, args.ledger, write=action == "run",
                      create_ledger=action == "run" and args.create_ledger,
                      audit_only=action == "evidence", allow_missing_ledger=action == "status") as session:
        task = session.state["task"]
        revision = session.state["inputs"]["logical"].revision
        binding = dict(project_id=task.project_id, generation=task.generation,
                       revision=revision, pin=session.state["pin"])
        if action == "status" and not approved_logical_head(session.state):
            from .configuration_verification import read_plan

            return binding | dict(state="BLOCKED", verdict="UNKNOWN", jobs=[],
                                  plan_state=read_plan(session.state)["status"],
                                  blockers=session.state["blockers"],
                                  reason="current_approved_logical_revision_required")
        if session.ledger is None:
            from .configuration_verification import read_plan

            return binding | dict(state="LEDGER_REQUIRED", verdict="UNKNOWN", jobs=[],
                                  plan_state=read_plan(session.state)["status"],
                                  blockers=session.state["blockers"], reason="no_existing_budget_ledger")
        if action == "evidence":
            from .circuit_inspect import inspect_evidence

            read = binding | inspect_evidence(session.state, session.ledger, artifacts, args.job_id)
            if finding_control is not None:
                return _controlled_evidence(args, session, artifacts, read)
            return read

        from .circuit_execution import CircuitExecution

        runner = CircuitExecution(session.workspace, session.ledger, session.observe_scene,
                                  runtime=session.runtime, solver=session.solver,
                                  artifacts=artifacts, expected=args.pin)
        report = runner.service.sync(expected=args.pin)
        jobs = _jobs(report)
        plan = report["verification_plan"]
        summary = dict(plan_state=plan["status"], plan_reason=plan["reason"], blockers=report["blockers"], jobs=jobs)
        if selected is None and len(jobs) > 1:
            # Waiting is still a candidate. Omission cannot silently cause the
            # dispatcher to take a different scope merely because it is ready.
            return binding | summary | dict(state="MULTIPLE_CANDIDATES", verdict="UNKNOWN", job_id=None,
                                            reason="single_candidate_required")
        if selected is not None:
            raw = tuple(job for job in report["jobs"] if job.request.binding.scope == selected)
            if len(raw) != 1:
                return binding | summary | dict(state="SCOPE_UNAVAILABLE", verdict="UNKNOWN", job_id=None,
                                                selected_scope=selected, reason=(
                                                    "selected_scope_ambiguous" if raw else "selected_scope_missing"))
            summary["selected_scope"] = selected
            # The marker and prior-attempt read belong solely to scope S. The
            # real dispatch below still independently claims S under its guard.
            report = report | dict(jobs=raw)
            jobs = [job for job in jobs if job["scope"] == selected]
        marker = _attempt_path(session, revision, jobs[0]) if jobs else None
        prior = _already_attempted(marker) if marker is not None else None
        if marker is not None and prior is None:
            from .circuit_reuse import historical_attempt, unresolved_attempt

            def by_revision(older):
                return _already_attempted(_attempt_path(session, older, jobs[0]))

            prior = (unresolved_attempt(session, report, artifacts, by_revision)
                     or historical_attempt(session, report, artifacts, by_revision))
            if prior is not None:
                session.workspace.recover()  # Do not report a history fence for a moved trusted tail.
        if action == "run":
            if prior is not None:
                return binding | summary | prior
            dispatch = None
            if finding_control is not None and any(job["state"] == "QUEUED" for job in jobs):
                try:
                    dispatch = _controlled_dispatch(args, session, runner, artifacts, jobs[0]["scope"])
                except (OSError, ValueError, TypeError, sqlite3.Error):
                    return binding | summary | dict(state="HOLD", verdict="UNKNOWN", job_id=None,
                                                    reason="independent_run_control_unverified")
            result = _run(session, runner, report, jobs, marker, artifacts, dispatch=dispatch)
            return binding | summary | result

        audit = session.ledger.audit()
        solver_verified = session.solver.current()
        ready = solver_verified and not report["blockers"] and any(job["state"] == "QUEUED" for job in jobs)
        return binding | summary | dict(
            state="READY" if ready else "BLOCKED", verdict="UNKNOWN", solver_verified=solver_verified,
            budget={key: audit[key] for key in ("checkpoint", "calls", "cost_micros", "held_micros", "overrun")},
        ) | (prior or {})


def exit_code(args, result):
    if args.circuit_action == "full-check":
        return int(result["state"] != "VERIFIED")
    return int(args.circuit_action != "status"
               and (result["state"], result["verdict"]) != ("ACCEPTED", "PASS"))
