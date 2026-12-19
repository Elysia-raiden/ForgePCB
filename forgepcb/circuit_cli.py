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
    ):
        action = actions.add_parser(name, help=help_text)
        action.add_argument("--db", type=Path, required=True, help="config 使用的已有工作区")
        action.add_argument("--origin", type=Path, required=True, help="独立工作区锚点")
        action.add_argument("--pin", required=True, help="独立核过的当前工作区尾针")
        action.add_argument("--local", type=Path, required=True, help="操作者的独立本机配置 JSON")
        action.add_argument("--ledger", type=Path, required=True, help="同工程固定的本机预算账本")
        action.add_argument("--artifacts", type=Path, required=True, help="已有的专用证据目录")
        if name == "run":
            action.add_argument("--authorize-run", action="store_true", help="只授权这一条命令发起一次求解")
            action.add_argument("--create-ledger", action="store_true", help="仅在账本不存在时显式创建")
        elif name == "evidence":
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


def _run(session, runner, report, jobs, marker, artifacts):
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
            result = runner.run_one()
            job_id = result["job_id"]
            if job_id is not None:
                stream.write((job_id + "\n").encode("ascii"))
                stream.flush()
                os.fsync(stream.fileno())
    except WorkspacePinMismatch:
        marker.unlink()  # The configured claim boundary proved no budget was held.
        raise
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
                    gap=result["gap"], attempt_file=marker.name)
    return inspect_evidence(state, session.ledger, artifacts, job_id) | dict(
        execution_state=result["state"], gap=result["gap"], attempt_file=marker.name)


def command(args):
    action = args.circuit_action
    if action == "run" and not args.authorize_run:
        raise ValueError("本机运行需要显式 --authorize-run")
    if action == "evidence" and not _JOB_ID.fullmatch(args.job_id):
        raise ValueError("job_id 必须是运行回执中的 64 位小写十六进制标识")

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

            return binding | inspect_evidence(session.state, session.ledger, artifacts, args.job_id)

        from .circuit_execution import CircuitExecution

        runner = CircuitExecution(session.workspace, session.ledger, session.observe_scene,
                                  runtime=session.runtime, solver=session.solver,
                                  artifacts=artifacts, expected=args.pin)
        report = runner.service.sync(expected=args.pin)
        jobs = _jobs(report)
        plan = report["verification_plan"]
        summary = dict(plan_state=plan["status"], plan_reason=plan["reason"], blockers=report["blockers"], jobs=jobs)
        if len(jobs) > 1:
            # SI2b owns selection and has no scope-specific claim operation. A
            # waiting second case must not silently leave another one selected.
            return binding | summary | dict(state="MULTIPLE_CANDIDATES", verdict="UNKNOWN", job_id=None,
                                            reason="single_candidate_required")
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
            result = prior if prior is not None else _run(session, runner, report, jobs, marker, artifacts)
            return binding | summary | result

        audit = session.ledger.audit()
        solver_verified = session.solver.current()
        ready = solver_verified and not report["blockers"] and any(job["state"] == "QUEUED" for job in jobs)
        return binding | summary | dict(
            state="READY" if ready else "BLOCKED", verdict="UNKNOWN", solver_verified=solver_verified,
            budget={key: audit[key] for key in ("checkpoint", "calls", "cost_micros", "held_micros", "overrun")},
        ) | (prior or {})


def exit_code(args, result):
    return int(args.circuit_action != "status"
               and (result["state"], result["verdict"]) != ("ACCEPTED", "PASS"))
