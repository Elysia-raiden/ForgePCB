"""Read SI2b evidence without dispatching, settling, or reopening the solver."""
from bisect import bisect_left
from dataclasses import asdict
from math import isfinite, ulp
from pathlib import Path
import re
import sqlite3
import stat

from . import circuit_evidence, circuit_spice
from .project import canonical, digest
from .receipts import CheckResult, Finding, Usage, assess_evidence
from .transaction_inputs import parse


_EVIDENCE_FORMAT = "forgepcb.circuit-execution/1"
_SETTLEMENT_FORMAT = "forgepcb.circuit-settlement/1"
_NON_ACCEPTED = frozenset({
    "budget_exceeded", "cancelled_or_inapplicable", "dependency_mismatch", "generation_changed",
    "input_mismatch", "not_current_running", "not_dispatched_or_duplicate", "parent_drift",
    "reconciliation_required", "runtime_inputs_changed", "sequence_gap", "snapshot_or_request_changed",
    "stale_binding", "stale_result", "workspace_blocked",
})
_MEASUREMENT_GUIDANCE = {
    "sample_voltage_cycle_coverage_missing":
        "The captured samples do not cover every required cycle.",
    "waveform_not_sufficient_or_quantization_ambiguous":
        "Effective waveform coverage may be insufficient, or voltage quantization may make "
        "threshold classification ambiguous; the receipt does not distinguish these conditions.",
    "case_unresolved_without_rule_violation":
        "The declared operating case remains unresolved; the sample-voltage rule did not establish a violation.",
}

_MAX_RECORD_BYTES = 16 * 1024 * 1024  # The fixed solver emits at most 100,000 sample pairs.
_INVALID = (AttributeError, IndexError, KeyError, OverflowError, RecursionError, TypeError, ValueError)


def _sha(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _read_record(root, name):
    # The caller derives name exclusively from the validated job ID. Never
    # follow a path/pointer stored inside an artifact, nor a reparse target.
    path = root / name
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode)
            or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
            or path.resolve(strict=True).parent != root):
        raise ValueError("not a regular in-directory record")
    with path.open("rb") as stream:
        payload = stream.read(_MAX_RECORD_BYTES + 1)
    if len(payload) > _MAX_RECORD_BYTES:
        raise ValueError("record too large")
    value = parse(payload.decode("utf-8"))
    if type(value) is not dict:
        raise ValueError("record is not an object")
    return value


def _receipt(doc):
    if doc["role_coverage"] is not None or doc["rechecked"] != []:
        raise ValueError("unexpected circuit coverage or recheck")
    result = CheckResult(**(doc | dict(usage=Usage(**doc["usage"]),
                                      findings=tuple(Finding(**row) for row in doc["findings"]))))
    if canonical(asdict(result)) != canonical(doc):
        raise ValueError("noncanonical circuit receipt")
    return result


def _receipt_summary(result):
    return dict(revision=result.revision, check_id=result.check_id, scope=result.scope,
                input_hash=result.input_hash, output_hash=result.output_hash,
                execution=result.execution, reported_verdict=result.verdict, gap=result.gap)


def _settlement_receipt(doc, row, job_id, evidence_name):
    response = doc["queue_receipt"]
    receipt = _receipt(response)
    state = doc["state"]
    accepted = state == "ACCEPTED"
    if (doc["format"] != _SETTLEMENT_FORMAT or doc["job_id"] != job_id
            or (not accepted and state not in _NON_ACCEPTED)
            or doc["evidence_file"] not in (None, evidence_name)
            or not _sha(doc["ledger_checkpoint"])
            or canonical(doc["ledger_row"]) != canonical(row)
            or doc["queue_response_sha256"] != row["response_hash"]
            or digest(response) != row["response_hash"]
            or receipt.input_hash != row["input_hash"] or receipt.usage.cost_micros != row["actual"]
            or receipt.check_id != circuit_evidence.CHECK_ID
            or doc["verdict"] != (assess_evidence(receipt).effective_verdict if accepted else "UNKNOWN")
            or (accepted and (receipt.usage.calls != 1
                              or (row["actual"] is not None and row["actual"] > row["upper_bound"])))):
        raise ValueError("settlement does not match the actual budget row")
    return receipt


def _waveform(artifact, solver, preparation, report, claim, case, filename, raw):
    if artifact is None:
        if raw.verdict in ("PASS", "FAIL") or report.get("observation") is not None:
            raise ValueError("observation has no original waveform")
        return None
    run, signal = artifact["run"], artifact["raw"]
    times, values = signal["time_s"], signal["voltage_v"]
    sha = digest(artifact)
    observation = report.get("observation")
    if (not isinstance(run, str) or not re.fullmatch(r"[0-9a-f]{32}", run)
            or not _sha(artifact["snapshot_sha256"])
            or (artifact["solver"], artifact["library_sha256"], artifact["input_hash"],
                artifact["generation"], artifact["probe"], artifact["reference"]) != (
                    solver["version"], solver["library_sha256"], raw.input_hash, claim["generation"],
                    case["measure"], preparation["reference"])
            or type(times) is not list or type(values) is not list
            or len(times) != len(values) or len(times) > 100_000
            or (raw.verdict in ("PASS", "FAIL") and (len(times) < 2 or observation is None))
            or (observation is not None and (observation["sha256"], observation["reference"],
                                             observation["revision"], report["observation_locator"]) != (
                                                 sha, "local-ngspice:" + run, solver["version"], "/raw/voltage_v"))):
        raise ValueError("waveform does not match the raw solver receipt")
    return dict(file=filename, pointer="/evidence/solver/artifact/raw", sha256=sha, run_id=run,
                points=len(times), probe=artifact["probe"], reference=artifact["reference"])


def _voltage_pairs(samples):
    if type(samples) is not dict:
        raise ValueError("missing raw sample voltage waveform")
    times, volts = samples.get("time_s"), samples.get("voltage_v")
    if (type(times) is not list or type(volts) is not list
            or len(times) != len(volts) or len(times) > 100_000):
        raise ValueError("invalid raw sample voltage arrays")
    return times, volts


def _validate_voltage_acquisition(case, samples):
    """Check original acquisition constraints before claiming cycle coverage."""
    period, cycles, step, low, high = (case[key] for key in (
        "period_us", "cycles", "max_step_us", "low_mv", "high_mv"))
    if (any(type(value) is not int for value in (period, cycles, step, low, high))
            or not (period >= 4 and 5 <= cycles <= 100 and 1 <= step <= period // 4
                    and 0 <= low < high <= 6000)):
        raise ValueError("invalid raw sample voltage domain")
    end, max_step = period * cycles / 1_000_000, step / 1_000_000
    times, volts = _voltage_pairs(samples)
    if len(times) < 2:
        raise ValueError("invalid raw sample voltage arrays")

    def band(mv):
        return 0 if mv <= low else 1 if mv >= high else None

    previous = None
    for at, voltage in zip(times, volts, strict=True):
        if (type(at) not in (int, float) or type(voltage) not in (int, float)
                or not isfinite(at) or not isfinite(voltage)):
            raise ValueError("invalid raw sample voltage number")
        if not -ulp(6.0) <= voltage <= 6.0:
            raise ValueError("raw sample outside the voltage domain")
        mv = max(0, voltage) * 1000
        if band(mv) != band(round(mv)):
            raise ValueError("voltage quantization changed the threshold classification")
        if previous is None:
            if at != 0:
                raise ValueError("raw sample voltage time must start at zero")
        elif at <= previous:
            raise ValueError("raw sample voltage times are not strictly increasing")
        elif at - previous > max_step + 4 * ulp(at):
            raise ValueError("raw sample voltage time step exceeds the case limit")
        previous = at
    if abs(times[-1] - end) > 4 * ulp(end):
        raise ValueError("raw sample voltage end time does not match the case")


def _recompute_voltage_assessment(
        case, lower_mv, samples, *, waveform_complete, case_verdict, unavailable_reason):
    """Compute the weak rule from original volts and seconds, not case buckets."""
    if type(lower_mv) is not int or not 0 <= lower_mv <= case["high_mv"]:
        raise ValueError("invalid sample voltage rule lower bound")
    result = dict(
        verdict="UNKNOWN", reason=unavailable_reason, lower_mv=lower_mv,
        acquisition_complete=False, case_verdict=case_verdict, cycles=[],
        missing_cycles=[], below_lower_cycles=[])
    if not waveform_complete:
        return result

    period, cycles = case["period_us"], case["cycles"]
    ends = [n * period / 1_000_000 for n in range(1, cycles + 1)]
    floor_v = lower_mv / 1_000
    times, volts = _voltage_pairs(samples)
    counts, peaks = [0] * cycles, [None] * cycles
    for index, (at, voltage) in enumerate(zip(times, volts, strict=True)):
        if at <= 0 or at > ends[-1]:
            continue
        slot = bisect_left(ends, at)  # (start, end], no time conversion
        counts[slot] += 1
        previous = peaks[slot]
        if previous is None or voltage > previous["voltage_v"]:
            peaks[slot] = dict(index=index, time_s=at, voltage_v=voltage)
    for slot, peak in enumerate(peaks):
        cycle = slot + 1
        reached = None if peak is None else peak["voltage_v"] >= floor_v
        result["cycles"].append(dict(
            cycle=cycle, start_us=slot * period, end_us=cycle * period,
            sample_count=counts[slot], peak=peak, reached_lower=reached))
        if reached is None:
            result["missing_cycles"].append(cycle)
        elif not reached:
            result["below_lower_cycles"].append(cycle)
    if result["missing_cycles"]:
        result["reason"] = "sample_voltage_cycle_coverage_missing"
        return result
    result["acquisition_complete"] = True
    if result["below_lower_cycles"]:
        result.update(verdict="FAIL", reason="sample_voltage_below_lower_bound")
    elif case_verdict == "PASS":
        result.update(verdict="PASS", reason="sample_voltage_and_case_passed")
    elif case_verdict == "FAIL":
        result["reason"] = "case_failed_without_rule_violation"
    else:
        result["reason"] = "case_unresolved_without_rule_violation"
    return result


def _evidence_summary(doc, row, job_id, project, filename):
    basis, queue_doc = doc["evidence"], doc["queue_receipt"]
    queue = _receipt(queue_doc)
    claim, case, preparation, solver, rule = (basis[key] for key in (
        "claim", "case", "preparation", "solver", "rule"))
    claim_wire = canonical(claim)
    report = solver["report"]
    raw = _receipt(solver["receipt"])
    case_scope = case["circuit"] + "/" + case["id"]
    root = "case/" + case_scope
    basis_sha = digest(basis)
    if (basis["format"] != _EVIDENCE_FORMAT or claim["job_id"] != job_id
            or claim["domain"] != "logical" or claim["check_id"] != circuit_evidence.CHECK_ID
            or claim["version"] != circuit_evidence.VERSION
            or not _sha(claim["workspace_pin"]) or any(type(claim[k]) is not int or claim[k] < 1 for k in (
                "generation", "task_generation"))
            or digest(claim_wire) != row["page_hash"] or basis["claim_sha256"] != row["page_hash"]
            or len(claim_wire.encode("utf-8")) != row["wire_bytes"]
            or queue.output_hash != basis_sha or digest(queue_doc) != row["response_hash"]
            or (queue.revision, queue.check_id, queue.scope, queue.input_hash) != (
                claim["revision"], claim["check_id"], claim["scope"], claim["input_hash"])
            or queue.input_hash != row["input_hash"] or queue.usage.cost_micros != row["actual"]
            or (rule["scope"], rule["input_hash"], rule["object_id"], rule["validator_version"]) != (
                queue.scope, queue.input_hash, root, claim["version"])
            or root not in claim["facts"] or basis["case_object"] != root
            or basis["measured_net"] != case["measure"] or preparation["case"] != case
            or preparation["project"] != project or preparation["solver"] != solver["version"]
            or solver["version"] != circuit_spice.VERSION or not _sha(solver["library_sha256"])
            or type(solver["verified"]) is not bool
            or (raw.revision, raw.check_id, raw.scope, raw.input_hash, raw.output_hash) != (
                queue.revision, circuit_evidence.CHECK_ID, case_scope, report["descriptor_hash"], digest(report))
            or not _sha(raw.input_hash) or (raw.verdict, raw.gap) != (report["verdict"], report["gap"])):
        raise ValueError("execution evidence does not match the reserved claim and raw report")

    interval = rule.get("interval")
    if (rule.get("metric") != "sample_voltage" or rule.get("unit") != "mV"
            or type(interval) is not dict or "upper" not in interval
            or interval["upper"] is not None):
        raise ValueError("invalid sample voltage rule")
    verified = solver["verified"]
    wave = None
    if verified:
        wave = _waveform(solver["artifact"], solver, preparation, report, claim, case, filename, raw)
    case_verdict = assess_evidence(raw).effective_verdict if verified else "UNKNOWN"
    complete = verified and case_verdict in ("PASS", "FAIL")
    samples = solver["artifact"]["raw"] if complete else None
    if complete:
        if any(issue.objects != (case["measure"],) or issue.mode != case["mode"]
               for issue in raw.findings):
            raise ValueError("raw findings do not match the raw case")
        _validate_voltage_acquisition(case, samples)
    assessment = _recompute_voltage_assessment(
        case, interval.get("lower"), samples, waveform_complete=complete,
        case_verdict=case_verdict,
        unavailable_reason=(raw.gap or "sample_voltage_waveform_unavailable")
        if verified else "solver_result_unverified")
    saved_assessment = basis.get("rule_assessment")
    if type(saved_assessment) is not dict or canonical(saved_assessment) != canonical(assessment):
        raise ValueError("sample voltage assessment does not match raw samples")

    verdict = assessment["verdict"]
    execution = raw.execution if verified else "ERROR"
    gap = assessment["reason"] if verdict == "UNKNOWN" else ""
    if (queue.verdict, queue.execution, queue.gap) != (verdict, execution, gap):
        raise ValueError("adapted verdict does not match the sample voltage assessment")

    proof = f"circuit-execution:{job_id}:{basis_sha}"
    raw_ref = proof + "#/solver/artifact/raw"
    expected_evidence = (proof + "#/rule_assessment", raw_ref) if verdict in ("PASS", "FAIL") else ()
    if queue.evidence != expected_evidence:
        raise ValueError("adapted evidence does not match the sample voltage assessment")

    expected_findings = ()
    if verdict == "FAIL":
        expected_findings = (Finding(
            "CIRCUIT.SAMPLE_VOLTAGE/" + rule["rule_id"],
            (case["measure"], rule["object_id"], "project/" + project, "rule-scope/" + rule["scope"]),
            case["mode"], assessment["reason"],
            "blocking" if rule["hard"] else "important", unit="mV",
            expected_ref=proof + "#/rule",
            observed=canonical(dict(
                source=raw_ref, lower_mv=assessment["lower_mv"],
                failed=[cycle for cycle in assessment["cycles"] if cycle["reached_lower"] is False]))),)
    if queue.findings != expected_findings:
        raise ValueError("adapted findings do not match the sample voltage assessment")
    return dict(evidence_file=filename, case_object=root, measured_net=case["measure"],
                workspace_pin=claim["workspace_pin"], task_generation=claim["task_generation"],
                queue=_receipt_summary(queue), solver=_receipt_summary(raw) | dict(verified=solver["verified"]),
                waveform=wave, findings=[]), queue, solver["artifact"]


def _verified_historical_origin(state, summary, queue, artifact):
    """Tie the old claim to the actual Workspace lineage, not just its archive."""
    try:
        versions = state["versions"]
        tail = versions[-1]
        if (tail["task"] != state["task"] or tail["inputs"] != state["inputs"]
                or tail["checkpoint"] != state["checkpoint"]):
            return False
        # On Workspace replay each new task version records the actual tail
        # pin immediately before its transition. The predecessor supplies
        # the logical version and task that were active at that exact pin.
        previous, = (old for old, successor in zip(versions, versions[1:])
                     if successor["parent_pin"] == summary["workspace_pin"])
        original = previous["inputs"]["logical"]
        return ((previous["task"].project_id, previous["task"].generation, original.revision) ==
                (state["task"].project_id, summary["task_generation"], queue.revision)
                and original.snapshot().fingerprint == artifact["snapshot_sha256"])
    except _INVALID:
        return False


def inspect_evidence(state, ledger, artifacts: Path, job_id: str) -> dict:
    """Compare both originals with the audited ledger and a fresh Workspace recovery.

    Recorded checkpoints are historical snapshots, not a substitute for audit.
    Only a current, reconciled accepted job can expose an effective PASS/FAIL.
    """
    result = dict(state="INCOMPLETE", verdict="UNKNOWN", job_id=job_id,
                  settlement=None, evidence=None, problems=[])

    def problem(code, message, *, status=None):
        result["problems"].append(dict(code=code, message=message))
        if status is not None:
            result["state"] = status
        return result

    if not _sha(job_id):
        return problem("invalid_job_id", "Expected the exact lowercase hexadecimal job ID.", status="MISMATCH")
    task = state["task"]
    if ledger.budget.project != task.project_id:
        return problem("ledger_project_mismatch", "The budget pool is not bound to this project.", status="MISMATCH")
    operation = digest(job_id)
    evidence_name, settlement_name = operation + ".json", operation + ".settlement.json"
    try:
        audit = ledger.audit()
    except (OSError, ValueError, sqlite3.Error):
        return problem("ledger_audit_unavailable", "Could not verify the current budget ledger.")
    rows = [row for row in audit["rows"] if row["operation"] == operation]
    if not rows:
        return problem("ledger_row_missing", "The current budget ledger has no row for this job.")
    row = rows[0]
    if len(rows) != 1 or row["role"] != "verification":
        return problem("ledger_row_mismatch", "The current budget row is not a unique check reservation.",
                       status="MISMATCH")
    actual, upper = row["actual"], row["upper_bound"]
    settlement = result["settlement"] = dict(
        settlement_file=None, state=None, ledger_state=row["state"], response_hash=row["response_hash"],
        audit_checkpoint=audit["checkpoint"], recorded_checkpoint=None, actual_micros=actual,
        upper_bound_micros=upper, held_micros=upper if actual is None else actual,
        cost_state="UNKNOWN" if actual is None else "KNOWN", gap=None)
    if row["state"] != "RETURNED" or not _sha(row["response_hash"]):
        return problem("ledger_unsettled", "The actual budget row has no verified response settlement.")

    try:
        directory = artifacts.resolve(strict=True)
    except (OSError, RuntimeError):
        return problem("evidence_directory_unavailable", "Could not open the specified evidence directory.")
    if not directory.is_dir():
        return problem("evidence_directory_unavailable", "The specified evidence directory is not a directory.")

    saved = None
    try:
        saved = _read_record(directory, settlement_name)
        settled_receipt = _settlement_receipt(saved, row, job_id, evidence_name)
    except FileNotFoundError:
        problem("settlement_missing", "The actual returned budget row has no local settlement file.")
    except OSError:
        return problem("settlement_unreadable", "The local settlement file could not be read.")
    except _INVALID:
        return problem("settlement_mismatch", "The settlement file does not match the job or actual budget row.",
                       status="MISMATCH")
    else:
        settlement.update(settlement_file=settlement_name, state=saved["state"],
                          recorded_checkpoint=saved["ledger_checkpoint"], gap=settled_receipt.gap)

    try:
        evidence_doc = _read_record(directory, evidence_name)
        summary, queue, artifact = _evidence_summary(evidence_doc, row, job_id, task.project_id, evidence_name)
        if saved is not None and (saved["evidence_file"] != evidence_name or settled_receipt != queue):
            raise ValueError("settlement does not identify the execution evidence")
    except FileNotFoundError:
        if saved is not None and saved["evidence_file"] is None and saved["state"] != "ACCEPTED":
            result["state"] = saved["state"]
        return problem("evidence_missing", "The job has no local execution evidence file.")
    except OSError:
        return problem("evidence_unreadable", "The local evidence file could not be read.")
    except _INVALID:
        return problem("evidence_mismatch", "Execution evidence does not match the job, claim, or receipts.",
                       status="MISMATCH")
    result["evidence"] = summary
    if saved is None:
        return result
    if saved["state"] != "ACCEPTED":
        return problem("settlement_not_accepted", "The queue did not accept this result.", status=saved["state"])

    logical = state["inputs"].get("logical")
    if (summary["workspace_pin"] != state["pin"] or summary["task_generation"] != task.generation
            or logical is None or queue.revision != logical.revision):
        if (summary["waveform"] is not None and assess_evidence(queue).effective_verdict == "FAIL"
                and _verified_historical_origin(state, summary, queue, artifact)):
            summary["historical_findings"] = [
                dict(source_job_id=job_id, source_revision=queue.revision,
                     finding_id=issue.finding_id, rule=issue.rule, objects=list(issue.objects),
                     mode=issue.mode, cause=issue.cause, severity=issue.severity,
                     unit=issue.unit, expected_ref=issue.expected_ref)
                for issue in queue.findings
            ]
        return problem("stale_workspace_binding", "The claimed pin, task generation, or revision is no longer current.",
                       status="STALE")
    if state["blockers"] or state["configuration_confirmation"] is None:
        return problem("workspace_blocked", "Current configured workspace evidence is unavailable.")
    if summary["waveform"] is not None and artifact["snapshot_sha256"] != logical.snapshot().fingerprint:
        return problem("snapshot_mismatch", "The bound waveform belongs to a different logical snapshot.",
                       status="MISMATCH")
    result["state"] = "ACCEPTED"
    effective = assess_evidence(queue).effective_verdict
    result["verdict"] = effective if effective in ("PASS", "FAIL") else "UNKNOWN"
    if result["verdict"] == "FAIL":
        summary["findings"] = [asdict(issue) | dict(finding_id=issue.finding_id, objects=list(issue.objects))
                               for issue in queue.findings]
    elif result["verdict"] == "UNKNOWN":
        message = "The accepted queue receipt does not establish a design verdict."
        if summary["solver"]["verified"] and summary["waveform"] is not None:
            guidance = _MEASUREMENT_GUIDANCE.get(queue.gap)
            if guidance is not None:
                message += " " + guidance
        problem("evidence_unknown", message)
    return result
