"""Configured local RC execution: one real claim, one solver run, one settlement."""
from bisect import bisect_left
from dataclasses import asdict, dataclass
from hashlib import file_digest
from json import dumps
from math import isfinite
import os
from pathlib import Path
import re
import sqlite3
from tempfile import TemporaryDirectory
from time import perf_counter

from . import circuit_evidence as evidence, circuit_spice, rule_inputs
from .circuit_handoff import prepare_claim
from .circuit_runtime import LocalCircuitRuntime
from .configuration_verification import dispatch_inputs
from .project import canonical, digest
from .receipts import CheckResult, Finding, Usage, assess_evidence
from .source_checks import Source
from .transaction_inputs import parse
from .verification_service import (ConfiguredClaim, ConfiguredClaimRefused, ContinuousVerification,
                                   RuntimeReadback, RuntimeScope)


_FORMAT = "forgepcb.circuit-execution/1"


@dataclass(frozen=True)
class LocalSolver:
    """Operator-pinned local ngspice binary, independent of Workspace originals."""

    library: Path
    sha256: str
    max_points: int
    timeout_seconds: float = 20

    def __post_init__(self):
        if (not isinstance(self.library, Path) or not self.library.is_absolute()
                or type(self.sha256) is not str or not re.fullmatch(r"[0-9a-f]{64}", self.sha256)
                or type(self.max_points) is not int or not 2 <= self.max_points <= 10000
                or type(self.timeout_seconds) not in (int, float)
                or not 0 < self.timeout_seconds <= 60 or not isfinite(self.timeout_seconds)):
            raise ValueError("invalid local RC solver controls")

    def current(self):
        try:
            with self.library.open("rb") as stream:
                return file_digest(stream, "sha256").hexdigest() == self.sha256
        except OSError:
            return False


def _validate(handoff, result, solver):
    """Recheck the raw reply/receipt binding and resample its original waveform."""
    if type(result) is not dict or set(result) != {"report", "receipt", "artifact"}:
        raise ValueError("solver_result_unbound")
    raw, report, artifact = result["receipt"], result["report"], result["artifact"]
    prepared = handoff.prepared
    req = prepared.request
    snapshot, case = req.binding.snapshot, prepared.case
    if (type(raw) is not CheckResult or type(report) is not dict
            or (raw.revision, raw.check_id, raw.scope, raw.input_hash) != (
                snapshot.revision, evidence.CHECK_ID, case.scope, handoff.preparation_input_hash)
            or raw.output_hash != digest(report) or report.get("verdict") != raw.verdict
            or report.get("gap") != raw.gap or report.get("descriptor_hash") != raw.input_hash):
        raise ValueError("solver_result_unbound")
    if artifact is not None:
        identity = dict(solver=circuit_spice.VERSION, library_sha256=solver.sha256,
                        input_hash=req.input_hash, snapshot_sha256=snapshot.fingerprint,
                        generation=handoff.queue_generation, probe=case.measure,
                        reference=prepared.circuit.reference)
        if (type(artifact) is not dict or set(artifact) != {*identity, "raw", "run"}
                or any(artifact[key] != value for key, value in identity.items())
                or type(artifact["run"]) is not str or not re.fullmatch(r"[0-9a-f]{32}", artifact["run"])):
            raise ValueError("solver_waveform_unbound")
        wave = artifact["raw"]
        lines, _ = circuit_spice.deck(circuit_spice._packet(prepared))
        if (type(wave) is not dict or set(wave) != {"time_s", "voltage_v", "notices", "deck"}
                or wave["deck"] != lines or type(wave["notices"]) is not list
                or any(type(notice) is not str for notice in wave["notices"])):
            raise ValueError("solver_waveform_unbound")
        try:
            samples = circuit_spice._samples(case, prepared.max_points, wave["time_s"], wave["voltage_v"])
        except (ValueError, OverflowError, IndexError):
            if raw.gap != "waveform_not_sufficient_or_quantization_ambiguous":
                raise ValueError("solver_waveform_unbound") from None
        else:
            waveform = evidence.Waveform(req.input_hash, snapshot.fingerprint, handoff.queue_generation,
                                         circuit_spice.VERSION, "us", "mV", case.measure, prepared.circuit.reference,
                                         Source("local-ngspice:" + artifact["run"], circuit_spice.VERSION,
                                                digest(artifact)), "/raw/voltage_v", True, samples)
            observed = evidence.observe(prepared, waveform)
            if observed.pop("receipt") != raw or observed != report:
                raise ValueError("solver_waveform_result_mismatch")
            return True
    if raw.verdict != "UNKNOWN" or not raw.gap or raw.evidence or raw.findings:
        raise ValueError("solver_result_missing_original")
    return False


def _supported_rule(workspace, handoff):
    """Reject a rule whose numeric obligation the fixed Case checker cannot prove."""
    state = workspace.recover(expected=handoff.workspace_pin)
    report, catalog, _ = dispatch_inputs(state)
    view = state["inputs"]["logical"]
    if report["status"] != "PLANNED":
        raise ValueError("circuit_rule_not_current")
    entries = rule_inputs.precheck(view, catalog)["activations"]
    rows = [row for row in entries if row["scope"] == handoff.queue_scope
            and row["check_id"] == evidence.CHECK_ID and row["input_hash"] == handoff.queue_input_hash]
    if len(rows) != 1:
        raise ValueError("circuit_rule_not_current")
    row = rows[0]
    limits = row["interval"]
    if (row["object_id"] != handoff.case_root or row["fragment_id"] != "case"
            or row["validator_version"] != evidence.VERSION or row["metric"] != "sample_voltage"
            or row["unit"] != "mV" or type(limits["lower"]) is not int or limits["upper"] is not None
            or not 0 <= limits["lower"] <= handoff.prepared.case.high_mv):
        raise ValueError("circuit_rule_not_covered_by_case")
    return {key: row[key] for key in ("rule_id", "version", "source", "scope", "metric", "unit", "interval",
                                      "object_id", "validator_version", "input_hash", "hard")}


def _assess_voltage(case, lower_mv, raw, *, waveform_complete, case_verdict, unavailable_reason):
    """Evaluate the exact captured samples; no interpolation or worker quantization."""
    assessment = dict(verdict="UNKNOWN", reason=unavailable_reason, lower_mv=lower_mv,
                      acquisition_complete=False, case_verdict=case_verdict, cycles=[],
                      missing_cycles=[], below_lower_cycles=[])
    if not waveform_complete:
        return assessment

    # Use cutoffs in the source unit. Converting a sample to integer µs, or
    # multiplying its floating timestamp before the comparison, can move it
    # across the cycle edge. t == end belongs to the cycle that just ended.
    ends = [cycle * case.period_us / 1_000_000 for cycle in range(1, case.cycles + 1)]
    floor_v = lower_mv / 1_000
    counts = [0] * case.cycles
    peaks = [None] * case.cycles
    for index, (at, value) in enumerate(zip(raw["time_s"], raw["voltage_v"], strict=True)):
        if at <= 0 or at > ends[-1]:
            continue
        bucket = bisect_left(ends, at)
        counts[bucket] += 1
        if peaks[bucket] is None or value > peaks[bucket]["voltage_v"]:
            peaks[bucket] = dict(index=index, time_s=at, voltage_v=value)

    for bucket, (count, peak) in enumerate(zip(counts, peaks, strict=True)):
        cycle = bucket + 1
        reached = None if peak is None else peak["voltage_v"] >= floor_v
        assessment["cycles"].append(dict(cycle=cycle, start_us=bucket * case.period_us,
                                          end_us=cycle * case.period_us, sample_count=count,
                                          peak=peak, reached_lower=reached))
        if reached is None:
            assessment["missing_cycles"].append(cycle)
        elif not reached:
            assessment["below_lower_cycles"].append(cycle)
    if assessment["missing_cycles"]:
        return assessment | dict(reason="sample_voltage_cycle_coverage_missing")
    assessment["acquisition_complete"] = True
    if assessment["below_lower_cycles"]:
        return assessment | dict(verdict="FAIL", reason="sample_voltage_below_lower_bound")
    if case_verdict == "PASS":
        return assessment | dict(verdict="PASS", reason="sample_voltage_and_case_passed")
    return assessment | dict(reason="case_failed_without_rule_violation" if case_verdict == "FAIL"
                             else "case_unresolved_without_rule_violation")


def _rule_finding(project_id, case, rule, assessment, proof):
    """Identify the same scoped engineering issue independently of job or revision."""
    failed = [row for row in assessment["cycles"] if row["reached_lower"] is False]
    return Finding(
        "CIRCUIT.SAMPLE_VOLTAGE/" + rule["rule_id"],
        (case.measure, rule["object_id"], "project/" + project_id, "rule-scope/" + rule["scope"]),
        case.mode, assessment["reason"], "blocking" if rule["hard"] else "important", unit="mV",
        expected_ref=proof + "#/rule",
        observed=canonical(dict(source=proof + "#/solver/artifact/raw",
                                lower_mv=assessment["lower_mv"], failed=failed)))


def _publish(directory, job_id, value, *, suffix=".json"):
    """Publish an immutable-format evidence bundle without replacing any prior file."""
    target = directory / (digest(job_id) + suffix)
    payload = dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    with TemporaryDirectory(dir=directory, prefix=".rc-evidence-") as scratch:
        draft = Path(scratch) / "record"
        with draft.open("xb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.link(draft, target)
    if target.read_bytes() != payload:
        raise OSError("execution_evidence_readback_mismatch")
    return target


class CircuitRunControl:
    """Optional trusted lifecycle observer for the one existing CircuitExecution path.

    The context handlers receive real decisions; they never replace claim/finish
    or supply a ticket. The owner still authorizes the run outside this interface.
    """

    def __init__(self, constraint):
        if type(constraint) is not ConfiguredClaim:
            raise ValueError("exact configured claim constraint required")
        self.constraint = constraint

    def claiming(self):
        raise NotImplementedError

    def before_reserve(self, pin, generation):
        """Read-only, deny-only callback after runtime readback inside the existing guard."""
        raise NotImplementedError

    def finishing(self):
        raise NotImplementedError


class CircuitExecution:
    """Own the configured, serialized local service and consume only its fresh claims.

    The injected runtime observer still owns independently established runner
    capability and source registration. No filesystem or solver path is inferred
    from the design. Supply a dedicated evidence directory and a shared project
    Ledger; costs not independently measured remain unknown.
    """

    def __init__(self, workspace, ledger, observe_scene, *, runtime, solver, artifacts, expected=None):
        if (type(runtime) is not LocalCircuitRuntime or type(solver) is not LocalSolver
                or not isinstance(artifacts, Path) or not artifacts.is_absolute()):
            raise ValueError("requires local runtime, pinned solver and dedicated evidence directory")
        directory = artifacts.resolve(strict=True)
        if not directory.is_dir():
            raise ValueError("evidence directory is not available")
        self.service = ContinuousVerification.from_configuration(
            workspace, ledger, observe_scene, observe_runtime=runtime, expected=expected)
        self._workspace, self._ledger, self._solver, self._artifacts = workspace, ledger, solver, directory
        self._runtime = runtime

    def run_one(self, *, control=None, scope=None, expected_pin=None):
        """Claim and finish once, optionally for one explicitly pinned scope.

        Selection narrows an existing dispatch authorization. A controller owns
        its own constraint; callers cannot override it through this method.
        """
        if control is not None and (not isinstance(control, CircuitRunControl)
                                    or scope is not None or expected_pin is not None):
            raise ValueError("controller must own the circuit lifecycle constraint")
        constraint = None
        if control is not None:
            constraint = control.constraint
        elif scope is not None or expected_pin is not None:
            constraint = ConfiguredClaim(expected_pin, scope)
        if not self._solver.current():
            return dict(state="UNAVAILABLE", verdict="UNKNOWN", reason="solver_library_missing_or_changed",
                        job_id=None)
        if control is None:
            try:
                ticket = self.service.claim() if constraint is None else self.service.claim(constraint=constraint)
            except ConfiguredClaimRefused:
                if constraint is None or constraint.entered_reserve_guard:
                    raise
                return dict(state="NO_CLAIM", verdict="UNKNOWN", job_id=None,
                            reason="configured_claim_refused_before_reserve", safe_to_clear_marker=True)
        else:
            with control.claiming() as observe:
                ticket = self.service.claim(constraint=constraint, confirm_reserve=control.before_reserve)
                observe(ticket)
        if ticket is None:
            return dict(state="NO_CLAIM", verdict="UNKNOWN", job_id=None)
        job_id, payload = ticket
        request = self.service.get(job_id).request
        started = perf_counter()
        artifact_path = None
        stage = "claim_handoff_unavailable"
        try:
            wire = parse(payload)
            self.service.sync()
            handoff = prepare_claim(self._workspace, self.service, self._ledger, ticket,
                                    expected_pin=wire["workspace_pin"], solver_version=circuit_spice.VERSION,
                                    max_points=self._solver.max_points)
            if not handoff.configuration_bound:
                raise ValueError("claim_not_configuration_bound")
            stage = "circuit_rule_not_covered_by_case"
            rule = _supported_rule(self._workspace, handoff)
            stage = "runtime_originals_unverified"
            expected_sources = {p.id: p.source for p in handoff.prepared.models}
            ids = tuple(sorted(expected_sources))
            scope = RuntimeScope(request.binding.snapshot.project_id, "logical", handoff.prepared.case.mode,
                                 request.binding.check_id, request.binding.scope, request.binding.checker_version,
                                 request.owner, ids)
            observed = self._runtime(scope, ids)
            if (type(observed) is not RuntimeReadback or observed.scope != scope or observed.state != "available"
                    or any(row.state != "available" for row in observed.models)
                    or {row.model_id: row.source for row in observed.models} != expected_sources
                    or self.service.sync()["pin"] != handoff.workspace_pin
                    or not any(j.job_id == job_id and j.state == "RUNNING" for j in self.service.jobs)):
                raise ValueError("runtime_originals_unverified")
            stage = "solver_result_unverified"
            original = circuit_spice.execute(handoff.prepared, library=self._solver.library,
                                             library_sha256=self._solver.sha256,
                                             timeout_seconds=self._solver.timeout_seconds)
            raw = original["receipt"]
            try:
                waveform_complete = _validate(handoff, original, self._solver)
            except (AttributeError, KeyError, TypeError, ValueError, RecursionError, OverflowError):
                verified = False
                waveform_complete = False
            else:
                verified = True
            case_verdict = assess_evidence(raw).effective_verdict if verified else "UNKNOWN"
            waveform_complete = waveform_complete and case_verdict in ("PASS", "FAIL")
            case = handoff.prepared.case
            assessment = _assess_voltage(
                case, rule["interval"]["lower"],
                original["artifact"]["raw"] if waveform_complete else None,
                waveform_complete=waveform_complete, case_verdict=case_verdict,
                unavailable_reason=(raw.gap or "sample_voltage_waveform_unavailable") if verified else stage)
            basis = dict(format=_FORMAT, claim=wire, claim_sha256=digest(payload),
                         case_object=handoff.case_root, measured_net=case.measure,
                         case=asdict(case), preparation=handoff.prepared.descriptor,
                         rule=rule, rule_assessment=assessment, runtime=asdict(observed),
                         solver=dict(verified=verified, version=circuit_spice.VERSION, library_sha256=self._solver.sha256,
                                     report=original["report"], receipt=asdict(raw), artifact=original["artifact"]))
            basis_hash = digest(basis)
            # This is a distinct adapter receipt. The saved solver receipt and
            # case-scope findings are kept without modifying their fields.
            proof = f"circuit-execution:{job_id}:{basis_hash}"
            verdict = assessment["verdict"]
            findings = (
                (_rule_finding(request.binding.snapshot.project_id, case, rule, assessment, proof),)
                if verdict == "FAIL" else ()
            )
            queue_receipt = CheckResult(
                request.binding.snapshot.revision, *request.key, raw.execution if verified else "ERROR", verdict,
                (proof + "#/rule_assessment", proof + "#/solver/artifact/raw") if verdict in ("PASS", "FAIL") else (),
                findings, gap=assessment["reason"] if verdict == "UNKNOWN" else "",
                input_hash=request.input_hash, output_hash=basis_hash, usage=self._usage(started))
            stage = "execution_evidence_unavailable"
            artifact_path = _publish(self._artifacts, job_id,
                                     dict(evidence=basis, queue_receipt=asdict(queue_receipt)))
        except Exception:
            queue_receipt = CheckResult(
                request.binding.snapshot.revision, *request.key, "ERROR", "UNKNOWN",
                gap=stage, input_hash=request.input_hash, usage=self._usage(started))
        try:
            if control is None:
                settled = (self.service.finish(job_id, queue_receipt) if constraint is None else
                           self.service.finish(job_id, queue_receipt, constraint=constraint))
            else:
                with control.finishing() as observe:
                    settled = self.service.finish(job_id, queue_receipt, constraint=constraint)
                    observe(job_id, queue_receipt, settled)
        except Exception:
            settled = "reconciliation_required"
        verdict = assess_evidence(queue_receipt).effective_verdict if settled == "ACCEPTED" else "UNKNOWN"
        settlement_path = None
        try:
            response_hash = digest(asdict(queue_receipt))
            audit = self._ledger.audit()
            ledger_row, = (r for r in audit["rows"] if r["operation"] == digest(job_id))
            settlement_path = _publish(
                self._artifacts, job_id,
                dict(format="forgepcb.circuit-settlement/1", job_id=job_id, state=settled, verdict=verdict,
                     queue_receipt=asdict(queue_receipt), queue_response_sha256=response_hash,
                     evidence_file=artifact_path.name if artifact_path else None,
                     ledger_row=ledger_row, ledger_checkpoint=audit["checkpoint"]),
                suffix=".settlement.json")
        except (OSError, ValueError, sqlite3.Error):
            pass  # The call is never repeated after any attempted settlement.
        return dict(state=settled, job_id=job_id, verdict=verdict, gap=queue_receipt.gap,
                    evidence_path=artifact_path, settlement_path=settlement_path, receipt=queue_receipt)

    @staticmethod
    def _usage(started):
        return Usage(actor="forgepcb:circuit_execution", model_version=circuit_spice.VERSION,
                     skill_version=_FORMAT, elapsed_ms=round(1000 * (perf_counter() - started)))
