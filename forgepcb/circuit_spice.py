"""已准备的逻辑电路 → 真实本地求解 → 现有采样证据判定。无队列或签收副作用。"""
from dataclasses import replace
from hashlib import sha256
import json
import math
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from uuid import uuid4

from . import circuit_evidence as evidence
from ._circuit_spice_worker import VERSION, deck
from .nets import unique_object
from .project import canonical, digest
from .source_checks import Source


def _packet(prepared):
    case, circuit, req = prepared.case, prepared.circuit, prepared.request
    binding = req.binding
    verified = evidence.prepare(
        binding.snapshot, circuit, prepared.models, case, generation=binding.generation,
        solver_version=VERSION, max_points=prepared.max_points, owner=req.owner, needed_by=req.needed_by,
        priority=req.priority, budget_micros=req.budget_micros, estimate_micros=req.estimate_micros)
    if prepared != verified:
        raise ValueError("prepared input does not match the bound facts")
    models = {m.id: m for m in prepared.models}
    names = [circuit.reference, *sorted(set(dict(case.initial_mv)) - {circuit.reference})]
    slots = {name: i for i, name in enumerate(names)}
    rows = []
    for part in prepared.parts:
        model = models[part.model]
        pins = dict(part.pins)
        rows.append([model.kind, *(slots[pins[t]] for t in model.terminals), part.value])
    return dict(nodes=len(names), parts=rows, probe=slots[case.measure],
                initial=[dict(case.initial_mv)[n] for n in names],
                period=case.period_us, high=case.pulse_high_us, cycles=case.cycles, step=case.max_step_us)


def _samples(case, points, times, values):
    """Project real samples into (t-1,t] µs buckets, without interpolation."""
    stop = case.period_us * case.cycles
    end_sec, step_sec = stop / 1e6, case.max_step_us / 1e6
    if (type(times) is not list or type(values) is not list or len(times) != len(values)
            or not 2 <= len(times) <= 100000
            or not all(type(v) in (float, int) and math.isfinite(v) for xs in (times, values) for v in xs)
            or times[0] != 0 or abs(times[-1] - end_sec) > 4 * math.ulp(end_sec)
            or any(a >= b or b-a > step_sec + 4 * math.ulp(b) for a, b in zip(times, times[1:]))):
        raise ValueError("unbounded or incomplete wave")

    def state(mv):
        return 0 if mv <= case.low_mv else 1 if mv >= case.high_mv else None

    sampled = []
    for i, (at, volts) in enumerate(zip(times, values)):
        # One binary64 ulp at the 6 V full scale admits roundoff at ground.
        # Never modify the raw artifact or clip a physical excursion.
        if not -math.ulp(6.0) <= volts <= 6.0:
            raise ValueError("raw sample outside the voltage domain")
        mv = max(0, volts) * 1000
        quantized = round(mv)
        band = state(mv)
        if band != state(quantized):
            raise ValueError("voltage quantization changed the threshold classification")

        if i == 0:
            tick = 0
        elif i == len(times) - 1:
            tick = stop
        else:
            tick = max(1, math.ceil(at * 1e6))
            # Confirm the bucket in the source unit. Multiplication can
            # round across a boundary, but an observed late point stays late.
            if tick > 1 and at <= (tick - 1) / 1e6:
                tick -= 1
            elif at > tick / 1e6:
                tick += 1
        if sampled and sampled[-1][0] == tick:
            previous_band = state(sampled[-1][1])
            if previous_band is None and band is not None:
                sampled[-1] = (tick, quantized)
            elif previous_band is not None and band is not None and previous_band != band:
                raise ValueError("opposite threshold observations within one time bucket")
        else:
            sampled.append((tick, quantized))
    if (len(sampled) > points or
            any(not 0 < b[0]-a[0] <= case.max_step_us for a, b in zip(sampled, sampled[1:]))):
        raise ValueError("integer sample budget or coverage exceeded")
    return tuple(sampled)


def _missing(prepared, reason=None, *, execution="COMPLETED", artifact=None):
    original = evidence.observe(prepared, None)
    receipt = original.pop("receipt")
    if reason is not None:
        original["gap"] = reason
        receipt = replace(receipt, execution=execution, gap=reason, output_hash=digest(original))
    return dict(report=original, receipt=receipt, artifact=artifact)


def execute(prepared, *, library, library_sha256, timeout_seconds=20):
    """显式本地执行。调用方仍负责当前作业许可、可信 DLL 和回执签收。"""
    if type(prepared) is not evidence.Prepared:
        raise TypeError("requires circuit_evidence.Prepared")
    if prepared.request.wait_reason:
        return _missing(prepared)
    if prepared.solver_version != VERSION:
        return _missing(prepared, "unsupported_solver_contract")
    if (type(timeout_seconds) not in (int, float) or not math.isfinite(timeout_seconds)
            or not 0 < timeout_seconds <= 60):
        raise ValueError("local solver timeout must be in (0, 60] seconds")
    if library is None or type(library_sha256) is not str:
        return _missing(prepared, "solver_library_missing")
    try:
        path = Path(library).resolve(strict=True)
        if not path.is_file():
            return _missing(prepared, "solver_library_missing")
        if sha256(path.read_bytes()).hexdigest() != library_sha256:
            return _missing(prepared, "solver_library_identity_changed")
        packet = _packet(prepared)
        lines, _ = deck(packet)
    except OSError:
        return _missing(prepared, "solver_library_unreadable")
    except (TypeError, ValueError, KeyError):
        return _missing(prepared, "unsupported_or_unbound_rc_input")
    run = uuid4().hex
    worker = Path(__file__).with_name("_circuit_spice_worker.py").resolve()
    try:
        with TemporaryDirectory(prefix="forgepcb-rc-") as tmp:
            child = subprocess.run([sys.executable, "-I", "-B", str(worker), str(path), library_sha256],
                                   input=canonical(packet).encode("utf8"), capture_output=True, cwd=tmp,
                                   timeout=timeout_seconds, check=False)
        if sha256(path.read_bytes()).hexdigest() != library_sha256:
            return _missing(prepared, "solver_library_identity_changed")
    except subprocess.TimeoutExpired:
        return _missing(prepared, "solver_timeout", execution="ERROR")
    except OSError:
        return _missing(prepared, "solver_worker_unavailable", execution="ERROR")
    if child.returncode != 0:
        return _missing(prepared, "solver_worker_failed", execution="ERROR")
    try:
        wave = json.loads(child.stdout, object_pairs_hook=unique_object)
        if (type(wave) is not dict or set(wave) != {"time_s", "voltage_v", "notices", "deck"}
                or wave["deck"] != lines or type(wave["notices"]) is not list
                or any(type(notice) is not str for notice in wave["notices"])):
            raise ValueError("unexpected worker result")
        artifact = dict(run=run, solver=VERSION, library_sha256=library_sha256,
                        input_hash=prepared.request.input_hash,
                        snapshot_sha256=prepared.request.binding.snapshot.fingerprint,
                        generation=prepared.request.binding.generation,
                        probe=prepared.case.measure, reference=prepared.circuit.reference, raw=wave)
        # 把实际求解原件、观察归属和后续采样分开保存。
        fingerprint = digest(artifact)
    except (TypeError, ValueError):
        return _missing(prepared, "solver_worker_output_invalid", execution="ERROR")
    case, req = prepared.case, prepared.request
    try:
        samples = _samples(case, prepared.max_points, wave["time_s"], wave["voltage_v"])
    except (ValueError, OverflowError, IndexError):
        return _missing(prepared, "waveform_not_sufficient_or_quantization_ambiguous", artifact=artifact)
    observation = evidence.Waveform(req.input_hash, req.binding.snapshot.fingerprint, req.binding.generation,
                                    VERSION, "us", "mV", case.measure, prepared.circuit.reference,
                                    Source("local-ngspice:" + run, VERSION, fingerprint),
                                    "/raw/voltage_v", True, samples)
    report = evidence.observe(prepared, observation)
    receipt = report.pop("receipt")
    return dict(report=report, receipt=receipt, artifact=artifact)
