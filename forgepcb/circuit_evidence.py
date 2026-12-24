"""R09a：未布局电路的只读提取和仿真证据契约，不执行求解器。

仅支持合成低压电路的理想 R、C、激励和负载模型。额定值、激励和波形均用
显式整数单位。已提交快照、独立端点预期、模型状态和观测来源由调用方提供。
"""
from dataclasses import asdict, dataclass

from .events import Binding, Fact, Snapshot
from .project import canonical, digest
from .receipts import CheckResult, Finding
from .source_checks import Source
from .verification_queue import Request


CHECK_ID = "circuit.early_sim"
VERSION = "r09a:1"
UNITS = {"resistor": "ohm", "capacitor": "nF", "source": "mV", "load": "uA"}


def _name(value):
    if type(value) is not str or not value or value != value.strip() or "/" in value:
        raise ValueError("标识不能为空或包含作用域分隔符")
    return value


def _num(value, low=0, high=None):
    if type(value) is not int or value < low or (high is not None and value > high):
        raise ValueError("需要处于适用范围内的整数")


def _indexed(rows, key):
    if type(rows) is not tuple:
        raise ValueError("需要不可变记录元组")
    table = {key(row): row for row in rows}
    if len(rows) != len(table):
        raise ValueError("记录重复")
    return table


def _provenance(source, locator):
    if type(source) is not Source or type(locator) is not str or not locator.strip():
        raise ValueError("须提供原件版本、指纹与定位")


def _endpoints(rows, width):
    if type(rows) is not tuple or not rows:
        raise ValueError("须显式声明端点")
    for row in rows:
        if type(row) is not tuple or len(row) != width:
            raise ValueError("端点结构无效")
        for field in row:
            _name(field)
    _indexed(rows, lambda row: row[:-1])
    return tuple(sorted(rows))


@dataclass(frozen=True)
class Part:
    id: str
    model: str
    value: int
    unit: str
    pins: tuple[tuple[str, str], ...]  # 稳定物理端子 → 稳定网络 ID

    def __post_init__(self):
        _name(self.id)
        _name(self.model)
        _name(self.unit)
        _num(self.value)
        object.__setattr__(self, "pins", _endpoints(self.pins, 2))


@dataclass(frozen=True)
class Circuit:
    id: str
    reference: str
    parts: tuple[Part, ...]
    source: Source
    locator: str
    complete: bool

    def __post_init__(self):
        _name(self.id)
        _name(self.reference)
        _provenance(self.source, self.locator)
        if type(self.complete) is not bool:
            raise ValueError("须明确声明提取范围是否闭合")
        table = _indexed(self.parts, lambda p: p.id)
        object.__setattr__(self, "parts", tuple(table[k] for k in sorted(table)))


@dataclass(frozen=True)
class Model:
    id: str
    kind: str
    terminals: tuple[str, str]  # 有序，激励/负载首端对应正端。
    minimum: int
    maximum: int
    modes: tuple[str, ...]
    source: Source
    locator: str
    state: str = "reviewed"

    def __post_init__(self):
        _name(self.id)
        _provenance(self.source, self.locator)
        if self.kind not in UNITS or self.state not in ("reviewed", "proposed", "withdrawn"):
            raise ValueError("模型类别或复核状态无效")
        if type(self.terminals) is not tuple or len(self.terminals) != 2:
            raise ValueError("仅支持显式双端模型")
        _indexed(self.terminals, _name)
        modes = _indexed(self.modes, _name)
        if not modes:
            raise ValueError("须显式声明模型适用工况")
        object.__setattr__(self, "modes", tuple(sorted(modes)))
        _num(self.minimum, 1 if self.kind in ("resistor", "capacitor") else 0)
        _num(self.maximum, self.minimum, 6000 if self.kind == "source" else None)


@dataclass(frozen=True)
class Case:
    """一条模型适用域内的独立场景。nominal/corner 为用户给定的准确场景，不自动推角点。"""
    id: str
    circuit: str
    mode: str
    corner: str
    connections: tuple[tuple[str, str, str], ...]  # 独立端点预期：器件 → 针 → 网
    overrides: tuple[tuple[str, int, str], ...]
    drive: str  # 唯一激励器件 ID
    measure: str  # 观测网，以 Circuit.reference 为参照
    initial_mv: tuple[tuple[str, int], ...]  # 完整网初值，包括参考网 0 mV
    period_us: int
    pulse_high_us: int  # 激励每周期先 0 mV，随后高电平保持指定时间。
    cycles: int
    max_step_us: int
    low_mv: int
    high_mv: int
    source: Source
    locator: str

    def __post_init__(self):
        for name in (self.id, self.circuit, self.mode, self.corner, self.drive, self.measure):
            _name(name)
        _provenance(self.source, self.locator)
        object.__setattr__(self, "connections", _endpoints(self.connections, 3))
        overrides = _indexed(self.overrides, lambda row: _name(row[0]))
        for _, value, unit in overrides.values():
            _num(value)
            _name(unit)
        initial = _indexed(self.initial_mv, lambda row: _name(row[0]))
        for _, mv in initial.values():
            _num(mv, 0, 6000)
        for k, table in (("overrides", overrides), ("initial_mv", initial)):
            object.__setattr__(self, k, tuple(table[key] for key in sorted(table)))
        _num(self.period_us, 4)
        _num(self.pulse_high_us, 1, self.period_us - 1)
        _num(self.cycles, 5, 100)
        _num(self.max_step_us, 1, self.period_us // 4)
        _num(self.low_mv, 0, 5999)
        _num(self.high_mv, self.low_mv + 1, 6000)

    @property
    def scope(self):
        return f"{self.circuit}/{self.id}"


def sample_rule_scope(row, case):
    """Static scope of the fixed RC voltage checker, not readiness or admission."""
    if row["check_id"] != CHECK_ID:
        return "NOT_RC"
    if (type(case) is not Case or row["object_id"] != "case/" + case.scope
            or row["mode"] != case.mode):
        return "CASE_UNVERIFIED"
    limits = row["interval"]
    if (row["fragment_id"] != "case" or row["validator_version"] != VERSION
            or row["metric"] != "sample_voltage" or row["unit"] != "mV"
            or type(limits["lower"]) is not int or limits["upper"] is not None
            or not 0 <= limits["lower"] <= case.high_mv):
        return "UNSUPPORTED_RULE"
    return "RULE_MATCH_ONLY"


def logical_facts(circuits, models, cases):
    """用于构建提交后的逻辑快照。缺失模型保留显式依赖，不阻塞其他作业域。"""
    table = _indexed(circuits, lambda c: c.id)
    registry = _indexed(models, lambda m: m.id)
    tasks = _indexed(cases, lambda c: c.scope)
    model_ids = set(registry) | {p.model for c in table.values() for p in c.parts}
    rows = [Fact("model/" + m, digest(asdict(registry[m])) if m in registry else "missing", ())
            for m in sorted(model_ids)]
    for c in table.values():
        ids = tuple(f"part/{c.id}/{p.id}" for p in c.parts)
        for pid, part in zip(ids, c.parts):
            rows.append(Fact(pid, digest(asdict(part)), ("model/" + part.model,)))
        rows.append(Fact("circuit/" + c.id, digest(asdict(c)), ids))
    for case in tasks.values():
        if case.circuit not in table:
            raise ValueError("场景引用未声明电路")
        rows.append(Fact("case/" + case.scope, digest(asdict(case)), ("circuit/" + case.circuit,)))
    return tuple(sorted(rows, key=lambda f: f.object_id))


@dataclass(frozen=True)
class Prepared:
    request: Request
    circuit: Circuit
    case: Case
    parts: tuple[Part, ...]
    models: tuple[Model, ...]
    solver_version: str
    max_points: int

    @property
    def descriptor(self):
        """调度器之外的净输入，只传此作用域，不传旁支或整板。"""
        return dict(project=self.request.binding.snapshot.project_id, case=asdict(self.case),
                    reference=self.circuit.reference, parts=tuple(map(asdict, self.parts)),
                    models=tuple(map(asdict, self.models)), circuit_source=asdict(self.circuit.source),
                    circuit_locator=self.circuit.locator, solver=self.solver_version,
                    max_points=self.max_points, units=dict(time="us", voltage="mV"))


def prepare(snapshot: Snapshot, circuit: Circuit, models: tuple[Model, ...], case: Case, *,
            generation: int, solver_version: str, max_points: int,
            owner: str, needed_by: str, priority=1, budget_micros=0, estimate_micros=0):
    """复核规范提取物属于当前逻辑快照；缺口形成 WAITING 请求，不执行任何工具。"""
    if snapshot.snapshot_kind != "logical" or case.circuit != circuit.id:
        raise ValueError("要求同作用域的逻辑快照")
    _name(solver_version)
    _num(max_points, 2, 10000)
    registry = _indexed(models, lambda m: m.id)
    relevant = tuple(registry[k] for k in sorted({p.model for p in circuit.parts} & registry.keys()))
    binding = Binding(snapshot, CHECK_ID, case.scope, VERSION, ("case/" + case.scope,), generation)
    actual = snapshot.index()
    supplied = logical_facts((circuit,), relevant, (case,))
    gaps = [f"snapshot:{f.object_id}" for f in supplied if actual.get(f.object_id) != f]
    observed = {(p.id, pin): net for p in circuit.parts for pin, net in p.pins}
    expected = {(p, pin): net for p, pin, net in case.connections}
    nets = set(observed.values())
    if not circuit.complete or not circuit.parts:
        gaps.append("incomplete_circuit")
    if (case.source.sha256 == circuit.source.sha256 or case.source.reference == circuit.source.reference):
        gaps.append("non_independent_connections")
    for p, pin in sorted(expected.keys() | observed.keys()):
        if expected.get((p, pin)) != observed.get((p, pin)):
            gaps.append(f"connection:{p}/{pin}")
    if set(dict(case.initial_mv)) != nets or dict(case.initial_mv).get(circuit.reference) != 0:
        gaps.append("initial_conditions")
    if case.measure not in nets or case.measure == circuit.reference:
        gaps.append("measure_net")
    initial_required_points = (case.period_us * case.cycles + case.max_step_us - 1) // case.max_step_us + 1
    if max_points < initial_required_points:
        gaps.append("sample_budget")
    overrides = {pid: (v, u) for pid, v, u in case.overrides}
    gaps.extend("override:" + k for k in overrides.keys() - {p.id for p in circuit.parts})
    parts, sources = [], []
    neighbors = {net: set() for net in nets}
    for part in circuit.parts:
        value, unit = overrides.get(part.id, (part.value, part.unit))
        parts.append(Part(part.id, part.model, value, unit, part.pins))
        model = registry.get(part.model)
        if model is None or model.state != "reviewed":
            gaps.append("model:" + part.id)
            continue
        pins = dict(part.pins)
        if pins.keys() != set(model.terminals) or len(set(pins.values())) != 2:
            gaps.append("terminals:" + part.id)
        else:
            x, y = (pins[t] for t in model.terminals)
            neighbors[x].add(y)
            neighbors[y].add(x)
        if case.mode not in model.modes or unit != UNITS[model.kind] or not model.minimum <= value <= model.maximum:
            gaps.append("model_domain:" + part.id)
        if model.kind == "source":
            sources.append(part.id)
            if (pins.get(model.terminals[1]) != circuit.reference
                    or case.high_mv > value):
                gaps.append("source_reference_or_amplitude")
    if sources != [case.drive]:
        gaps.append("drive_source")
    active, pending = set(), [circuit.reference]
    while pending:
        net = pending.pop()
        if net not in active:
            active.add(net)
            pending.extend(neighbors.get(net, set()) - active)
    if active != nets:
        gaps.append("floating_or_missing_reference")
    key = digest([binding.dependency_digest, solver_version, max_points])
    req = Request(binding, priority, budget_micros, estimate_micros, owner, needed_by,
                  missing=tuple(gaps), rule_input_hash=key)
    return Prepared(req, circuit, case, tuple(parts), relevant, solver_version, max_points)


@dataclass(frozen=True)
class Waveform:
    descriptor_hash: str
    snapshot_hash: str
    generation: int
    solver_version: str
    time_unit: str
    voltage_unit: str
    measured_net: str
    reference_net: str
    source: Source
    locator: str
    converged: bool
    samples: tuple[tuple[int, int], ...]

    def __post_init__(self):
        _provenance(self.source, self.locator)
        _num(self.generation, 1)
        _name(self.measured_net)
        _name(self.reference_net)
        if type(self.converged) is not bool or type(self.samples) is not tuple:
            raise ValueError("须明确声明收敛并提供不可变样本")
        for at, voltage in self.samples:
            _num(at)
            if type(voltage) is not int:
                raise ValueError("波形电压须为整数")


def observe(prepared: Prepared, waveform: Waveform | None):
    """仅验声明的采样序列：每个约定周期含一升一降，不证明相邻采样间的实际行为。"""
    req, case = prepared.request, prepared.case
    sent = req.binding
    report = dict(hardware="UNKNOWN", mode=case.mode, corner=case.corner,
                  descriptor_hash=req.input_hash, cycles=(), expectation=asdict(case.source),
                  expectation_locator=case.locator)

    def done(verdict, gap="", *, execution="COMPLETED", evidence=(), findings=()):
        payload = report | dict(gap=gap, verdict=verdict)
        return payload | dict(receipt=CheckResult(sent.snapshot.revision, CHECK_ID, case.scope,
                                                   execution, verdict, evidence, findings, gap=gap,
                                                   input_hash=req.input_hash, output_hash=digest(payload)))

    if req.wait_reason:
        return done("UNKNOWN", ",".join(req.missing) or req.wait_reason)
    if waveform is None:
        return done("UNKNOWN", "waveform_missing")
    if (waveform.descriptor_hash, waveform.snapshot_hash, waveform.generation, waveform.solver_version) != (
            req.input_hash, sent.snapshot.fingerprint, sent.generation, prepared.solver_version):
        return done("STALE", "binding_changed")
    report["observation"] = asdict(waveform.source)
    report["observation_locator"] = waveform.locator
    if (waveform.time_unit, waveform.voltage_unit) != ("us", "mV"):
        return done("UNKNOWN", "units_mismatch")
    if (waveform.measured_net, waveform.reference_net) != (case.measure, prepared.circuit.reference):
        return done("UNKNOWN", "probe_binding_mismatch")
    if (waveform.source.sha256 == case.source.sha256 or waveform.source.reference == case.source.reference):
        return done("UNKNOWN", "non_independent_observation")
    if not waveform.converged:
        return done("UNKNOWN", "not_converged", execution="ERROR")
    points = waveform.samples
    stop = case.cycles * case.period_us
    if (not 2 <= len(points) <= prepared.max_points or points[0][0] != 0 or points[-1][0] != stop
            or any(not 0 < b[0] - a[0] <= case.max_step_us for a, b in zip(points, points[1:]))):
        return done("UNKNOWN", "insufficient_or_unordered_samples")
    if any(not 0 <= mv <= 6000 for _, mv in points):
        return done("UNKNOWN", "waveform_outside_supported_domain")
    if points[0][1] != dict(case.initial_mv)[case.measure]:
        return done("UNKNOWN", "waveform_initial_mismatch")

    transitions = [[0, 0] for _ in range(case.cycles)]
    last = None
    for at, mv in points:
        state = 0 if mv <= case.low_mv else 1 if mv >= case.high_mv else None
        if state is None:
            continue
        if last is not None and state != last:
            transitions[min((at - 1) // case.period_us, case.cycles - 1)][0 if state else 1] += 1
        last = state
    report["cycles"] = tuple((rise, fall) for rise, fall in transitions)
    report["waveform_hash"] = digest(asdict(waveform))
    bad = tuple(i + 1 for i, pair in enumerate(report["cycles"]) if pair != (1, 1))
    expect = f"{case.source.reference}@{case.source.revision}:{case.locator}:{case.source.sha256}"
    observed = f"{waveform.source.reference}@{waveform.source.revision}:{waveform.locator}:{waveform.source.sha256}"
    evidence = (expect, observed, "waveform:" + report["waveform_hash"])
    if bad:
        issue = Finding("CIRCUIT.SAMPLED_CYCLE", (case.measure,), case.mode, "unexpected_edges",
                        "blocking", expected_ref=expect, observed=canonical(dict(cycles=bad)))
        return done("FAIL", evidence=evidence, findings=(issue,))
    return done("PASS", evidence=evidence)
