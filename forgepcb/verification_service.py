"""R04c：由调用方串行驱动的本地验证，既不是写者也不是冻结事务。

    service = ContinuousVerification(workspace, rules, policies, ledger, observe_scene,
                                     observe_runtime=local_inventory)
    service.sync()                  # 提交或 reconcile 后，亦可轮询
    service.run_one(local_checker)  # 显式注入的合成替身；也可分开 claim / finish
    report = service.barrier()      # 从现场重读，不会顺便消费漏投的事件

observe_scene 是独立读取的外围现场标识（不含 Workspace 已跟踪的版本）。目录、
来源及上限由可信控制端固定；固定目录入口更换目录须新开实例。from_configuration
入口改由当前 Workspace 的可信原件核定目录，只调度其 AUTO 电路候选。工程和替身调度需串行，
累计预算池可跨进程共享。冷启从工程真源重放，既不恢复执行权也不导入内存
回执，须重新验证；预算预留不重置。这里只交付本地描述符，非模型/服务授权。
observe_runtime(scope, model_ids) 只读实际运行端，由可信本地调用方独立提供。
不能用工程内附原件、声明或期望摘要填回实际观测；没有观察器的模型检查等待。
"""
from dataclasses import asdict, dataclass, field, replace
from secrets import token_hex
import sqlite3

from . import circuit_evidence, rule_inputs
from ._circuit_spice_worker import TIMING_LIMITS
from .context_budget import _hex, _label
from .context_ledger import ClaimPool, ClaimRefused, Ledger
from .events import EventLog
from .placement_watch import PlacementUnavailable, PlacementWatch
from .project import canonical, digest
from .receipts import CheckResult
from .source_checks import Source
from .transactions import Workspace, WorkspacePinMismatch
from .verification_queue import VerificationQueue, from_activation


@dataclass(frozen=True)
class Policy:
    """按检查器固定单次预算和可信费用上界；未知上界不准调用。"""
    owner: str
    priority: int
    budget_micros: int
    estimate_micros: int | None


@dataclass(frozen=True)
class RuntimeScope:
    """稳定任务范围，模型身份和来源另行逐项比对，不借用同检查器的其他 scope。"""
    project: str
    domain: str
    mode: str
    check_id: str
    scope: str
    checker_version: str
    owner: str
    model_ids: tuple[str, ...]


@dataclass(frozen=True)
class ModelReadback:
    """执行端独立读取的实际原件身份。available 需要实际来源摘要，不是配置声明。"""
    model_id: str
    source: Source | None
    state: str  # available / missing / unknown / revoked

    def __post_init__(self):
        if (type(self.model_id) is not str or not self.model_id.strip()
                or self.state not in ("available", "missing", "unknown", "revoked")
                or self.source is not None and type(self.source) is not Source
                or self.state == "available" and self.source is None):
            raise ValueError("运行模型证据格式无效")


@dataclass(frozen=True)
class RuntimeReadback:
    """实际能力和模型原件读回。每个 scope 的 serial 在任一状态变化时递增。

    即使从撤销恢复到相同字节也必须推进 serial；重读同一证据不递增。
    若读回失败返回 None。调用方须串行读取、发布状态和领取，避免检查与
    交付间的竞争；这里不假定能观察到未反映在 serial 的瞬时外部变化。
    """
    scope: RuntimeScope
    serial: int
    state: str  # available / missing / unknown / revoked
    models: tuple[ModelReadback, ...]

    def __post_init__(self):
        if (type(self.scope) is not RuntimeScope or type(self.serial) is not int or self.serial < 1
                or self.state not in ("available", "missing", "unknown", "revoked")
                or type(self.models) is not tuple or any(type(m) is not ModelReadback for m in self.models)
                or len({m.model_id for m in self.models}) != len(self.models)):
            raise ValueError("运行能力证据格式无效或原件身份重复")
        object.__setattr__(self, "models", tuple(sorted(self.models, key=lambda m: m.model_id)))


def _closure(snapshot, roots):
    table = snapshot.index()
    facts = {}
    todo = list(roots)
    while todo:
        key = todo.pop()
        if key not in facts and key in table:
            facts[key] = table[key].ref
            todo.extend(table[key].depends_on or ())
    return facts


def _model_gap(expected, observed):
    if observed is None:
        return "runtime_missing"
    if observed.state != "available":
        return "runtime_" + observed.state
    if observed.source.revision != expected.revision:
        return "runtime_wrong_version"
    if observed.source != expected:
        return "runtime_wrong_source"
    return ""


def _mode(version, domain):
    return version["task"].mode if domain == "native" else None


def _history(state, prefix):
    """在推进任何队列前核对整链、版本对应和旧尾；缺号只能从真源全量恢复。"""
    prior_count, prior_hash = prefix
    if digest(state["evidence"][:prior_count]) != prior_hash:
        raise ValueError("工程事务历史分叉或截断")
    versions = state["versions"]
    log = EventLog(*(v.snapshot() for v in versions[0]["inputs"].values()))
    for generation, version in enumerate(versions, 1):
        event = version["event"]
        if event is not None and log.append(event) is None:
            raise ValueError("任务版本重复引用同一事件")
        if (version["checkpoint"] != log.checkpoint or version["task"].generation != generation
                or any(log.head(d) != data.snapshot() for d, data in version["inputs"].items())):
            raise ValueError("版本与事件检查点不一致")
    if (state["events"] != log.events or state["event_log"] != log.dumps()
            or state["checkpoint"] != log.checkpoint or state["task"] != versions[-1]["task"]
            or any(log.head(d) != data.snapshot() for d, data in state["inputs"].items())):
        raise ValueError("事件缺号或现场与历史不一致")


def _payload(job, data, *, claim_boundary=None, activation=None):
    """只取检查依赖闭包的事实引用、直接选择的器件参数和绑定，不传原件或整工程。"""
    req = job.request
    binding = req.binding
    facts = _closure(binding.snapshot, binding.roots)
    parts, widths = {}, {}
    if binding.snapshot.snapshot_kind == "logical":
        for circuit in data.circuits:
            for part in circuit.parts:
                key = f"part/{circuit.id}/{part.id}"
                if key in binding.roots or (claim_boundary is not None and key in facts):
                    parts[key] = dict(value=part.value, unit=part.unit)
    else:
        for trace in data.physical.traces or ():
            key = "copper/" + trace.copper_id
            if key in binding.roots:
                widths[key] = trace.width_nm
    envelope = dict(job_id=job.job_id, revision=binding.snapshot.revision,
                    domain=binding.snapshot.snapshot_kind, generation=binding.generation,
                    check_id=binding.check_id, scope=binding.scope, version=binding.checker_version,
                    input_hash=req.input_hash, runtime_epoch=req.runtime_epoch,
                    facts=facts, parts=parts, widths_nm=widths)
    if (binding.snapshot.snapshot_kind == "native" and activation is not None
            and activation["fragment_id"] == "pose"):
        # 只披露命中对象；其余位姿即使是显式依赖，也只提供上方的事实引用。
        key = activation["object_id"]
        if (key not in binding.roots or "placement" not in activation["selector"]["roles"]
                or (activation["check_id"], activation["scope"]) != req.key
                or activation["input_hash"] != req.input_hash or not req.input_hash):
            raise ValueError("位姿与当前检查范围不符")
        position, = (p for p in data.physical.placements if "placement/" + p.component_id == key)
        pose = asdict(position.pose)
        if digest(pose) != facts[key][1]:
            raise ValueError("位姿与本次读回不符")
        envelope["placement"] = dict(object_id=key, pose=pose, metric=activation["metric"],
                                     unit=activation["unit"], interval=activation["interval"])
    if claim_boundary is not None:
        pin, task_generation = claim_boundary
        envelope.update(workspace_pin=pin, task_generation=task_generation)
    return canonical(envelope)


def _claim_identity(request):
    return dict(target_hash=digest([request.owner, request.binding.check_id, request.binding.checker_version]),
                input_hash=request.input_hash, policy_hash=digest(asdict(request)))


def _unsettled_claim(usage, identity):
    return any(row["role"] == "verification"
               and (row["state"] == "UNCERTAIN" or row["state"] == "RESERVED"
                    and row["policy_hash"] == identity["policy_hash"])
               and all(row[key] == identity[key] for key in ("target_hash", "input_hash"))
               for row in usage["rows"])


@dataclass(frozen=True)
class ClaimTerminal:
    """Separate control-end evidence of the predecessor's business ending."""
    operation: str
    response_hash: str
    source: Source

    def __post_init__(self):
        if not _hex(self.operation) or not _hex(self.response_hash) or type(self.source) is not Source:
            raise ValueError("an independent terminal witness is required")


@dataclass(frozen=True)
class ClaimGrant:
    """An independently approved ordinary action, never a job ID or wire flag."""
    domain: str
    check_id: str
    scope: str
    version: str
    input_hash: str
    execution: str
    source: Source
    kind: str = "first"
    previous: str | None = None
    terminal: ClaimTerminal | None = None

    def __post_init__(self):
        _label(self.domain, self.check_id, self.scope, self.version)
        if (self.domain not in {"native", "logical"} or not _hex(self.input_hash)
                or not _hex(self.execution) or type(self.source) is not Source
                or type(self.kind) is not str
                or self.kind not in {"first", "new", "retry", "recheck"}):
            raise ValueError("invalid ordinary claim grant")
        if self.kind == "first":
            if self.previous is not None or self.terminal is not None:
                raise ValueError("first claims have no predecessor")
        elif not _hex(self.previous):
            raise ValueError("a new action needs the exact predecessor")
        if self.kind == "recheck":
            if type(self.terminal) is not ClaimTerminal or self.terminal.operation != self.previous:
                raise ValueError("recheck requires independent terminal evidence for its predecessor")
        elif self.terminal is not None:
            raise ValueError("terminal evidence does not authorize this action kind")


@dataclass(frozen=True)
class ClaimAuthority:
    """One control-side cut; never composed from a submitted Request."""
    pool: ClaimPool
    pin: str
    task_hash: str
    scene: str
    grants: tuple[ClaimGrant, ...]

    def __post_init__(self):
        _label(self.scene)
        if (type(self.pool) is not ClaimPool or not _hex(self.pin) or not _hex(self.task_hash)
                or type(self.grants) is not tuple or any(type(g) is not ClaimGrant for g in self.grants)):
            raise ValueError("ordinary authority requires a current independent cut")
        if len({(g.domain, g.check_id, g.scope) for g in self.grants}) != len(self.grants):
            raise ValueError("ambiguous claim grants in one cut")


class ConfiguredClaimRefused(ValueError):
    """The explicit configured candidate was denied before attempting a reserve."""


@dataclass(frozen=True)
class ConfiguredClaim:
    """Pin and scope already authorized by the caller; not a dispatch grant."""

    pin: str
    scope: str
    expected_job_id: str | None = None
    _started: bool = field(init=False, default=False, compare=False)
    _entered_guard: bool = field(init=False, default=False, compare=False)
    _job_id: str | None = field(init=False, default=None, compare=False)

    def __post_init__(self):
        def sha(value):
            return (type(value) is str and len(value) == 64
                    and all(char in "0123456789abcdef" for char in value))

        if (not sha(self.pin) or type(self.scope) is not str or not self.scope or self.scope != self.scope.strip()
                or self.expected_job_id is not None and not sha(self.expected_job_id)):
            raise ValueError("explicit claim pin and exact scope required")

    @property
    def entered_reserve_guard(self):
        """The guarded path reached the reservation boundary, not just its lock."""
        return self._entered_guard


@dataclass(frozen=True)
class _StagedBasis:
    """Comparison only, never a plan, work ticket, or admission."""
    pin: str
    generation: int
    basis: str
    keys: frozenset


class ContinuousVerification:
    def __init__(self, workspace, rules, policies, ledger, observe_scene, *,
                 observe_runtime=None, exceptions=(), expected=None, _configuration=False,
                 saved_placement=None, ordinary_authority=None):
        if not isinstance(workspace, Workspace) or type(ledger) is not Ledger or not callable(observe_scene):
            raise ValueError("需要工程、预算池与独立现场读回")
        if observe_runtime is not None and not callable(observe_runtime):
            raise ValueError("运行端读回须为本地可调用对象")
        if ordinary_authority is not None and (not callable(ordinary_authority) or ledger.claim_pool is None):
            raise ValueError("ordinary authority requires an explicitly created claim pool")
        if ledger.claim_pool is not None and (_configuration or saved_placement is not None
                                             or type(workspace) is not Workspace):
            raise ValueError("versioned claim pools are ordinary-only")
        self._ordinary_authority = ordinary_authority
        self._claim_status = {"status": "NO_TASK", "reason": "not_attempted"}
        self._ordinary_retries = {}
        self._ordinary_issued = {}
        if saved_placement is not None:
            if (type(saved_placement) is not PlacementWatch or type(workspace) is not Workspace
                    or _configuration or exceptions):
                raise ValueError("保存位姿复验需要独立的单器件原生工作区")
            rules = tuple(rules)
        self._placement_watch = saved_placement
        self._placement_epoch = None
        self._arrival_probe = None
        self._placement_delivery = None
        self._runtime_observer = observe_runtime
        self._runtime_seen = {}
        self._runtime_high = {}
        self._workspace = workspace
        self._configuration = _configuration
        self._configuration_keys = set()
        self._configuration_waits = {}
        self._configuration_basis = None
        self._staged_basis = None
        self._claim_boundaries = {}
        self._uncertain_claims = set()
        self._rules, self._exceptions = rules, exceptions
        self._policies = dict(policies)
        if any(type(p) is not Policy for p in self._policies.values()):
            raise ValueError("缺检查器调度策略")
        self._ledger = ledger
        self._observe = observe_scene
        self._prefix = (0, digest([]))
        self._version = None
        self._pin = self._scene = None
        self._dirty = False
        self._plans = {}
        self._queues = {}
        self._owners = {}
        self._running = set()
        self._archive = []
        self.sync(expected=expected)

    @classmethod
    def from_configuration(cls, workspace, ledger, observe_scene, *, observe_runtime, expected=None):
        """Use only the verified current Workspace configuration for logical dispatch."""
        return cls(workspace, (), {}, ledger, observe_scene, observe_runtime=observe_runtime,
                   expected=expected, _configuration=True)

    @property
    def claim_status(self):
        """Last ordinary attempt, without work IDs, values, pool pins or paths."""
        return dict(self._claim_status)

    @property
    def configuration_bound(self):
        return self._configuration

    def claim_boundary(self, job_id):
        """Return the exact (workspace pin, task generation) attached to a formal claim."""
        return self._claim_boundaries[job_id]

    def observes_runtime(self, observer):
        """Allow a local coordinator to bind the same runtime reader without exposing it."""
        return self._runtime_observer is observer

    @property
    def events(self):
        return self._log.events

    @property
    def notifications(self):
        return tuple(dict(n, domain=d) for d, q in self._queues.items() for n in q.notifications)

    @property
    def archive(self):
        return tuple(self._archive)

    def get(self, job_id):
        return self._owners[job_id].get(job_id)

    @property
    def jobs(self):
        """各域当前有效范围的最新请求，含等待原因、原始代次、引用来源。"""
        return tuple(job for job, _ in self._active_jobs())

    def _active_jobs(self):
        for domain, plan in self._plans.items():
            for row in plan["activations"]:
                if row["applicability"] != "NOT_APPLICABLE" and self._eligible(domain, row):
                    yield self._queues[domain].latest((row["check_id"], row["scope"])), row

    def _eligible(self, domain, row):
        return (not self._configuration or domain == "logical"
                and (row["check_id"], row["scope"]) in self._configuration_keys)

    def _unchanged_after_pin_refusal(self, expected):
        """Only the controller's own verified cut can distinguish a bad caller pin from drift."""
        if (not self._configuration or self._pin is None or type(expected) is not str
                or expected == self._pin):
            return False
        try:
            prior = self._workspace.recover(expected=self._pin)
            _history(prior, self._prefix)
            return prior["pin"] == self._pin and not prior["blockers"]
        except Exception:
            return False

    def _read(self, expected=None):
        state = None
        try:
            state = self._workspace.recover(expected=expected)
            if self._arrival_probe is not None:
                # Retain even a blocked cut, before a watch can reject this delivery.
                self._arrival_probe.append(state["pin"])
            _history(state, self._prefix)
            scene = self._observe()
            if (type(scene) is not str or not scene.strip()
                    or self._ledger.budget.project != state["task"].project_id):
                raise ValueError("现场未核实或预算池工程不匹配")
            if self._placement_watch is not None:
                epoch = self._placement_watch.observe(self._workspace, state, self._rules)
                state["placement_epoch"] = epoch
                scene = digest([scene, epoch])
            if (self._scene is not None and scene != self._scene) or "parent_drift" in state["blockers"]:
                self._dirty = True
            return state, scene
        except Exception as error:
            # Reject the request either way. A caller-only mismatch must not
            # invalidate unrelated completed work on the next valid sync.
            if not (state is None and isinstance(error, WorkspacePinMismatch)
                    and not self._dirty and self._unchanged_after_pin_refusal(expected)):
                self._dirty = True
            raise

    def _policy(self, row):
        return self._policies.get(row["check_id"], Policy("unassigned", 0, 0, None))

    def _runtime(self, snapshot, data, row, *, policy=None, claim_basis=False):
        def no_models():
            empty = (None, ())
            return (*empty, digest(["forgepcb.ordinary-runtime/2", []])) if claim_basis else empty

        if snapshot.snapshot_kind != "logical":
            return no_models()
        roots = (*row["required_inputs"], row["object_id"])
        model_ids = tuple(sorted(key[6:] for key in _closure(snapshot, roots)
                                 if key.startswith("model/")))
        if not model_ids:
            return no_models()
        scope = RuntimeScope(snapshot.project_id, snapshot.snapshot_kind, row["mode"], row["check_id"],
                             row["scope"], row["validator_version"], (policy or self._policy(row)).owner, model_ids)
        expected = {m.id: m for m in data.models}
        try:
            observed = (self._runtime_observer(scope, model_ids)
                        if self._runtime_observer is not None else None)
        except Exception:
            observed = None
        reason = ""
        if type(observed) is not RuntimeReadback:
            reason = "runtime_unknown"
        elif observed.scope != scope:
            reason = "runtime_scope_mismatch"
        else:
            high, conflict = self._runtime_high.get(scope, (None, False))
            if high is None or observed.serial > high.serial:
                self._runtime_high[scope] = observed, False
            elif observed.serial < high.serial or conflict:
                reason = "runtime_replayed"
            elif observed != high:
                self._runtime_high[scope] = high, True
                reason = "runtime_replayed"
            if not reason and observed.state != "available":
                reason = "runtime_capability_" + observed.state
        models = {} if reason else {m.model_id: m for m in observed.models}
        # 本地 epoch 连读相同证据不提升；已观测撤销、不明或回滚后，恢复不得借旧票据。
        signature = reason, observed if not reason else None
        old_signature, epoch = self._runtime_seen.get(scope, (None, 0))
        if signature != old_signature:
            epoch += 1
            self._runtime_seen[scope] = signature, epoch
        gaps = []
        for model_id in model_ids:
            model = expected.get(model_id)
            if model is None:
                why = "model_not_declared"
            elif row["mode"] not in model.modes:
                why = "model_outside_mode"
            else:
                why = reason or _model_gap(model.source, models.get(model_id))
            if why:
                gaps.append(("model/" + model_id, why))
        result = epoch, tuple(gaps)
        if not claim_basis:
            return result
        # Stable actual material, not this process's runtime ordinal or an
        # assertion from the request. No material leaves this typed authority.
        basis = (None if gaps else digest(["forgepcb.ordinary-runtime/2",
                                            [asdict(models[key]) for key in model_ids]]))
        return (*result, basis)

    def _schedule_one(self, domain, data, plan, row, *, reuse=False):
        q = self._queues[domain]
        spec = from_activation(q.snapshot, q.generation, plan, row, **asdict(self._policy(row)))
        epoch, missing = self._runtime(q.snapshot, data, row)
        waits = self._configuration_waits.get(spec.key, ()) if domain == "logical" else ()
        spec = replace(spec, runtime_epoch=epoch, runtime_gaps=missing, missing=spec.missing + waits)
        prior = q.latest(spec.key)
        if prior and prior.request == spec:
            return prior
        job = q.request(spec)
        self._owners[job.job_id] = q
        if (reuse and prior and prior.state in ("DONE", "REFERENCED")
                and (self._configuration or prior.request.binding.generation == q.generation - 1)):
            q.reference(prior.reused_from or prior.job_id, job.job_id)
        return q.get(job.job_id)

    def _schedule(self, domain, data, plan, *, reuse=False):
        touched = {a["scope"] for a in plan.get("reconsider", ())}
        for row in plan["activations"]:
            if row["applicability"] != "NOT_APPLICABLE" and self._eligible(domain, row):
                self._schedule_one(domain, data, plan, row, reuse=reuse and row["scope"] not in touched)
        self._plans[domain] = plan

    def _rebuild(self, version, scene):
        for domain, q in self._queues.items():
            plan = rule_inputs.precheck(version["inputs"][domain], self._rules,
                                        mode=_mode(version, domain), exceptions=self._exceptions)
            if self._version is not None:
                q.refresh_generation(q.generation + 1, scene_ref=scene)
            self._schedule(domain, version["inputs"][domain], plan)

    def _advance(self, version, scene):
        event = version["event"]
        if event is None:
            # 更换任务包也要使旧回执过期，即使没有新的工程事件。
            self._rebuild(version, scene)
        else:
            domain = event.after.snapshot_kind
            self._log.append(event)
            plan = rule_inputs.committed(
                self._log, event, self._version["inputs"][domain], version["inputs"][domain],
                self._rules, mode=_mode(version, domain), exceptions=self._exceptions)
            for q in self._queues.values():
                q.committed(event)
            self._schedule(domain, version["inputs"][domain], plan, reuse=not self._dirty)
        self._version = version

    def _dispatch_plan(self, state):
        """Rebuild current candidates independently of the live queue and event replay."""
        from .check_plan import activation_key
        from .configuration_verification import dispatch_inputs, rc_timing_wait

        report, catalog, execution = dispatch_inputs(state)
        if report["status"] != "PLANNED":
            return report, (), {}, None, {}
        try:
            task = state["task"]
            data = state["inputs"]["logical"]
            plan = rule_inputs.precheck(data, catalog)
            expected = dict(project_id=task.project_id, revision=data.revision, domain="logical",
                            mode=task.mode, generation=task.generation,
                            snapshot_sha256=plan["snapshot_hash"], catalog_sha256=plan["catalog_hash"])
            if state["blockers"] or any(report["binding"].get(key) != value for key, value in expected.items()):
                raise ValueError("configuration_binding_mismatch")
            policies = {name: Policy(**values) for name, values in execution.items()}
            rows = {(a["check_id"], a["scope"]): a for a in plan["activations"]}
            selected = {}
            cases = {"case/" + case.scope: case for case in data.cases}
            for candidate in report["auto_candidates"]:
                if candidate["check_id"] != circuit_evidence.CHECK_ID:
                    continue
                key = candidate["check_id"], candidate["scope"]
                row = rows[key]
                request = from_activation(data.snapshot(), task.generation, plan, row,
                                          **asdict(policies[key[0]]))
                case_roots = tuple(k for k in request.binding.roots if k.startswith("case/"))
                if (row["validator_version"] != circuit_evidence.VERSION or row["execution"] != "READY"
                        or case_roots != (row["object_id"],) or request.wait_reason or key in selected
                        or rc_timing_wait(row, cases)
                        or candidate["input_hash"] != request.input_hash
                        or tuple(candidate["roots"]) != request.binding.roots
                        or candidate["owner"] != request.owner
                        or candidate["estimate_micros"] != request.estimate_micros):
                    raise ValueError("configuration_candidate_mismatch")
                selected[key] = ""
            # A timing exclusion is an ambiguity witness, never a dispatch candidate.
            # Rebind it independently to the current design, rule activation and AUTO policy.
            for item in report["exclusions"]:
                reason = item["reason"]
                if reason not in TIMING_LIMITS:
                    continue
                target = item["target"]
                key = target["check_id"], target["scope"]
                row = rows[key]
                if (key in selected or row["applicability"] != "APPLICABLE" or row["execution"] != "READY"
                        or state["configuration_confirmation"]["configuration"]["checks"][key[0]]["execution"] != "AUTO"
                        or target != asdict(activation_key(plan, row, generation=task.generation))
                        or reason != rc_timing_wait(row, cases)):
                    raise ValueError("configuration_wait_binding_mismatch")
                selected[key] = reason
        except (AttributeError, KeyError, TypeError, ValueError):
            unavailable = report | dict(status="UNKNOWN", gate="BLOCKED", reason="dispatch_binding_unverified",
                                        auto_candidates=[], manual_candidates=[])
            return unavailable, (), {}, None, {}
        return report, catalog, policies, plan, selected

    def _reference_basis(self, state, versions, report, selected):
        """A poll between replace_task and its logical commit must not force a rerun.

        The intermediate plan is still unavailable. Only the immediately
        following fully validated plan can identify its registration as the
        observed task. The queue independently checks runtime and ancestry.
        """
        staged, self._staged_basis = self._staged_basis, None
        prior = self._configuration_basis
        adjacent = len(versions) == 1 and versions[0]["parent_pin"] == self._pin
        if report["status"] == "PLANNED":
            if (staged and adjacent and staged.pin == self._pin and staged.keys == selected
                    and versions[0]["event"] is not None and versions[0]["event"].after.snapshot_kind == "logical"
                    and report["binding"].get("plan_registered_generation") == staged.generation):
                return staged.basis
            return prior
        if report["reason"] == "planning_scope_mismatch" and not self._uncertain_claims:
            if adjacent and versions[0]["event"] is None and prior and self._configuration_keys:
                self._staged_basis = _StagedBasis(state["pin"], state["task"].generation, prior,
                                                  frozenset(self._configuration_keys))
            elif not versions and staged and staged.pin == state["pin"]:
                self._staged_basis = staged
        return None

    def _sync_configuration(self, state, scene, versions):
        # Reconstruct the true history without asking the runtime or scheduling historical requests.
        for version in versions:
            event = version["event"]
            if event is not None:
                self._log.append(event)
            for q in self._queues.values():
                if event is not None:
                    q.committed(event)
                if self._version is not None and (event is None or event.after.snapshot_kind != q.snapshot.snapshot_kind):
                    # Keep admitted evidence solely for the later, independently checked reference path.
                    q.refresh_generation(q.generation + 1, preserve_admitted=True)
            self._version = version
        if self._pin is not None and self._pin != state["pin"]:
            # A native attempt/reconciliation can move the transaction tail without adding a version.
            if not versions:
                for q in self._queues.values():
                    q.refresh_generation(q.generation + 1, preserve_admitted=True)
            # A bound wire ticket never survives a new tail, even when its fact closure is unchanged.
            for job_id in self._running:
                if self.claim_boundary(job_id)[0] != state["pin"]:
                    self._owners[job_id].cancel(job_id)
        can_reuse = not self._dirty
        if self._dirty and not state["blockers"]:
            for q in self._queues.values():
                q.refresh_generation(q.generation + 1, scene_ref=scene)
            self._dirty = False

        report, self._rules, self._policies, plan, planned = self._dispatch_plan(state)
        selected = set(planned)
        self._configuration_waits = {key: (reason,) for key, reason in planned.items() if reason}
        if can_reuse:
            prior_basis = self._reference_basis(state, versions, report, selected)
        else:
            self._staged_basis = prior_basis = None
        logical = self._queues.get("logical")
        if logical is not None:
            for key in self._configuration_keys - selected:
                old = logical.latest(key)
                if old is not None:
                    logical.cancel(old.job_id)
        self._configuration_keys = selected
        self._plans = {}
        basis = None
        if plan is not None:
            basis = digest([state["configuration_confirmation"]["event"]["event_id"], plan["catalog_hash"],
                            {key: asdict(policy) for key, policy in self._policies.items()}])
            self._schedule("logical", state["inputs"]["logical"], plan,
                           reuse=basis == prior_basis)
        self._configuration_basis = basis
        return report

    def sync(self, *, expected=None):
        """消费完整 recover 的新后缀；重复调用不创建作业或增加合并次数。"""
        state, scene = self._read(expected)
        versions = state["versions"]
        if self._version is None:
            roots = {d: v.snapshot() for d, v in versions[0]["inputs"].items()}
            self._log = EventLog(*roots.values())
            # 作业 ID 只在一次控制端生命周期有效，防止冷启后接收同名旧作业。
            namespace = token_hex(16)
            self._queues = {d: VerificationQueue(snap, scene, namespace=namespace,
                                                 peers=tuple(v for k, v in roots.items() if k != d))
                            for d, snap in roots.items()}
        consumed = self._version["task"].generation if self._version else 0
        blockers = state["blockers"]
        report = None
        if self._configuration:
            report = self._sync_configuration(state, scene, versions[consumed:])
            if report["status"] != "PLANNED":
                blockers = (*blockers, "configuration_plan_unavailable")
        else:
            for version in versions[consumed:]:
                self._advance(version, scene)
            if self._dirty and not state["blockers"]:
                self._rebuild(self._version, scene)
                self._dirty = False
            for domain, plan in self._plans.items():
                self._schedule(domain, state["inputs"][domain], plan)
        if self._uncertain_claims:
            blockers = (*blockers, "claim_reconciliation_required")
        self._scene = scene
        # A read-only barrier may see a newer grant, but must not retarget a pending claim.
        self._placement_epoch = state.get("placement_epoch")
        self._pin = state["pin"]
        self._prefix = (len(state["evidence"]), digest(state["evidence"]))
        self._budget()
        result = dict(pin=self._pin, checkpoint=self._log.checkpoint, blockers=blockers, jobs=self.jobs)
        return result if report is None else result | dict(verification_plan=report)

    def _boundary(self):
        return (self._pin, self._version["task"].generation) if self._configuration else None

    def _budget(self):
        """根据当前持有量刷新可排状态。仅为预检，并发竞争在交付前由账本裁决。"""
        limits = self._ledger.budget
        usage = self._ledger.audit()
        for job, activation in self._active_jobs():
            if job.state != "QUEUED" and job.reason != "budget_reservation_denied":
                continue
            domain = job.request.binding.snapshot.snapshot_kind
            payload = _payload(job, self._version["inputs"][domain], claim_boundary=self._boundary(),
                               activation=activation)
            available = (not usage["overrun"] and usage["calls"] < limits.max_calls
                         and usage["bytes"] + len(payload.encode()) <= limits.max_bytes
                         and usage["held_micros"] + job.request.estimate_micros <= limits.max_cost_micros
                         and (not self._configuration or not _unsettled_claim(usage, _claim_identity(job.request))))
            self._queues[domain].budget_available(job.job_id, available)

    def cancel(self, job_id):
        """已预留的费用不因取消自动返还。"""
        return self._owners[job_id].cancel(job_id)

    def retry(self, job_id):
        self.sync()
        q = self._owners[job_id]
        old = q.get(job_id)
        if (old != q.latest(old.request.key)
                or (self._configuration and not any(j.job_id == job_id for j in self.jobs))):
            raise ValueError("只能重试当前请求")
        job = q.request(old.request, retry=True)
        self._owners[job.job_id] = q
        if self._ledger.claim_pool is not None and job_id in self._claim_boundaries:
            # A live controller's actually returned ticket, not a rediscovered
            # job, bare ID, or reconstruction of another controller's claim.
            self._ordinary_retries.pop(job_id, None)
            self._ordinary_retries[job.job_id] = digest(job_id)
        self._budget()
        return q.get(job.job_id)

    @staticmethod
    def configured_candidate(state, *, scope=None):
        """Pick an exact current logical circuit candidate from a fresh service sync.

        A waiting peer still counts for unscoped selection. A scoped selection
        never falls through to another check, domain, or current job.
        """
        if state["blockers"]:
            return None
        matches = [job for job in state["jobs"] if (
            job.request.binding.snapshot.snapshot_kind == "logical"
            and job.request.binding.check_id == circuit_evidence.CHECK_ID
            and (scope is None or job.request.binding.scope == scope))]
        return matches[0] if len(matches) == 1 and matches[0].state == "QUEUED" else None

    def _claim_configured(self, queue, job, row, boundary, *, constraint=None,
                          runtime_context=None, confirm_reserve=None, review=None):
        may_have_hold = False
        try:
            # Only these local state transitions run under the Workspace lock, in Workspace → Ledger order.
            guard = (self._workspace._claim_guard(*boundary) if constraint is None else
                     self._workspace._claim_guard(*boundary, fixed_pin=True))
            with guard as confirm_dispatch:
                candidate = queue.candidate() if constraint is None else queue.candidate(key=job.request.key)
                if candidate != job:
                    raise ValueError("claim_candidate_changed")
                if _unsettled_claim(self._ledger.audit(), _claim_identity(job.request)):
                    queue.budget_available(job.job_id, False)
                    return "denied"
                if constraint is not None:
                    # Re-read just this job's runtime under the already-fixed
                    # Workspace pin. The runtime observer is read-only; a new
                    # epoch is not permission to trade this job for another.
                    data, activation = runtime_context
                    live = self._runtime(job.request.binding.snapshot, data, activation)
                    if live != (job.request.runtime_epoch, ()) or queue.candidate(key=job.request.key) != job:
                        return "denied"
                    try:
                        if confirm_reserve is not None:
                            confirm_reserve(*boundary)
                        if confirm_dispatch is not None:
                            confirm_dispatch()
                    except (OSError, ValueError, sqlite3.Error) as error:
                        raise ConfiguredClaimRefused("configured claim lost its guarded Workspace cut") from error
                    object.__setattr__(constraint, "_entered_guard", True)
                if review is not None:
                    review.confirm(self, job, boundary[0])
                watch, epoch = self._placement_watch, self._placement_epoch
                if watch is not None:
                    watch.confirm(epoch)
                may_have_hold = True
                try:
                    if review is None:
                        self._ledger._reserve([row])
                    else:
                        # Acquiring the budget writer can itself wait. Confirm
                        # only local bytes and the same publication at insertion;
                        # the external scene observer must stay outside all locks.
                        self._ledger._reserve([row], expected=review.checkpoint,
                                              confirm_local=lambda: watch.confirm(epoch))
                except (ValueError, sqlite3.Error, OverflowError, OSError) as error:
                    may_have_hold = any(item["operation"] == row["operation"] for item in self._ledger.audit()["rows"])
                    if may_have_hold or isinstance(error, PlacementUnavailable):
                        raise
                    queue.budget_available(job.job_id, False)
                    return "denied"
                actual = (queue.claim() if constraint is None else
                          queue.claim(key=job.request.key, expected_job_id=job.job_id))
                if actual is None or actual.job_id != job.job_id:
                    raise ValueError("claim_transition_unverified")
                self._running.add(job.job_id)
                self._claim_boundaries[job.job_id] = boundary
                if constraint is not None:
                    object.__setattr__(constraint, "_job_id", job.job_id)
        except BaseException as error:
            self._running.discard(job.job_id)
            self._claim_boundaries.pop(job.job_id, None)
            queue.cancel(job.job_id)
            self._dirty = True
            if may_have_hold:
                self._uncertain_claims.add(job.job_id)
                # Do not refund, fabricate a receipt, or issue a ticket after an ambiguous handoff.
                try:
                    self._ledger._finish(row["operation"], None, None)
                except (ValueError, sqlite3.Error, OverflowError, OSError):
                    pass  # A surviving RESERVED row is still held for reconciliation.
            if not isinstance(error, Exception) or (
                    isinstance(error, (ConfiguredClaimRefused, WorkspacePinMismatch)) and not may_have_hold):
                raise
            return "blocked"
        return "claimed"

    def claim(self, *, constraint=None, confirm_reserve=None):
        """交付 (job_id, 规范文本) 或 None；先用 R10c 持久预留累计上限。"""
        return self._claim(constraint=constraint, confirm_reserve=confirm_reserve)

    def _ordinary_right(self):
        try:
            right = None if self._ordinary_authority is None else self._ordinary_authority()
        except Exception:
            return None
        if (type(right) is not ClaimAuthority or right.pool != self._ledger.claim_pool
                or right.pool.origin != self._workspace.origin):
            return None
        return right

    def _ordinary_cut(self, authority):
        # Read the actual Workspace tail and scene again, outside the ledger
        # writer. A source which has moved cannot silently retarget this action.
        try:
            state, scene = self._read(authority.pin)
        except Exception:
            # A bound observation provider may be temporarily unavailable.
            # The action cannot use a previously observed cut as authority.
            return False
        return (not state["blockers"] and digest(asdict(state["task"])) == authority.task_hash
                and scene == authority.scene and self._ordinary_right() == authority)

    def _ordinary_outcome(self, status, reason):
        self._claim_status = dict(status=status, reason=reason)

    def _ordinary_retry_chain(self, job_id, previous):
        if self._ordinary_retries.get(job_id) != previous:
            return ()
        path = []
        seen = set()
        while previous is not None:
            if previous in seen or previous not in self._ordinary_issued:
                return ()
            path.append(previous)
            seen.add(previous)
            previous = self._ordinary_issued[previous]
        return tuple(path)

    def _claim_ordinary(self):
        authority = self._ordinary_right()
        if authority is None:
            return self._ordinary_outcome("AUTHORITY", "current_authority_unavailable")
        try:
            self.sync(expected=authority.pin)
            if not self._ordinary_cut(authority):
                return self._ordinary_outcome("AUTHORITY", "current_cut_unverified")
        except Exception:
            return self._ordinary_outcome("AUTHORITY", "current_cut_unverified")

        candidates = sorted(self._active_jobs(), key=lambda pair: (-pair[0].request.priority, pair[0].request.key))
        reasons = []
        for job, activation in candidates:
            if job.state != "QUEUED" and job.reason != "budget_reservation_denied":
                if job.state == "WAITING":
                    reasons.append(("AUTHORITY", "inputs_or_execution_unverified"))
                continue
            req = job.request
            domain = req.binding.snapshot.snapshot_kind
            gate = (domain, req.binding.check_id, req.binding.scope)
            grant = next((g for g in authority.grants if (g.domain, g.check_id, g.scope) == gate), None)
            if grant is None or (grant.version, grant.input_hash) != (req.binding.checker_version, req.input_hash):
                reasons.append(("AUTHORITY", "current_obligation_not_granted"))
                continue
            data = self._version["inputs"][domain]
            epoch, missing, execution = self._runtime(req.binding.snapshot, data, activation, claim_basis=True)
            if missing or epoch != req.runtime_epoch or execution != grant.execution:
                reasons.append(("AUTHORITY", "actual_execution_unverified"))
                continue
            retry_chain = ()
            if grant.kind == "retry":
                retry_chain = self._ordinary_retry_chain(job.job_id, grant.previous)
                if not retry_chain:
                    reasons.append(("AUTHORITY", "live_retry_not_verified"))
                    continue

            # The held Workspace origin identifies this task chain. Stable
            # scope includes the actual compiled domain/rule/target and input;
            # current task version/policy are evidence for this authorization,
            # not a new slot whenever a local job is rebuilt.
            slot = digest(["forgepcb.ordinary-slot/2", authority.pool.identity, authority.pool.origin, gate])
            basis = digest(["forgepcb.ordinary-basis/2", slot, grant.version, grant.input_hash,
                            authority.scene, execution])
            payload = _payload(job, data, activation=activation)
            row = dict(operation=digest(job.job_id), role="verification", **_claim_identity(req),
                       page_hash=digest(payload), wire_bytes=len(payload.encode()),
                       input_tokens=None, upper_bound=req.estimate_micros)
            proof = digest(["forgepcb.ordinary-grant/2", authority.pin, authority.task_hash, asdict(grant),
                            row["policy_hash"]])
            accepted = False
            for attempt in range(2):  # Only a known pre-insert checkpoint conflict can retry.
                try:
                    if not self._ordinary_cut(authority):
                        return self._ordinary_outcome("AUTHORITY", "current_cut_unverified")
                    used = self._ledger.audit()
                    self._ledger._reserve_claim(row, slot=slot, basis=basis, kind=grant.kind,
                        previous=grant.previous, authority=proof,
                        terminal=grant.terminal.response_hash if grant.terminal is not None else None,
                        expected=used["checkpoint"], live_retry_chain=retry_chain)
                except ClaimRefused as refusal:
                    if refusal.reason == "ledger_changed":
                        if attempt == 1:
                            reasons.append(("RECONCILE", refusal.reason))
                        continue
                    kind = "BUDGET" if refusal.reason == "budget_reservation_denied" else "RECONCILE"
                    reasons.append((kind, refusal.reason))
                    break
                except Exception:
                    # A commit may already have landed. Do not retry this
                    # or switch to another candidate on an ambiguous failure.
                    return self._ordinary_outcome("RECONCILE", "reservation_unverified")
                else:
                    accepted = True
                    break
            if not accepted:
                continue

            try:
                # A stored amount is not a ticket. Check the actual cut and
                # current execution again after commit, when locks are clear.
                epoch, missing, execution = self._runtime(req.binding.snapshot, data, activation, claim_basis=True)
                booked = self._ledger.audit()
                if (missing or epoch != req.runtime_epoch or execution != grant.execution
                        or not any(a["operation"] == row["operation"] and a["authority"] == proof
                                   for a in booked["actions"])
                        or not any(a["operation"] == row["operation"] and a["state"] == "RESERVED"
                                   for a in booked["rows"])
                        or not self._ordinary_cut(authority)):
                    return self._ordinary_outcome("RECONCILE", "committed_without_delivery")
            except (ValueError, sqlite3.Error, OverflowError, OSError):
                return self._ordinary_outcome("RECONCILE", "committed_without_delivery")
            q = self._owners[job.job_id]
            generation = self._version["task"].generation
            issued = None
            try:
                # Callbacks and the ledger transaction have finished. Tie
                # local publication to the actual Workspace cut, not the
                # earlier sample taken before scene/authority checks.
                with self._workspace._claim_guard(authority.pin, generation, fixed_pin=True):
                    q.budget_available(job.job_id, True)
                    issued = q.claim(key=req.key, expected_job_id=job.job_id)
                    if issued is None:
                        return self._ordinary_outcome("RECONCILE", "committed_without_delivery")
                    self._running.add(job.job_id)
                    self._claim_boundaries[job.job_id] = authority.pin, generation
                    # Only an actually handed-out local ticket extends this
                    # live chain. Non-retry actions cut any prior ancestry.
                    self._ordinary_issued[row["operation"]] = grant.previous if grant.kind == "retry" else None
            except (ValueError, sqlite3.Error, OverflowError, OSError):
                self._running.discard(job.job_id)
                self._claim_boundaries.pop(job.job_id, None)
                self._ordinary_issued.pop(row["operation"], None)
                if issued is not None:
                    q.cancel(job.job_id)
                return self._ordinary_outcome("RECONCILE", "committed_without_delivery")
            self._ordinary_retries.pop(job.job_id, None)
            self._ordinary_outcome("CLAIMED", "ordinary_reserved")
            return job.job_id, payload

        for category in ("RECONCILE", "AUTHORITY", "BUDGET"):
            reason = next((why for status, why in reversed(reasons) if status == category), None)
            if reason is not None:
                return self._ordinary_outcome(category, reason)
        return self._ordinary_outcome("NO_TASK", "no_current_candidate")

    def _claim(self, *, constraint=None, confirm_reserve=None, expected_wire=None, review=None):
        if self._ledger.claim_pool is not None:
            if any(value is not None for value in (constraint, confirm_reserve, expected_wire, review)):
                return self._ordinary_outcome("AUTHORITY", "ordinary_only")
            return self._claim_ordinary()
        if self._placement_watch is not None and expected_wire is None:
            return None  # Only run_placement can dispatch on this bound service.
        if confirm_reserve is not None and (constraint is None or not callable(confirm_reserve)):
            raise ConfiguredClaimRefused("reserve confirmation needs an explicit configured claim")
        if constraint is not None:
            if type(constraint) is not ConfiguredClaim or not self._configuration or constraint._started:
                raise ConfiguredClaimRefused("explicit configured claim constraint unavailable")
            object.__setattr__(constraint, "_started", True)
        try:
            state = self.sync() if constraint is None else self.sync(expected=constraint.pin)
        except PlacementUnavailable:
            if self._placement_watch is not None:
                return None
            raise
        except WorkspacePinMismatch:
            raise  # Refused authorization is not an ordinary empty queue.
        except (ValueError, sqlite3.Error, OSError):
            if not self._configuration:
                raise
            return None
        if state["blockers"]:
            return None
        while True:
            if self._configuration:
                job = self.configured_candidate(state, scope=constraint.scope if constraint else None)
                if job is not None and constraint is not None and constraint.expected_job_id not in (None, job.job_id):
                    raise ConfiguredClaimRefused("configured candidate changed since authorization")
            else:
                jobs = (q.candidate() for q in self._queues.values())
                job = min((j for j in jobs if j), default=None,
                          key=lambda j: (-j.request.priority, j.request.key))
            if not job or (expected_wire is not None and job.job_id != expected_wire[0]):
                return None
            q = self._owners[job.job_id]
            req = job.request
            domain = req.binding.snapshot.snapshot_kind
            plan = self._plans[domain]
            data = self._version["inputs"][domain]
            activation = next(a for a in plan["activations"] if (a["check_id"], a["scope"]) == req.key)
            refreshed = self._schedule_one(domain, data, plan, activation)
            if self._configuration and refreshed != job:
                return None  # Runtime readback moved; do not reserve a replacement request.
            if refreshed.state != "QUEUED":
                continue
            job = refreshed
            req = job.request
            boundary = self._boundary()
            if constraint is not None and (boundary is None or boundary[0] != constraint.pin):
                raise ConfiguredClaimRefused("actual configured claim does not match the authorized pin")
            payload = _payload(job, data, claim_boundary=boundary, activation=activation)
            if expected_wire is not None:
                if (job.job_id, payload) != expected_wire:
                    return None
                # The placement wire stays unchanged. Fence its reservation against
                # another writer advancing the Workspace after sync's recover().
                boundary = (state["pin"], self._version["task"].generation)
            row = dict(operation=digest(job.job_id), role="verification", **_claim_identity(req),
                       page_hash=digest(payload), wire_bytes=len(payload.encode()),
                       input_tokens=None, upper_bound=req.estimate_micros)
            if boundary is None:
                try:
                    self._ledger._reserve([row])
                except (ValueError, sqlite3.Error, OverflowError):
                    q.budget_available(job.job_id, False)
                    continue
                q.claim()
                self._running.add(job.job_id)
            else:
                outcome = (self._claim_configured(q, job, row, boundary, review=review) if constraint is None else
                           self._claim_configured(q, job, row, boundary, constraint=constraint,
                                                  runtime_context=(data, activation),
                                                  confirm_reserve=confirm_reserve))
                if outcome != "claimed":
                    return None  # Never substitute another job for a guarded claim.
            return job.job_id, payload

    def finish(self, job_id, result, *, constraint=None):
        """单次交付单次结算；即便晚到也结算，但不得采信或改变问题状态。"""
        if type(result) is not CheckResult:
            raise ValueError("需要原始检查回执")
        if constraint is not None and (type(constraint) is not ConfiguredClaim
                or not constraint.entered_reserve_guard or constraint._job_id != job_id
                or self.claim_boundary(job_id)[0] != constraint.pin):
            raise ValueError("finish does not identify the original controlled claim")
        arrival = [] if self._placement_watch is not None else None
        if job_id not in self._running:
            reason = "not_dispatched_or_duplicate"
        else:
            self._running.remove(job_id)
            q = self._owners[job_id]
            req = q.get(job_id).request
            cost = result.usage.cost_micros
            try:
                self._ledger._finish(digest(job_id), cost, digest(asdict(result)))
                self._arrival_probe = arrival
                try:
                    state = self.sync()
                finally:
                    self._arrival_probe = None
                if ((self._configuration and self.claim_boundary(job_id) != self._boundary())
                        or (self._ledger.claim_pool is not None and self.claim_boundary(job_id) !=
                            (state["pin"], self._version["task"].generation))):
                    reason = "stale_binding"
                elif state["blockers"]:
                    reason = "workspace_blocked"
                elif (req.runtime_epoch is not None
                      and q.latest(req.key).request.runtime_epoch != req.runtime_epoch):
                    reason = "runtime_inputs_changed"
                elif result.usage.calls != 1 or (cost is not None and cost > req.estimate_micros):
                    reason = "budget_exceeded"
                else:
                    reason = q.finish(job_id, result)
                    if reason == "ACCEPTED":
                        if arrival and len(arrival) == 1:
                            self._placement_delivery = (job_id, arrival[0], reason, result)
                        return reason
            except WorkspacePinMismatch:
                reason = "stale_binding" if constraint is not None else "reconciliation_required"
            except (ValueError, sqlite3.Error, OverflowError, OSError):
                reason = "reconciliation_required"
            q.cancel(job_id)
        if arrival and len(arrival) == 1:
            self._placement_delivery = (job_id, arrival[0], reason, result)
        self._archive.append((job_id, reason, result))
        return reason

    def run_placement(self, job_id, *, recheck=None):
        """只尝试本控制端排首的指定位置作业。返回 (签收状态, 回执)，未领取返回 None。"""
        return self._run_placement(job_id, recheck=recheck, review=None)

    def _run_placement(self, job_id, *, recheck, review):
        from . import placement_check

        self._placement_delivery = None
        if self._configuration or type(job_id) is not str or not job_id:
            raise ValueError("需要原生验证服务与明确作业")
        job = next((item for item in self.jobs if item.job_id == job_id), None)
        if job is None or job.state != "QUEUED":
            return None
        if job.request.binding.snapshot.snapshot_kind != "native":
            raise ValueError("仅支持原生位姿作业")
        data = self._version["inputs"]["native"]
        # 先从规范输入和固定目录重建，不能把队列里留存的区间直接当作独立依据。
        plan = rule_inputs.precheck(data, self._rules, mode=_mode(self._version, "native"),
                                    exceptions=self._exceptions)
        row, = (r for r in plan["activations"] if (r["check_id"], r["scope"]) == job.request.key)
        placement_check.validate(row, recheck)
        if review is not None:
            from .placement_journal import _Review

            if type(review) is not _Review or self._placement_watch is None:
                raise ValueError("缺少历史复核依据")
            review.authorize(self, job, recheck)
        elif recheck is not None and not self._queues["native"].has_open_finding(job.request.key, recheck):
            raise ValueError("当前检查范围没有该待复核问题")
        expected = _payload(job, data, activation=row)
        ticket = self._claim(expected_wire=(job_id, expected), review=review)
        if ticket is None:
            return None
        _, payload = ticket
        try:
            result = placement_check._measure(payload, row, recheck)
        except Exception:
            req = job.request
            result = CheckResult(req.binding.snapshot.revision, *req.key, "ERROR", "UNKNOWN",
                                 input_hash=req.input_hash)
        return self.finish(job_id, result), result

    def run_one(self, local_checker):
        """确定性本地替身接收与预留时相同的 UTF-8 描述符；异常不是工程违规。"""
        if not callable(local_checker):
            raise ValueError("需要本地检查替身")
        ticket = self.claim()
        if not ticket:
            return None
        job_id, payload = ticket
        req = self.get(job_id).request
        try:
            result = local_checker(payload)
            if type(result) is not CheckResult:
                raise ValueError("无有效回执")
        except Exception:
            result = CheckResult(req.binding.snapshot.revision, *req.key, "ERROR", "UNKNOWN",
                                 input_hash=req.input_hash)
        return self.finish(job_id, result)

    def barrier(self, *, unresolved=()):
        """不消费事件、不排新作业；单独读取全量工程、任务工况、外部现场和规则。"""
        try:
            state, scene = self._read()
        except PlacementUnavailable:
            return dict(state="BLOCKED", blockers=("saved_placement_unverified",), domains={})
        except (ValueError, sqlite3.Error, OSError):
            return dict(state="BLOCKED", blockers=("reconciliation_required",), domains={})
        blockers = set(state["blockers"]) | set(unresolved)
        if self._dirty or state["pin"] != self._pin or self._log.checkpoint != state["checkpoint"]:
            blockers.add("scene_or_history_changed")
        catalog, policies = self._rules, self._policies
        if self._uncertain_claims:
            blockers.add("claim_reconciliation_required")
        if self._configuration:
            report, catalog, policies, plan, _ = self._dispatch_plan(state)
            if plan is None:
                blockers.add("configuration_plan_unavailable")
                return dict(state="BLOCKED", pin=state["pin"], blockers=tuple(sorted(blockers)), domains={})
            if report["uncovered_required_checks"]:
                blockers.add("required_configuration_check_uncovered")
            if any(row["hard"] for row in report["manual_pending"]):
                blockers.add("manual_configuration_checks_pending")
        reports, runtime_checks = {}, {}

        def observe_runtime(view, data, row):
            policy = policies.get(row["check_id"])
            result = self._runtime(view.facts, data, row, policy=policy)
            if result[0] is not None:
                runtime_checks[row["check_id"], row["scope"]] = (view.facts, data, row, policy, result)
            return result

        for domain, data in state["inputs"].items():
            view = rule_inputs.project(data, mode=_mode(state, domain), rules=catalog)
            plan = self._plans.get(domain)
            reports[domain] = self._queues[domain].barrier(
                view, catalog, observed_scene_ref=scene, exceptions=self._exceptions,
                incremental=plan if plan and plan["entry"] == "COMMITTED" else None,
                runtime_check=lambda row: observe_runtime(view, data, row))
        if any(r.hard and r.domain not in reports and state["task"].mode in r.modes for r in catalog):
            blockers.add("missing_domain")
        required = any(r["required"] for r in reports.values())
        ready = required and not blockers and all(
            r["state"] == "READY_FOR_REVIEW" or r["rule_gate"] == "NOT_REQUESTED"
            for r in reports.values())
        if ready:
            # 全检期间又有提交、现场改变或父副本漂移，不能交付刚算出的旧结论。
            try:
                latest, observed = self._read(expected=state["pin"])
                ready = observed == scene and not latest["blockers"]
                if ready and any(self._runtime(snapshot, data, row, policy=policy) != result
                                 for snapshot, data, row, policy, result in runtime_checks.values()):
                    blockers.add("runtime_inputs_changed")
                    ready = False
            except (ValueError, sqlite3.Error, OSError):
                ready = False
            if not ready and not blockers:
                blockers.add("scene_or_history_changed")
        return dict(state="READY_FOR_REVIEW" if ready else "BLOCKED", pin=state["pin"],
                    blockers=tuple(sorted(blockers)), domains=reports)
