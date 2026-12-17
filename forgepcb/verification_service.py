"""R04c：由调用方串行驱动的本地验证，既不是写者也不是冻结事务。

    service = ContinuousVerification(workspace, rules, policies, ledger, observe_scene,
                                     observe_runtime=local_inventory)
    service.sync()                  # 提交或 reconcile 后，亦可轮询
    service.run_one(local_checker)  # 显式注入的合成替身；也可分开 claim / finish
    report = service.barrier()      # 从现场重读，不会顺便消费漏投的事件

observe_scene 是独立读取的外围现场标识（不含 Workspace 已跟踪的版本）。目录、
来源及上限由可信控制端固定；更换目录须新开实例。工程和替身调度需串行，
累计预算池可跨进程共享。冷启从工程真源重放，既不恢复执行权也不导入内存
回执，须重新验证；预算预留不重置。这里只交付本地描述符，非模型/服务授权。
observe_runtime(scope, model_ids) 只读实际运行端，由可信本地调用方独立提供。
不能用工程内附原件、声明或期望摘要填回实际观测；没有观察器的模型检查等待。
"""
from dataclasses import asdict, dataclass, replace
from secrets import token_hex
import sqlite3

from . import rule_inputs
from .context_ledger import Ledger
from .events import EventLog
from .project import canonical, digest
from .receipts import CheckResult
from .source_checks import Source
from .transactions import Workspace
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


def _payload(job, data):
    """只取检查依赖闭包的事实引用、直接选择的器件参数和绑定，不传原件或整工程。"""
    req = job.request
    binding = req.binding
    facts = _closure(binding.snapshot, binding.roots)
    parts, widths = {}, {}
    if binding.snapshot.snapshot_kind == "logical":
        for circuit in data.circuits:
            for part in circuit.parts:
                key = f"part/{circuit.id}/{part.id}"
                if key in binding.roots:
                    parts[key] = dict(value=part.value, unit=part.unit)
    else:
        for trace in data.physical.traces or ():
            key = "copper/" + trace.copper_id
            if key in binding.roots:
                widths[key] = trace.width_nm
    return canonical(dict(job_id=job.job_id, revision=binding.snapshot.revision,
                          domain=binding.snapshot.snapshot_kind, generation=binding.generation,
                          check_id=binding.check_id, scope=binding.scope, version=binding.checker_version,
                          input_hash=req.input_hash, runtime_epoch=req.runtime_epoch,
                          facts=facts, parts=parts, widths_nm=widths))


class ContinuousVerification:
    def __init__(self, workspace, rules, policies, ledger, observe_scene, *,
                 observe_runtime=None, exceptions=(), expected=None):
        if not isinstance(workspace, Workspace) or type(ledger) is not Ledger or not callable(observe_scene):
            raise ValueError("需要工程、预算池与独立现场读回")
        if observe_runtime is not None and not callable(observe_runtime):
            raise ValueError("运行端读回须为本地可调用对象")
        self._runtime_observer = observe_runtime
        self._runtime_seen = {}
        self._runtime_high = {}
        self._workspace = workspace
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
        return tuple(self._queues[d].latest((a["check_id"], a["scope"]))
                     for d, plan in self._plans.items() for a in plan["activations"]
                     if a["applicability"] != "NOT_APPLICABLE")

    def _read(self, expected=None):
        try:
            state = self._workspace.recover(expected=expected)
            _history(state, self._prefix)
            scene = self._observe()
            if (type(scene) is not str or not scene.strip()
                    or self._ledger.budget.project != state["task"].project_id):
                raise ValueError("现场未核实或预算池工程不匹配")
            if (self._scene is not None and scene != self._scene) or "parent_drift" in state["blockers"]:
                self._dirty = True
            return state, scene
        except Exception:
            self._dirty = True
            raise

    def _policy(self, row):
        return self._policies.get(row["check_id"], Policy("unassigned", 0, 0, None))

    def _runtime(self, snapshot, data, row):
        if snapshot.snapshot_kind != "logical":
            return None, ()
        roots = (*row["required_inputs"], row["object_id"])
        model_ids = tuple(sorted(key[6:] for key in _closure(snapshot, roots)
                                 if key.startswith("model/")))
        if not model_ids:
            return None, ()
        scope = RuntimeScope(snapshot.project_id, snapshot.snapshot_kind, row["mode"], row["check_id"],
                             row["scope"], row["validator_version"], self._policy(row).owner, model_ids)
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
        return epoch, tuple(gaps)

    def _schedule_one(self, domain, data, plan, row, *, reuse=False):
        q = self._queues[domain]
        spec = from_activation(q.snapshot, q.generation, plan, row, **asdict(self._policy(row)))
        epoch, missing = self._runtime(q.snapshot, data, row)
        spec = replace(spec, runtime_epoch=epoch, runtime_gaps=missing)
        prior = q.latest(spec.key)
        if prior and prior.request == spec:
            return prior
        job = q.request(spec)
        self._owners[job.job_id] = q
        if (reuse and prior and prior.state in ("DONE", "REFERENCED")
                and prior.request.binding.generation == q.generation - 1):
            q.reference(prior.reused_from or prior.job_id, job.job_id)
        return q.get(job.job_id)

    def _schedule(self, domain, data, plan, *, reuse=False):
        touched = {a["scope"] for a in plan.get("reconsider", ())}
        for row in plan["activations"]:
            if row["applicability"] != "NOT_APPLICABLE":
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
        for version in versions[consumed:]:
            self._advance(version, scene)
        if self._dirty and not state["blockers"]:
            self._rebuild(self._version, scene)
            self._dirty = False
        for domain, plan in self._plans.items():
            self._schedule(domain, state["inputs"][domain], plan)
        self._scene = scene
        self._pin = state["pin"]
        self._prefix = (len(state["evidence"]), digest(state["evidence"]))
        self._budget()
        return dict(pin=self._pin, checkpoint=self._log.checkpoint, blockers=state["blockers"],
                    jobs=self.jobs)

    def _budget(self):
        """根据当前持有量刷新可排状态。仅为预检，并发竞争在交付前由账本裁决。"""
        limits = self._ledger.budget
        usage = self._ledger.audit()
        for job in self.jobs:
            if job.state != "QUEUED" and job.reason != "budget_reservation_denied":
                continue
            domain = job.request.binding.snapshot.snapshot_kind
            payload = _payload(job, self._version["inputs"][domain])
            available = (not usage["overrun"] and usage["calls"] < limits.max_calls
                         and usage["bytes"] + len(payload.encode()) <= limits.max_bytes
                         and usage["held_micros"] + job.request.estimate_micros <= limits.max_cost_micros)
            self._queues[domain].budget_available(job.job_id, available)

    def cancel(self, job_id):
        """已预留的费用不因取消自动返还。"""
        return self._owners[job_id].cancel(job_id)

    def retry(self, job_id):
        self.sync()
        q = self._owners[job_id]
        old = q.get(job_id)
        if old != q.latest(old.request.key):
            raise ValueError("只能重试当前请求")
        job = q.request(old.request, retry=True)
        self._owners[job.job_id] = q
        self._budget()
        return q.get(job.job_id)

    def claim(self):
        """交付 (job_id, 规范文本) 或 None；先用 R10c 持久预留累计上限。"""
        if self.sync()["blockers"]:
            return None
        while True:
            jobs = (q.candidate() for q in self._queues.values())
            job = min((j for j in jobs if j), default=None,
                      key=lambda j: (-j.request.priority, j.request.key))
            if not job:
                return None
            q = self._owners[job.job_id]
            req = job.request
            domain = req.binding.snapshot.snapshot_kind
            plan = self._plans[domain]
            data = self._version["inputs"][domain]
            activation = next(a for a in plan["activations"] if (a["check_id"], a["scope"]) == req.key)
            job = self._schedule_one(domain, data, plan, activation)
            if job.state != "QUEUED":
                continue
            req = job.request
            payload = _payload(job, data)
            row = dict(operation=digest(job.job_id), role="verification",
                       target_hash=digest([req.owner, req.binding.check_id, req.binding.checker_version]),
                       input_hash=req.input_hash, policy_hash=digest(asdict(req)),
                       page_hash=digest(payload), wire_bytes=len(payload.encode()),
                       input_tokens=None, upper_bound=req.estimate_micros)
            try:
                self._ledger._reserve([row])
            except (ValueError, sqlite3.Error, OverflowError):
                q.budget_available(job.job_id, False)
                continue
            q.claim()
            self._running.add(job.job_id)
            return job.job_id, payload

    def finish(self, job_id, result):
        """单次交付单次结算；即便晚到也结算，但不得采信或改变问题状态。"""
        if type(result) is not CheckResult:
            raise ValueError("需要原始检查回执")
        if job_id not in self._running:
            reason = "not_dispatched_or_duplicate"
        else:
            self._running.remove(job_id)
            q = self._owners[job_id]
            req = q.get(job_id).request
            cost = result.usage.cost_micros
            try:
                self._ledger._finish(digest(job_id), cost, digest(asdict(result)))
                if self.sync()["blockers"]:
                    reason = "workspace_blocked"
                elif (req.runtime_epoch is not None
                      and q.latest(req.key).request.runtime_epoch != req.runtime_epoch):
                    reason = "runtime_inputs_changed"
                elif result.usage.calls != 1 or (cost is not None and cost > req.estimate_micros):
                    reason = "budget_exceeded"
                else:
                    reason = q.finish(job_id, result)
                    if reason == "ACCEPTED":
                        return reason
            except (ValueError, sqlite3.Error, OverflowError, OSError):
                reason = "reconciliation_required"
            q.cancel(job_id)
        self._archive.append((job_id, reason, result))
        return reason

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
        except (ValueError, sqlite3.Error, OSError):
            return dict(state="BLOCKED", blockers=("reconciliation_required",), domains={})
        blockers = set(state["blockers"]) | set(unresolved)
        if self._dirty or state["pin"] != self._pin or self._log.checkpoint != state["checkpoint"]:
            blockers.add("scene_or_history_changed")
        reports, runtime_checks = {}, {}

        def observe_runtime(view, data, row):
            result = self._runtime(view.facts, data, row)
            if result[0] is not None:
                runtime_checks[row["check_id"], row["scope"]] = (view.facts, data, row, result)
            return result

        for domain, data in state["inputs"].items():
            view = rule_inputs.project(data, mode=_mode(state, domain))
            plan = self._plans[domain]
            reports[domain] = self._queues[domain].barrier(
                view, self._rules, observed_scene_ref=scene, exceptions=self._exceptions,
                incremental=plan if plan["entry"] == "COMMITTED" else None,
                runtime_check=lambda row: observe_runtime(view, data, row))
        if any(r.hard and r.domain not in reports and state["task"].mode in r.modes for r in self._rules):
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
                if ready and any(self._runtime(snapshot, data, row) != result
                                 for snapshot, data, row, result in runtime_checks.values()):
                    blockers.add("runtime_inputs_changed")
                    ready = False
            except (ValueError, sqlite3.Error, OSError):
                ready = False
            if not ready and not blockers:
                blockers.add("scene_or_history_changed")
        return dict(state="READY_FOR_REVIEW" if ready else "BLOCKED", pin=state["pin"],
                    blockers=tuple(sorted(blockers)), domains=reports)
