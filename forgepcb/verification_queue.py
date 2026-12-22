"""单快照域的确定性只读作业队列，不执行检查器、不写工程、不冻结。

调用方用已提交事件推进快照，用规则激活重新声明适用性，提供独立现场观测。
预算为同一币种微单位的调用上限；估计不等于计量或执行许可。
"""
from dataclasses import dataclass, replace

from .events import Binding, EventLog, Snapshot
from .project import digest
from .receipts import CheckResult, ReceiptLog, Usage
from .rules import stage_full


def _names(*values):
    if any(type(s) is not str or not s.strip() for s in values):
        raise ValueError("必需标识不能为空")


@dataclass(frozen=True)
class Request:
    binding: Binding
    priority: int
    budget_micros: int
    estimate_micros: int | None
    owner: str
    needed_by: str
    applicability: str = "APPLICABLE"
    missing: tuple[str, ...] = ()
    reason: str = ""
    rule_input_hash: str | None = None
    runtime_epoch: int | None = None
    runtime_gaps: tuple[tuple[str, str], ...] = ()

    def __post_init__(self):
        if any(type(v) is not int or v < 0 for v in (self.priority, self.budget_micros)):
            raise ValueError("优先级和预算须为非负整数")
        if self.estimate_micros is not None and (type(self.estimate_micros) is not int or self.estimate_micros < 0):
            raise ValueError("优先级和费用须为非负整数")
        _names(self.owner, self.needed_by)
        if self.applicability not in ("APPLICABLE", "UNDETERMINED", "NOT_APPLICABLE"):
            raise ValueError("适用性无效")
        if self.applicability != "APPLICABLE":
            _names(self.reason)
        if not isinstance(self.missing, tuple):
            raise ValueError("缺项应为元组")
        _names(*self.missing)
        object.__setattr__(self, "missing", tuple(sorted(set(self.missing))))
        if self.runtime_epoch is not None and (type(self.runtime_epoch) is not int or self.runtime_epoch < 1):
            raise ValueError("运行证据代次无效")
        for key, reason in self.runtime_gaps:
            _names(key, reason)
        if self.rule_input_hash is not None:
            _names(self.rule_input_hash)

    @property
    def key(self):
        return self.binding.check_id, self.binding.scope

    @property
    def input_hash(self):
        return self.rule_input_hash or self.binding.dependency_digest

    @property
    def wait_reason(self):
        if self.applicability != "APPLICABLE":
            return self.applicability.lower()
        if self.missing or self.binding.dependency_digest is None:
            return "waiting_for_inputs"
        if self.runtime_gaps:
            return "waiting_for_runtime"
        if self.estimate_micros is None:
            return "missing_estimate"
        if self.estimate_micros > self.budget_micros:
            return "over_budget"
        return ""


def from_activation(snapshot, generation, plan, activation, *, owner, priority, budget_micros, estimate_micros):
    """只从当前编译产物读取。保留规则输入摘要（含规则与例外），不只比较事实根。"""
    if (plan["snapshot_hash"] != snapshot.fingerprint or activation not in plan["activations"]):
        raise ValueError("激活不属于当前编译快照")
    roots = {*activation["required_inputs"]}
    if activation["object_id"] is not None:
        roots.add(activation["object_id"])
    if not roots or activation["domain"] != snapshot.snapshot_kind or activation["applicability"] == "NOT_APPLICABLE":
        raise ValueError("只为当前域中可能适用、有范围的激活建立作业")
    binding = Binding(snapshot, activation["check_id"], activation["scope"],
                      activation["validator_version"], tuple(sorted(roots)), generation)
    missing = set(activation["missing"])
    if activation["input_hash"] is None:
        missing.add("rule_inputs")
    return Request(binding, priority, budget_micros, estimate_micros, owner, activation["needed_by"],
                   activation["applicability"], tuple(sorted(missing)), "rule_preconditions",
                   activation["input_hash"])


@dataclass(frozen=True)
class Job:
    job_id: str
    request: Request
    state: str
    reason: str = ""
    merged: int = 0
    reused_from: str = ""


class VerificationQueue:
    """纯内存、按一次调用一个状态转移。单域单项目，外围负责串行访问。"""

    def __init__(self, initial: Snapshot, scene_ref: str, *, generation=1, peers=(), namespace=""):
        _names(scene_ref)
        if type(generation) is not int or generation < 1:
            raise ValueError("代次必须是正整数")
        # 各队列只投影一个域，但必须校验同工程全部原始事件（不压缩或改编序号）。
        self._events = EventLog(initial, *peers)
        self._domains = {s.snapshot_kind for s in (initial, *peers)}
        self._namespace = namespace
        self._snapshot = initial
        self._scene_ref = scene_ref
        self._generation = generation
        self._sequence = 0
        self._gap = False
        self._jobs = {}
        self._latest = {}
        self._admitted = {}
        self._receipts = {}
        self._timeline = [initial]
        self._archive = []
        self._notifications = []

    @property
    def generation(self):
        return self._generation

    @property
    def snapshot(self):
        return self._snapshot

    @property
    def archive(self):
        return tuple(self._archive)

    @property
    def notifications(self):
        return tuple(dict(n) for n in self._notifications)

    def _feedback(self, keys=None):
        keys = set(self._latest) if keys is None else set(keys)
        result = ReceiptLog(self._timeline[0].revision, sorted(keys))
        for item in self._timeline[1:]:
            if isinstance(item, Snapshot):
                result.revise(item.revision)
            elif item.key in keys:
                result.record(item)
        return result

    def has_open_finding(self, key, finding_id):
        """只查指定检查范围的已采信历史，排除未签收和已经关闭的问题。"""
        history = self._feedback((key,)).history.get(finding_id)
        return bool(history) and history[-1]["state"] != "resolved"

    def get(self, job_id):
        return self._jobs[job_id]

    def committed(self, event):
        """事件幂等；旧的无关在途工作可自然结束，但结果仍只能归档。"""
        try:
            delta = self._events.append(event)
        except ValueError:
            if (event.sequence > self._sequence + 1 and event.before.project_id == self.snapshot.project_id
                    and event.before.snapshot_kind in self._domains):
                self._gap = True
            raise
        if delta is None:
            return None
        self._sequence = event.sequence
        if event.after.snapshot_kind != self.snapshot.snapshot_kind:
            return delta
        self._snapshot = event.after
        self._generation += 1
        self._timeline.append(event.after)
        for job_id, job in tuple(self._jobs.items()):
            if job.state in ("WAITING", "QUEUED"):
                self._jobs[job_id] = replace(job, state="STALE", reason="superseded")
            elif job.state == "RUNNING" and (delta.full_recheck or
                    set(job.request.binding.roots).intersection(delta.observe_ids)):
                self._jobs[job_id] = replace(job, state="CANCELLED", reason="inputs_changed")
        return delta

    def refresh_generation(self, generation, *, scene_ref=None, preserve_admitted=False):
        """同一修订下重新绑定任务输入；取消旧请求，不抹去问题与原始回执。"""
        if self._gap or type(generation) is not int or generation <= self.generation:
            raise ValueError("须在完整历史上提升代次")
        can_reference = preserve_admitted and scene_ref in (None, self._scene_ref)
        if scene_ref is not None:
            _names(scene_ref)
            self._scene_ref = scene_ref
        self._generation = generation
        if not can_reference:
            self._admitted.clear()  # 外围现场或普通任务重新绑定，旧签收不再供引用。
        for job_id, job in tuple(self._jobs.items()):
            if job.state in ("WAITING", "QUEUED", "RUNNING"):
                self._jobs[job_id] = replace(job, state="CANCELLED", reason="generation_changed")

    def _require_current(self, request):
        if self._gap:
            raise ValueError("事件缺口，须先全量对账")
        if (request.binding.snapshot != self.snapshot
                or request.binding.generation != self.generation):
            raise ValueError("请求不属于当前快照与代次")

    def request(self, spec: Request, *, retry=False):
        """精确重复合并；仅明确重试可在同一输入上再次请求已结束的检查。"""
        self._require_current(spec)
        old_id = self._latest.get(spec.key)
        old = self._jobs.get(old_id)
        if old and old.request == spec:
            if retry and old.state not in ("DONE", "CANCELLED", "REFERENCED"):
                raise ValueError("只有已结束的请求可重试")
            if not retry:
                updated = replace(old, merged=old.merged + 1)
                self._jobs[old_id] = updated
                return updated
        elif retry:
            raise ValueError("重试必须绑定同一请求")
        if old and old.state in ("WAITING", "QUEUED", "RUNNING") and old.request.binding.snapshot == self.snapshot:
            reason = ("runtime_inputs_changed" if old.request.runtime_epoch != spec.runtime_epoch
                      else "replacement_request")
            self._jobs[old_id] = replace(old, state="CANCELLED", reason=reason)
        identity = [self.snapshot.fingerprint, self.generation, spec.key, len(self._jobs) + 1]
        job_id = digest([self._namespace, identity] if self._namespace else identity)
        reason = spec.wait_reason
        job = Job(job_id, spec, "WAITING" if reason else "QUEUED", reason)
        if old and old.state == "STALE" and old.reason == "superseded":
            job = replace(job, merged=old.merged + 1)
        self._jobs[job_id] = job
        self._latest[spec.key] = job_id
        return job

    def latest(self, key):
        return self._jobs.get(self._latest.get(key))

    def budget_available(self, job_id, available):
        """累计预算仅影响待领取作业，不能覆盖输入缺失、取消或单次限额。"""
        job = self.get(job_id)
        if job.state == "QUEUED" and not available:
            self._jobs[job_id] = replace(job, state="WAITING", reason="budget_reservation_denied")
        elif job.state == "WAITING" and job.reason == "budget_reservation_denied" and available:
            self._jobs[job_id] = replace(job, state="QUEUED", reason="")

    def candidate(self, *, key=None):
        if self._gap:
            return None
        if key is not None:
            job = self.latest(key)
            return job if job is not None and job.state == "QUEUED" else None
        candidates = (self._jobs[k] for k in self._latest.values())
        return min((j for j in candidates if j.state == "QUEUED"),
                   key=lambda j: (-j.request.priority, j.request.key, j.job_id), default=None)

    def claim(self, *, key=None, expected_job_id=None):
        """只领取当前描述符；指定检查范围或作业时绝不改领其他工作。"""
        job = self.candidate() if key is None else self.candidate(key=key)
        if job is None or (expected_job_id is not None and job.job_id != expected_job_id):
            return None
        self._jobs[job.job_id] = job = replace(job, state="RUNNING")
        return job

    def cancel(self, job_id):
        job = self.get(job_id)
        if job.state in ("WAITING", "QUEUED", "RUNNING"):
            self._jobs[job_id] = job = replace(job, state="CANCELLED", reason="requested")
        return job

    def _accept(self, job, result, *, state="DONE", reused_from=""):
        new = replace(job, state=state, reused_from=reused_from)
        self._jobs[job.job_id] = new
        self._receipts[job.job_id] = result
        before = len(self._feedback().notifications)
        self._timeline.append(result)
        self._notifications.extend(self._feedback().notifications[before:])
        if result.usage.cost_micros is not None and result.usage.cost_micros > job.request.budget_micros:
            self._notifications.append(dict(event="budget_exceeded", job_id=job.job_id,
                                            check=result.key, actual_micros=result.usage.cost_micros))
        return new

    def finish(self, job_id, result: CheckResult):
        """仅当前 RUNNING 作业的匹配回执有效；晚到、错配及取消结果只归档。"""
        job = self.get(job_id)
        req = job.request
        reason = None
        if self._gap:
            reason = "sequence_gap"
        elif (req.binding.snapshot != self.snapshot or req.binding.generation != self.generation):
            reason = "stale_binding"
            if job.state == "RUNNING":
                self._jobs[job_id] = replace(job, state="STALE", reason=reason)
        elif job.state != "RUNNING" or self._latest.get(req.key) != job_id:
            reason = "not_current_running"
        elif result.input_hash != req.input_hash:
            reason = "input_mismatch"
        else:
            # 事件层核对事实依赖；规则层摘要还包含规则、例外、几何片段。
            observed = replace(result, input_hash=req.binding.dependency_digest)
            admitted = self._events.receive(req.binding, req.binding, observed,
                                            applicable=True, cancelled=False)
            if admitted.state == "CURRENT":
                self._admitted[job_id] = admitted
                self._accept(job, result)
                return "ACCEPTED"
            reason = admitted.reason
        self._archive.append((job_id, reason, result))
        return reason

    def reference(self, source_id, target_id):
        """由当前请求显式建立引用；不允许拿晚到报告追认，也不偷偷关闭新问题。"""
        target = self.get(target_id)
        self._require_current(target.request)
        source = self._admitted.get(source_id)
        if (source is None or target.state != "QUEUED" or self._latest.get(target.request.key) != target_id
                or target.request.input_hash != self.get(source_id).request.input_hash
                or target.request.runtime_epoch != self.get(source_id).request.runtime_epoch):
            return False
        decision = self._events.reference(source, target.request.binding, applicable=True, cancelled=False)
        if decision.state != "REFERENCE":
            return False
        original = self._receipts[source_id]
        receipt = replace(original, revision=self.snapshot.revision, rechecked=(),
                          evidence=(*original.evidence, "reference:" + source_id),
                          usage=Usage(cost_micros=0, elapsed_ms=0))
        self._accept(target, receipt, state="REFERENCED", reused_from=source_id)
        return True

    def barrier(self, view, rules, *, observed_scene_ref, exceptions=(), unresolved=(),
                incremental=None, runtime_check=None):
        """用独立全量视图复核，不由队列反推必检。READY_FOR_REVIEW 不等于冻结。"""
        _names(observed_scene_ref, *unresolved)
        drift = self._gap or view.facts != self.snapshot or observed_scene_ref != self._scene_ref
        receipts = tuple(self._receipts[job_id] for job_id in self._latest.values()
                         if not drift and job_id in self._receipts
                         and self.get(job_id).request.binding.snapshot == self.snapshot
                         and self.get(job_id).request.binding.generation == self.generation)
        full = stage_full(view, rules, exceptions=exceptions, receipts=receipts, incremental=incremental)
        keys = tuple(sorted((r["check_id"], r["scope"]) for r in full["activations"]
                            if r["hard"] and r["applicability"] != "NOT_APPLICABLE"))
        # 从独立全检的应检项观测实际运行证据，不能从已排任务推断可用性。
        runtime = {}
        for row in full["activations"]:
            if (row["check_id"], row["scope"]) not in keys or runtime_check is None:
                continue
            key = row["check_id"], row["scope"]
            epoch, missing = runtime_check(row)
            job = self.latest(key)
            if missing or (epoch is not None and job and job.request.runtime_epoch != epoch):
                runtime[key] = (row, missing)
        gaps = []
        for gap in full["gaps"]:
            key = gap["check_id"], gap["scope"]
            job = self._jobs.get(self._latest.get(key))
            state = "MISSING" if job is None else job.state
            if job and (drift or job.request.binding.snapshot != self.snapshot
                        or job.request.binding.generation != self.generation):
                state = "STALE"
            if key not in runtime:
                gaps.append(dict(**gap, job_state=state, job_reason=job.reason if job else "omitted"))
        for (check_id, scope), (row, missing) in runtime.items():
            reason = "waiting_for_runtime" if missing else "runtime_reverification_required"
            gaps.append(dict(check_id=check_id, scope=scope, rule_id=row["rule_id"],
                             source=row["source"], version=row["version"], reason=reason,
                             expected_input_hash=row["input_hash"], object_id=row["object_id"],
                             fragment_id=row["fragment_id"], missing=tuple(key for key, _ in missing),
                             runtime_gaps=missing, job_state="WAITING" if missing else "STALE",
                             job_reason=reason))
        totals = self._feedback(keys).page()["totals"]
        missing_jobs = tuple(k for k in keys if k not in self._latest)
        rule_gate = "BLOCKED" if runtime else full["gate"]
        ready = not drift and rule_gate == "READY" and not unresolved and not any(totals.values())
        return dict(state="READY_FOR_REVIEW" if ready else "BLOCKED", required=keys,
                    gaps=tuple(gaps), missing_jobs=missing_jobs, rule_gate=rule_gate,
                    unresolved=tuple(sorted(set(unresolved))), open_blocking=totals["blocking"],
                    open_findings=totals, issues=full["issues"], drift=full["drift"],
                    reason="sequence_gap_or_scene_drift" if drift else "")
