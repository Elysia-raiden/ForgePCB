"""P04 接续：可独立固定摘要后恢复的本地事件投影，不代替 R04a 或物理验证。

共享输入由信任方报告实际内容摘要；缺值不是通过。记录只保留精简结果、影响
和历史，不存资料、授权、Skill 全文或可执行操作。processed 仅表示处理过任务，
不是冻结、已写回或检查通过。只支持由外部单写持有者另存输出并固定最新摘要。
"""
from dataclasses import asdict, dataclass
from hashlib import sha256

from .cli_context_inputs import document, typed
from .events import Binding, EventLog
from .project import canonical, digest
from .receipts import CheckResult, Finding, RoleCoverage, Usage
from .task_context_access import Version, integer, keys, labels, sha
from . import workflow


@dataclass(frozen=True)
class Step:
    id: str
    cluster: str
    domain: str
    goal: str
    locked: tuple[str, ...]
    reads: tuple[str, ...]    # 可跨域；名为 "domain/resource"
    checks: tuple[workflow.Need, ...]
    mode: str
    stage: str
    allowed: tuple[str, ...]
    proposal: str
    after: tuple[str, ...] = ()
    action: str = "review"
    context_required: bool = False
    knowledge_required: bool = False
    specialists: tuple[str, ...] = ()
    global_tags: tuple[str, ...] = ()
    budget_bytes: int = 4500

    def __post_init__(self):
        labels(self.id, self.cluster, self.domain, self.goal, self.mode)
        sha(self.proposal)
        for name in ("locked", "reads", "after", "allowed", "specialists", "global_tags"):
            object.__setattr__(self, name, keys(getattr(self, name), empty=name not in ("reads", "allowed")))
        if any("/" not in ref or ref.startswith("/") or ref.endswith("/") for ref in self.reads):
            raise ValueError("共享输入须有明确的域和对象键")
        if (type(self.checks) is not tuple or not self.checks
                or any(type(c) is not workflow.Need for c in self.checks)
                or len({c.key for c in self.checks}) != len(self.checks)):
            raise ValueError("计划须明确声明检查、作用域及角色")
        object.__setattr__(self, "checks", tuple(sorted(self.checks, key=lambda c: c.key)))

    def task(self, observation):
        version = Version(observation.project, observation.revision, observation.fingerprint, self.mode,
                          observation.parent_revision, observation.parent_identity_sha256)
        proposal = dict(observation.proposals).get(self.id, self.proposal)
        return workflow.Task(self.id, version, self.stage, self.domain, self.goal,
                             self.action, self.allowed, self.locked, proposal, self.checks,
                             self.checks[0].source, self.budget_bytes, self.specialists,
                             self.global_tags, self.knowledge_required, self.context_required,
                             observation.checkpoint, observation.sequence + 1)


@dataclass(frozen=True)
class Plan:
    project: str
    steps: tuple[Step, ...]
    # (资源, 负责提前规划的步骤)。其他读取者在该步骤之后，不靠模型记住前提。
    shared: tuple[tuple[str, str], ...]

    def __post_init__(self):
        labels(self.project)
        if type(self.steps) is not tuple or not self.steps or any(type(s) is not Step for s in self.steps):
            raise ValueError("须有明确的任务集")
        if type(self.shared) is not tuple or any(type(row) is not tuple or len(row) != 2
                                                for row in self.shared):
            raise ValueError("须明确声明共享资源的规划步骤")
        nodes = {s.id: s for s in self.steps}
        owners = dict(self.shared)
        if len(nodes) != len(self.steps) or len(owners) != len(self.shared):
            raise ValueError("步骤或共享资源重复")
        for ref, writer in self.shared:
            labels(ref, writer)
            if writer not in nodes or ref not in nodes[writer].reads:
                raise ValueError("共享规划步骤必须处理该资源")
        object.__setattr__(self, "steps", tuple(sorted(self.steps, key=lambda s: s.id)))
        object.__setattr__(self, "shared", tuple(sorted(self.shared)))
        deps = self.dependencies
        if any(set(values) - nodes.keys() for values in deps.values()):
            raise ValueError("依赖步骤不存在")
        self.schedule("grouped")  # 同时检验无环

    @property
    def dependencies(self):
        owners = dict(self.shared)
        return {step.id: tuple(sorted(set(step.after) | {owners[ref] for ref in step.reads
                    if ref in owners and owners[ref] != step.id})) for step in self.steps}

    def schedule(self, strategy):
        """选择只用于排序，不会改必检集。两种顺序都遵守完全相同的 DAG。"""
        if strategy not in ("grouped", "interleaved"):
            raise ValueError("未知任务排序")
        pending = {s.id: s for s in self.steps}
        deps = self.dependencies
        last = None
        done = {}
        while pending:
            ready = [s for s in pending.values() if set(deps[s.id]) <= done.keys()]
            if not ready:
                raise ValueError("任务依赖形成循环")
            chosen = min(ready, key=lambda s: ((s.cluster != last) if strategy == "grouped" else
                                              (s.cluster == last), s.cluster, s.id))
            last = chosen.cluster
            done[chosen.id] = pending.pop(chosen.id)
        return tuple(done)


@dataclass(frozen=True)
class Observation:
    """受信的当前观察：同一序列的完整共享输入表。None 明确表示缺失。"""
    project: str
    revision: str
    fingerprint: str
    sequence: int
    inputs: tuple[tuple[str, str | None], ...]
    proposals: tuple[tuple[str, str], ...] = ()
    parent_revision: str | None = None
    parent_identity_sha256: str | None = None

    def __post_init__(self):
        labels(self.project, self.revision)
        sha(self.fingerprint)
        if (not integer(self.sequence) or type(self.inputs) is not tuple
                or any(type(row) is not tuple or len(row) != 2 for row in self.inputs)):
            raise ValueError("观察需声明序号和输入摘要")
        keys(tuple(key for key, _ in self.inputs))
        for _, value in self.inputs:
            if value is not None:
                sha(value)
        object.__setattr__(self, "inputs", tuple(sorted(self.inputs)))
        Version(self.project, self.revision, self.fingerprint, "validation",
                self.parent_revision, self.parent_identity_sha256)
        if (type(self.proposals) is not tuple or
                any(type(row) is not tuple or len(row) != 2 for row in self.proposals)):
            raise ValueError("候选变更须使用明确的任务键和摘要")
        keys(tuple(key for key, _ in self.proposals))
        for _, value in self.proposals:
            sha(value)
        object.__setattr__(self, "proposals", tuple(sorted(self.proposals)))

    @property
    def checkpoint(self):
        return digest(["P04.observation/1", asdict(self)])

    @classmethod
    def from_events(cls, log, *, expected, primary, roots):
        """从可信 R04a 重放读取共享摘要；引用为 logical/<ID> 或 native/<ID>。

        primary 决定任务卡使用的工程版本，不排除另一域的输入。调用方须按相邻
        事件提供快照；缺域、缺对象或依赖不全留作显式未知。
        """
        if type(log) is not EventLog or primary not in ("logical", "native"):
            raise ValueError("需要 R04a 事件记录及当前主域")
        pinned = EventLog.loads(log.dumps(), expected=expected)
        main = pinned.head(primary)
        values = []
        for key in keys(roots, empty=False):
            domain, sep, identity = key.partition("/")
            if domain not in ("logical", "native") or not sep or not identity:
                raise ValueError("共享输入须绑定 R04a 域和对象")
            try:
                snapshot = pinned.head(domain)
            except KeyError:
                value = None
            else:
                value = Binding(snapshot, "workflow", key, "1", (identity,), 1).dependency_digest
            values.append((key, value))
        return cls(main.project_id, main.revision, main.fingerprint, len(pinned.events), tuple(values))


def _receipt(row):
    """冷重放重建原始 R10a 回执；外层编码、内容和结果均再校验。"""
    return CheckResult(**(row | {
        "usage": Usage(**row["usage"]),
        "findings": tuple(Finding(**f) for f in row["findings"]),
        "role_coverage": RoleCoverage(**row["role_coverage"]) if row["role_coverage"] else None,
    }))


class Journal:
    """固定计划下的有序日志。loads 需要独立保存的最新摘要，不能以文件自报恢复。

    历史里保留直接执行的门禁摘要和范围内原始 R10a 回执（含本地证据定位），
    不重复读私库、重新执行几何或持久化任何读写授权。先对账再接受新任务。
    """

    def __init__(self, plan, observation):
        if type(plan) is not Plan or type(observation) is not Observation:
            raise ValueError("需要规范计划与初始观察")
        self._plan = plan
        self._start = self._observation = observation
        self._steps = {s.id: s for s in plan.steps}
        self._records = []
        self._pending = {}
        self._validate(observation)

    def _validate(self, observation):
        if (observation.project != self._plan.project
                or {r for s in self._plan.steps for r in s.reads} - dict(observation.inputs).keys()
                or dict(observation.proposals).keys() - self._steps.keys()):
            raise ValueError("工程不符或共享输入视图不完整；未知必须显式")

    def _append(self, record):
        self._records.append(canonical(record))

    def observe(self, observation, *, parent):
        """只接受紧邻的完整观察；不允许版本相等就忽略共享输入漂移。"""
        if type(observation) is not Observation:
            raise ValueError("缺少规范观察")
        before = self._observation
        if observation == before and self._records:
            last = document(self._records[-1])
            if last["kind"] == "observe" and last["parent"] == parent:
                return None
        if parent != before.checkpoint or observation.sequence != before.sequence + 1:
            raise ValueError("观察缺号、父版不符或重放冲突")
        self._validate(observation)
        a, b = dict(before.inputs), dict(observation.inputs)
        changed = {ref for ref in a.keys() | b.keys() if a.get(ref) != b.get(ref)}
        changed_proposals = {step.id for step in self._plan.steps
                             if step.task(before).proposal != step.task(observation).proposal}
        affected = {s.id for s in self._plan.steps if changed.intersection(s.reads)} | changed_proposals
        for step in self._plan.schedule("grouped"):
            if affected.intersection(self._plan.dependencies[step]):
                affected.add(step)
        # 全局指纹漂移却没有共享依赖差异时，不能猜无影响。
        if not changed and before.fingerprint != observation.fingerprint:
            affected = set(self._steps)
        for step in affected:
            self._pending.pop(step, None)
        self._observation = observation
        diff = dict(changed=tuple(sorted(changed)), affected=tuple(sorted(affected)),
                    changed_proposals=tuple(sorted(changed_proposals)))
        self._append(dict(kind="observe", parent=parent, value=asdict(observation), difference=diff))
        return diff

    def task(self, step_id, *, current):
        """只从独立当前观察和冻结 Step 派生任务，不能用卡片自报版本、工况或作用域。"""
        if step_id not in self._steps or type(current) is not Observation or current != self._observation:
            raise ValueError("未知任务或当前观察漂移")
        return self._steps[step_id].task(current)

    def record(self, task, *, current, now, actor, receipts=(), **inputs):
        """直接运行真实任务卡门禁；不接收自报的卡片、通过列表、Progress 或回放令牌。"""
        if type(task) is not workflow.Task or task != self.task(task.id, current=current):
            raise ValueError("任务合同、作用域、对象、候选、模式或代次不符")
        result = workflow.card(task, current=task.version, now=now, actor=actor, receipts=receipts, **inputs)
        chosen = tuple(r for r in receipts if r.key in {n.key for n in task.needs})
        gates = tuple(dict(check=row["check"], verdict=row["verdict"], report_sha256=digest(row))
                      for row in result["differences"])
        read = tuple(dict(check=row["check"], report_sha256=digest(row), status=row.get("status"))
                     for row in result.get("evidence_refs", ()))
        summary = dict(binding=workflow._task_binding(task), status=result["status"],
                       next_action=result["next_action"], checks=result["required_checks"],
                       gates=gates, context=read)
        if summary["next_action"] == "refresh_task" and not summary["checks"]:
            raise ValueError("任务卡预算不足，未形成检查记录")
        return self._record(task, chosen, summary)

    def _record(self, task, receipts, summary):
        # 未知外部对象从不写入日志。只有受信调用程序算出的结果、原始只读回执
        # 与独立检查点约束下的回放进入此处；不能调用外部程序来重建非 R10a 门禁。
        if (task != self.task(task.id, current=self._observation)
                or any(r.key not in {n.key for n in task.needs} for r in receipts)):
            raise ValueError("日志任务或回执超出计划")
        checks = workflow._verification(task, receipts)
        if (summary.get("binding") != workflow._task_binding(task)
                or canonical(summary.get("checks")) != canonical(checks)):
            raise ValueError("回执摘要、作用域、工况或代次与工作任务不符")
        checked = {(r["check"], r["scope"]): r for r in checks if r["verdict"] == "PASS"}
        if summary["status"] not in ("HOLD", "READY"):
            raise ValueError("未知任务卡状态")
        if (summary["status"] == "READY") != (summary["next_action"] == "continue_readonly"):
            raise ValueError("处理状态与任务卡不符")
        if summary["status"] == "READY":
            action_gate = {"reserve": "reservation", "change": "r02"}.get(task.action)
            if action_gate and not any(x["check"] == action_gate and x["verdict"] == "PASS"
                                       for x in summary["gates"]):
                raise ValueError("缺少实际动作门禁")
            if task.context_required and not any(x["check"] == "p02/p03" and x["status"] == "CONTEXT"
                                                 for x in summary["context"]):
                raise ValueError("缺少当前事实选数")
            prior = {s["task"]: s for s in self.status(current=self._observation)["tasks"]}[task.id]
            if len(checked) != len(task.needs) or prior["missing_inputs"] or prior["waiting_for"]:
                raise ValueError("不能在共享前提和必检项未就绪时记为已处理")
        doc = dict(kind="record", task=asdict(task), receipts=[asdict(r) for r in receipts], result=summary)
        normalized = canonical(doc)
        old = self._pending.get(task.id)
        if old == normalized:
            return None
        self._pending[task.id] = normalized
        self._append(doc)
        return summary

    def status(self, *, current, strategy="grouped"):
        if type(current) is not Observation or current != self._observation:
            raise ValueError("恢复前必须先对账至当前观察")
        inputs, result = dict(current.inputs), {}
        deps = self._plan.dependencies
        for step_id in self._plan.schedule(strategy):
            step, raw = self._steps[step_id], self._pending.get(step_id)
            last = document(raw)["result"] if raw else None
            checked = {(row["check"], row["scope"], row["role"]) for row in last["checks"]
                       if row["verdict"] == "PASS"} if last else set()
            missing = tuple(ref for ref in step.reads if inputs[ref] is None)
            bound_task = step.task(current)
            required = tuple(dict(check=n.check, scope=n.scope, role=n.role, input_hash=bound_task.check_input(n))
                             for n in step.checks if (n.check, n.scope, n.role) not in checked)
            needs = tuple(dep for dep in deps[step_id] if result[dep]["state"] != "PROCESSED")
            action = ("obtain_input" if missing else "wait_dependency" if needs else
                      last["next_action"] if last and last["next_action"] != "continue_readonly" else
                      "obtain_check" if required else "complete")
            state = ("PROCESSED" if action == "complete" else "HOLD" if missing or needs or last else
                     "READY_FOR_CHECK")
            result[step_id] = dict(task=step.id, goal=step.goal, locked=step.locked,
                                   domain=step.domain, state=state, missing_inputs=missing,
                                   needed_checks=required, waiting_for=needs, next_action=action,
                                   prior_observation=last["binding"]["anchor"] if last else None)
        last_diff = next((row["difference"] for value in reversed(self._records)
                          if (row := document(value))["kind"] == "observe"), None)
        return dict(project=current.project, revision=current.revision, sequence=current.sequence,
                    fingerprint=current.fingerprint, latest_difference=last_diff, tasks=tuple(result.values()))

    def dumps(self):
        return canonical(dict(format="forgepcb.workflow-journal/2", plan=asdict(self._plan),
                              initial=asdict(self._start), records=[document(r) for r in self._records]))

    @property
    def checkpoint(self):
        return sha256(self.dumps().encode("utf-8")).hexdigest()

    @classmethod
    def loads(cls, payload, *, expected, current):
        sha(expected)
        if type(payload) is not str or sha256(payload.encode("utf-8")).hexdigest() != expected:
            raise ValueError("日志独立检查点不匹配")
        try:
            data = document(payload)
            result = cls(typed(Plan, data["plan"]), typed(Observation, data["initial"]))
            for item in data["records"]:
                if item["kind"] == "observe":
                    result.observe(typed(Observation, item["value"]), parent=item["parent"])
                elif item["kind"] == "record":
                    task = typed(workflow.Task, item["task"])
                    if task != result.task(task.id, current=result._observation):
                        raise ValueError("日志记录的任务范围与固定计划不符")
                    result._record(task, tuple(_receipt(r) for r in item["receipts"]), item["result"])
                else:
                    raise ValueError("未知日志动作")
            if result.dumps() != payload:
                raise ValueError("日志非规范或派生字段与事实不符")
        except (KeyError, TypeError, RecursionError) as exc:
            raise ValueError("工作日志格式错误") from exc
        result.status(current=current)
        return result


def compare(plan, observation, read, verify):
    """合成对照：两个冷启动串行顺序，共用按簇一槽的缓存策略。

    read(key) 必须取真正的本地样本；计量实际重复回读，不推模型、token、成本或质量。
    """
    if (type(plan) is not Plan or type(observation) is not Observation
            or not callable(read) or not callable(verify)):
        raise ValueError("需要固定计划与可观测的本地读入口")
    Journal(plan, observation)
    inputs = dict(observation.inputs)
    by_id = {s.id: s for s in plan.steps}
    compared = {}
    for strategy in ("grouped", "interleaved"):
        seen, warmed, coverage, reads = set(), {}, [], []
        order = plan.schedule(strategy)
        active = None
        for task_id in order:
            step = by_id[task_id]
            if active != step.cluster:
                warmed.clear()
                active = step.cluster
            selected = {}
            for ref in step.reads:
                key = observation.revision, ref, inputs[ref]
                if key[-1] is None:
                    raise ValueError("固定对照不能省略缺失输入")
                if key not in warmed:
                    raw = read(*key)
                    if type(raw) is not bytes or sha256(raw).hexdigest() != key[-1]:
                        raise ValueError("对照不读不匹配的本地版本字节")
                    reads.append(dict(ref=ref, repeated=key in seen, bytes=len(raw)))
                    warmed[key] = raw
                    seen.add(key)
                selected[ref] = warmed[key]
            for check in step.checks:
                verdict = verify(step, check, dict(selected))
                if verdict not in ("PASS", "FAIL", "UNKNOWN"):
                    raise ValueError("对照检查缺少明确有限结论")
                coverage.append((task_id, check.check, check.scope, check.role, verdict))
        compared[strategy] = dict(order=order, reads=tuple(reads), coverage=tuple(sorted(coverage)),
                                  repeated_reads=sum(r["repeated"] for r in reads),
                                  repeated_bytes=sum(r["bytes"] for r in reads if r["repeated"]))
    return compared
