"""P05 到期登记。只读 P04/R04b；日志由调用方单写、持久化并独立保存尾针。"""
from dataclasses import asdict, dataclass, field
from hashlib import sha256

from .cli_context_inputs import document, typed
from .event_inputs import NativeReadback
from .events import EventLog
from .project import canonical, digest
from .task_context_access import integer, keys, labels, sha
from .transactions import Workspace
from .workflow_journal import Observation


@dataclass(frozen=True)
class Version:
    project: str
    revision: str
    mode: str
    observation: str
    workspace: str
    sequence: int  # R04a 工程事件计数，仅供周期触发
    workspace_order: int  # R04b 事务顺序，独立于工程事件

    def __post_init__(self):
        labels(self.project, self.revision, self.mode)
        sha(self.observation)
        sha(self.workspace)
        if not integer(self.sequence) or not integer(self.workspace_order, 1):
            raise ValueError("需要非负的事件计数以及已核事务序号")


@dataclass(frozen=True)
class Current:
    version: Version
    parent: NativeReadback
    requirements: tuple[tuple[str, str], ...]
    locks: tuple[tuple[str, str, str], ...]
    editable: tuple[tuple[str, str], ...]
    blockers: tuple[str, ...]
    _authority: Workspace = field(repr=False, compare=False)
    _observation: Observation = field(repr=False, compare=False)
    _primary: str = field(repr=False, compare=False)
    _lineage: tuple[str, ...] = field(repr=False, compare=False)

    def _refresh(self):
        fresh = current(self._authority, workspace_pin=self.version.workspace,
                        observation=self._observation, observation_pin=self.version.observation,
                        primary=self._primary)
        if fresh.version != self.version:
            raise ValueError("审查输入已过期或不是该工程的事务版本")
        return fresh


def current(workspace, *, workspace_pin, observation, observation_pin, primary="native"):
    """用外部可信尾针恢复 R04b，并重新计算 P04 共享输入观察。无事务写入许可。

    仅支持 Observation.from_events 派生观察；额外挂载的提案、私有上下文和计时不接入。
    """
    if type(workspace) is not Workspace or type(observation) is not Observation:
        raise ValueError("需要真实 R04b 工程与事件派生的 P04 观察")
    sha(workspace_pin)
    sha(observation_pin)
    if observation.checkpoint != observation_pin:
        raise ValueError("P04 观察不符独立尾针")
    recovered = workspace.recover(expected=workspace_pin)
    log = EventLog.loads(recovered["event_log"], expected=recovered["checkpoint"])
    fresh = Observation.from_events(log, expected=log.checkpoint, primary=primary,
                                    roots=tuple(key for key, _ in observation.inputs))
    if fresh != observation:
        raise ValueError("P04 观察不符当前 R04b 工程")
    task = recovered["task"]
    parent = recovered["inputs"].get("native")
    if type(parent) is not NativeReadback or parent.snapshot() != log.head("native"):
        raise ValueError("缺当前原生父版")
    # Workspace.recover 按独立尾针重放全部事务；用同一公开记录和哈希格式
    # 还原谱系。只持有尾针序列，不把原件/批准内容写入审查日志。
    pins = []
    for order, entry in enumerate(recovered["evidence"], 1):
        pins.append(digest([order, pins[-1] if pins else None, canonical(entry)]))
    if not pins or pins[-1] != workspace_pin:
        raise ValueError("R04b 事务谱系无法绑定当前尾针")
    return Current(Version(task.project_id, observation.revision, task.mode, observation_pin,
                           workspace_pin, observation.sequence, len(pins)), parent, task.requirements,
                   task.locks, task.rules, recovered["blockers"], workspace, observation, primary, tuple(pins))


@dataclass(frozen=True)
class Milestone:
    stage: str
    source: str

    def __post_init__(self):
        labels(self.stage, self.source)


@dataclass(frozen=True)
class Anomaly:
    area: str
    trend: str
    observations: tuple[str, ...]
    source: str

    def __post_init__(self):
        labels(self.area, self.trend, self.source)
        observations = keys(self.observations)
        if len(observations) < 2 or len(observations) > 64:
            raise ValueError("反复异常要至少两条有界、不同的观察引用")
        object.__setattr__(self, "observations", observations)


@dataclass(frozen=True)
class Periodic:
    after_sequence: int
    interval: int
    policy: str

    def __post_init__(self):
        labels(self.policy)
        if not integer(self.after_sequence) or not integer(self.interval, 1):
            raise ValueError("周期只接受可靠的提交序号和正阈值")


@dataclass(frozen=True)
class Proactive:
    scope: tuple[str, ...]
    question: str
    source: str

    def __post_init__(self):
        labels(self.question, self.source)
        object.__setattr__(self, "scope", keys(self.scope, empty=False))
        if len(self.scope) > 64:
            raise ValueError("主动审查范围超限")


_TRIGGER_TYPES = {cls.__name__: cls for cls in (Milestone, Anomaly, Periodic, Proactive)}


@dataclass(frozen=True)
class Round:
    goal: str
    version: Version
    reasons: tuple[str, ...]
    state: str = "UNREAD"
    result: str | None = None
    next_when: str | None = None

    @property
    def key(self):
        return digest(["P05.round/1", self.goal, asdict(self.version)])


class Journal:
    """四态有序日志；领取提醒是显式状态变换，查看快照没有副作用。

    不把 elapsed wall time、周期重试或已处理的同版原因当作新的工作。传入的触发
    引用由受信审查调用方选择，不验证厂商原件或异常的工程结论。
    """

    def __init__(self):
        self._records = []
        self._rounds = {}
        self._heads = {}

    def register(self, observed, goal, trigger):
        if type(observed) is not Current:
            raise ValueError("需要当前工程观察")
        observed = observed._refresh()
        if goal not in dict(observed.requirements):
            raise ValueError("目标须来自独立恢复的当前工程需求")
        latest = self._heads.get(observed.version.project)
        predecessor = None
        if latest is not None:
            # 即使 R04a 仍在同一事件序号，R04b 更替任务、权限或锁都会推进。
            # 同序只能重读完全相同的观察；新序必须包含已接受的事务尾针。
            if (latest.workspace_order > observed.version.workspace_order
                    or observed._lineage[latest.workspace_order - 1] != latest.workspace):
                raise ValueError("旧版或分叉的 R04b 事务不能参与审查")
            predecessor = latest.workspace
        return self._register(observed.version, goal, trigger, predecessor)

    def _register(self, version, goal, trigger, predecessor):
        labels(goal)
        if type(trigger) not in _TRIGGER_TYPES.values():
            raise ValueError("需要四类规范审查触发之一")
        latest = self._heads.get(version.project)
        if predecessor != (latest.workspace if latest else None):
            raise ValueError("审查登记不承接前次事务尾针")
        if latest and version != latest and (version.workspace_order <= latest.workspace_order
                                             or version.sequence < latest.sequence):
            raise ValueError("旧版或同序冲突不能恢复为当前工作")
        if type(trigger) is Periodic:
            if trigger.after_sequence > version.sequence:
                raise ValueError("周期起点晚于当前计数")
            if version.sequence - trigger.after_sequence < trigger.interval:
                return None
        reason = canonical([type(trigger).__name__, asdict(trigger)])
        record = Round(goal, version, (reason,))
        previous = self._rounds.get(record.key)
        if previous and reason in previous.reasons:
            return previous.key
        if len(self._records) >= 4096:
            raise ValueError("审查日志达到本地工具上限")
        if previous:
            # 合并附加理由，不重置已见、已处理或延期状态。
            record = Round(goal, version, tuple(sorted((*previous.reasons, reason))),
                           previous.state, previous.result, previous.next_when)
        self._heads[version.project] = version
        self._rounds[record.key] = record
        self._records.append(dict(action="register", version=asdict(version), goal=goal,
                                  kind=type(trigger).__name__, trigger=asdict(trigger), predecessor=predecessor))
        return record.key

    def rounds(self, observed):
        """只给当前版本；旧记录留于审计，不能作为提醒再次呈现。"""
        if type(observed) is not Current:
            raise ValueError("需要当前工程观察")
        observed = observed._refresh()
        if self._heads.get(observed.version.project) != observed.version:
            return ()
        return tuple(row for row in self.history if row.version == observed.version)

    @property
    def history(self):
        return tuple(row for _, row in sorted(self._rounds.items()))

    def mark(self, observed, key, state, *, result=None, next_when=None):
        """SEEN 回执、HANDLED 的结果摘要、DEFERRED 的缺项和重新评估条件。"""
        if (type(observed) is not Current or self._heads.get(observed.version.project) != observed.version
                or key not in {row.key for row in self.rounds(observed)}):
            raise ValueError("不能处理不属当前版的轮次")
        return self._mark(key, state, result, next_when)

    def _mark(self, key, state, result, next_when):
        row = self._rounds[key]
        if self._heads[row.version.project] != row.version:
            raise ValueError("不能处理已被替代的轮次")
        if (row.state, row.result, row.next_when) == (state, result, next_when):
            return
        if state == "SEEN" and row.state == "UNREAD" and result is None and next_when is None:
            pass
        elif state == "HANDLED" and row.state == "SEEN" and next_when is None:
            sha(result)
        elif state == "DEFERRED" and row.state == "SEEN":
            labels(result, next_when)
        else:
            raise ValueError("审查轮次状态跳变或缺少处理依据")
        if len(self._records) >= 4096:
            raise ValueError("审查日志达到本地工具上限")
        self._rounds[key] = Round(row.goal, row.version, row.reasons, state, result, next_when)
        self._records.append(dict(action="mark", key=key, state=state, result=result, next_when=next_when))

    def dumps(self):
        return canonical(dict(format="forgepcb.design-review/2", records=self._records))

    @property
    def checkpoint(self):
        return sha256(self.dumps().encode()).hexdigest()

    @classmethod
    def loads(cls, payload, *, expected):
        sha(expected)
        if type(payload) is not str or sha256(payload.encode()).hexdigest() != expected:
            raise ValueError("P05 日志不符独立尾针")
        log = cls()
        try:
            data = document(payload)
            if type(data["records"]) is not list or len(data["records"]) > 4096:
                raise ValueError("审查记录长度超限")
            for entry in data["records"]:
                if entry["action"] == "register":
                    log._register(typed(Version, entry["version"]), entry["goal"],
                                  typed(_TRIGGER_TYPES[entry["kind"]], entry["trigger"]),
                                  entry["predecessor"])
                elif entry["action"] == "mark":
                    log._mark(entry["key"], entry["state"], entry["result"], entry["next_when"])
                else:
                    raise ValueError("未知审查记录")
        except (TypeError, KeyError, RecursionError) as exc:
            raise ValueError("审查记录格式错误") from exc
        if log.dumps() != payload:
            raise ValueError("审查记录格式非规范、重复或无有效状态变更")
        return log
