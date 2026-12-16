"""单项目、单原生域的隔离事务日志。此处绝不执行 EDA 命令或恢复写入。

调用方提供专用 SQLite 连接、真实现场指纹与独立预检/读回证据。标识
和证据引用均为不透明字符串，不解析为路径。重连可重建记录，不重发写许可。
"""
from contextlib import contextmanager
from dataclasses import asdict, dataclass
import json

from .events import EngineeringEvent, EventLog, Fact, Snapshot, impact
from .project import canonical, digest


_SCHEMA = "CREATE TABLE forge_transactions(seq INTEGER PRIMARY KEY, body TEXT NOT NULL, hash TEXT NOT NULL)"


def _names(*values):
    if any(type(v) is not str or not v.strip() for v in values):
        raise ValueError("标识及引用必须是非空字符串")


def _snapshot(doc):
    return Snapshot(doc["project_id"], doc["revision"], doc["snapshot_kind"], tuple(
        Fact(f["object_id"], f["value_ref"],
             None if f["depends_on"] is None else tuple(f["depends_on"])) for f in doc["facts"]))


@dataclass(frozen=True)
class Task:
    """引用绑定版本；execution_ref 包含模型、工具、规则与工况等执行输入。"""
    generation: int
    requirements_ref: str
    locks_ref: str
    sources_ref: str
    decisions_ref: str
    execution_ref: str

    def __post_init__(self):
        if type(self.generation) is not int or self.generation < 1:
            raise ValueError("代次必须是正整数")
        _names(self.requirements_ref, self.locks_ref, self.sources_ref,
               self.decisions_ref, self.execution_ref)


@dataclass(frozen=True)
class Live:
    """上游须现场重新读取，不得用 recover 返回的期望替代实际观测。"""
    project_id: str
    parent_hash: str
    scene_ref: str
    task_hash: str

    def __post_init__(self):
        _names(self.project_id, self.parent_hash, self.scene_ref, self.task_hash)


@dataclass(frozen=True)
class Plan:
    """预检和来源结论由具资格的上游产出，此处只校验结论与范围。"""
    operation_id: str
    copy_id: str
    candidate: Snapshot
    whitelist: tuple[str, ...]
    preflight_ref: str
    source_check_ref: str
    preflight_verdict: str
    source_verdict: str

    def __post_init__(self):
        _names(self.operation_id, self.copy_id, self.preflight_ref, self.source_check_ref)
        if any(v not in ("PASS", "FAIL", "UNKNOWN") for v in (self.preflight_verdict, self.source_verdict)):
            raise ValueError("预检结论无效")
        if not isinstance(self.whitelist, tuple):
            raise ValueError("写入白名单须为元组")
        _names(*self.whitelist)
        if len(set(self.whitelist)) != len(self.whitelist):
            raise ValueError("重复的白名单对象")
        object.__setattr__(self, "whitelist", tuple(sorted(self.whitelist)))


@dataclass(frozen=True)
class Readback:
    """读回的范围限于指定副本。只有已保存重开、写者确认停止后才能归结。"""
    operation_id: str
    project_id: str
    copy_id: str
    snapshot: Snapshot | None
    evidence_ref: str
    independent_check_ref: str
    independent_verdict: str
    quiescent: bool

    def __post_init__(self):
        _names(self.operation_id, self.project_id, self.copy_id,
               self.evidence_ref, self.independent_check_ref)
        if self.independent_verdict not in ("PASS", "FAIL", "UNKNOWN") or type(self.quiescent) is not bool:
            raise ValueError("读回判据无效")
        if self.snapshot is not None and (self.snapshot.project_id != self.project_id
                                         or self.snapshot.snapshot_kind != "native"):
            raise ValueError("读回并非同一工程的原生快照")
        if self.independent_verdict != "UNKNOWN" and (self.snapshot is None
                                                       or self.evidence_ref == self.independent_check_ref):
            raise ValueError("确定结论需要读回和独立检查两个引用")


def _plan(doc):
    return Plan(doc["operation_id"], doc["copy_id"], _snapshot(doc["candidate"]),
                tuple(doc["whitelist"]), doc["preflight_ref"], doc["source_check_ref"],
                doc["preflight_verdict"], doc["source_verdict"])


def _readback(doc):
    return Readback(**(doc | {"snapshot": None if doc["snapshot"] is None else _snapshot(doc["snapshot"])}))


class _State:
    def __init__(self, initial):
        self.head = _snapshot(initial["base"])
        self.initial = self.head
        self.scene_ref = initial["scene_ref"]
        self.task = None if initial["task"] is None else Task(**initial["task"])
        self.log = EventLog(self.head)
        self.active = None
        self.plans = {}
        self.events = []
        self.copies = set()
        self.revisions = {self.head.revision}
        self.outcomes = {}

    def expected_live(self):
        if self.task is None:
            return None
        return Live(self.head.project_id, self.head.fingerprint, self.scene_ref, digest(asdict(self.task)))

    def apply(self, action, payload):
        if action == "task":
            task = Task(**payload)
            if self.task is None:
                raise ValueError("旧工程只有原生快照，缺原任务/锁/事件历史，禁止就地认领")
            if task.generation <= self.task.generation:
                raise ValueError("新任务必须提升代次")
            self.task = task
            return None
        if action == "acquire":
            plan, live = _plan(payload["plan"]), Live(**payload["live"])
            if self.active is not None:
                raise ValueError("已有未归结操作；先隔离并核对读回，禁止重发")
            if plan.operation_id in self.plans or plan.copy_id in self.copies:
                raise ValueError("操作或隔离副本 ID 已使用")
            if live != self.expected_live() or plan.copy_id == self.scene_ref:
                raise ValueError("父版、现场、任务或隔离目标不符")
            if plan.preflight_verdict != "PASS" or plan.source_verdict != "PASS":
                raise ValueError("改版权限/规则预检和来源核实须均通过")
            delta = impact(self.head, plan.candidate, whitelist=plan.whitelist)
            if not delta.changed_ids or delta.outside_whitelist or plan.candidate.revision in self.revisions:
                raise ValueError("要求新版本及白名单内的实际变化")
            self.active = plan.operation_id
            self.plans[self.active] = plan, live
            self.copies.add(plan.copy_id)
            self.revisions.add(plan.candidate.revision)
            return {"operation_id": plan.operation_id, "copy_id": plan.copy_id, "state": "ACQUIRED"}
        if action != "readback":
            raise ValueError("未知日志动作")
        observed, live = _readback(payload["observed"]), Live(**payload["live"])
        if observed.operation_id not in self.plans:
            raise ValueError("操作未登记")
        plan, original = self.plans[observed.operation_id]
        if (observed.project_id != self.head.project_id or live.project_id != self.head.project_id
                or observed.copy_id != plan.copy_id):
            raise ValueError("禁止跨工程或跨副本签收")
        outcome = {"operation_id": plan.operation_id, "event": None, "invalidation": None}
        if self.active != plan.operation_id:
            return outcome | {"state": "LATE_ARCHIVED"}
        if not observed.quiescent or observed.snapshot is None:
            return outcome | {"state": "READBACK_REQUIRED"}
        if live != original or live != self.expected_live():
            state = "STALE"
        elif observed.snapshot.facts == self.head.facts:
            state = "NOT_APPLIED"
        elif (observed.snapshot != plan.candidate or observed.independent_verdict == "UNKNOWN"
              or observed.independent_check_ref in (plan.preflight_ref, plan.source_check_ref)):
            state = "QUARANTINED"
        elif observed.independent_verdict == "FAIL":
            state = "REJECTED"
        else:
            event = EngineeringEvent(plan.operation_id, plan.operation_id, len(self.events) + 1,
                                     plan.preflight_ref, self.head, observed.snapshot,
                                     self.events[-1].event_id if self.events else None)
            self.log.append(event)
            delta = impact(event.before, event.after, whitelist=plan.whitelist)
            self.events.append(event)
            self.head = event.after
            outcome |= {"event": event.record(), "invalidation": asdict(delta)}
            state = "VERIFIED_CANDIDATE"
        self.active = None
        self.outcomes[plan.operation_id] = state
        return outcome | {"state": state}


class Journal:
    """专用本地 SQLite 连接。每次读取/写入从完整日志重建，小型工具级实现。

    上游负责选择受控的数据库路径，提供可信记录、现场观测和独立检查。
    要求磁盘日志及 SQLite FULL（或更严）同步；不接受内存/禁用日志。
    这里不接受路径、不创建附属项目、不跨数据库。现有对象只追加不覆盖。
    """

    def __init__(self, connection):
        self._db = connection

    @contextmanager
    def _transaction(self):
        if self._db.in_transaction:
            raise ValueError("需要独立的 SQLite 事务")
        mode = self._db.execute("PRAGMA main.journal_mode").fetchone()[0]
        sync = self._db.execute("PRAGMA main.synchronous").fetchone()[0]
        if mode not in ("delete", "truncate", "persist", "wal") or sync < 2:
            raise ValueError("事务日志需磁盘日志模式和 FULL 同步")
        self._db.execute("BEGIN IMMEDIATE")
        try:
            yield
            self._db.execute("COMMIT")
        except BaseException:
            if self._db.in_transaction:
                self._db.execute("ROLLBACK")
            raise

    def _schema(self):
        return self._db.execute("SELECT sql FROM main.sqlite_schema").fetchall()

    def _append(self, seq, previous, entry):
        body = canonical(entry)
        self._db.execute("INSERT INTO main.forge_transactions VALUES (?, ?, ?)",
                         (seq, body, digest([seq, previous, body])))

    @classmethod
    def create(cls, connection, base: Snapshot, scene_ref: str, task: Task | None = None):
        """显示区分有完整任务索引和仅有原生快照；旧记录不会被覆盖。"""
        _names(scene_ref)
        if base.snapshot_kind != "native" or (task is not None and not isinstance(task, Task)):
            raise ValueError("初始化需原生快照和有效任务索引")
        journal = cls(connection)
        with journal._transaction():
            if journal._schema():
                raise ValueError("只能在独立的空数据库创建，禁止覆盖")
            journal._db.execute(_SCHEMA)
            journal._append(1, None, {"base": asdict(base), "scene_ref": scene_ref,
                                      "task": None if task is None else asdict(task)})
        return journal

    def _load(self):
        if self._schema() != [(_SCHEMA,)]:
            raise ValueError("不是支持的独立事务日志")
        rows = self._db.execute("SELECT seq, body, hash FROM main.forge_transactions ORDER BY seq")
        previous, state, seq = None, None, 0
        entries = []
        for seq, (actual, body, signature) in enumerate(rows, 1):
            if seq != actual or signature != digest([seq, previous, body]):
                raise ValueError("事件序号缺口或日志内容不一致")
            entry = json.loads(body)
            if seq == 1:
                state = _State(entry)
            elif canonical(state.apply(entry["action"], entry["payload"])) != canonical(entry["result"]):
                raise ValueError("重放结果不一致")
            entries.append(entry)
            previous = signature
        if state is None:
            raise ValueError("缺少初始记录")
        return state, seq, previous, entries

    def _change(self, action, **payload):
        with self._transaction():
            state, seq, previous, _ = self._load()
            result = state.apply(action, payload)
            self._append(seq + 1, previous, {"action": action, "payload": payload, "result": result})
        return result

    def acquire(self, plan: Plan, live: Live):
        """仅此入口签发一次执行许可；必须拿到成功返回才可发给隔离副本。"""
        return self._change("acquire", plan=asdict(plan), live=asdict(live))

    def replace_task(self, task: Task):
        """上游启动新代次；仍须归结旧写者，旧读回不能接任新任务。"""
        self._change("task", **asdict(task))

    def reconcile(self, observed: Readback, live: Live):
        """正常与断线重开共用。任何返回值都不是写权限。"""
        return self._change("readback", observed=asdict(observed), live=asdict(live))

    def recover(self):
        """从专用数据库还原任务引用、证据记录、父版及安全下一步，不实施写入。"""
        with self._transaction():
            state, _, _, entries = self._load()
        task = state.task
        return {"initial": state.initial, "head": state.head, "task": task,
                "expected_live": state.expected_live(), "outcomes": state.outcomes,
                "active_operation": state.active, "entries": entries,
                "native_snapshot": "AVAILABLE", "task_index": "AVAILABLE" if task else "MISSING",
                "history_before_initial": "NOT_PROVIDED",
                "next_action": ("reopen_isolated_copy_for_readback" if state.active else
                                "compare_fresh_live_and_preflight" if task else "recover_task_history")}
