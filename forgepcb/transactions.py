"""Workspace：合成片段的双域持久事务。Journal 为兼容旧的单域引用日志保留。

两种数据库不可混用。均需本地、独占用途的 SQLite 连接；不执行 EDA 命令。
"""
from contextlib import contextmanager
from dataclasses import asdict, dataclass
import json
import os
from pathlib import Path
import secrets
import stat

from .events import EngineeringEvent, EventLog, Fact, Snapshot, impact
from .project import canonical, digest
from .transaction_inputs import Approval, TaskPackage, encode, input_digest, parse
from .transaction_replay import Replay, image


_SCHEMA = "CREATE TABLE forge_transactions(seq INTEGER PRIMARY KEY, body TEXT NOT NULL, hash TEXT NOT NULL)"


class WorkspacePinMismatch(ValueError):
    """An explicitly trusted tail is not the current verified workspace tail."""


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


class _Disk:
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


class Journal(_Disk):
    """专用本地 SQLite 连接。每次读取/写入从完整日志重建，小型工具级实现。

    上游负责选择受控的数据库路径，提供可信记录、现场观测和独立检查。
    要求磁盘日志及 SQLite FULL（或更严）同步；不接受内存/禁用日志。
    这里不接受路径、不创建附属项目、不跨数据库。现有对象只追加不覆盖。
    """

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


_SEAL = ("CREATE TABLE forge_seal(id INTEGER PRIMARY KEY CHECK(id=1), tail TEXT NOT NULL,"
         " log TEXT NOT NULL, checkpoint TEXT NOT NULL)")


@dataclass(frozen=True)
class _ClaimWitness:
    pin: str
    generation: int
    seal: tuple[str, str, str]
    blockers: tuple[str, ...]
    files: tuple[tuple[str, str], ...]


class Workspace(_Disk):
    """T01/X04，每工程一个专用库，受控目录中只允许本适配器操作隔离文件。

    create 返回的 origin 由使用方独立保存，在空进程中用 Workspace(db, origin)
    重新打开。recover(expected=pin) 可另行核对可信最新尾针，防整个库被旧备份替换。
    未指定 pin 时信任本地库的原子提交边界，不能仅靠同库摘要抵抗恶意整库重写。

    上游先用 transaction_inputs.review_text 格式独立固定具体改版依据并装入
    任务包，再提交与原件、最新尾针相符的 Approval；包本身不是写入请求。
    commit_logical 一步提交。confirm_configuration 只接受本代白名单允许且重新
    评估通过的配置预览，不接受调用方指定的逻辑目标。write_native 只执行一次
    本地隔离写，不签收；中断后只能 reconcile，绝不恢复写许可。创建仅允许原请求重试，经核对完成已登记
    的初始化，不重置工程。文件锁域是同库 SQLite IMMEDIATE 事务，
    不是跨库、外部编辑器或分布式互斥。文件只是合成规范输入，不是 EDA 文件。
    """

    def __init__(self, connection, origin):
        super().__init__(connection)
        _names(origin)
        self.origin = origin
        self._claim_witness = None
        path = next(p for _, name, p in connection.execute("PRAGMA database_list") if name == "main")
        if not path:
            raise ValueError("需要专用磁盘数据库")
        self._folder = Path(path).parent

    def copy_path(self, copy_id):
        """只用于定位审计、核对隔离文件。ID 和工程名均不直接作为路径。"""
        return self._folder / ("isolated-" + digest([self.origin, copy_id]) + ".json")

    def _read(self, key):
        path = self.copy_path(key)
        try:
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                return None
            with path.open("rb") as stream:
                if not os.path.samestat(info, os.fstat(stream.fileno())):
                    return None
                return stream.read().decode()
        except (FileNotFoundError, UnicodeError):
            return None

    @staticmethod
    def _windows():
        return os.name == "nt"

    def _sync_directory(self):
        # Windows 的普通 CRT os.open 不支持目录句柄；不以 PermissionError 作为平台探测。
        # 两端都先 fsync 文件内容；Windows 此处不承诺重命名元数据抗断电。
        if self._windows():
            return
        directory = os.open(self._folder, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)

    def _temp_path(self, key):
        return self.copy_path(key).with_suffix(".pending")

    def _publish(self, key, text, *, new):
        # 调用者持有本库排他事务，且每个工程/副本拥有独立路径。不接触其他暂存文件。
        path, temp = self.copy_path(key), self._temp_path(key)
        stream = temp.open("xb")
        try:
            with stream:
                stream.write(text.encode())
                stream.flush()
                os.fsync(stream.fileno())
            if new:
                if self._windows():
                    os.rename(temp, path)  # Windows：目标已存在则失败，不覆盖
                else:
                    os.link(temp, path)  # POSIX：不覆盖已有副本
            else:
                os.replace(temp, path)
        finally:
            temp.unlink(missing_ok=True)
        self._sync_directory()

    def _absent(self, key):
        try:
            self.copy_path(key).lstat()
        except FileNotFoundError:
            return True
        return False

    @classmethod
    def create(cls, connection, task: TaskPackage, *, logical=None, native=None, first_checks=None):
        request = dict(format="forgepcb.workspace/2", task=encode(task),
                       logical=None if logical is None else encode(logical),
                       native=None if native is None else encode(native))
        if first_checks is not None:
            from .configuration_transition import FirstChecks
            if type(first_checks) is not FirstChecks or native is not None or logical is None:
                raise ValueError("首次配置合同仅适用纯逻辑工程")
            request.update(format="forgepcb.workspace/3", first_checks=encode(first_checks))
        store = cls(connection, secrets.token_hex(32))
        # 先落盘登记所属工程、完整输入及检查点，才允许创建任何隔离文件。
        with store._transaction():
            if not store._schema():
                root = parse(canonical(request | dict(origin=store.origin)))
                state = Replay(store.origin, root)
                store._db.execute(_SCHEMA)
                store._db.execute(_SEAL)
                store._save(state, 1, root)
        with store._transaction():
            if sorted(store._schema()) != sorted([(_SCHEMA,), (_SEAL,)]):
                raise ValueError("禁止覆盖现有历史")
            row = store._db.execute("SELECT body FROM main.forge_transactions WHERE seq=1").fetchone()
            if row is None:
                raise ValueError("缺少完整初始化记录")
            root = parse(row[0])
            store.origin = root["origin"]
            _names(store.origin)
            if canonical(root) != canonical(request | dict(origin=store.origin)):
                raise ValueError("只允许精确重试原始初始化，禁止覆盖现有历史")
            state, entries = store._load()
            if state.ready:
                # 仅创建 ACK 丢失可重取现有实例，不将 create 当作打开或重设老工程。
                if len(entries) != 2 or store._parents(state) != state.files:
                    raise ValueError("工程已推进或现场与记录不符")
                return store
            if state.files:
                store._temp_path("base").unlink(missing_ok=True)
                if store._absent("base"):
                    store._publish("base", state.files["base"], new=True)
                else:
                    store._sync_directory()
            store._apply(state, entries, "initialize", dict(files=store._parents(state)))
        return store

    def _apply(self, state, entries, action, payload):
        payload = parse(canonical(payload))
        result = state.apply(action, payload)
        self._save(state, len(entries) + 1, dict(action=action, payload=payload, result=result))
        return result

    def _save(self, state, seq, entry):
        self._append(seq, state.pin, entry)
        tail = self._db.execute("SELECT hash FROM main.forge_transactions WHERE seq=?", (seq,)).fetchone()[0]
        self._db.execute("INSERT OR REPLACE INTO main.forge_seal VALUES (1,?,?,?)",
                         (tail, state.log.dumps(), state.log.checkpoint))

    def _verified_rows(self):
        if sorted(self._schema()) != sorted([(_SCHEMA,), (_SEAL,)]):
            raise ValueError("缺少完整版本事务库，不能从旧引用日志恢复写权")
        last = None
        rows = self._db.execute("SELECT seq, body, hash FROM main.forge_transactions ORDER BY seq")
        for n, (seq, body, signature) in enumerate(rows, 1):
            if seq != n or digest([n, last, body]) != signature:
                raise ValueError("事务缺号或内容损坏")
            yield body, signature
            last = signature

    def _load(self, expected=None):
        state, entries, last = None, [], None
        for n, (body, signature) in enumerate(self._verified_rows(), 1):
            entry = parse(body)
            if n == 1:
                state = Replay(self.origin, entry)
            else:
                result = state.apply(entry["action"], entry["payload"])
                if canonical(result) != canonical(entry["result"]):
                    raise ValueError("事件事实与事务结果冲突")
            state.pin = last = signature
            entries.append(entry)
        seal = self._db.execute("SELECT tail, log, checkpoint FROM main.forge_seal").fetchone()
        if state is None or not seal or seal[0] != last:
            raise ValueError("事务检查点缺失或过期")
        log = EventLog.loads(seal[1], expected=seal[2])
        if log.dumps() != state.log.dumps():
            raise ValueError("事务与已提交事件历史不符")
        if expected is not None and expected != last:
            raise WorkspacePinMismatch("事务检查点缺失或过期")
        state.log = log
        return state, entries

    def _claim_guard(self, pin, generation, *, fixed_pin=False):
        """按 Workspace → Ledger 顺序持锁。领取始终要求无阻塞。"""
        return self._delivery_guard(pin, generation, fixed_pin=fixed_pin, require_clear=True)

    @contextmanager
    def _delivery_guard(self, pin, generation, *, fixed_pin, require_clear):
        """Protect the verified cut. A historical receipt does not claim work."""
        with self._transaction():
            checked = self._claim_witness
            if (checked is None or checked.pin != pin or checked.generation != generation
                    or (require_clear and checked.blockers)):
                raise ValueError("领取父版、任务代次或阻塞状态未核实")
            last = None
            for _, last in self._verified_rows():
                pass
            seal = self._db.execute("SELECT tail, log, checkpoint FROM main.forge_seal").fetchone()
            if fixed_pin and last != pin and seal is not None and seal[0] == last:
                raise WorkspacePinMismatch("领取父版已变")
            if (last != pin or seal != checked.seal
                    or any(self._read(copy_id) != text for copy_id, text in checked.files)):
                raise ValueError("领取父版已变、日志损坏或原生现场漂移")
            # Read-only SQLite can accept BEGIN IMMEDIATE without excluding a writer.
            # Require real main-DB write intent without changing any seal row or adding an event.
            self._db.execute("UPDATE main.forge_seal SET tail=tail WHERE 0")
            # 尾针固定已核重放的全部状态；不再次运行评估器，也不在此窗口调用外部观察器。
            yield

    def _parents(self, state):
        return {key: self._read(key) for key in state.files}

    def _change(self, action, payload):
        with self._transaction():
            state, entries = self._load()
            if action in ("logical", "configuration"):
                result = state.duplicate_commit(action, parse(canonical(payload)))
                if result is not None:
                    return result  # 历史 ACK，不推进日志、代次或工程头
            if action == "observe":
                op = payload["operation_id"]
                if op in state.outcomes:
                    return dict(state="LATE_ARCHIVED", outcome=state.outcomes[op])
                if not state.active or state.active["approval"].operation_id != op:
                    raise ValueError("未登记的操作")
                key = state.active["copy_id"]
                # 当前无写者持有排他事务；丢弃仅属本次操作的中断暂存文件，不重发写。
                self._temp_path(key).unlink(missing_ok=True)
                observed = self._read(key)
                self._sync_directory()
                payload.update(copy=observed, parents=self._parents(state), absent=self._absent(key))
            elif self._parents(state) != state.files:
                raise ValueError("原生现场父版漂移或缺失")
            if action == "configuration" and payload["pin"] != state.pin:
                # This branch is under the same verified exclusive boundary,
                # after exact duplicate replay and before evaluation or append.
                raise WorkspacePinMismatch("单写占用、任务阻塞、父版过期或操作重复")
            return self._apply(state, entries, action, payload)

    def replace_task(self, task: TaskPackage, *, expected):
        """更替任务不解除未决写者。旧版回执即使匹配文件也不得晋升。"""
        return self._change("task", dict(task=encode(task), pin=expected))

    def commit_logical(self, target, approval: Approval):
        return self._change("logical", dict(target=encode(target), approval=encode(approval)))

    def confirm_configuration(self, draft, *, pin, operation_id, actor, preview_digest):
        """确认一份试配。actor 由可信调用方提供；记录其声明，不认证身份。"""
        _names(pin, operation_id, actor, preview_digest)
        if type(draft) is not dict:
            raise ValueError("配置草稿须为 JSON 对象")
        try:
            packed = json.dumps(draft, allow_nan=False, sort_keys=True)
            normalized = json.loads(packed)
            if normalized != draft:
                raise ValueError("配置草稿不得依赖 Python 值转换")
        except (TypeError, ValueError, OverflowError, RecursionError) as exc:
            raise ValueError("配置草稿须为 JSON 对象") from exc
        return self._change("configuration", dict(draft=normalized, pin=pin, operation_id=operation_id,
                                                  actor=actor, preview_digest=preview_digest))

    def write_native(self, target, approval: Approval):
        """仅本次调用持有执行机会；先持久占位，再在同库排他事务下写一次。"""
        result = self._change("native", dict(target=encode(target), approval=encode(approval),
                                             nonce=secrets.token_hex(32)))
        key = result["copy_id"]
        with self._transaction():
            state, entries = self._load()
            active = state.active
            if (not active or active["copy_id"] != key or active["armed"]
                    or active["generation"] != state.task.generation or self._parents(state) != state.files):
                raise ValueError("写者已失效或现场不符；只可核对，不可重发")
            self._publish(key, image(self.origin, key, state.inputs["native"]), new=True)
            self._apply(state, entries, "arm_native",
                        dict(copy_id=key, copy=self._read(key), parents=self._parents(state)))
        with self._transaction():
            state, _ = self._load()
            active = state.active
            if (not active or active["copy_id"] != key or not active["armed"]
                    or active["generation"] != state.task.generation or self._parents(state) != state.files
                    or self._read(key) != image(self.origin, key, state.inputs["native"])):
                raise ValueError("写者已失效或现场不符；只可核对，不可重发")
            self._publish(key, image(self.origin, key, active["target"]), new=False)
        return result

    def reconcile(self, operation_id):
        _names(operation_id)
        return self._change("observe", dict(operation_id=operation_id))

    def recover(self, *, expected=None):
        """返回只读语义的重建结果，不自动归结或执行。events 可从头幂等重放；
        双域须保留统一序号，不能筛出某域再交给假定单域连续的旧队列。
        """
        with self._transaction():
            state, entries = self._load(expected)
            blockers = list(state.task.blockers)
            if not state.ready:
                blockers.append("initialization_pending")
            elif self._parents(state) != state.files:
                blockers.append("parent_drift")
            if state.active:
                blockers.append("readback_required")
            latest_configuration = state.configuration_confirmation
            result = dict(origin=self.origin, pin=state.pin, task=state.task, inputs=state.inputs,
                          versions=tuple(state.versions), decisions=state.operations, evidence=entries,
                          event_log=state.log.dumps(), checkpoint=state.log.checkpoint, events=state.log.events,
                          configuration=latest_configuration["configuration"] if latest_configuration else None,
                          configuration_confirmation=latest_configuration,
                          active_operation=state.active["approval"].operation_id if state.active else None,
                          active_copy=state.active["copy_id"] if state.active else None,
                          outcomes=state.outcomes, blockers=tuple(blockers),
                          next_action=("retry_exact_create" if not state.ready else
                                       "reconcile_isolated_copy" if state.active else
                                       "resolve_blockers" if blockers else "fresh_approval_and_preflight"))
        if state.first_checks is not None:
            result["first_checks"] = state.first_checks
        self._claim_witness = _ClaimWitness(state.pin, state.task.generation,
                                             (state.pin, result["event_log"], result["checkpoint"]),
                                             result["blockers"], tuple(state.files.items()))
        return result
