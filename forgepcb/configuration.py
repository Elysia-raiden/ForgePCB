"""P01 工程配置服务，不操作 EDA、GUI、CLI 或外部工具。

可信宿主提供带版本的规范资源、规则定义、操作者和固定的审批范围。
recover/preflight 只读；commit 在同一 SQLite 写事务中比较配置父尾并登记变更。
执行接入见 configuration_runtime.Runtime，不赋予工程写入或冻结权。
"""
from contextlib import closing, contextmanager
from dataclasses import asdict, dataclass, replace
import json
from pathlib import Path
from secrets import token_hex
import sqlite3

from . import boundary, interface_locks, resources
from .configuration_models import (
    Actor, CheckDefinition, Draft, Edit, Provenance, apply_edits, authority, candidates,
    edit_rows, json_value, names, r00, semantic,
)
from .nets import unique_object
from .project import canonical, digest

FORMAT = "forgepcb.configuration/1"


@dataclass(frozen=True)
class InterfaceGuard:
    """可信宿主从独立 R02 资料构建，绑定指定配置语义及同项目的 R02 观察。"""
    parent: str
    configuration: str
    before: interface_locks.InterfaceView
    after: interface_locks.InterfaceView
    locks: interface_locks.LockSet
    history: object
    candidate: object
    now: int
    permit: interface_locks.WritePermit | None = None
    migrations: tuple = ()


def _parse(text):
    value = json.loads(text, object_pairs_hook=unique_object)
    if canonical(json_value(value)) != text:
        raise ValueError("配置记录非规范")
    return value


def _append(db, count, checkpoint, row):
    text = canonical(json_value(row))
    seq = count + 1
    head = digest([seq, checkpoint, text])
    db.execute("INSERT INTO config_journal VALUES (?,?,?)", (seq, text, head))
    if db.execute("UPDATE config_seal SET tail=? WHERE singleton=1", (head,)).rowcount != 1:
        raise ValueError("缺少配置检查点")
    return head


def _load(db, origin):
    root, table, pin, previous = None, {}, None, None
    configs, runtime, operations = [], [], {}
    for n, (seq, text, head) in enumerate(db.execute("SELECT * FROM config_journal ORDER BY seq"), 1):
        if seq != n or digest([seq, previous, text]) != head:
            raise ValueError("配置历史缺号或损坏")
        row = _parse(text)
        kind = row["kind"]
        if seq == 1:
            if kind != "init" or row["origin"] != origin or row["format"] != FORMAT:
                raise ValueError("配置工程、来源锚或版本错误")
            root, pin = row, head
            table = row["initial"]
            configs.append(dict(pin=pin, generation=1, values=table, event=None))
        elif kind == "commit":
            op = row["operation"]
            if row["parent"] != pin or op in operations:
                raise ValueError("配置父版不连续或重复提交")
            expected = apply_edits(table, row["changes"])
            if expected == table or row["generation"] != len(configs) + 1:
                raise ValueError("配置历史含空更新或代次错误")
            changed = tuple(sorted(k for k in row["changes"] if table.get(k) != expected.get(k)))
            event = row | dict(pin=head, changed_keys=tuple(json.loads(k) for k in changed),
                               before={k: table.get(k) for k in changed},
                               after={k: expected.get(k) for k in changed})
            table, pin = expected, head
            versions = dict(pin=pin, generation=row["generation"], values=table, event=event)
            configs.append(versions)
            operations[op] = event
        elif kind in ("runtime_open", "dispatch", "finish"):
            runtime.append(row)
        else:
            raise ValueError("未知配置记录类别")
        previous = head
    if root is None or db.execute("SELECT tail FROM config_seal WHERE singleton=1").fetchall() != [(previous,)]:
        raise ValueError("配置检查点缺失或错误")
    return dict(root=root, versions=configs, current=configs[-1], operations=operations,
                runtime=runtime, checkpoint=previous, sequence=seq)


class Configuration:
    """一个工程一份配置真源；调用端独立保存 origin，必要时也固定最新 pin/checkpoint。"""

    def __init__(self, path, origin):
        names(origin)
        self.origin = origin
        self._uri = Path(path).resolve().as_uri() + "?mode=rw"
        self.recover()

    @classmethod
    def create(cls, path, *, project, mode, resource_spec, resource_library,
               checks=(), initial=(), interface_required=False):
        """可信初建一次。initial 是 (Actor, tuple[Edit]) 的元组；不推断默认写许可。"""
        names(project, mode)
        if (type(interface_required) is not bool or type(checks) is not tuple or
                any(type(c) is not CheckDefinition for c in checks)
                or len({c.id for c in checks}) != len(checks) or type(initial) is not tuple):
            raise ValueError("需明确检查声明与初始配置")
        spec, lib = json_value(resource_spec), json_value(resource_library)
        # 工况成员是集合，候选/优先级数组是偏好，后者不得排序。
        resources.validate(spec, lib, resources.capabilities(lib))
        spec["modes"] = {mode_id: sorted(items) for mode_id, items in spec["modes"].items()}
        origin = token_hex(32)
        root = json_value(dict(format=FORMAT, kind="init", origin=origin, project=project, mode=mode,
                               resource_spec=spec, resource_library=lib, interface_required=interface_required,
                               checks=[c.document() for c in sorted(checks, key=lambda c: c.id)], initial={}))
        for actor, edits in initial:
            if type(actor) is not Actor or type(edits) is not tuple or any(type(e) is not Edit for e in edits):
                raise ValueError("缺少初始配置操作者或事实")
            delta = edit_rows(edits, actor, root)
            if len(delta) != len(edits) or root["initial"].keys() & delta.keys() or None in delta.values():
                raise ValueError("不能在初始化中删除或重复定义同一对象")
            if authority({}, delta, actor):
                raise ValueError("初始工程事实角色不符")
            root["initial"].update(delta)
        r00(root["initial"], root, "initial")
        path = Path(path)
        path.touch(mode=0o600, exist_ok=False)
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE config_journal (seq INTEGER PRIMARY KEY, body TEXT NOT NULL, hash TEXT NOT NULL)")
            db.execute("CREATE TABLE config_seal (singleton INTEGER PRIMARY KEY CHECK(singleton=1), tail TEXT)")
            db.execute("INSERT INTO config_seal VALUES (1,NULL)")
            _append(db, 0, None, root)
        return cls(path, origin)

    @contextmanager
    def _transaction(self, *, write=False):
        with closing(sqlite3.connect(self._uri, uri=True, timeout=5)) as db, db:
            db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            yield db, _load(db, self.origin)

    def recover(self, *, expected=None, checkpoint=None):
        """只读恢复配置头、版本和工程事件；不重发运行任务。"""
        with self._transaction() as (_, state):
            current = state["current"]
            if ((expected is not None and expected != current["pin"])
                    or (checkpoint is not None and checkpoint != state["checkpoint"])):
                raise ValueError("独立配置父尾或历史检查点不符")
            return current | dict(project=state["root"]["project"], origin=self.origin,
                                  mode=state["root"]["mode"], checkpoint=state["checkpoint"],
                                  events=tuple(v["event"] for v in state["versions"] if v["event"]),
                                  runtime=tuple(state["runtime"]))

    def _preflight(self, state, draft, interface):
        if type(draft) is not Draft:
            raise ValueError("需要规范化共享配置草稿")
        root, current = state["root"], state["current"]
        pin, table = current["pin"], current["values"]
        changes = edit_rows(draft.edits, draft.actor, root)
        request = dict(parent=draft.parent, operation=draft.operation, actor=asdict(draft.actor),
                       changes=changes)
        fingerprint = digest([FORMAT, self.origin, request])
        proposal = apply_edits(table, changes)
        report = dict(status="READY", pin=pin, proposal=fingerprint, submitted=False,
                      authority=[], concurrent=[], changes=[], resources=None, boundary=None,
                      interface=None, semantic_digest=None)
        if draft.parent != pin:
            version = next((v for v in state["versions"] if v["pin"] == draft.parent), None)
            old = version["values"] if version else {}
            report["concurrent"] = [
                dict(key=json.loads(k), before=old.get(k), current=table.get(k), proposed=changes.get(k))
                for k in sorted(old.keys() | table.keys()) if old.get(k) != table.get(k)]
            return report | dict(status="STALE", reason="parent_changed"), request
        report["changes"] = [dict(key=json.loads(k), before=table.get(k), proposed=proposal.get(k))
                             for k in sorted(changes) if table.get(k) != proposal.get(k)]
        semantic_hash = digest({k: semantic(v) for k, v in proposal.items()})
        report["semantic_digest"] = semantic_hash
        report["authority"] = authority(table, changes, draft.actor)
        parent_limits, write = r00(table, root, pin)
        # 校验所有拟值的 R00 类型/权限值，但自己提出的 write 许可不能授权本次提交。
        _, proposed_bound = r00(proposal, root, pin)
        report["boundary"] = dict(write=write, proposed=proposed_bound)
        solver = candidates(root, proposal)
        report["resources"] = solver
        r02_required = root["interface_required"] and any(
            row["key"][0] in ("resource", "lock") for row in report["changes"])
        if interface is not None:
            if (type(interface) is not InterfaceGuard or interface.parent != pin
                    or interface.configuration != semantic_hash
                    or interface.before.mode != root["mode"] or interface.before.logical.project_id != root["project"]):
                report["interface"] = dict(status="HOLD", reason="interface_guard_binding")
            else:
                report["interface"] = interface_locks.preflight(
                    interface.before, interface.after, interface.locks,
                    replace(parent_limits, revision=interface.before.revision),
                    history=interface.history, candidate=interface.candidate, now=interface.now,
                    permit=interface.permit, trusted_migrations=interface.migrations)
        elif r02_required:
            report["interface"] = dict(status="HOLD", reason="missing_native_interface_guard")
        candidate_changed = any(row["key"][0] in ("resource", "lock") for row in report["changes"])
        guard = report["interface"]
        if report["authority"] or write["status"] == "REJECT" or (
                candidate_changed and solver["status"] == "REJECT") or (
                guard is not None and guard["status"] in ("FAIL", "REJECT")):
            report["status"] = "REJECT"
        elif write["status"] != "COMPARABLE" or (
                candidate_changed and solver["status"] != "COMPARABLE") or (
                guard is not None and guard["status"] != "PASS"):
            report["status"] = "HOLD"
        elif not report["changes"]:
            report["status"] = "NO_CHANGE"
        return report, request

    def preflight(self, draft: Draft, *, interface: InterfaceGuard | None = None):
        """不保留草稿、不改代次、不构建队列、不调用检查器。"""
        with self._transaction() as (_, state):
            return self._preflight(state, draft, interface)[0]

    def commit(self, draft: Draft, *, approved, interface: InterfaceGuard | None = None):
        """明确提交，approved 是本草稿的预检 proposal 摘要；宿主负责实际审批人认证。"""
        names(approved)
        with self._transaction(write=True) as (db, state):
            report, request = self._preflight(state, draft, interface)
            prior = state["operations"].get(draft.operation)
            if prior is not None:
                if prior["proposal"] != report["proposal"] or approved != prior["proposal"]:
                    raise ValueError("操作标识已用于不同变更")
                return dict(status="ALREADY_COMMITTED", submitted=False, event=prior, pin=state["current"]["pin"])
            if approved != report["proposal"]:
                raise ValueError("审批范围与实际草稿不符")
            if report["status"] != "READY":
                return report
            # 不把用户草稿元数据作为工程写许可；R00 判定仅为本配置 CAS 的前置。
            event = request | dict(kind="commit", generation=state["current"]["generation"] + 1,
                                   proposal=approved, semantic_digest=report["semantic_digest"],
                                   interface=report["interface"],
                                   boundary_write=report["boundary"]["write"]["permissions"].get("write"))
            pin = _append(db, state["sequence"], state["checkpoint"], event)
            return dict(status="COMMITTED", submitted=True, pin=pin, generation=event["generation"])

    def inspect(self):
        """当前已提交资源与 R00 依据，不混用草稿。"""
        with self._transaction() as (_, state):
            root, current = state["root"], state["current"]
            return dict(pin=current["pin"], generation=current["generation"], values=current["values"],
                        resources=candidates(root, current["values"]),
                        boundary=r00(current["values"], root, current["pin"])[1])

    def boundary_preflight(self, action: boundary.Action, *, require=()):
        """对当前已提交配置调用 R00；action.scope.revision 必须为本配置 pin。"""
        with self._transaction() as (_, state):
            root, current = state["root"], state["current"]
            limits, _ = r00(current["values"], root, current["pin"])
            return boundary.preflight(limits, action, require=require)
