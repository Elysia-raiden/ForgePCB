"""R10c：小规模本地预算账本。每个可信项目预算池共用同一文件，不按模型或代次重置。

先持久化整批上界，后调用；崩溃、超时、未知实费一律保留上界且禁止重发。
BEGIN IMMEDIATE 在独立连接/进程间串行化检查与预留，不在调用期间持锁。
文件位置、计量与授权来自可信本地控制端。摘要检查损坏，不提供身份认证或防回滚；
离线恢复时可另给独立检查点。只记录绑定摘要和计量，不存原件、提示词或响应正文。
"""
from contextlib import closing, contextmanager
from dataclasses import asdict, dataclass
from pathlib import Path
import sqlite3

from .context_budget import _label, _number
from .project import digest


@dataclass(frozen=True)
class Budget:
    project: str
    pool: str
    max_calls: int
    max_bytes: int
    max_input_tokens: int
    max_cost_micros: int

    def __post_init__(self):
        _label(self.project, self.pool)
        if not (_number(self.max_calls, 1) and _number(self.max_bytes, 1)
                and _number(self.max_input_tokens) and _number(self.max_cost_micros)):
            raise ValueError("累计预算无效")


def _usage(rows):
    # 非模型通道不消耗模型输入配额；计量仍记为 NULL。
    return dict(calls=len(rows), bytes=sum(r["wire_bytes"] for r in rows),
                input_tokens=sum(r["input_tokens"] or 0 for r in rows),
                cost_micros=(sum(r["actual"] for r in rows)
                             if rows and all(r["actual"] is not None for r in rows) else None),
                held_micros=sum(r["upper_bound"] if r["actual"] is None else r["actual"]
                                for r in rows),
                overrun=any(r["actual"] is not None and r["actual"] > r["upper_bound"]
                            for r in rows))


class Ledger:
    """create 仅供初建。正常打开绝不创建新库或改变已固定的限额。"""

    def __init__(self, path, budget, *, expected=None):
        if type(budget) is not Budget:
            raise ValueError("未绑定预算")
        self.budget = budget
        self._uri = Path(path).resolve().as_uri() + "?mode=rw"
        current = self.audit()["checkpoint"]
        if expected is not None and expected != current:
            raise ValueError("独立预算检查点不匹配")

    @classmethod
    def create(cls, path, budget):
        if type(budget) is not Budget:
            raise ValueError("未绑定预算")
        path = Path(path)
        path.touch(mode=0o600, exist_ok=False)
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE seal (checkpoint TEXT NOT NULL)")
            db.execute("INSERT INTO seal VALUES (?)", (digest([asdict(budget), []]),))
            db.execute("""CREATE TABLE calls (
                operation TEXT PRIMARY KEY NOT NULL, role TEXT, target_hash TEXT,
                input_hash TEXT, page_hash TEXT, policy_hash TEXT, wire_bytes INTEGER,
                input_tokens INTEGER, upper_bound INTEGER, state TEXT, actual INTEGER,
                response_hash TEXT)""")
        return cls(path, budget)

    @staticmethod
    def _rows(db):
        return [dict(row) for row in db.execute("SELECT * FROM calls ORDER BY rowid")]

    @contextmanager
    def _transaction(self, *, write=False):
        with closing(sqlite3.connect(self._uri, uri=True, timeout=5)) as db, db:
            db.row_factory = sqlite3.Row
            db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            rows = self._rows(db)
            checkpoint = digest([asdict(self.budget), rows])
            if [r[0] for r in db.execute("SELECT checkpoint FROM seal")] != [checkpoint]:
                raise ValueError("预算池、限额或历史不一致")
            yield db, rows, checkpoint
            if write:
                db.execute("UPDATE seal SET checkpoint=?", (digest([asdict(self.budget), self._rows(db)]),))

    def audit(self):
        with self._transaction() as (_, rows, checkpoint):
            return dict(checkpoint=checkpoint, rows=rows, **_usage(rows))

    def _reserve(self, batch, *, expected=None, confirm_local=None):
        """Only a trusted local fence may run here; never invoke a client or another DB."""
        with self._transaction(write=True) as (db, rows, checkpoint):
            if expected is not None and expected != checkpoint:
                raise ValueError("预算历史已变化")
            used = _usage(rows)
            limits = self.budget
            if (used["overrun"] or used["calls"] + len(batch) > limits.max_calls
                    or used["bytes"] + sum(r["wire_bytes"] for r in batch) > limits.max_bytes
                    or used["input_tokens"] + sum(r["input_tokens"] or 0 for r in batch)
                    > limits.max_input_tokens
                    or used["held_micros"] + sum(r["upper_bound"] for r in batch)
                    > limits.max_cost_micros):
                raise ValueError("累计预算不足或费用上界失效")
            if confirm_local is not None:
                confirm_local()
            db.executemany("""INSERT INTO calls VALUES
                (:operation,:role,:target_hash,:input_hash,:page_hash,:policy_hash,
                 :wire_bytes,:input_tokens,:upper_bound,'RESERVED',NULL,NULL)""", batch)

    def _finish(self, operation, actual, response_hash):
        # 没有可信回执不能推断调用没有发生。
        state = "RETURNED" if response_hash else "UNCERTAIN"
        with self._transaction(write=True) as (db, _, _):
            changed = db.execute("""UPDATE calls SET state=?, actual=?, response_hash=?
                WHERE operation=? AND state='RESERVED'""",
                                 (state, actual, response_hash, operation)).rowcount
            if changed != 1:
                raise ValueError("预留不存在或已结算")
