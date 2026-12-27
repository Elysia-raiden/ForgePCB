"""R10c：小规模本地预算账本。每个可信项目预算池共用同一文件，不按模型或代次重置。

先持久化整批上界，后调用；崩溃、超时、未知实费一律保留上界且禁止重发。
BEGIN IMMEDIATE 在独立连接/进程间串行化检查与预留，不在调用期间持锁。
文件位置、计量与授权来自可信本地控制端。摘要检查损坏，不提供身份认证或防回滚；
离线恢复时可另给独立检查点。只记录绑定摘要和计量，不存原件、提示词或响应正文。
"""
from contextlib import closing, contextmanager
from dataclasses import asdict, dataclass
from pathlib import Path
import secrets
import sqlite3
import stat

from .context_budget import _hex, _label, _number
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


@dataclass(frozen=True)
class ClaimPool:
    """Independently retained binding to one new, ordinary-only budget file."""
    project: str
    pool: str
    origin: str
    identity: str
    entity: tuple[int, int]

    def __post_init__(self):
        _label(self.project, self.pool)
        if (not _hex(self.origin) or not _hex(self.identity) or type(self.entity) is not tuple
                or len(self.entity) != 2 or not _number(self.entity[0]) or not _number(self.entity[1], 1)):
            raise ValueError("invalid independently held claim pool")


class ClaimRefused(ValueError):
    """A definite rejection before inserting a reservation."""
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def _entity(path):
    value = path.lstat()
    if not stat.S_ISREG(value.st_mode) or value.st_nlink != 1 or value.st_ino <= 0:
        raise ValueError("claim pool file entity unavailable")
    return value.st_dev, value.st_ino


def _claim_meta(pool):
    return dict(version=2, pool_id=pool.identity, origin_pin=digest(["forgepcb.claim-origin/2", pool.origin]))


def _insert_calls(db, batch):
    db.executemany("""INSERT INTO calls VALUES
        (:operation,:role,:target_hash,:input_hash,:page_hash,:policy_hash,
         :wire_bytes,:input_tokens,:upper_bound,'RESERVED',NULL,NULL)""", batch)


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

    def __init__(self, path, budget, *, expected=None, claim_pool=None, read_only=False):
        if type(budget) is not Budget:
            raise ValueError("未绑定预算")
        if claim_pool is not None and (type(claim_pool) is not ClaimPool or not _hex(expected)
                or (budget.project, budget.pool) != (claim_pool.project, claim_pool.pool)):
            raise ValueError("new claim pools need a retained binding and checkpoint")
        self.budget = budget
        self._pool = claim_pool
        self._path = Path(path).resolve()
        if type(read_only) is not bool:
            raise ValueError("预算账读取模式必须明确")
        self._uri = self._path.as_uri() + ("?mode=ro" if read_only else "?mode=rw")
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

    @property
    def claim_pool(self):
        return self._pool

    @classmethod
    def create_claim_pool(cls, path, budget, *, origin):
        """Explicit creation only. Never adopt, migrate or replace a budget file."""
        if type(budget) is not Budget or not _hex(origin):
            raise ValueError("claim pool requires an independently retained Workspace origin")
        path = Path(path)
        # Keep legacy creation byte-for-byte unchanged, without loading it as a second pool.
        path.touch(mode=0o600, exist_ok=False)
        resolved = path.resolve()
        pool = ClaimPool(budget.project, budget.pool, origin, secrets.token_hex(32), _entity(resolved))
        meta = _claim_meta(pool)
        checkpoint = digest(["forgepcb.claim-ledger/2", asdict(budget), meta, [], []])
        with closing(sqlite3.connect(resolved)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE seal (checkpoint TEXT NOT NULL)")
            db.execute("INSERT INTO seal VALUES (?)", (checkpoint,))
            db.execute("""CREATE TABLE calls (
                operation TEXT PRIMARY KEY NOT NULL, role TEXT, target_hash TEXT,
                input_hash TEXT, page_hash TEXT, policy_hash TEXT, wire_bytes INTEGER,
                input_tokens INTEGER, upper_bound INTEGER, state TEXT, actual INTEGER,
                response_hash TEXT)""")
            db.execute("CREATE TABLE claim_meta (version INTEGER NOT NULL, pool_id TEXT NOT NULL, origin_pin TEXT NOT NULL)")
            db.execute("INSERT INTO claim_meta VALUES (:version,:pool_id,:origin_pin)", meta)
            db.execute("""CREATE TABLE claim_actions (
                operation TEXT PRIMARY KEY NOT NULL, slot TEXT NOT NULL, basis TEXT NOT NULL,
                kind TEXT NOT NULL, previous TEXT UNIQUE, authority TEXT NOT NULL, terminal TEXT)""")
        return cls(resolved, budget, expected=checkpoint, claim_pool=pool)

    @staticmethod
    def _rows(db):
        return [dict(row) for row in db.execute("SELECT * FROM calls ORDER BY rowid")]

    @staticmethod
    def _actions(db):
        return [dict(row) for row in db.execute(
            "SELECT operation,slot,basis,kind,previous,authority,terminal FROM claim_actions ORDER BY rowid")]

    def _checkpoint(self, db, rows):
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_schema WHERE name IN ('claim_meta','claim_actions')")}
        if self._pool is None:
            if tables:
                raise ValueError("versioned claim pool requires its retained binding")
            return digest([asdict(self.budget), rows])
        meta = _claim_meta(self._pool)
        if (tables != {"claim_meta", "claim_actions"} or _entity(self._path) != self._pool.entity
                or [dict(r) for r in db.execute("SELECT * FROM claim_meta")] != [meta]):
            raise ValueError("claim pool version, metadata or file entity changed")
        actions = self._actions(db)
        if len(actions) != len(rows):
            raise ValueError("claim action and reservation inventory differ")
        seen, slots, replaced = {}, set(), set()
        for row, action in zip(rows, actions, strict=True):
            op, slot, basis, kind, prior, proof, terminal = action.values()
            if (row["role"] != "verification" or op != row["operation"] or op in seen
                    or not all(_hex(x) for x in (op, slot, basis, proof))):
                raise ValueError("claim action does not bind its reservation")
            if kind == "first":
                if slot in slots or prior is not None or terminal is not None:
                    raise ValueError("duplicate or malformed first action")
            else:
                linked = seen.get(prior)
                if linked is None or linked[0]["slot"] != slot or prior in replaced:
                    raise ValueError("claim predecessor does not bind")
                old, previous_row = linked
                if not (
                    kind == "new" and old["basis"] != basis and terminal is None
                    or kind == "retry" and old["basis"] == basis and terminal is None
                    or kind == "recheck" and _hex(terminal) and previous_row["state"] == "RETURNED"
                    and previous_row["response_hash"] == terminal
                ):
                    raise ValueError("invalid claim relationship")
                replaced.add(prior)
            slots.add(slot)
            seen[op] = action, row
        return digest(["forgepcb.claim-ledger/2", asdict(self.budget), meta, rows, actions])

    @contextmanager
    def _transaction(self, *, write=False):
        if self._pool is not None and _entity(self._path) != self._pool.entity:
            raise ValueError("claim pool file entity changed")
        with closing(sqlite3.connect(self._uri, uri=True, timeout=5)) as db, db:
            db.row_factory = sqlite3.Row
            db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            rows = self._rows(db)
            checkpoint = self._checkpoint(db, rows)
            if [r[0] for r in db.execute("SELECT checkpoint FROM seal")] != [checkpoint]:
                raise ValueError("预算池、限额或历史不一致")
            yield db, rows, checkpoint
            if write:
                db.execute("UPDATE seal SET checkpoint=?", (self._checkpoint(db, self._rows(db)),))

    def audit(self):
        with self._transaction() as (db, rows, checkpoint):
            view = dict(checkpoint=checkpoint, rows=rows, **_usage(rows))
            return view if self._pool is None else view | {"actions": self._actions(db)}

    def _within_budget(self, rows, batch):
        used = _usage(rows)
        limits = self.budget
        return not (used["overrun"] or used["calls"] + len(batch) > limits.max_calls
                    or used["bytes"] + sum(r["wire_bytes"] for r in batch) > limits.max_bytes
                    or used["input_tokens"] + sum(r["input_tokens"] or 0 for r in batch)
                    > limits.max_input_tokens
                    or used["held_micros"] + sum(r["upper_bound"] for r in batch)
                    > limits.max_cost_micros)

    def _reserve(self, batch, *, expected=None, confirm_local=None):
        """Only a trusted local fence may run here; never invoke a client or another DB."""
        if self._pool is not None:
            raise ValueError("ordinary-only claim pool")
        with self._transaction(write=True) as (db, rows, checkpoint):
            if expected is not None and expected != checkpoint:
                raise ValueError("预算历史已变化")
            if not self._within_budget(rows, batch):
                raise ValueError("累计预算不足或费用上界失效")
            if confirm_local is not None:
                confirm_local()
            _insert_calls(db, batch)

    def _reserve_claim(self, row, *, slot, basis, kind, previous, authority, terminal=None,
                       expected, live_retry_chain=()):
        """Record the approved local action and its charge in one transaction."""
        if self._pool is None or not all(_hex(v) for v in (slot, basis, authority, expected)):
            raise ValueError("ordinary claim pool binding missing")
        with self._transaction(write=True) as (db, rows, checkpoint):
            if expected != checkpoint:
                raise ClaimRefused("ledger_changed")
            own = [entry for entry in self._actions(db) if entry["slot"] == slot]
            by_op = {r["operation"]: r for r in rows}
            if kind == "first":
                if previous is not None or terminal is not None or own:
                    raise ClaimRefused("action_already_recorded")
            else:
                old = next((a for a in own if a["operation"] == previous), None)
                if old is None or any(a["previous"] == previous for a in own):
                    raise ClaimRefused("predecessor_unverified_or_used")
                prior = by_op[previous]
                if (kind == "retry" and (basis != old["basis"] or prior["state"] == "UNCERTAIN"
                                        or terminal is not None)
                        or kind == "new" and (basis == old["basis"] or terminal is not None)
                        or kind == "recheck" and (not _hex(terminal) or prior["state"] != "RETURNED"
                                                  or terminal != prior["response_hash"])
                        or kind not in {"retry", "new", "recheck"}):
                    raise ClaimRefused("predecessor_or_terminal_unverified")
            live = {a["operation"] for a in own if a["basis"] == basis and
                    (by_op[a["operation"]]["state"] != "RETURNED" or by_op[a["operation"]]["actual"] is None)}
            if kind == "retry":
                # Match the controller's live receipts against every durable
                # retry link. A stored link alone is not live permission.
                if (type(live_retry_chain) is not tuple or not live_retry_chain
                        or live_retry_chain[0] != previous or not all(_hex(op) for op in live_retry_chain)
                        or len(set(live_retry_chain)) != len(live_retry_chain)):
                    raise ClaimRefused("retry_lineage_unverified")
                actions = {a["operation"]: a for a in own}
                for op, parent in zip(live_retry_chain, (*live_retry_chain[1:], None), strict=True):
                    step = actions.get(op)
                    if (step is None or step["basis"] != basis
                            or (step["kind"] == "retry" and step["previous"] != parent)
                            or (step["kind"] != "retry" and parent is not None)):
                        raise ClaimRefused("retry_lineage_unverified")
                    if by_op[op]["state"] != "UNCERTAIN":
                        live.discard(op)
            elif live_retry_chain:
                raise ClaimRefused("retry_lineage_unverified")
            if live:
                raise ClaimRefused("matching_unresolved_claim")
            if not self._within_budget(rows, (row,)):
                raise ClaimRefused("budget_reservation_denied")
            _insert_calls(db, (row,))
            db.execute("INSERT INTO claim_actions VALUES (?,?,?,?,?,?,?)",
                       (row["operation"], slot, basis, kind, previous, authority, terminal))

    def _finish(self, operation, actual, response_hash):
        # 没有可信回执不能推断调用没有发生。
        state = "RETURNED" if response_hash else "UNCERTAIN"
        with self._transaction(write=True) as (db, _, _):
            changed = db.execute("""UPDATE calls SET state=?, actual=?, response_hash=?
                WHERE operation=? AND state='RESERVED'""",
                                 (state, actual, response_hash, operation)).rowcount
            if changed != 1:
                raise ValueError("预留不存在或已结算")
