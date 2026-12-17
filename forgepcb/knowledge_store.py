"""R03b：由可信本地进程持有的只读知识快照；无外部连接器、规则或签收出口。

写侧：从 Archive() 开始，用 add / withdraw_quote 返回新版本，save 写到私有
目录下的新文件。另行保管最新摘要，冷启动用 load(path, expected=...) 核验。
读侧：每次查询都由可信上游重新提供 Current，不从库文件恢复权限、当前版本、
时间或有效证据。记录的完整型号（含后缀）就是 R00 规范料号，不做模糊替代。

文件明文，仅供本地受信进程；目录 ACL、授权认证、当前检查点和来源撤销同步
由上游负责。查询结果不是外发许可；external 只做公开投影，不交付事件详情。
"""
from dataclasses import asdict, dataclass, replace
from hashlib import sha256
import json
import os
from pathlib import Path

from . import boundary, knowledge as k
from .events import EventLog, impact
from .nets import unique_object
from .project import canonical, digest
from .source_checks import Source


@dataclass(frozen=True, repr=False)
class Current:
    """上游独立固定两个最新检查点。evidence 是按记录摘要给出的当期复核投影。"""
    expected: str
    log: EventLog
    event_checkpoint: str
    domain: str
    principal: str
    now: int
    evidence: dict[str, k.Evidence]
    grants: tuple[k.Access, ...] = ()

    def __post_init__(self):
        k._text(self.expected, self.event_checkpoint, self.domain, self.principal)
        k._number(self.now)
        if (type(self.log) is not EventLog or self.domain not in ("logical", "native")
                or type(self.evidence) is not dict or type(self.grants) is not tuple
                or any(type(g) is not k.Access for g in self.grants)):
            raise ValueError("缺少可信的本地查询上下文")

    def grant(self, context):
        matches = [g for g in self.grants if g.context == context and g.principal == self.principal
                   and g.granted_at <= self.now < g.expires_at]
        # 不合并不同授权，也不在库中签发新授权。
        return matches[0] if len(matches) == 1 else None


@dataclass(frozen=True, repr=False)
class _Entry:
    record: k.Record
    domain: str
    roots: tuple[str, ...]
    sequence: int
    checkpoint: str
    withdrawal: str | None = None

    def __post_init__(self):
        k._labels(self.roots)
        k._number(self.sequence)
        k._text(self.checkpoint)
        if self.domain not in ("logical", "native") or type(self.record) is not k.Record:
            raise ValueError("记录或事件域无效")
        if self.withdrawal is not None:
            k._text(self.withdrawal)
            if type(self.record.value) is not k.Material or self.record.value.quote is None:
                raise ValueError("只能撤销已有报价")

    @property
    def quote_key(self):
        # 库存、记录 ID 或场景变化都不能让同一来源行、同一料号的撤销报价复活。
        r = self.record
        return r.source, r.locator, r.context.model

    def encode(self):
        return asdict(self) | dict(kind=type(self.record.value).__name__)

    @classmethod
    def decode(cls, data):
        row = data.pop("record")
        kind = data.pop("kind")
        row["context"] = k.Context(**row["context"])
        row["source"] = Source(**row["source"])
        value = row.pop("value")
        if kind == "Material":
            if value["quote"] is not None:
                quote = value["quote"]
                quote["tiers"] = tuple(map(tuple, quote["tiers"]))
                value["quote"] = k.Quote(**quote)
            value["substitutes"] = tuple(map(tuple, value["substitutes"]))
        payload = {"Material": k.Material, "Fact": k.Fact, "Decision": k.Decision}[kind]
        data["roots"] = tuple(data["roots"])
        return cls(record=k.Record(**row, value=payload(**value)), **data)


def _head(log, domain):
    if type(log) is not EventLog or domain not in ("logical", "native"):
        raise ValueError("缺少 R04a 事件域")
    try:
        return log.head(domain)
    except KeyError as exc:
        raise ValueError("缺少 R04a 域快照") from exc


def _changes(entry, history, events):
    """核对捕获时的完整父链；不可用末态相同掩盖中间变更。"""
    start = entry.sequence
    if start > len(events) or digest(history | dict(events=history["events"][:start])) != entry.checkpoint:
        return "missing_ancestor", ()
    changes = []
    for event in events[start:]:
        delta = impact(event.before, event.after)
        affected = sorted(set(entry.roots).intersection(delta.observe_ids))
        if event.after.snapshot_kind != entry.domain:
            # 未声明跨域映射，不把另一域的同名对象当作本域身份。
            reason = "other_domain_changed"
            affected = []
        elif delta.full_recheck:
            reason = "full_recheck"
        elif affected:
            reason = "dependency_changed"
        else:
            continue
        changes.append(dict(reason=reason, event_id=event.event_id, cause=event.cause_id,
                            revision=event.after.revision, affected=tuple(affected)))
    return (changes[0]["reason"] if changes else None), tuple(changes)


@dataclass(frozen=True, repr=False)
class Archive:
    """单工程不可变快照。每个域、精确 Context 只有一条当前物料记录。

    add 的顺序是可信上游确认的替换顺序；覆盖不依赖授权可见性、查询排序或
    当前有无报价。报价失效、撤销、缺件或未授权均不回退。决定保留每一版。
    """
    _entries: tuple[_Entry, ...] = ()

    def __post_init__(self):
        if type(self._entries) is not tuple or any(type(e) is not _Entry for e in self._entries):
            raise ValueError("无效记录集合")
        if (len({e.record.context.project for e in self._entries}) > 1
                or len({e.record.fingerprint for e in self._entries}) != len(self._entries)):
            raise ValueError("不能混合工程或重放相同记录")

    def add(self, record, *, log, domain, roots):
        head = _head(log, domain)
        k._labels(roots)
        if (type(record) is not k.Record or not head.complete or not set(roots) <= head.index().keys()
                or (record.context.project, record.context.revision) != (head.project_id, head.revision)):
            raise ValueError("记录必须绑定 R04a 当前工程版本和完整依赖")
        entry = _Entry(record, domain, tuple(sorted(roots)), len(log.events), log.checkpoint)
        return Archive(self._entries + (entry,))

    def withdraw_quote(self, fingerprint, *, reason):
        """撤销此来源版本、定位及料号的报价。新报价需新来源版本或新定位。

        库存与条件替代仍须独立满足当期复核。撤销说明仅供撤销记录的授权读者。
        """
        k._text(reason)
        for i, entry in enumerate(self._entries):
            if entry.record.fingerprint == fingerprint and entry.withdrawal is None:
                updated = replace(entry, withdrawal=reason)
                return Archive(self._entries[:i] + (updated,) + self._entries[i + 1:])
        raise ValueError("报价不存在或已撤销")

    def _bytes(self):
        return canonical(dict(format="forgepcb.knowledge/1",
                              entries=[e.encode() for e in self._entries])).encode("utf-8")

    @property
    def checkpoint(self):
        return sha256(self._bytes()).hexdigest()

    def save(self, path):
        data = self._bytes()
        with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        return sha256(data).hexdigest()

    @classmethod
    def load(cls, path, *, expected):
        data = Path(path).read_bytes()
        if type(expected) is not str or sha256(data).hexdigest() != expected:
            raise ValueError("私库检查点不匹配")
        try:
            doc = json.loads(data.decode("utf-8"), object_pairs_hook=unique_object)
            result = cls(tuple(_Entry.decode(row) for row in doc["entries"]))
            if result._bytes() != data:
                raise ValueError("非规范快照")
        except (KeyError, TypeError, AttributeError, ValueError, RecursionError) as exc:
            raise ValueError("知识快照无效") from exc
        return result

    def lookup(self, context, subjects, *, current, channel="local"):
        """始终按当前工程版提问。旧版决定可以提醒，但不能成为硬规则。"""
        return self._lookup(context, subjects, current, channel, *self._view(current))

    def _view(self, current):
        if type(current) is not Current or current.expected != self.checkpoint:
            raise ValueError("私库版本漂移")
        payload = current.log.dumps()  # 含序号缺口时 R04a 拒绝导出
        log = EventLog.loads(payload, expected=current.event_checkpoint)
        history = json.loads(payload)
        if history["format"] != "forgepcb.event-log/1":
            raise ValueError("事件历史格式错误")
        entries = {e.record.fingerprint: e for e in self._entries if e.domain == current.domain}
        latest = {e.record.context: e for e in entries.values() if type(e.record.value) is k.Material}
        withdrawn = {e.quote_key for e in self._entries if e.withdrawal}
        return _head(log, current.domain), history, log.events, entries, latest, withdrawn

    @staticmethod
    def _lookup(context, subjects, current, channel, head, history, events, entries, latest, withdrawn):
        if type(context) is not k.Context or (context.project, context.revision) != (
                head.project_id, head.revision):
            raise ValueError("查询工程或版本不在事件头")
        grant = current.grant(context) if channel == "local" else None
        report = k.lookup(context, subjects, now=current.now, channel=channel,
                          records=tuple(e.record for e in entries.values()), evidence=current.evidence,
                          access=grant)
        filtered = []
        items = []
        for row in (*report["items"], *report["filtered"], *report["reminders"]):
            entry = entries[row["fingerprint"]]
            reason, changes = _changes(entry, history, events)
            if changes and grant and row["fingerprint"] in grant.record_hashes:
                row["events"] = changes
            if "action" in row:
                if reason:
                    row.update(action="REEVALUATE", trigger=reason)
                continue
            if type(entry.record.value) is k.Material and latest[entry.record.context] != entry:
                reason = "superseded"
            if reason or "reason" in row:
                # 失效项没有库存、报价、替代信息或知识正文。
                summary = {key: row[key] for key in ("record_id", "fingerprint", "subject",
                                                     "source", "locator", "events", "changed") if key in row}
                filtered.append(summary | dict(reason=reason or row["reason"]))
                continue
            if row["kind"] == "material" and entry.quote_key in withdrawn:
                issues = tuple(i for i in row["issues"] if not i.startswith("quote_"))
                row.update(quote=None, status="UNKNOWN", withdrawal=entry.withdrawal or "来源行报价撤销",
                           issues=issues + ("quote_withdrawn",))
            items.append(row)
        if channel == "external":
            # 仅公开且当期适用的候选；不带查询上下文、失败诊断、事件或决定。
            fields = ("fingerprint", "subject", "source", "locator", "kind", "ref", "authority")
            return dict(items=tuple({key: row[key] for key in fields} for row in items))
        return report | dict(items=tuple(items),
                             filtered=tuple(sorted(filtered, key=lambda r: r["fingerprint"])))

    def estimate(self, limits, scenario, demands, fees, *, current, contexts):
        """本地整单估值。contexts 按完整料号指定 (Context, 主题)，一料一个库存池。

        不从客户端报告提取价格。每次重新检查各料的当期记录；计价及判据只走 R00。
        """
        if (type(limits) is not boundary.Boundary or type(demands) is not tuple
                or any(type(d) is not boundary.Demand for d in demands)
                or type(contexts) is not dict or contexts.keys() != {d.material for d in demands}):
            raise ValueError("整单须逐料给出唯一明确的查询上下文")
        view = self._view(current)
        inventory, quotes = {}, {}
        for model, (context, subject) in contexts.items():
            if type(context) is not k.Context or (
                    context.project, context.revision, context.scenario, context.model
            ) != (limits.project_id, limits.revision, scenario, model):
                raise ValueError("料号、工程版本或场景不符")
            report = self._lookup(context, (subject,), current, "local", *view)
            for item in report["items"]:
                if item["kind"] != "material":
                    continue
                if item["stock"] is not None:
                    inventory[model] = item["stock"]
                q = item["quote"]
                if q:
                    quotes[model] = boundary.Quote(q["currency"], str(q["as_of"]), q["minimum"], q["tiers"])
        return boundary.estimate(limits, scenario, demands, inventory, quotes, fees)
