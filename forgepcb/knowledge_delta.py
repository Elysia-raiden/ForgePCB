"""Y05：复查两次 R03b 查询的当前可读投影，只返回当期依据与重评提醒。

调用方从可信上游取得两份规范化资料、证据状态及当期查询授权。这里不认证、
签发或延续授权，也不接收缓存的查询结果。输入 ``channel`` 指定本次接收者
的通道；local 的读取许可不是外发许可。输入资料均沿用 R03b 的公私分类。
"""
from dataclasses import dataclass

from . import knowledge
from .project import canonical


_FIELDS = ("revision", "scenario", "process", "model", "assembly")
_BUCKETS = ("items", "reminders", "filtered")


@dataclass(frozen=True, repr=False)
class LookupInput:
    """一次查询的真实参数；不是权限、缓存结果或持续存储。"""
    context: knowledge.Context
    now: int
    records: tuple[knowledge.Record, ...]
    evidence: dict[str, knowledge.Evidence]

    def __post_init__(self):
        if (type(self.context) is not knowledge.Context
                or type(self.now) is not int or self.now < 0
                or type(self.records) is not tuple
                or any(type(row) is not knowledge.Record for row in self.records)
                or type(self.evidence) is not dict):
            raise ValueError("需要规范化的知识查询输入")


def _rows(report):
    return {row["fingerprint"]: (bucket, row)
            for bucket in _BUCKETS for row in report[bucket]}


def _index(records):
    """只为有规范摘要的资料准备复查；不能编码的私料不可能有精确授权。"""
    indexed = {}
    for rec in records:
        try:
            fingerprint = rec.fingerprint
        except ValueError:
            if rec.private:
                continue
            raise ValueError("公开资料无法规范化") from None
        indexed.setdefault(fingerprint, rec)
    return indexed


def _lookup(view, subjects, channel, access, records):
    rows = _rows(knowledge.lookup(view.context, subjects, now=view.now, channel=channel,
                                 records=tuple(records.values()), access=access, evidence=view.evidence))
    # R03b 先核证据，后判适用性。公开缺口可重评；私料须先证实独立来源。
    # 已获证的 inapplicable 仍可做定位/重评，不带库存或价格。
    return {fingerprint: (bucket, row) for fingerprint, (bucket, row) in rows.items()
            if not records[fingerprint].private or bucket != "filtered" or row["reason"] == "inapplicable"}


def _slots(records, rows):
    """仅已可见记录参加配对。ID 限定在主题、完整上下文及资料种类中。"""
    key_by_hash, hashes_by_key = {}, {}
    for fingerprint in rows:
        rec = records[fingerprint]
        layer = rec.value.layer if type(rec.value) is knowledge.Fact else type(rec.value).__name__
        key = rec.context, rec.subject, rec.id, layer
        key_by_hash[fingerprint] = key
        hashes_by_key.setdefault(key, []).append(fingerprint)
    return key_by_hash, hashes_by_key


def _entry(bucket, row, prior):
    if prior == (bucket, row):
        return None
    if bucket == "filtered":
        # 未曾有可对照依据的无关旧型号、工艺资料不生成一串待办。
        if row["reason"] == "inapplicable" and (prior is None or prior[0] == "filtered"):
            return None
        return dict(action="REEVALUATE", reasons=(row["reason"],), current=row)
    if bucket == "reminders" and row["action"] == "REEVALUATE":
        reasons = (("historical_context",) if row["changed"] else ())
        if row["state"] == "rejected":
            reasons += ("historical_rejection",)
        return dict(action="REEVALUATE", reasons=reasons, current=row)
    if bucket == "items" and row["status"] == "UNKNOWN":
        return dict(action="REEVALUATE", reasons=row["issues"], current=row)
    if prior is None:
        return dict(action="NEW_BASIS", reasons=(), current=row)
    old_bucket, old_row = prior
    reasons = []
    if row["fingerprint"] != old_row["fingerprint"]:
        reasons.append("basis_changed")
    elif row.get("evidence") != old_row.get("evidence"):
        reasons.append("evidence_changed")
    if bucket != old_bucket or not reasons:
        reasons.append("lookup_changed")
    return dict(action="CHANGED_BASIS", reasons=tuple(reasons), current=row)


def read(before: LookupInput, current: LookupInput, subjects: tuple[str, ...], *,
         budget_bytes: int, channel: str = "local", current_access: knowledge.Access | None = None,
         previous_access: knowledge.Access | None = None):
    """对照同工程、作用域及主题，返回当前可见的最小变化视图。

    私料须同时满足现行独立证据和授权。历史查询也受现行通道、上下文、时间、
    证据和授权限制；历史授权仅用于复查原时刻的私有入选，不能补充当前许可。
    缺少可信历史授权时可复用在两时刻
    都有效且上下文完全相同的当前许可，不推断不可见的历史。NEW_BASIS 只表示
    当前有可用依据、可见历史中无对应项，不声明全库从未有该记录。资料消失和
    改为不可见故意不作区分：没有只从旧视图产生的行、细节、计数或省略信号。

    budget_bytes 限制完整结果行各自的规范 JSON UTF-8 字节数之和，不含固定
    外壳；重评优先，溢出时取确定性前缀并返回 TRUNCATED（无省略计数）。
    COMPLETE 表示可见投影未截断，不证明资料完整、适用性通过或获得写权限。
    """
    for view in (before, current):
        if type(view) is not LookupInput:
            raise ValueError("需要规范化的知识查询输入")
    if (before.context.project, before.context.scope) != (current.context.project, current.context.scope):
        raise ValueError("仅比较同工程、同作用域的知识视图")
    if before.now > current.now:
        raise ValueError("知识查询时序无效")
    if type(budget_bytes) is not int or budget_bytes < 0:
        raise ValueError("资料变化预算必须是非负整数字节数")
    if any(grant is not None and type(grant) is not knowledge.Access
           for grant in (current_access, previous_access)):
        raise ValueError("授权须来自可信上游")

    after_index = _index(current.records)
    after = _lookup(current, subjects, channel, current_access, after_index)
    before_index = _index(before.records)
    visible_before = _lookup(current, subjects, channel, current_access, before_index)
    candidates = {fingerprint: before_index[fingerprint] for fingerprint in visible_before}
    # 不把授给他人、过期、未来或不同上下文的历史许可带入查找。
    prior_access = previous_access if (current_access and previous_access
                                       and current_access.principal == previous_access.principal) else None
    if not (prior_access and prior_access.context == before.context
            and prior_access.granted_at <= before.now < prior_access.expires_at):
        prior_access = current_access
    earlier = _lookup(before, subjects, channel, prior_access, candidates)
    _, earlier_slots = _slots(candidates, earlier)
    after_keys, after_slots = _slots(after_index, after)

    changes = []
    for fingerprint, (bucket, row) in after.items():
        prior = earlier.get(fingerprint)
        if prior is None:
            key = after_keys[fingerprint]
            matches = earlier_slots.get(key, ())
            if len(after_slots[key]) == len(matches) == 1:
                prior = earlier[matches[0]]
        entry = _entry(bucket, row, prior)
        if entry is not None:
            changes.append(entry)
    changes.sort(key=lambda e: (e["action"] != "REEVALUATE", e["current"]["subject"],
                                e["current"]["record_id"], e["current"]["fingerprint"]))

    emitted = []
    status = "COMPLETE"
    for entry in changes:
        size = len(canonical(entry).encode("utf-8"))
        if size > budget_bytes:
            status = "TRUNCATED"
            break
        budget_bytes -= size
        emitted.append(entry)
    return dict(status=status, rows=tuple(emitted),
                context_changes=tuple(field for field in _FIELDS
                                      if getattr(before.context, field) != getattr(current.context, field)))
