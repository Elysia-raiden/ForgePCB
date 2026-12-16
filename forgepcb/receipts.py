"""单项目的检查回执、问题历史与有界投影。调用方提供必检集合及证据定位。"""
from collections import Counter
from dataclasses import asdict, dataclass

from .project import digest


SEVERITY = ("blocking", "important", "suggestion")
CATEGORIES = ("DESIGN", "TOOL", "FALLBACK", "RESCUE", "CORE_CHANGE")


def _name(value):
    if not isinstance(value, str) or not value.strip():
        raise ValueError("标识或引用不能为空")
    return value


def _names(values):
    if not isinstance(values, (list, tuple)):
        raise ValueError("引用应为列表或元组")
    return tuple(_name(v) for v in values)


@dataclass(frozen=True)
class Finding:
    rule: str
    objects: tuple
    mode: str
    cause: str
    severity: str
    margin: int | None = None
    unit: str = ""
    expected_ref: str = ""
    observed: str = ""

    def __post_init__(self):
        objects = tuple(sorted(set(_names(self.objects))))
        if not objects or self.severity not in SEVERITY:
            raise ValueError("缺少对象或严重性无效")
        _names((self.rule, self.mode, self.cause))
        if not all(isinstance(v, str) for v in (self.unit, self.expected_ref, self.observed)):
            raise ValueError("单位、期望引用、观察记录应为字符串")
        if self.margin is not None and (type(self.margin) is not int or not self.unit.strip()):
            raise ValueError("余量要求整数及单位")
        object.__setattr__(self, "objects", objects)

    @property
    def finding_id(self):
        return digest([self.rule, self.objects, self.mode, self.cause])

    def order(self):
        # 仅在同单位内比较余量，缺测不当作 0。
        return (SEVERITY.index(self.severity), self.margin is None,
                self.unit, self.margin, self.finding_id)


@dataclass(frozen=True)
class Usage:
    """一次动作；费用按同一项目约定币种的百万分之一记录，不推算账单。"""
    category: str = "TOOL"
    actor: str = "UNKNOWN"
    model_version: str = "UNKNOWN"
    skill_version: str = "UNKNOWN"
    elapsed_ms: int | None = None
    cost_micros: int | None = None
    calls: int = 1

    def __post_init__(self):
        _names((self.actor, self.model_version, self.skill_version))
        if self.category not in CATEGORIES or type(self.calls) is not int or self.calls < 1:
            raise ValueError("动作类别或调用次数无效")
        for n in (self.elapsed_ms, self.cost_micros):
            if n is not None and (type(n) is not int or n < 0):
                raise ValueError("计量值应为非负整数或未知")


@dataclass(frozen=True)
class CheckResult:
    """ERROR 是执行异常，不是设计 FAIL。只有明确复验的问题可由 PASS 关闭。"""
    revision: str
    check_id: str
    scope: str
    execution: str
    verdict: str
    evidence: tuple = ()
    findings: tuple = ()
    rechecked: tuple = ()
    gap: str = ""
    input_hash: str = "UNKNOWN"
    output_hash: str = "UNKNOWN"
    usage: Usage = Usage()

    def __post_init__(self):
        _names((self.revision, self.check_id, self.scope, self.input_hash, self.output_hash))
        if not isinstance(self.gap, str):
            raise ValueError("缺口说明应为字符串")
        valid = {"COMPLETED": ("PASS", "FAIL", "UNKNOWN", "STALE"),
                 "ERROR": ("UNKNOWN",), "NOT_REQUESTED": ("NOT_REQUESTED",)}
        if self.verdict not in valid.get(self.execution, ()):
            raise ValueError("执行状态与工程结论不一致")
        object.__setattr__(self, "evidence", _names(self.evidence))
        object.__setattr__(self, "rechecked", _names(self.rechecked))
        object.__setattr__(self, "findings", tuple(self.findings))
        if not isinstance(self.usage, Usage) or not all(isinstance(f, Finding) for f in self.findings):
            raise ValueError("问题或计量类型无效")
        if self.verdict in ("PASS", "FAIL") and not self.evidence:
            raise ValueError("确定结论需要证据")
        if bool(self.findings) != (self.verdict == "FAIL"):
            raise ValueError("仅 FAIL 必须列出问题")
        if self.rechecked and self.verdict != "PASS":
            raise ValueError("复验关闭需要通过回执")

    @property
    def key(self):
        return (self.check_id, self.scope)


def from_assignment(report, revision, evidence_ref, *, rechecked=(), usage=Usage()):
    """接收 resources.solve 的原始结果；不把淘汰候选或固件声明当成分配违规。"""
    run = report.get("execution")
    if (report.get("scope") != "pin_assignment" or not isinstance(run, dict)
            or digest(run) != report.get("execution_digest")
            or any(not run.get(k) or run[k] != report.get(k) for k in ("requirements", "library"))):
        raise ValueError("不是有效的引脚分配执行回执")
    ports = _names(run.get("port_priority"))
    status = report.get("status")
    if not ports or status not in ("PASS", "FAIL"):
        raise ValueError("缺少端口或分配结论")
    findings = ()
    if status == "FAIL":
        if "assignments" in report or not report.get("rejected"):
            raise ValueError("无解回执与证据不符")
        findings = (Finding("PIN.ASSIGN", ports, "all", "no_assignment", "blocking"),)
    else:
        assignments = report.get("assignments")
        if (not isinstance(assignments, dict) or set(assignments) != set(ports)
                or any(not isinstance(v, dict) or not v.get("instance") or not v.get("signals")
                       for v in assignments.values())):
            raise ValueError("分配结果不完整")
    return CheckResult(revision, "assign", "pin_assignment", "COMPLETED", status,
                       (evidence_ref,), findings, rechecked, input_hash=digest(run),
                       output_hash=digest(report), usage=usage)


class ReceiptLog:
    """单项目、单批必检项 (check_id, scope)。序号从 1 起，旧版只归档。"""

    def __init__(self, revision, required):
        self.revision = _name(revision)
        self.required = frozenset(_names(pair) for pair in required)
        if any(len(pair) != 2 for pair in self.required):
            raise ValueError("必检项需要检查 ID 和范围")
        self.records = []
        self.history = {}
        self.notifications = []
        self._latest = {}
        self._active = {}  # 问题键 → 各检查范围尚未关闭的 (回执, 问题, 序号)
        self._revisions = {self.revision}

    def revise(self, revision):
        if _name(revision) in self._revisions:
            raise ValueError("修订必须使用新版本")
        self._revisions.add(revision)
        self.revision = revision
        self._latest.clear()
        for key in self._active:
            self.history[key].append(dict(state="pending", revision=revision))

    def _worst(self, fid):
        return min(self._active[fid].values(), key=lambda row: (row[1].order(), -row[2]))

    def record(self, result):
        if result.key not in self.required:
            raise ValueError("检查或范围不属于此批")
        seq = len(self.records) + 1
        self.records.append(result)
        if result.revision != self.revision or result.verdict == "STALE":
            return seq
        self._latest[result.key] = result
        if result.execution == "ERROR":
            self.notifications.append(dict(sequence=seq, event="tool_error", check=result.key))
        for fid in result.rechecked:
            if result.key in self._active.get(fid, {}):
                del self._active[fid][result.key]
                state = "partial"
                if not self._active[fid]:
                    del self._active[fid]
                    state = "resolved"
                self.history[fid].append(dict(sequence=seq, state=state, revision=self.revision))
        # 同一次检查内同键只投影最严重的一条，完整观察留在原回执。
        merged = {}
        for item in sorted(result.findings, key=Finding.order):
            merged.setdefault(item.finding_id, item)
        for fid, item in merged.items():
            previous = self._worst(fid) if fid in self._active else None
            state = "persisting" if previous else ("reopened" if fid in self.history else "open")
            if not previous or SEVERITY.index(item.severity) < SEVERITY.index(previous[1].severity):
                self.notifications.append(dict(sequence=seq, finding_id=fid,
                                               event="escalated" if previous else state))
            self.history.setdefault(fid, []).append(dict(sequence=seq, state=state, revision=self.revision))
            self._active.setdefault(fid, {})[result.key] = (result, item, seq)
        return seq

    def usage(self):
        values = [r.usage for r in self.records]
        def total(field):
            items = [getattr(v, field) for v in values]
            return sum(items) if items and None not in items else "UNKNOWN"
        return dict(calls=sum(v.calls for v in values), categories=dict(Counter(v.category for v in values)),
                    cost_micros=total("cost_micros"), elapsed_ms=total("elapsed_ms"))

    def page(self, *, limit=5, cursor=None, severity=None):
        """先判定全部必检项，再按选择器分页。游标不跨版本、快照或选择器。"""
        if type(limit) is not int or limit < 1 or severity not in (None, *SEVERITY):
            raise ValueError("分页参数无效")
        ordered = sorted((self._worst(fid) for fid in self._active), key=lambda row: row[1].order())
        totals = Counter(f.severity for _, f, _ in ordered)
        selected = [row for row in ordered if not severity or severity == row[1].severity]
        snapshot = digest([self.revision, sorted(self.required), severity, limit,
                           [asdict(r) for r in self.records], self.history])
        offset = 0
        if cursor is not None:
            if not isinstance(cursor, dict) or cursor.get("snapshot") != snapshot:
                raise ValueError("游标不属于当前快照或选择器")
            offset = cursor.get("offset")
            if type(offset) is not int or not 0 < offset < len(selected) or offset % limit:
                raise ValueError("游标偏移无效")
        end = min(len(selected), offset + limit)
        items = [dict(**asdict(f), finding_id=f.finding_id, evidence=r.evidence,
                      sequence=seq, revision=r.revision, state=self.history[f.finding_id][-1]["state"])
                 for r, f, seq in selected[offset:end]]
        verdict = "UNKNOWN"
        if any(r.revision == self.revision for group in self._active.values() for r, _, _ in group.values()):
            verdict = "FAIL"
        elif (self.required and not ordered and self._latest.keys() == self.required
              and all(r.verdict == "PASS" for r in self._latest.values())):
            verdict = "PASS"
        return dict(revision=self.revision, verdict=verdict,
                    errors=sum(r.execution == "ERROR" for r in self._latest.values()),
                    missing=len(self.required - self._latest.keys()),
                    totals={s:totals[s] for s in SEVERITY}, items=items,
                    omitted=len(selected)-end, omitted_range=(end+1, len(selected)) if end < len(selected) else None,
                    next_cursor=dict(snapshot=snapshot, offset=end)
                    if end < len(selected) else None, usage=self.usage())
