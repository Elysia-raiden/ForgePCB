"""R09t：有限离散工况下的供电、使能、复位与时钟时序核验。

只收调用方已建模的联合轨迹、必检工况和盲读证据。轨迹按右连续分段常量解释，
不能把稀疏的实测或仿真采样当成连续保证。不求解模拟波形，不作为物理验证。
"""
from dataclasses import asdict, dataclass
import re

from .project import canonical, digest
from .receipts import CheckResult, Finding
from .source_checks import Source


def _names(*items):
    if any(type(v) is not str or not v or v != v.strip() for v in items):
        raise ValueError("必须提供规范化标识")


def _uint(n, minimum=0):
    if type(n) is not int or n < minimum:
        raise ValueError("时间须为整数微秒并处于允许范围")


def _index(rows, key):
    if type(rows) is not tuple:
        raise ValueError("要求不可变记录元组")
    result = {key(row): row for row in rows}
    if len(result) != len(rows):
        raise ValueError("输入记录重复")
    return result


def _pairs(rows, value_types):
    for name, value in _index(rows, lambda p: p[0]).values():
        _names(name)
        if type(value) not in value_types:
            raise ValueError("信号或工况量类型不符")


@dataclass(frozen=True)
class Event:
    """逻辑事件是边沿；rail_stable 用 mV 闭区间与连续保持 μs 定义边沿。

    rail_stable 仅证明事件发生前的保持期，不保证此后的电压。
    """
    signal: str
    kind: str
    low_mv: int | None = None
    high_mv: int | None = None
    hold_us: int | None = None

    def __post_init__(self):
        _names(self.signal)
        if self.kind == "rail_stable":
            _uint(self.hold_us, 1)
            if type(self.low_mv) is not int or type(self.high_mv) is not int or self.low_mv > self.high_mv:
                raise ValueError("稳定电压区间无效")
        elif self.kind not in ("rise", "fall") or any(
                v is not None for v in (self.low_mv, self.high_mv, self.hold_us)):
            raise ValueError("逻辑边沿不可附加电压或保持区间")


@dataclass(frozen=True)
class Delay:
    id: str
    mode: str
    start: Event
    end: Event
    min_us: int | None
    max_us: int | None
    initial: tuple[tuple[str, bool | int], ...] = ()

    def __post_init__(self):
        _names(self.id, self.mode)
        if type(self.start) is not Event or type(self.end) is not Event or self.start == self.end:
            raise ValueError("须分别声明两种事件")
        bounds = [v for v in (self.min_us, self.max_us) if v is not None]
        if not bounds or any(type(v) is not int for v in bounds) or bounds != sorted(bounds):
            raise ValueError("至少声明一个有序的整数微秒边界")
        _pairs(self.initial, (int, bool))
        object.__setattr__(self, "initial", tuple(sorted(self.initial)))

    @property
    def fingerprint(self):
        return digest(asdict(self))


@dataclass(frozen=True)
class Case:
    """一组共同可达的工况参数，不允许拼接不同 Case 的极值。"""
    mode: str
    id: str
    conditions: tuple[tuple[str, str | int | bool], ...]

    def __post_init__(self):
        _names(self.mode, self.id)
        _pairs(self.conditions, (str, int, bool))
        object.__setattr__(self, "conditions", tuple(sorted(self.conditions)))

    @property
    def key(self):
        return self.mode, self.id


@dataclass(frozen=True)
class Trace:
    case: Case
    initial: tuple[tuple[str, int | bool], ...]
    changes: tuple[tuple[int, str, int | bool], ...]
    until_us: int

    def __post_init__(self):
        if type(self.case) is not Case:
            raise ValueError("缺少可达联合工况")
        _uint(self.until_us, 1)
        _pairs(self.initial, (int, bool))
        initial = dict(self.initial)
        for at, signal, value in _index(self.changes, lambda r: (r[0], r[1])).values():
            _uint(at, 1)
            _names(signal)
            if at > self.until_us or signal not in initial or type(initial[signal]) is not type(value):
                raise ValueError("轨迹越界或信号未声明")
        object.__setattr__(self, "initial", tuple(sorted(self.initial)))
        object.__setattr__(self, "changes", tuple(sorted(self.changes)))

    @property
    def fingerprint(self):
        return digest(asdict(self))


@dataclass(frozen=True)
class Review:
    """可信上游提供。分别绑定原始资料盲读和电路轨迹盲读的身份、范围和结果。

    lineage 含完整派生链，不能仅列不同导出动作。撤销或不完整的复核不用于放行。
    """
    revision: str
    scope: str
    subject_hash: str
    origin: str
    reviewer: str
    source: Source
    locator: str
    lineage: tuple[str, ...]
    complete: bool
    withdrawn: bool = False

    def __post_init__(self):
        _names(self.revision, self.scope, self.subject_hash, self.reviewer, self.locator)
        if (not re.fullmatch("[a-f0-9]{64}", self.subject_hash)
                or self.origin not in ("requirement", "circuit") or type(self.source) is not Source
                or type(self.complete) is not bool or type(self.withdrawn) is not bool
                or type(self.lineage) is not tuple or not self.lineage):
            raise ValueError("复核身份、来源、摘要或覆盖域无效")
        _names(*self.lineage)
        object.__setattr__(self, "lineage", tuple(sorted(set(self.lineage))))

    @property
    def ref(self):
        return f"{self.origin}:{self.source.reference}@{self.source.revision}:{self.locator}:{self.source.sha256}"


def _edges(event, trace, initial):
    prior = initial.get(event.signal)
    updates = [(t, v) for t, signal, v in trace.changes if signal == event.signal]
    if event.kind != "rail_stable":
        if type(prior) is not bool:
            return ()
        edges = []
        goal = event.kind == "rise"
        for time, value in updates:
            if value is goal and prior is not goal:
                edges.append(time)
            prior = value
        return tuple(edges)
    if type(prior) is not int:
        return ()

    def in_band(value):
        return event.low_mv <= value <= event.high_mv

    since = 0 if in_band(prior) else None
    edges = []
    for time, value in updates:
        if in_band(value):
            if since is None:
                since = time
        elif since is not None:
            qualified = since + event.hold_us
            if qualified < time:  # 计时到期同刻已失稳，不产生稳定事件。
                edges.append(qualified)
            since = None
    if since is not None and since + event.hold_us <= trace.until_us:
        edges.append(since + event.hold_us)
    return tuple(edges)


def _reviews(req, obs, revision, scope, rule_hash, trace_hash):
    if req is None or obs is None:
        return "missing_review"
    if any(type(review) is not Review or not review.complete or review.withdrawn
           for review in (req, obs)):
        return "incomplete_review"
    for review, origin, subject in ((req, "requirement", rule_hash), (obs, "circuit", trace_hash)):
        if (review.revision, review.scope, review.origin, review.subject_hash) != (revision, scope, origin, subject):
            return "review_disagreement"
    if (req.reviewer == obs.reviewer or req.source.reference == obs.source.reference
            or req.source.sha256 == obs.source.sha256 or set(req.lineage) & set(obs.lineage)
            or req.subject_hash in obs.lineage or obs.subject_hash in req.lineage):
        return "not_independent"
    return ""


def verify(revision, scope, *, modes, cases, rules, traces, requirement_reviews, circuit_reviews,
           complete: bool, budget: int):
    """枚举准确联合工况；mode 清单和 complete 来自调用方确认的有限模型。

    每条规则每工况限一个起止事件；多次循环、空前提、缺轨迹或预算不足均不通过。
    返回机械结果、间隙、反例轨迹及统一回执；机械 FAIL 保留，但来源未确认不能
    升格为确定设计违规。budget 以规则/轨迹行的读取计数，非墙钟超时。
    """
    _names(revision, scope)
    if type(modes) is not tuple or not modes:
        raise ValueError("必须声明非空必检工况元组")
    _names(*modes)
    if len(set(modes)) != len(modes):
        raise ValueError("必检工况重复")
    if type(complete) is not bool:
        raise ValueError("须明确声明枚举覆盖")
    _uint(budget)
    case_table = _index(cases, lambda c: c.key)
    rule_table = _index(rules, lambda r: (r.mode, r.id))
    trace_table = _index(traces, lambda t: t.case.key)
    if any(mode not in modes for mode, _ in case_table.keys() | rule_table.keys() | trace_table.keys()):
        raise ValueError("工况不在已声明范围")
    if trace_table.keys() - case_table.keys():
        raise ValueError("轨迹不得扩张已确认工况集")
    case_hashes = {k: digest(asdict(v)) for k, v in case_table.items()}
    rule_hashes = {k: v.fingerprint for k, v in rule_table.items()}
    trace_hashes = {k: v.fingerprint for k, v in trace_table.items()}
    gaps, evidence, findings, rows = [], set(), [], []
    if not complete:
        gaps.append((None, None, None, "coverage_incomplete"))
    used = 0
    for mode in sorted(modes):
        mode_cases = sorted(key for key in case_table if key[0] == mode)
        mode_rules = sorted(key for key in rule_table if key[0] == mode)
        if not mode_cases:
            gaps.append((mode, None, None, "missing_cases"))
        if not mode_rules:
            gaps.append((mode, None, None, "missing_rules"))
        for ck in mode_cases:
            case = case_table[ck]
            trace = trace_table.get(ck)
            if trace is None or digest(asdict(trace.case)) != case_hashes[ck]:
                gaps.append((*ck, None, "missing_trace" if trace is None else "joint_condition_mismatch"))
                continue
            initial = dict(trace.initial)
            trace_hash = trace_hashes[ck]
            for rk in mode_rules:
                rule = rule_table[rk]
                rule_hash = rule_hashes[rk]
                row = dict(mode=mode, case=case.id, rule=rule.id, mechanical="UNKNOWN",
                           trace_hash=trace_hash, requirement_hash=rule_hash)
                rows.append(row)
                needed = 2 * len(trace.changes) + len(trace.initial) + len(rule.initial) + 1
                if needed + used > budget:
                    gaps.append((*ck, rule.id, "timeout"))
                    continue
                used += needed
                req = requirement_reviews.get(rk)
                obs = circuit_reviews.get(ck)
                dispute = _reviews(req, obs, revision, scope, rule_hash, trace_hash)
                row["reviews"] = tuple(asdict(v) if type(v) is Review else None for v in (req, obs))
                if dispute:
                    gaps.append((*ck, rule.id, dispute))

                if any(type(initial.get(k)) is not type(v) or initial.get(k) != v for k, v in rule.initial):
                    gaps.append((*ck, rule.id, "precondition_unproved"))
                    continue
                starts, ends = (_edges(event, trace, initial) for event in (rule.start, rule.end))
                if len(starts) != 1 or len(ends) != 1:
                    gaps.append((*ck, rule.id, "unproved_or_repeated_event"))
                    continue
                delta = ends[0] - starts[0]
                margins = ((delta - rule.min_us, "below_min") if rule.min_us is not None else None,
                           (rule.max_us - delta, "above_max") if rule.max_us is not None else None)
                margin, cause = min(v for v in margins if v is not None)
                row.update(mechanical="FAIL" if margin < 0 else "PASS", start_us=starts[0], end_us=ends[0],
                           delay_us=delta, margin_us=margin)
                if margin < 0:
                    row["witness"] = asdict(trace)
                if dispute:
                    continue
                evidence.update((req.ref, obs.ref, "trace:" + trace_hash))
                if margin < 0:
                    findings.append(Finding(rule.id, (rule.start.signal, rule.end.signal), mode,
                                            cause, "blocking", margin, "us", req.ref,
                                            canonical(dict(case=case.id, delay_us=delta,
                                                           trace=trace_hash))))

    verdict = "FAIL" if findings else "UNKNOWN" if gaps else "PASS"
    input_hash = digest([revision, scope, sorted(modes), complete, budget,
                         [asdict(case_table[k]) for k in sorted(case_table)],
                         [rule_hashes[k] for k in sorted(rule_hashes)],
                         [trace_hashes[k] for k in sorted(trace_hashes)],
                         [[k, asdict(v)] for k, v in sorted(requirement_reviews.items())],
                         [[k, asdict(v)] for k, v in sorted(circuit_reviews.items())]])
    report = dict(coverage=tuple(gaps), comparisons=tuple(rows), work_used=used, hardware="UNKNOWN")
    receipt = CheckResult(revision, "power.timing", scope, "COMPLETED", verdict,
                          tuple(sorted(evidence)), tuple(findings),
                          gap=canonical(gaps) if gaps else "", input_hash=input_hash,
                          output_hash=digest(report))
    return report | dict(receipt=receipt)
