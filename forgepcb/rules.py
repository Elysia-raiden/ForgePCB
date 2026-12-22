"""R05a：显式规则的只读编译、激活与覆盖复核。不调度、不检查真实几何、不写板。

规范工程入口见 rule_inputs；下列 View 接口保留给上游已验证的投影。
"""
from collections import defaultdict
from dataclasses import asdict, dataclass

from .events import Binding, EngineeringEvent, Snapshot, impact
from .project import digest
from .receipts import CheckResult, assess_evidence


VERSION = "r05a:2"
UNITS = frozenset(("nm", "mdeg", "mV", "mA", "us", "count"))
DOMAINS = ("logical", "native")
_CIRCUIT_VALIDATOR = "circuit.early_sim"
_CIRCUIT_ROLE = "circuit_case"


def _text(*values):
    if any(type(v) is not str or not v.strip() for v in values):
        raise ValueError("标识、版本和引用须为非空字符串")


def _names(values):
    if type(values) is not tuple:
        raise ValueError("标识集合须为元组")
    _text(*values)
    if len(set(values)) != len(values):
        raise ValueError("标识集合存在重复项")
    return tuple(sorted(values))


def _table(values, cls, key, *, alternatives=()):
    if type(values) is not tuple or any(type(v) not in (cls, *alternatives) for v in values):
        raise ValueError(f"需要 {cls.__name__} 元组")
    table = {key(v): v for v in values}
    if len(table) != len(values):
        raise ValueError(f"{cls.__name__} 标识重复")
    return table


@dataclass(frozen=True)
class Interval:
    """规范单位下的闭区间，至少指定一侧。"""
    lower: int | None
    upper: int | None

    def __post_init__(self):
        if (self.lower is None and self.upper is None
                or any(v is not None and type(v) is not int for v in (self.lower, self.upper))
                or self.lower is not None and self.upper is not None and self.lower > self.upper):
            raise ValueError("区间需有至少一侧且上下限为有序整数")


@dataclass(frozen=True)
class Selector:
    """字段之间取交集，字段内取并集；端点用稳定 ID，匹配任意已列端点。"""
    roles: tuple[str, ...] = ()
    endpoints: tuple[str, ...] = ()
    objects: tuple[str, ...] = ()
    regions: tuple[str, ...] = ()
    layers: tuple[str, ...] = ()
    nets: tuple[str, ...] = ()  # 持久网络 ID，不是显示名

    def __post_init__(self):
        for field in vars(self):
            object.__setattr__(self, field, _names(getattr(self, field)))


@dataclass(frozen=True)
class Rule:
    rule_id: str
    version: str
    source: str
    selector: Selector
    modes: tuple[str, ...]
    domain: str
    metric: str
    unit: str
    interval: Interval
    validator: str
    validator_version: str
    required_inputs: tuple[str, ...] = ()
    hard: bool = True
    require_match: bool = True
    require_both: bool = False
    needed_by: str = "stage_full"

    def __post_init__(self):
        _text(self.rule_id, self.version, self.source, self.metric, self.validator,
              self.validator_version, self.needed_by)
        if (type(self.selector) is not Selector or type(self.interval) is not Interval
                or self.unit not in UNITS or self.domain not in DOMAINS
                or any(type(v) is not bool for v in (self.hard, self.require_match, self.require_both))):
            raise ValueError("未知单位、范围域或规则类型")
        object.__setattr__(self, "modes", _names(self.modes))
        object.__setattr__(self, "required_inputs", _names(self.required_inputs))
        if not self.modes:
            raise ValueError("需要显式工况")


@dataclass(frozen=True)
class ExceptionGrant:
    """一次明确授权，仅在指定修订和工况的单个对象/层/区域有效。"""
    grant_id: str
    source: str
    rule_id: str
    rule_version: str
    revision: str
    mode: str
    object_id: str
    region: str
    layer: str
    max_length_nm: int
    interval: Interval

    def __post_init__(self):
        _text(self.grant_id, self.source, self.rule_id, self.rule_version, self.revision,
              self.mode, self.object_id, self.region, self.layer)
        if (type(self.max_length_nm) is not int or self.max_length_nm <= 0
                or type(self.interval) is not Interval):
            raise ValueError("例外需要明确限长和替代区间")


@dataclass(frozen=True)
class Fragment:
    """上游已切分的互不重叠片段。None 表示尚未核实，而非任意层/区。"""
    fragment_id: str
    region: str | None = None
    layer: str | None = None
    length_nm: int | None = None

    def __post_init__(self):
        _text(self.fragment_id, *(v for v in (self.region, self.layer) if v is not None))
        if self.length_nm is not None and (type(self.length_nm) is not int or self.length_nm <= 0):
            raise ValueError("片段长度须为正整数纳米")


@dataclass(frozen=True)
class Subject:
    object_id: str
    role: str | None
    endpoints: tuple[str, ...] | None
    fragments: tuple[Fragment, ...]
    length_nm: int | None = None
    net: str | None = None
    dependencies: tuple[str, ...] = ()  # 规范投影带入的额外依赖根

    def __post_init__(self):
        _text(self.object_id, *((self.role,) if self.role is not None else ()))
        if self.net is not None:
            _text(self.net)
        object.__setattr__(self, "dependencies", _names(self.dependencies))
        if self.endpoints is not None:
            object.__setattr__(self, "endpoints", _names(self.endpoints))
        fragments = _table(self.fragments, Fragment, lambda s: s.fragment_id)
        if not fragments:
            raise ValueError("未核实切分时使用一个片段并显式保留未知")
        object.__setattr__(self, "fragments", tuple(fragments[k] for k in sorted(fragments)))
        if self.length_nm is not None and (type(self.length_nm) is not int or self.length_nm <= 0):
            raise ValueError("对象长度须为正整数纳米")


@dataclass(frozen=True)
class CircuitCaseSubject(Subject):
    """电路提取物的待核项；不改变旧通道/原生 Subject 的编译输入格式。"""
    input_gaps: tuple[str, ...] = ()

    def __post_init__(self):
        super().__post_init__()
        if self.role != _CIRCUIT_ROLE or not self.object_id.startswith("case/"):
            raise ValueError("需要逻辑电路场景身份")
        object.__setattr__(self, "input_gaps", _names(self.input_gaps))


@dataclass(frozen=True)
class View:
    """完整单域快照的规则投影，由上游独立提供而非从变更事件猜测。

    subjects 须覆盖本域所有工程对象；facts 还包含叠层等非对象依赖。
    调用者负责快照转译、对象与分区完备性，没有提供区域边界时不会推断几何。
    """
    facts: Snapshot
    mode: str
    subjects: tuple[Subject, ...]
    missing_collections: tuple[str, ...] = ()  # 未知清单不是零命中

    def __post_init__(self):
        _text(self.mode)
        object.__setattr__(self, "missing_collections", _names(self.missing_collections))
        subjects = _table(self.subjects, Subject, lambda s: s.object_id, alternatives=(CircuitCaseSubject,))
        if type(self.facts) is not Snapshot or not subjects.keys() <= self.facts.index().keys():
            raise ValueError("对象必须来自当前事实索引")
        object.__setattr__(self, "subjects", tuple(subjects[k] for k in sorted(subjects)))


def _match(rule, subject, fragment):
    # 电路验证器只消费场景；其他规则即使通配，也保留原通道/原生对象集合。
    if (subject.role == _CIRCUIT_ROLE) != (rule.validator == _CIRCUIT_VALIDATOR):
        return None
    select = rule.selector
    # 同一目录新增位姿规则时，不把旧的网/线通配规则扩到器件位置。
    if (rule.domain == "native" and subject.role == "placement"
            and subject.object_id.startswith("placement/") and "placement" not in select.roles):
        return None
    unknown = []
    for field, wanted, current in (("role", select.roles, subject.role),
                                   ("object", select.objects, subject.object_id),
                                   ("endpoints", select.endpoints, subject.endpoints),
                                   ("net", select.nets, subject.net),
                                   ("region", select.regions, fragment.region),
                                   ("layer", select.layers, fragment.layer)):
        if not wanted:
            continue
        if current is None:
            unknown.append(field)
        elif not any(v in wanted for v in (current if type(current) is tuple else (current,))):
            return None
    return tuple(sorted(unknown))


def _scope(view, rule, obj, piece):
    return "rules:" + digest([rule.rule_id, rule.domain, view.mode, obj, piece])


def _entry(view, rule, obj=None, piece=None, missing=(), applicability="APPLICABLE"):
    return dict(rule_id=rule.rule_id, version=rule.version, source=rule.source,
                object_id=obj, fragment_id=piece, mode=view.mode, domain=rule.domain,
                metric=rule.metric, unit=rule.unit, hard=rule.hard, needed_by=rule.needed_by,
                applicability=applicability, missing=sorted(missing), required_inputs=rule.required_inputs,
                selector=asdict(rule.selector),
                check_id=rule.validator, validator_version=rule.validator_version,
                scope=_scope(view, rule, obj, piece),
                input_hash=None, execution="WAITING" if missing else "NOT_REQUESTED",
                verdict="NOT_REQUESTED", interval=asdict(rule.interval), exceptions=[])


def _issue(code, rule, obj=None, piece=None, *, blocking=None, **detail):
    return dict(reason=code, rule_id=rule.rule_id, version=rule.version, source=rule.source,
                object_id=obj, fragment_id=piece, blocking=rule.hard if blocking is None else blocking,
                **detail)


def _length_gap(subject):
    widths = [p.length_nm for p in subject.fragments]
    if subject.length_nm is None or None in widths:
        return "segment_coverage_unknown"
    if sum(widths) != subject.length_nm:
        return "segment_length_mismatch"
    return None


def _exception_rows(view, rule, grants, matches, issues):
    applied = {}
    rows = []
    by_id = {s.object_id: s for s in view.subjects}
    for g in grants:
        same_scope = [(s, p, missing) for s, p, missing in matches
                      if s.object_id == g.object_id and p.region == g.region and p.layer == g.layer]
        uncertain_scope = any(s.object_id == g.object_id and p.region in (None, g.region)
                              and p.layer in (None, g.layer) and (p.region is None or p.layer is None)
                              for s, p, _ in matches)
        why = None
        length = None
        if g.mode != view.mode or g.revision != view.facts.revision:
            why = "stale_or_outside_mode"
        elif uncertain_scope:
            why = "exception_coverage_unknown"
        elif not same_scope:
            why = "outside_rule_scope"
        elif _length_gap(by_id[g.object_id]) or any(missing for _, _, missing in same_scope):
            why = "exception_coverage_unknown"
        else:
            length = sum(p.length_nm for _, p, _ in same_scope)
            if length > g.max_length_nm:
                why = "exception_length_exceeded"
        row = dict(grant_id=g.grant_id, source=g.source, revision=g.revision, mode=g.mode,
                   rule_id=g.rule_id, rule_version=g.rule_version, interval=asdict(g.interval),
                   object_id=g.object_id, region=g.region, layer=g.layer,
                   max_length_nm=g.max_length_nm, length_nm=length, reason=why)
        rows.append(row)
        if why in ("exception_coverage_unknown", "exception_length_exceeded", "outside_rule_scope"):
            issues.append(_issue(why, rule, g.object_id, grant_id=g.grant_id, grant_source=g.source,
                                 pending=why == "exception_coverage_unknown", region=g.region, layer=g.layer, length_nm=length, max_length_nm=g.max_length_nm))
        if why is None:
            for s, p, _ in same_scope:
                applied.setdefault((s.object_id, p.fragment_id), []).append(g)
    for (obj, piece), items in applied.items():
        if len(items) > 1:
            issues.append(_issue("overlapping_exceptions", rule, obj, piece,
                                 grants=[g.grant_id for g in items]))
    return applied, rows


def _compile(view, rules, exceptions):
    by_rule = _table(rules, Rule, lambda r: r.rule_id)
    by_grant = _table(exceptions, ExceptionGrant, lambda g: g.grant_id)
    if not by_rule:
        raise ValueError("需显式规则集，不将空清单视为覆盖")
    metric_units, grants = {}, defaultdict(list)
    for rule in by_rule.values():
        if metric_units.setdefault(rule.metric, rule.unit) != rule.unit:
            raise ValueError(f"{rule.metric}: 不接受混用单位")
    for _, g in sorted(by_grant.items()):
        rule = by_rule.get(g.rule_id)
        if rule is None or rule.version != g.rule_version or g.mode not in rule.modes:
            raise ValueError(f"{g.grant_id}: 例外规则版本或工况不符")
        if (rule.interval.lower is not None and g.interval.lower is None
                or rule.interval.upper is not None and g.interval.upper is None):
            raise ValueError(f"{g.grant_id}: 例外不可移除边界")
        grants[g.rule_id].append(g)

    facts = view.facts.index()
    activations, issues, exceptions_used, groups = [], [], [], defaultdict(list)
    pending_groups = set()
    for _, rule in sorted(by_rule.items()):
        if view.mode not in rule.modes or rule.domain != view.facts.snapshot_kind:
            row = _entry(view, rule, applicability="NOT_APPLICABLE")
            row["reason"] = "outside_mode" if view.mode not in rule.modes else "outside_domain"
            activations.append(row)
            continue
        matches = [(s, p, missing) for s in view.subjects for p in s.fragments
                   if (missing := _match(rule, s, p)) is not None]
        unmatched = sorted(set(rule.selector.objects) - {s.object_id for s, _, _ in matches})
        if not matches or (rule.require_match and unmatched):
            for obj in unmatched or [None]:
                if view.missing_collections:
                    activations.append(_entry(view, rule, obj, missing=view.missing_collections,
                                              applicability="UNDETERMINED"))
                    continue
                row = _entry(view, rule, obj, applicability="NOT_APPLICABLE")
                row["reason"] = "no_match"
                activations.append(row)
                if rule.require_match:
                    issues.append(_issue("no_match", rule, obj))
        applied, exception_rows = _exception_rows(view, rule, grants[rule.rule_id], matches, issues)
        exceptions_used.extend(exception_rows)
        for s, p, unknown in matches:
            inputs = tuple(sorted(set(rule.required_inputs).union(s.dependencies)))
            missing = {*unknown, *(f"input:{k}" for k in inputs
                                   if k not in facts or facts[k].depends_on is None)}
            if type(s) is CircuitCaseSubject:
                missing.update(s.input_gaps)
            if s.length_nm is not None or len(s.fragments) > 1 or p.length_nm is not None:
                gap = _length_gap(s)
                if gap:
                    missing.add(gap)
                    if gap == "segment_length_mismatch":
                        issues.append(_issue(gap, rule, s.object_id, p.fragment_id,
                                             length_nm=s.length_nm,
                                             fragments_nm=[f.length_nm for f in s.fragments]))
            active_grants = applied.get((s.object_id, p.fragment_id), ())
            interval = active_grants[0].interval if len(active_grants) == 1 else rule.interval
            if len(active_grants) > 1:
                missing.add("overlapping_exceptions")
            binding = None
            if not missing:
                roots = tuple(sorted({*inputs, s.object_id}))
                scope = _scope(view, rule, s.object_id, p.fragment_id)
                binding = Binding(view.facts, rule.validator, scope, rule.validator_version, roots, 1)
                if binding.dependency_digest is None:
                    missing.add("dependency_graph")
            row = _entry(view, rule, s.object_id, p.fragment_id, missing,
                         "UNDETERMINED" if unknown else "APPLICABLE")
            row["required_inputs"] = inputs
            row["net"] = s.net
            row["fragment"] = asdict(p)
            row["interval"] = asdict(interval)
            row["exceptions"] = [g.grant_id for g in active_grants]
            if not missing:
                row["execution"] = "READY"
                row["input_hash"] = digest([VERSION, asdict(rule), asdict(s), asdict(p),
                                            [asdict(g) for g in active_grants], binding.dependency_digest])
                if rule.hard:
                    groups[s.object_id, p.fragment_id, rule.metric].append((rule, interval))
            elif rule.hard:
                pending_groups.add((s.object_id, p.fragment_id, rule.metric))
            activations.append(row)
    intersections = []
    for (obj, piece, metric), bounds in sorted(groups.items()):
        lower = max((i.lower for _, i in bounds if i.lower is not None), default=None)
        upper = min((i.upper for _, i in bounds if i.upper is not None), default=None)
        sources = lambda side, value: [
            dict(rule_id=r.rule_id, version=r.version, source=r.source)
            for r, i in bounds if value is not None and getattr(i, side) == value
        ]
        row = dict(object_id=obj, fragment_id=piece, metric=metric, unit=metric_units[metric],
                   lower=lower, upper=upper, lower_sources=sources("lower", lower),
                   upper_sources=sources("upper", upper))
        intersections.append(row)
        if lower is not None and upper is not None and lower > upper:
            for rule, limit in bounds:
                if limit.lower == lower or limit.upper == upper:
                    issues.append(_issue("empty_intersection", rule, obj, piece, **{
                        k: v for k, v in row.items() if k not in ("object_id", "fragment_id")
                    }))
        if (lower is None or upper is None) and (obj, piece, metric) not in pending_groups:
            for rule, _ in bounds:
                if rule.require_both:
                    issues.append(_issue("incomplete_interval", rule, obj, piece,
                                         missing_side="lower" if lower is None else "upper"))
    required = [row for row in activations if row["hard"] and row["applicability"] != "NOT_APPLICABLE"]
    blocking = any(item["blocking"] and not item.get("pending") for item in issues)
    pending = any(row["missing"] for row in required) or any(
        item["blocking"] and item.get("pending") for item in issues)
    status = "FAIL" if blocking else "UNKNOWN" if pending else "COMPILED"
    return dict(status=status, revision=view.facts.revision, project_id=view.facts.project_id,
                mode=view.mode, snapshot_hash=view.facts.fingerprint, compiler_version=VERSION,
                activations=activations, intersections=intersections, issues=issues,
                exceptions=exceptions_used,
                catalog_hash=digest([[asdict(table[key]) for key in sorted(table)]
                                     for table in (by_rule, by_grant)]))


def precheck(candidate: View, rules: tuple[Rule, ...], *, exceptions: tuple[ExceptionGrant, ...] = ()):
    """判定提案的声明约束是否可编译；不验证实际实现，也不授予写入权。"""
    return _compile(candidate, rules, exceptions) | dict(entry="PRECHECK")


def _active(plan):
    return {row["scope"]: row for row in plan["activations"] if row["applicability"] != "NOT_APPLICABLE"}


def _catalog_changes(before, after, field):
    old = {getattr(item, field): item for item in before}
    new = {getattr(item, field): item for item in after}
    return [{field: key, "before": asdict(old[key]) if key in old else None,
             "after": asdict(new[key]) if key in new else None}
            for key in sorted(old.keys() | new.keys()) if old.get(key) != new.get(key)]


def committed(event: EngineeringEvent, before: View, after: View, rules: tuple[Rule, ...], *,
              exceptions: tuple[ExceptionGrant, ...] = (), previous_rules: tuple[Rule, ...] | None = None,
              previous_exceptions: tuple[ExceptionGrant, ...] | None = None):
    """用已提交事件前后投影算规则差分；缺依赖时保守重查整个快照域。"""
    if type(event) is not EngineeringEvent or (before.facts, after.facts) != (event.before, event.after):
        raise ValueError("增量入口必须绑定同一已提交事件的前后事实")
    prior_rules = rules if previous_rules is None else previous_rules
    prior_grants = exceptions if previous_exceptions is None else previous_exceptions
    old = _active(_compile(before, prior_rules, prior_grants))
    plan = _compile(after, rules, exceptions)
    current = _active(plan)
    delta = impact(event.before, event.after)
    touched = set(delta.observe_ids)
    reconsider = [current[key] for key in sorted(current)
                  if current[key] != old.get(key) or current[key]["object_id"] in touched
                  or touched.intersection(current[key]["required_inputs"]) or delta.full_recheck]
    withdrawn = [old[key] for key in sorted(old.keys() - current.keys())]
    # 同一 scope 也可能失去旧结论，例如版本、授权或间接依赖改变。
    invalidated = [row for key, row in sorted(old.items()) if row["input_hash"] is not None
                   and row["input_hash"] != current.get(key, {}).get("input_hash")]
    return plan | dict(entry="COMMITTED", event_id=event.event_id, observe_ids=delta.observe_ids,
                       changed_ids=delta.changed_ids, invalidated=invalidated,
                       rule_changes=_catalog_changes(prior_rules, rules, "rule_id"),
                       exception_changes=_catalog_changes(prior_grants, exceptions, "grant_id"),
                       full_recheck=delta.full_recheck, reconsider=reconsider, withdrawn=withdrawn)


def stage_full(view: View, rules: tuple[Rule, ...], *, exceptions: tuple[ExceptionGrant, ...] = (),
               receipts: tuple[CheckResult, ...] = (), incremental=None):
    """独立重建完整规则集，仅接受绑定当前修订和输入摘要的完成证据。

    gate 仅覆盖本快照域/工况/规则，不能替代项目冻结事务。可另附增量结果
    对账；不得用它生成应检项或替代回执。排队不是 CheckResult，仍是缺回执。
    """
    plan = _compile(view, rules, exceptions)
    if type(receipts) is not tuple or any(type(r) is not CheckResult for r in receipts):
        raise ValueError("需 CheckResult 元组")
    index = defaultdict(list)
    for receipt in receipts:
        index[receipt.key].append(receipt)
    gaps = []
    required = [row for row in _active(plan).values() if row["hard"]]
    for row in required:
        key = row["check_id"], row["scope"]
        if row["missing"]:
            reason = "waiting_for_inputs"
        else:
            candidates = index[key]
            current = [r for r in candidates if r.revision == plan["revision"]
                       and r.input_hash == row["input_hash"]]
            if len(current) > 1:
                reason = "ambiguous_receipt"
            elif not current:
                reason = "stale_receipt" if candidates else "missing_receipt"
            else:
                observed = assess_evidence(current[0])
                if observed.effective_verdict == "PASS":
                    continue
                if observed.validity == "STALE":
                    reason = "receipt_stale"
                elif observed.reason == "coverage_incomplete":
                    reason = "receipt_coverage_incomplete"
                else:
                    reason = "receipt_" + observed.effective_verdict.lower()
        gaps.append(dict(check_id=key[0], scope=key[1], reason=reason,
                         rule_id=row["rule_id"], source=row["source"], version=row["version"],
                         expected_input_hash=row["input_hash"], missing=row["missing"],
                         object_id=row["object_id"], fragment_id=row["fragment_id"]))
    gate = "BLOCKED"
    drift = None if incremental is None else _reconcile(plan, incremental)
    if plan["status"] == "COMPILED" and not gaps and not drift:
        gate = "READY" if required else "NOT_REQUESTED"
    return plan | dict(entry="STAGE_FULL", gaps=gaps, gate=gate, drift=drift)


def _reconcile(plan, incremental):
    """全量事实为准；允许跨 JSON 往返后再比对，逐 scope 定位漏检/漏撤销。"""
    if type(incremental) is not dict or incremental.get("entry") != "COMMITTED":
        raise ValueError("需要增量编译结果")
    rows = incremental.get("activations")
    if (not isinstance(rows, list) or any(type(r) is not dict or type(r.get("scope")) is not str
                                        for r in rows) or len({r["scope"] for r in rows}) != len(rows)):
        raise ValueError("增量激活缺失或重复")
    drift = [dict(reason="plan_mismatch", field=k) for k in plan if k != "activations"
             and digest(plan[k]) != digest(incremental.get(k))]
    expected = {r["scope"]: r for r in plan["activations"]}
    supplied = {r["scope"]: r for r in rows}
    for scope in sorted(expected.keys() | supplied.keys()):
        if digest(expected.get(scope)) != digest(supplied.get(scope)):
            row = expected.get(scope) or supplied[scope]
            reason = ("missing_activation" if scope not in supplied else
                      "extra_activation" if scope not in expected else "changed_activation")
            drift.append(dict(reason=reason, scope=scope, rule_id=row.get("rule_id"),
                              source=row.get("source"), object_id=row.get("object_id"),
                              fragment_id=row.get("fragment_id")))
    return drift
