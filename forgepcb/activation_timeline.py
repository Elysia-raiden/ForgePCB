"""Y06 已提交规则激活的只读回放，不签发回执、权限或任务。

调用方独立保管日志检查点、每版 View/目录/回执的锚点和本次可披露的精确
scope。回放只证明这些输入在现有规则程序下的结果；可选历史增量记录仅作
对账，不证明当时实际运行过检查。只向调用方返回获准 scope 的规则依据，
不返回事实原文、依赖图、回执内容或全域门禁。
"""
from dataclasses import asdict, dataclass
import re

from . import rules
from .events import EventLog
from .project import canonical, digest
from .receipts import CheckResult


@dataclass(frozen=True)
class Frame:
    """独立取得的完整单域 View、当版规则、例外和该次复核用的原始回执。"""
    view: rules.View
    catalog: tuple[rules.Rule, ...]
    exceptions: tuple[rules.ExceptionGrant, ...] = ()
    receipts: tuple[CheckResult, ...] = ()

    def __post_init__(self):
        if type(self.view) is not rules.View:
            raise ValueError("需要已核实的规则 View")
        for rows, cls in ((self.catalog, rules.Rule), (self.exceptions, rules.ExceptionGrant),
                          (self.receipts, CheckResult)):
            if type(rows) is not tuple or any(type(row) is not cls for row in rows):
                raise ValueError("需要已核实的规则、例外与回执元组")

    @property
    def fingerprint(self):
        """供可信上游保存；对收到的 Frame 当场求摘要不等于授权或验证来源。"""
        return digest(["activation-frame:1", asdict(self.view),
                       sorted((asdict(r) for r in self.catalog), key=canonical),
                       sorted((asdict(g) for g in self.exceptions), key=canonical),
                       sorted((asdict(r) for r in self.receipts), key=canonical)])


def _names(values):
    return (type(values) is tuple and all(type(v) is str and v.strip() for v in values)
            and len(set(values)) == len(values))


def _hex(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


@dataclass(frozen=True)
class Authority:
    """可信调用方本次只读范围；scopes 授权该 scope 的规则定位和来源。

    frame_sha256 按选定域的初始版和每次已提交版顺序排列。visible_inputs
    另行允许展示已缺失的依赖名称；默认只给缺失类别。
    """
    project_id: str
    domain: str
    head_revision: str
    log_checkpoint: str
    frame_sha256: tuple[str, ...]
    scopes: tuple[str, ...]
    visible_inputs: tuple[str, ...] = ()

    def __post_init__(self):
        if (not _names((self.project_id,)) or not _names((self.head_revision,))
                or self.domain not in rules.DOMAINS or not _hex(self.log_checkpoint)
                or type(self.frame_sha256) is not tuple or not self.frame_sha256
                or not all(_hex(h) for h in self.frame_sha256)
                or not _names(self.scopes)
                or any(not s.startswith("rules:") or not _hex(s[6:]) for s in self.scopes)
                or not _names(self.visible_inputs)):
            raise ValueError("需要明确的工程、可信回放锚点和获准作用域")


@dataclass(frozen=True)
class Observation:
    """可选的历史 COMMITTED 输出（原样或 JSON 回读），不作为规则输入。"""
    event_id: str
    report: dict

    def __post_init__(self):
        if not _names((self.event_id,)) or type(self.report) is not dict:
            raise ValueError("需绑定已提交事件的历史增量记录")


_CHANNELS = ("activations", "reconsider", "withdrawn", "invalidated")
_BINDING = ("entry", "event_id", "project_id", "revision", "snapshot_hash", "mode",
            "catalog_hash", "compiler_version")
_MISSING_REASONS = frozenset(("role", "object", "endpoints", "net", "region", "layer",
                              "segment_coverage_unknown", "segment_length_mismatch",
                              "overlapping_exceptions", "dependency_graph"))


def _equal(left, right):
    # 真正的增量可经 JSON 往返；同时避免 Python True == 1。
    try:
        return canonical(left) == canonical(right)
    except (TypeError, ValueError, RecursionError):
        return False


def _rows(report, field, scopes):
    index = {}
    for row in report[field]:
        if row["scope"] in scopes:
            index[row["scope"]] = row
    return index


def _recorded_rows(report, scopes):
    rows = {}
    for field in _CHANNELS:
        values = report.get(field)
        if (type(values) is not list or any(type(r) is not dict or type(r.get("scope")) is not str
                                            for r in values)):
            rows[field] = None
            continue
        index = {}
        for row in values:
            if row["scope"] in scopes:
                index.setdefault(row["scope"], []).append(row)
        rows[field] = index
    return rows


def _compare_record(record, committed, expected, scopes):
    if record is None:
        return {}, "UNOBSERVED"
    if any(not _equal(record.get(key), committed[key]) for key in _BINDING):
        return {}, "WRONG_EVENT_BINDING"
    reported = _recorded_rows(record, scopes)
    reasons = {}
    for field in _CHANNELS:
        reads = reported[field]
        for scope in sorted(scopes if reads is None else expected[field].keys() | reads.keys()):
            want = expected[field].get(scope)
            rows = [] if reads is None else reads.get(scope, [])
            if reads is None:
                why = "recorded_field_missing_or_invalid"
            elif len(rows) > 1:
                why = "recorded_scope_duplicated"
            elif want is None and rows:
                why = "recorded_scope_extra"
            elif want is not None and not rows:
                why = "recorded_scope_missing"
            elif rows and not _equal(want, rows[0]):
                why = "recorded_scope_changed"
            else:
                continue
            reasons.setdefault(scope, []).append(dict(reason=why, field=field))
    return reasons, "COMPARED"


def _active(row):
    return row is not None and row["applicability"] != "NOT_APPLICABLE"


def _could_replace(prior_fragment, candidates):
    # Only stage_full's UNDETERMINED matches arrive here.  Distinct observed
    # sides/regions cannot witness the old scope, even under the same rule.
    if prior_fragment is None:
        return False
    return any(all(prior_fragment[key] is None or other[key] is None
                   or prior_fragment[key] == other[key] for key in ("layer", "region"))
               for other in candidates)


def _loss(row, after, current, current_rule_ids, outside, subjects, facts, undetermined):
    """引擎撤去一行不等于已证不适用；新 View 可能没有覆盖原对象或分片。"""
    if row["mode"] != after.view.mode:
        return "mode_changed"
    if row["rule_id"] not in current_rule_ids:
        return "rule_withdrawn"
    if row["rule_id"] in outside:
        return outside[row["rule_id"]]
    if current is not None and current["applicability"] == "NOT_APPLICABLE":
        return current.get("reason", "scope_no_longer_active")
    exact = row["object_id"], row["fragment_id"]
    if exact not in subjects and (
            after.view.missing_collections or _could_replace(
                row.get("fragment"), undetermined.get((row["rule_id"], row["object_id"]), ()))):
        return "scope_coverage_unknown"
    if row["object_id"] is not None and row["object_id"] not in facts:
        return "object_removed"
    return "scope_no_longer_active"


def _missing(row, visible):
    names = set()
    for item in row["missing"]:
        if item.startswith("input:"):
            names.add(item if item[6:] in visible else "input_missing")
        else:
            names.add(item if item in _MISSING_REASONS or item in visible else "collection_unverified")
    return tuple(sorted(names))


def _scope_row(scope, basis, state, transition, reason, gap=None, issues=(), missing=()):
    fields = ("rule_id", "version", "source", "object_id", "fragment_id", "mode", "domain",
              "check_id")
    return dict(scope=scope, **{k: basis[k] for k in fields}, state=state,
                transition=transition, reason=reason, missing=missing,
                coverage_gap=gap, issues=issues)


def _step(full, previous, frame, inc, scopes, visible_inputs, carry, seen):
    now = _rows(full, "activations", scopes)
    gap = {g["scope"]: g["reason"] for g in full["gaps"] if g["scope"] in scopes}
    issue_index = {}
    for issue in full["issues"]:
        key = issue["rule_id"], issue["object_id"], issue["fragment_id"]
        issue_index.setdefault(key, set()).add(issue["reason"])
    subjects = {(s.object_id, p.fragment_id) for s in frame.view.subjects for p in s.fragments}
    current_rule_ids = {r.rule_id for r in frame.catalog}
    outside, undetermined = {}, {}
    for row in full["activations"]:
        if row.get("reason") in ("outside_mode", "outside_domain"):
            outside[row["rule_id"]] = row["reason"]
        if row["applicability"] == "UNDETERMINED" and "fragment" in row:
            undetermined.setdefault((row["rule_id"], row["object_id"]), []).append(row["fragment"])
    facts = frame.view.facts.index()
    rows, own = [], {}
    keys = now.keys() | previous.keys() | carry.keys()
    if inc is not None:
        keys |= inc["withdrawn"].keys() | inc["reconsider"].keys()
    for scope in sorted(keys):
        old, new = previous.get(scope), now.get(scope)
        present, was = _active(new), _active(old)
        held = carry.pop(scope, None)
        if inc is not None:
            # 独立前后全量核对核心生命周期，不从增量更新后的状态反推期望。
            if was and not present and scope not in inc["withdrawn"]:
                own.setdefault(scope, []).append(dict(reason="missing_withdrawal", field="withdrawn"))
            if not (was and not present) and scope in inc["withdrawn"]:
                own.setdefault(scope, []).append(dict(reason="extra_withdrawal", field="withdrawn"))
            if present and not _equal(old, new) and scope not in inc["reconsider"]:
                own.setdefault(scope, []).append(dict(reason="missing_reconsideration", field="reconsider"))
            if not present and scope in inc["reconsider"]:
                own.setdefault(scope, []).append(dict(reason="extra_reconsideration", field="reconsider"))
        if present:
            state = new["execution"]
            if held:
                transition, why = "REFINED", "scope_coverage_restored"
            elif not was:
                transition = "REGISTERED"
                why = "scope_reentered" if scope in seen else "scope_registered"
            elif not _equal(old, new):
                transition = "WAITING" if state == "WAITING" else "REFINED"
                why = ("waiting_for_inputs" if state == "WAITING" else
                       "inputs_resolved" if old["execution"] == "WAITING" else "activation_changed")
            elif inc is not None and scope in inc["reconsider"]:
                transition, why = "RECONSIDERED", "committed_reconsideration"
            else:
                transition, why = "UNCHANGED", "same_activation"
            seen.add(scope)
            key = new["rule_id"], new["object_id"], new["fragment_id"]
            rows.append(_scope_row(scope, new, state, transition, why, gap.get(scope),
                                   tuple(sorted(issue_index.get(key, ()))), _missing(new, visible_inputs)))
        elif was or held:
            prior = old if was else held
            why = _loss(prior, frame, new, current_rule_ids, outside, subjects, facts, undetermined)
            if why == "scope_coverage_unknown":
                carry[scope] = prior
                rows.append(_scope_row(scope, prior, "UNKNOWN",
                                       "UNCHANGED" if held else "WAITING", why))
            else:
                rows.append(_scope_row(scope, prior, "INACTIVE", "WITHDRAWN", why))
        elif new is not None:
            key = new["rule_id"], new["object_id"], new["fragment_id"]
            rows.append(_scope_row(scope, new, "NOT_APPLICABLE", "NOT_APPLICABLE",
                                   new.get("reason", "not_applicable"),
                                   issues=tuple(sorted(issue_index.get(key, ())))))
    return rows, own, now


def _unknown(reason):
    return dict(status="UNKNOWN", reason=reason, initial=None, steps=(), first_deviations=())


def replay(log: EventLog, frames: tuple[Frame, ...], *, authority: Authority,
           observed: tuple[Observation, ...] = ()):
    """回放到已授权的当前域头，不接受缺版后拼接，也不修改日志。

    initial 单列，不把初始 View 伪作提交。steps 按项目全局事件序号排列，
    只输出选定域（另一个域的事件不算跳号）。first_deviations 指实际可对账的
    首次逐 scope 偏差；无历史记录或绑定错误有显式状态，不代表无偏差。
    行的 READY 仅指激活输入就绪；无 coverage_gap 不签发 PASS。
    """
    if (type(log) is not EventLog or type(authority) is not Authority
            or type(frames) is not tuple or any(type(f) is not Frame for f in frames)
            or type(observed) is not tuple or any(type(o) is not Observation for o in observed)):
        raise ValueError("需要 EventLog、规范帧、可选观察和可信授权")
    try:
        verified = EventLog.loads(log.dumps(), expected=authority.log_checkpoint)
        head = verified.head(authority.domain)
    except (KeyError, ValueError, TypeError, RecursionError):
        return _unknown("event_chain_unverified")
    if (head.project_id, head.revision) != (authority.project_id, authority.head_revision):
        return _unknown("head_outside_authority")
    events = tuple(e for e in verified.events if e.after.snapshot_kind == authority.domain)
    snapshots = (events[0].before if events else head,) + tuple(e.after for e in events)
    if len(frames) != len(snapshots) or len(frames) != len(authority.frame_sha256):
        return _unknown("frame_coverage_incomplete")
    try:
        compatible = all(f.view.facts == snapshot and f.fingerprint == anchor
                         for f, snapshot, anchor in zip(frames, snapshots, authority.frame_sha256))
    except (TypeError, ValueError, RecursionError):
        compatible = False
    if not compatible:
        return _unknown("frame_binding_mismatch")
    observations = {o.event_id: o.report for o in observed}
    if len(observations) != len(observed) or observations.keys() - {e.event_id for e in events}:
        return _unknown("observation_not_on_authorized_chain")

    scopes, visible = set(authority.scopes), set(authority.visible_inputs)
    carry, seen, first, steps = {}, set(), {}, []
    try:
        start = frames[0]
        full = rules.stage_full(start.view, start.catalog, exceptions=start.exceptions,
                                receipts=start.receipts)
        rows, _, previous = _step(full, {}, start, None, scopes, visible, carry, seen)
        initial = dict(revision=start.view.facts.revision, rows=tuple(rows))
        for event, before, after in zip(events, frames, frames[1:]):
            committed = rules.committed(event, before.view, after.view, after.catalog,
                                        exceptions=after.exceptions, previous_rules=before.catalog,
                                        previous_exceptions=before.exceptions)
            full = rules.stage_full(after.view, after.catalog, exceptions=after.exceptions,
                                    receipts=after.receipts, incremental=committed)
            expected = {k: _rows(committed, k, scopes) for k in _CHANNELS}
            rows, own, now = _step(full, previous, after, expected, scopes, visible, carry, seen)
            for item in full["drift"]:
                scope = item.get("scope")
                if scope in scopes:
                    own.setdefault(scope, []).append(dict(reason=item["reason"], field="activations"))
            recorded, observation = _compare_record(observations.get(event.event_id), committed,
                                                    expected, scopes)
            if observation == "WRONG_EVENT_BINDING":
                recorded = {s: [dict(reason="recorded_binding_mismatch", field="binding")]
                            for s in previous.keys() | now.keys() | {row["scope"] for row in rows}}
            deviations = tuple(dict(scope=s, reasons=(*own.get(s, ()), *recorded.get(s, ())))
                               for s in sorted(own.keys() | recorded.keys()))
            for item in deviations:
                first.setdefault(item["scope"], dict(sequence=event.sequence,
                                                     event_id=event.event_id,
                                                     revision=event.after.revision, **item))
            steps.append(dict(sequence=event.sequence, event_id=event.event_id,
                              parent_revision=event.before.revision, revision=event.after.revision,
                              observation=observation, rows=tuple(rows), deviations=deviations))
            previous = now
    except (TypeError, ValueError, RecursionError):
        # 上游验证的诊断可能带未授权来源或规则名；本服务不转发。
        return _unknown("rule_replay_unavailable")
    return dict(status="REPLAYED", project_id=authority.project_id, domain=authority.domain,
                head_revision=authority.head_revision, initial=initial, steps=tuple(steps),
                first_deviations=tuple(first[k] for k in sorted(first)))
