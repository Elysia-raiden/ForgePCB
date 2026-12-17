"""R10b 冻结前对账：独立重建应检项、验证两条流水的原始回执及分页。

本模块不执行检查器、不打开文件、不冻结或解禁。可信调用方提供真实执行身份、
派生链和已核验的产物摘要，并切勿以合成对账替代工具或实物验收。
"""
from collections import Counter, defaultdict
from dataclasses import dataclass
import re

from .project import digest
from .receipts import CheckResult, ReceiptLog, SEVERITY, Usage, assess_evidence
from .rules import stage_full


MAX_CHECKS = 1024
MAX_FINDINGS = 4096
STANDARD_ARTIFACTS = ("source_snapshot", "worktree_scene", "independent_readback",
                      "coverage_matrix", "execution_ledger")


def _sha(value):
    return type(value) is str and bool(re.fullmatch(r"[0-9a-f]{64}", value))


def _text(value):
    return type(value) is str and bool(value.strip()) and value.strip().upper() != "UNKNOWN"


@dataclass(frozen=True)
class Scope:
    project: str
    revision: str
    snapshot_hash: str
    scene_hash: str
    mode: str
    plan_hash: str
    generation: int


def _scope(view, plan, scene_hash, generation):
    if not _sha(scene_hash) or type(generation) is not int or generation < 1:
        raise ValueError("需明确现场摘要及当前代次")
    return Scope(view.facts.project_id, view.facts.revision, view.facts.fingerprint,
                 scene_hash, view.mode, digest(plan), generation)


def scope_for(view, rules, *, scene_hash, generation, exceptions=()):
    """绑定版本、工况、原始快照、现场和规则；任何一项变化都需要重新对账。"""
    return _scope(view, stage_full(view, rules, exceptions=exceptions), scene_hash, generation)


@dataclass(frozen=True)
class Observation:
    receipt: CheckResult
    objects: tuple[str, ...]
    margin: int | None  # 当前激活规则单位下的未舍入值；包括通过项，不以零代替未测
    source: str  # 此次或被有效复用的执行原始记录定位


@dataclass(frozen=True)
class Run:
    scope: Scope
    path: str  # incremental / full；全检不能复用增量输出
    run_id: str
    reviewer: str
    driver_version: str
    lineage: tuple[str, ...]
    observations: tuple[Observation, ...]
    pages: tuple[dict, ...]
    usage: tuple[Usage, ...]  # 按发生顺序列全部尝试（含失败/救援），不是回执计量再相加
    evidence_class: str = "synthetic"  # synthetic / tool_verified
    open_work: tuple[tuple[str, str], ...] = ()
    unresolved: tuple[str, ...] | None = None  # 调用方提供仍适用的历史问题；None 表示未对账


@dataclass(frozen=True)
class Artifact:
    kind: str
    scope: Scope
    reference: str
    version: str
    recorded_sha256: str
    observed_sha256: str
    evidence_class: str = "synthetic"


def receipt_pages(revision, required, receipts, *, limit=5):
    """从完整原始回执生成首屏及同一只读回执投影；不收仅有摘要的执行结果。"""
    receipts = tuple(receipts)
    if (len(receipts) > MAX_CHECKS
            or sum(len(r.findings) for r in receipts) > MAX_FINDINGS):
        raise ValueError("超出本次对账上限")
    log = ReceiptLog(revision, required)
    for receipt in sorted(receipts, key=lambda r: r.key):
        log.record(receipt)
    # R10a 每页都会重新计算快照摘要；对账固定全量第一页，其余可按绑定游标按需读。
    return log.page(limit=limit), log


def _findings(receipt):
    # 证据定位允许不同，身份/严重性/对象/工况/量值必须一致；按集合去重。
    return frozenset((f.finding_id, f.severity, f.objects, f.mode, f.unit, f.margin)
                     for f in receipt.findings)


def _audit(run, expected, check_rows, page_limit, problems):
    labels = (run.path,)
    if run.scope != expected:
        problems.append((*labels, "scope_mismatch"))
    if not all(_text(v) for v in (run.run_id, run.reviewer, run.driver_version)):
        problems.append((*labels, "execution_provenance_missing"))
    if not run.lineage or not all(_text(v) for v in run.lineage):
        problems.append((*labels, "execution_lineage_missing"))
    if (len(run.observations) > MAX_CHECKS
            or sum(len(item.receipt.findings) for item in run.observations) > MAX_FINDINGS):
        problems.append((*labels, "audit_limit"))
        return {}, {}
    current = {}
    refs = defaultdict(set)
    for row in run.observations:
        check = row.receipt
        if check.key not in check_rows:
            problems.append((*labels, "unexpected_check", *check.key))
            continue
        if check.key in current:
            problems.append((*labels, "duplicate_check", *check.key))
            continue
        current[check.key] = row
        planned = check_rows[check.key]
        assessment = assess_evidence(check, revision=expected.revision, input_hash=planned["input_hash"])
        if not _sha(planned["input_hash"]) or assessment.validity == "STALE":
            problems.append((*labels, "stale_or_missing_binding", *check.key))
        if (not _sha(check.output_hash) or not _text(row.source)
                or not check.evidence or not all(_text(r) for r in check.evidence)):
            problems.append((*labels, "receipt_evidence_missing", *check.key))
        if (row.objects != (planned["object_id"],)
                or any(f.mode != expected.mode or planned["object_id"] not in f.objects
                       for f in check.findings)):
            problems.append((*labels, "object_or_mode_coverage", *check.key))
        if type(row.margin) is not int or (assessment.reported_verdict == "PASS" and row.margin < 0):
            problems.append((*labels, "margin_missing_or_inconsistent", *check.key))
        if run.path == "full" and any(ref.startswith("reference:") for ref in check.evidence):
            problems.append((*labels, "full_reused_receipt", *check.key))
        if _text(row.source):
            refs[row.source].add(check.key)
    for key in sorted(check_rows.keys() - current.keys()):
        problems.append((*labels, "missed_check", *key))
    for key in sorted(check_rows.keys() & set(run.open_work)):
        problems.append((*labels, "required_work_open", *key))

    first, log = receipt_pages(expected.revision, check_rows,
                               (row.receipt for row in current.values()), limit=page_limit)
    # 独立从当前原始回执核对严重性和去重覆盖，不以分页返回当权威。
    severities = {}
    for row in current.values():
        r = row.receipt
        if assess_evidence(r, revision=expected.revision).validity == "STALE":
            continue
        for f in r.findings:
            rank = SEVERITY.index(f.severity)
            severities[f.finding_id] = min(rank, severities.get(f.finding_id, rank))
    totals = {s: sum(rank == i for rank in severities.values()) for i,s in enumerate(SEVERITY)}
    size = min(page_limit, len(severities))
    tail = len(severities) - size
    visible = first["items"]
    if (first["totals"] != totals or len(visible) != size or first["omitted"] != tail
            or bool(first["next_cursor"]) != bool(tail)
            or first["omitted_range"] != ((size+1, len(severities)) if tail else None)
            or len({item["finding_id"] for item in visible}) != size
            or any(not item["evidence"] or
                   severities.get(item["finding_id"]) != SEVERITY.index(item["severity"]) for item in visible)
            or sum(item["severity"] == "blocking" for item in visible) != min(totals["blocking"],size)
            or not run.pages or run.pages[0] != first):
        problems.append((*labels, "first_page_mismatch"))
    # 可选续页逐一校验；缺续页不等于缺检查，原始回执和首屏游标已完整对账。
    cursor = first["next_cursor"]
    if len(run.pages) > 2:
        problems.append((*labels, "page_evidence_limit"))
    elif len(run.pages) == 2 and (cursor is None or log.page(limit=page_limit, cursor=cursor) != run.pages[1]):
        problems.append((*labels, "next_page_mismatch"))
    return current, refs


def _ledger(run):
    valid = bool(run.usage) and all(isinstance(u, Usage) for u in run.usage)
    by_category = Counter()
    if valid:
        for u in run.usage:
            by_category[u.category] += u.calls
    known = valid and all(u.cost_micros is not None for u in run.usage)
    return dict(calls_by_category=dict(by_category), count=len(run.usage),
                cost_micros=sum(u.cost_micros for u in run.usage) if known else "UNKNOWN",
                review_class="REGRESSION_ONLY" if by_category["CORE_CHANGE"] else run.evidence_class)


def compare(view, rules, incremental, full, *, scene_hash, generation,
            artifacts=(), extra_artifacts=(), exceptions=(), page_limit=5):
    """只判断同现场的软件支持域是否可提交进一步审核；永不写入/冻结/解禁。

    独立性基于可信记录申报的执行身份、派生链和原始回执；两个同源摘要不构成证明。
    真实工具与必要台架/盲测证据不能从 synthetic 晋级。
    """
    if type(page_limit) is not int or not 1 <= page_limit <= 20:
        raise ValueError("页限需在 1 至 20 条之间")
    plan = stage_full(view, rules, exceptions=exceptions)
    expected = _scope(view, plan, scene_hash, generation)
    rows = {(r["check_id"],r["scope"]): r for r in plan["activations"]
            if r["hard"] and r["applicability"] != "NOT_APPLICABLE"}
    if len(rows) > MAX_CHECKS:
        return dict(state="HOLD", equivalent=False, freeze_authorized=False,
                    problems=(("plan","audit_limit"),))
    issues, blockers = [], []
    if plan["status"] != "COMPILED" or not rows:
        issues.append(("plan","unknown_or_empty"))
    if (incremental.path != "incremental" or full.path != "full"
            or incremental.run_id == full.run_id or incremental.reviewer == full.reviewer
            or set(incremental.lineage) & set(full.lineage)):
        issues.append(("runs","not_independent"))
    inc, i_refs = _audit(incremental, expected, rows, page_limit, issues)
    all_rows, f_refs = _audit(full, expected, rows, page_limit, issues)
    if i_refs.keys() & f_refs.keys():
        issues.append(("runs","shared_output_source"))

    worst = {}
    for label, observations in (("incremental",inc),("full",all_rows)):
        minima = {}
        for key, item in observations.items():
            row = rows[key]
            dimension = row["metric"],row["unit"]
            if type(item.margin) is int:
                minima[dimension] = min(item.margin, minima.get(dimension,item.margin))
        worst[label] = tuple((metric,unit,value) for (metric,unit),value in sorted(minima.items()))
    for key in sorted(inc.keys() & all_rows.keys()):
        a,b = inc[key],all_rows[key]
        p, q = (assess_evidence(row.receipt) for row in (a, b))
        if ((p,a.objects,a.margin,_findings(a.receipt))
                != (q,b.objects,b.margin,_findings(b.receipt))):
            issues.append(("compare","check_or_finding_mismatch",*key))
        if p.effective_verdict != "PASS" or q.effective_verdict != "PASS":
            blockers.append(("quality","not_pass",*key))
    if worst["incremental"] != worst["full"]:
        issues.append(("compare","worst_margin_mismatch"))
    equivalent = not issues
    for run in (incremental, full):
        if not isinstance(run.unresolved, tuple) or any(not _text(v) for v in run.unresolved):
            blockers.append((run.path, "unresolved_history_unverified"))
        elif run.unresolved:
            blockers.append((run.path, "unresolved_findings", *sorted(set(run.unresolved))))

    if {incremental.evidence_class,full.evidence_class} - {"synthetic","tool_verified"}:
        blockers.append(("evidence","invalid_class"))
    evidence_class = "tool_verified" if incremental.evidence_class == full.evidence_class == "tool_verified" else "synthetic"
    required_docs = set(STANDARD_ARTIFACTS) | set(extra_artifacts)
    by_kind = defaultdict(list)
    for art in artifacts:
        by_kind[art.kind].append(art)
    for kind in sorted(required_docs):
        matches = by_kind[kind]
        if (len(matches) != 1 or matches[0].scope != expected
                or not _sha(matches[0].recorded_sha256)
                or matches[0].recorded_sha256 != matches[0].observed_sha256
                or not _text(matches[0].reference) or not _text(matches[0].version)
                or matches[0].evidence_class != evidence_class):
            blockers.append(("artifact","missing_stale_or_unverified",kind))
    accounting = {"incremental":_ledger(incremental), "full":_ledger(full)}
    regression = any(row["review_class"] == "REGRESSION_ONLY" for row in accounting.values())
    if regression:
        blockers.append(("accounting","core_change_regression_only"))
    if not all(row["count"] and row["calls_by_category"] for row in accounting.values()):
        blockers.append(("accounting","attempt_history_missing"))
    comparable = (equivalent and not blockers and evidence_class == "tool_verified"
                  and all(type(row["cost_micros"]) is int for row in accounting.values()))
    return dict(state="CONDITIONAL_SOFTWARE_READY" if equivalent and not blockers else "HOLD",
                equivalent=equivalent, required=tuple(sorted(rows)), problems=tuple(sorted(issues + blockers)),
                worst_margins=worst, accounting=accounting, comparable_cost=comparable,
                freeze_authorized=False, evidence_class=evidence_class,
                not_verified=(("real_tool_coverage",) if evidence_class == "synthetic" else ()) +
                ("cross_domain_freeze","user_freeze_decision","R11_formal_samples","hardware_or_manufacturing"))
