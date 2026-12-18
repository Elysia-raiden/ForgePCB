"""Y04/Y07：已提交工程的范围级证据变化说明，不接收自报规则或改队列。

可信本地调用方独立固定事件日志检查点、前后权威目录，并提供有权查阅的
规范工程输入和原始签收回执。摘要不是来源认证。本模块不查路径、执行检查、
引用旧回执、写日志、批准工程，或把原始证据内容放进返回值。
"""
from collections import defaultdict

from . import rule_inputs
from .events import EngineeringEvent, EventLog
from .project import digest
from .receipts import assess_evidence


def _sha(value):
    return type(value) is str and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def _active(plan):
    return {row["scope"]: row for row in plan["activations"] if row["applicability"] != "NOT_APPLICABLE"}


def _key(row):
    return row["check_id"], row["scope"]


def _index_receipts(receipts):
    by_check = defaultdict(list)
    for result in receipts:
        by_check[result.key].append(result)
    return by_check


def _evidence(stage, row, receipts, gaps):
    if row is None:
        return None
    reports = receipts.get(_key(row), ())
    revision, expected = stage["revision"], row["input_hash"]
    exact = [report for report in reports if report.revision == revision
             and expected is not None and report.input_hash == expected]
    assessments = [assess_evidence(r, revision=revision, key=_key(row), input_hash=expected) for r in exact]
    # 一个真实、匹配的 FAIL 不会因缺部分覆盖或同时出现冲突回执变成 PASS。
    # 必检仍以 stage_full 门槛为准；歧义不代表已完成验证。
    fail = any(a.effective_verdict == "FAIL" for a in assessments)
    one = assessments[0] if len(assessments) == 1 else None
    stage_gap = gaps.get(_key(row))
    if row["missing"] or expected is None:
        reason = "waiting_for_inputs"
    elif len(exact) > 1:
        reason = "ambiguous_receipt"
    elif not exact:
        reason = "stale_receipt" if reports else "missing_receipt"
    else:
        reason = one.reason
    return dict(verdict="FAIL" if fail else one.effective_verdict if one else "UNKNOWN",
                evidence_current=one is not None and one.effective_verdict in ("PASS", "FAIL")
                and (stage_gap is None or (row["hard"] and fail and stage_gap == "receipt_fail")),
                reason=stage_gap or reason, coverage=one.coverage if one else "UNKNOWN",
                ignored_wrong_binding=len(reports) - len(exact))


def _location(row):
    if row is None:
        return None
    return {key: row[key] for key in ("check_id", "scope", "rule_id", "version", "source", "object_id",
                                      "fragment_id", "mode", "domain", "hard", "input_hash", "applicability",
                                      "missing")}


def _exception_origins(prior, current, old, new, changed_grants):
    old_ids = set(old["exceptions"]) if old else set()
    new_ids = set(new["exceptions"]) if new else set()
    identities = sorted((old_ids ^ new_ids) | ((old_ids | new_ids) & changed_grants))

    def item(plan, token, applied):
        if token not in plan:
            return None
        row = plan[token]
        return dict(source=row["source"], revision=row["revision"], reason=row["reason"], applied=applied)

    return tuple(dict(grant_id=token, before=item(prior, token, token in old_ids),
                      after=item(current, token, token in new_ids)) for token in identities)


def _delivery(data, catalog, exceptions, mode, receipts, actual, supplied, authorized_scopes):
    """全量对账之外，再核对真实事件的重验/撤销差分。送达件不当现行目录。"""
    if supplied is None:
        return "NOT_SUPPLIED", None, ()
    if type(supplied) is not dict or supplied.get("event_id") != actual["event_id"]:
        return "UNKNOWN", "BLOCKED", (dict(reason="delivery_event_mismatch"),)
    try:
        checked = rule_inputs.stage_full(data, catalog, mode=mode, exceptions=exceptions,
                                        receipts=receipts, incremental=supplied)
        drift = [{k: row[k] for k in ("reason", "field", "scope") if k in row and
                  (k != "scope" or row[k] in authorized_scopes)} for row in checked["drift"]]
        for field in ("reconsider", "withdrawn", "invalidated"):
            expected = {r["scope"]: r for r in actual[field]}
            rows = supplied.get(field)
            if field not in supplied and expected:
                drift.extend(dict(reason="delivery_diff_missing", field=field, scope=scope)
                             for scope in sorted(expected))
                continue
            if (type(rows) is not list or any(type(row) is not dict or type(row.get("scope")) is not str
                                             for row in rows)
                    or len({row["scope"] for row in rows}) != len(rows)):
                drift.append(dict(reason="delivery_diff_missing_or_ambiguous", field=field))
                continue
            offered = {r["scope"]: r for r in rows}
            for scope in sorted(expected.keys() | offered.keys()):
                if digest(expected.get(scope)) == digest(offered.get(scope)):
                    continue
                why = ("missing" if scope not in offered else "extra" if scope not in expected else "changed")
                location = dict(scope=scope) if scope in authorized_scopes else {}
                drift.append(dict(reason="delivery_diff_" + why, field=field, **location))
        for field in ("observe_ids", "changed_ids", "full_recheck", "rule_changes", "exception_changes"):
            if digest(supplied.get(field)) != digest(actual[field]):
                drift.append(dict(reason="delivery_diff_changed", field=field))
    except (TypeError, ValueError, RecursionError):
        return "UNKNOWN", "BLOCKED", (dict(reason="delivery_format_unverified"),)
    return ("DRIFT" if drift else "MATCH", "BLOCKED" if drift else checked["gate"], tuple(drift))


def explain(log, event, before, after, catalog, *, expected_checkpoint, previous_catalog_hash,
            current_catalog_hash, mode=None, previous_mode=None, exceptions=(), previous_catalog=None,
            previous_exceptions=None, prior_receipts=(), current_receipts=(), delivered_incremental=None):
    """按真实前后 scope 区分未变、重验、撤销及漏投。

    未变的历史证据可解释“为何输入未失效”，不能当作当前检查通过。只有
    同版/同检查/同范围/同输入的已签收有效证据才可表为当前。目录摘要和
    检查点必须由可信控制端独立固定，不由请求或递交的增量回包提取。
    """
    if (type(log) is not EventLog or type(event) is not EngineeringEvent
            or not all(_sha(s) for s in (expected_checkpoint, previous_catalog_hash, current_catalog_hash))
            or log.checkpoint != expected_checkpoint):
        raise ValueError("未核实的提交日志或独立目录绑定")
    old_catalog = catalog if previous_catalog is None else previous_catalog
    old_grants = exceptions if previous_exceptions is None else previous_exceptions
    old_mode = mode if previous_mode is None else previous_mode
    actual = rule_inputs.committed(log, event, before, after, catalog, mode=mode, previous_mode=previous_mode,
                                   exceptions=exceptions, previous_rules=previous_catalog,
                                   previous_exceptions=previous_exceptions)
    prior = rule_inputs.stage_full(before, old_catalog, mode=old_mode, exceptions=old_grants,
                                   receipts=prior_receipts)
    current = rule_inputs.stage_full(after, catalog, mode=mode, exceptions=exceptions,
                                     receipts=current_receipts, incremental=actual)
    if (prior["catalog_hash"], current["catalog_hash"]) != (previous_catalog_hash, current_catalog_hash):
        raise ValueError("规则或例外与独立固定目录不一致")
    if current["drift"]:
        raise ValueError("当前完整规则与真实增量不一致")

    old_rows, new_rows = _active(prior), _active(current)
    uncertain = defaultdict(set)
    for row in new_rows.values():
        if row["applicability"] == "UNDETERMINED":
            uncertain[row["rule_id"], row["mode"]].add(row["object_id"])
    all_scopes = old_rows.keys() | new_rows.keys()
    delivery, delivery_gate, drift = _delivery(after, catalog, exceptions, mode, current_receipts, actual,
                                               delivered_incremental, all_scopes)
    mismatches = defaultdict(list)
    for item in drift:
        if "scope" in item:
            mismatches[item["scope"]].append({k: v for k, v in item.items() if k != "scope"})
    old_index, new_index = _index_receipts(prior_receipts), _index_receipts(current_receipts)
    old_gaps, new_gaps = ({_key(row): row["reason"] for row in report["gaps"]} for report in (prior, current))
    reconsider, invalidated, withdrawn = ({row["scope"] for row in actual[k]}
                                          for k in ("reconsider", "invalidated", "withdrawn"))
    changed_rules = {row["rule_id"] for row in actual["rule_changes"]}
    changed_grants = {row["grant_id"] for row in actual["exception_changes"]}
    old_waivers, new_waivers = ({r["grant_id"]: r for r in p["exceptions"]} for p in (prior, current))
    touched = set(actual["observe_ids"])
    rows = []
    for scope in sorted(all_scopes):
        old, new = old_rows.get(scope), new_rows.get(scope)
        previous_evidence, current_evidence = (_evidence(prior, old, old_index, old_gaps),
                                               _evidence(current, new, new_index, new_gaps))
        reasons = []
        unknown_scope = False
        if scope in withdrawn:
            unknown_objects = uncertain.get((old["rule_id"], old["mode"]), ())
            unknown_scope = None in unknown_objects or old["object_id"] in unknown_objects
            reasons.append("scope_observation_unknown" if unknown_scope else "scope_withdrawn")
        if old is None:
            reasons.append("new_scope")
        if (new or old)["rule_id"] in changed_rules:
            reasons.append("rule_catalog_changed")
        waivers = _exception_origins(old_waivers, new_waivers, old, new, changed_grants)
        if waivers:
            reasons.append("applied_exception_changed")
        if scope in invalidated:
            reasons.append("prior_input_invalidated")
        affected_roots = tuple(sorted({root for row in (old, new) if row
                                       for root in (row["object_id"], *row["required_inputs"])} & touched))
        if affected_roots:
            reasons.append("observed_dependency_changed")
        if actual["full_recheck"] and new is not None:
            reasons.append("dependency_coverage_unknown")
        if scope in reconsider:
            reasons.append("scope_reconsidered")
        same_input = (old is not None and new is not None and old["input_hash"] is not None
                      and old["input_hash"] == new["input_hash"] and _key(old) == _key(new))
        unchanged = same_input and scope not in reconsider
        if new is None:
            disposition = "RECHECK" if unknown_scope else "WITHDRAWN"
        elif not current_evidence["evidence_current"]:
            disposition = "RECHECK"
        elif (unchanged and previous_evidence["evidence_current"]
              and previous_evidence["verdict"] == current_evidence["verdict"]):
            disposition = "CONTINUES"
        else:
            disposition = "CURRENT_EVIDENCE"
        rows.append(dict(scope=scope, disposition=disposition, reasons=tuple(reasons),
                         prior=_location(old), current=_location(new), prior_evidence=previous_evidence,
                         current_evidence=current_evidence, unchanged_input=same_input,
                         affected_roots=affected_roots, exception_sources=waivers,
                         delivery_drift=tuple(mismatches[scope])))

    issues = tuple({k: row[k] for k in ("reason", "rule_id", "source", "object_id", "fragment_id", "blocking")}
                   for row in current["issues"])
    return dict(project_id=current["project_id"], domain=event.after.snapshot_kind, mode=current["mode"],
                previous_revision=prior["revision"], revision=current["revision"], event_id=event.event_id,
                event_sequence=event.sequence, snapshot_hash=current["snapshot_hash"],
                checkpoint=expected_checkpoint, previous_catalog_hash=previous_catalog_hash,
                current_catalog_hash=current_catalog_hash, upstream_gate=current["gate"],
                upstream_status=current["status"], upstream_issues=issues,
                delivery=delivery, delivery_gate=delivery_gate, delivery_drift=drift,
                scopes=tuple(rows), authorizes_action=False)
