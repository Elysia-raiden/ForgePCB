"""T04/Y06：说明规则编译器已经观察到的区间和冲突，不做新的工程裁决。

输入是可信的当前规则投影及目录；入口直接调用规则编译器，不消费外部
自报的冲突清单。范围只表示已确认的约束交集，不证明实际几何或授予写权。
"""
from collections import defaultdict

from . import rules


def _group(row):
    return row["object_id"], row["fragment_id"], row["metric"], row["unit"]


def _location(row):
    fragment = row.get("fragment", {})
    return dict(scope=row["scope"], rule_id=row["rule_id"], version=row["version"], source=row["source"],
                object_id=row["object_id"], fragment_id=row["fragment_id"], region=fragment.get("region"),
                layer=fragment.get("layer"), metric=row["metric"], unit=row["unit"], hard=row["hard"],
                applicability=row["applicability"], missing=tuple(row["missing"]))


def _grant(row):
    return {k: row[k] for k in ("grant_id", "source", "revision", "mode", "rule_id", "rule_version",
                                "object_id", "region", "layer", "interval", "max_length_nm", "length_nm", "reason")}


def _endpoint(bound, side, active_rules, grants):
    threshold = bound[side]
    result = []
    for source in bound[side + "_sources"]:
        row = active_rules[source["rule_id"]]
        if (row["version"], row["source"], row["interval"][side]) != (
                source["version"], source["source"], threshold):
            raise ValueError("编译器区间端点的证据无法对账")
        result.append(_location(row) | dict(side=side, threshold=threshold, effective_rule_interval=row["interval"],
                                            applied_exceptions=tuple(grants[g] for g in row["exceptions"])))
    return tuple(result)


def _explain(report):
    activations = report["activations"]
    grants = {row["grant_id"]: _grant(row) for row in report["exceptions"]}
    grants_at = defaultdict(list)
    for row in grants.values():
        grants_at[row["rule_id"], row["object_id"]].append(row)

    groups, unresolved = defaultdict(dict), defaultdict(list)
    inactive, advisory = [], []
    locations = {}
    for row in activations:
        location = _location(row)
        if row["applicability"] == "NOT_APPLICABLE":
            inactive.append(location | dict(reason=row["reason"]))
            continue
        if not row["hard"]:
            advisory.append(location | dict(observed_interval=row["interval"], execution=row["execution"]))
            continue
        key = _group(row)
        if row["missing"] or row["applicability"] == "UNDETERMINED":
            unresolved[key].append(location)
        if row["fragment_id"] is not None:
            groups[key][row["rule_id"]] = row
            locations[row["rule_id"], row["object_id"], row["fragment_id"]] = key

    # 仅按编译器的真实问题分类；不要从非空的部分交集反推全局通过。
    empty, incomplete = set(), set()
    for issue in report["issues"]:
        if issue["reason"] not in ("empty_intersection", "incomplete_interval"):
            continue
        key = locations[issue["rule_id"], issue["object_id"], issue["fragment_id"]]
        (empty if issue["reason"] == "empty_intersection" else incomplete).add(key)
    intersections = {_group(row): row for row in report["intersections"]}

    windows = []
    for key in sorted(groups):
        obj, fragment_id, metric, unit = key
        active_rules = groups[key]
        fragment = next(iter(active_rules.values()))["fragment"]
        region, layer = fragment["region"], fragment["layer"]
        relevant_grants = []
        for rule_id, row in active_rules.items():
            for grant in grants_at[rule_id, obj]:
                # 此处只定位已报告的例外，不重新判定其是否适用。
                if ((region is None or region == grant["region"])
                        and (layer is None or layer == grant["layer"])):
                    # 重叠例外虽被列为候选，编译器未取任何一个替代区间。
                    applied = row["exceptions"] == [grant["grant_id"]]
                    relevant_grants.append(grant | dict(applied=applied))
        # 无片区的缺口是尚未观察到的覆盖，不伪造它属于任一已知片区。
        pending = tuple(unresolved.get(key, ()))
        pending_grant = any(grant["reason"] == "exception_coverage_unknown" for grant in relevant_grants)
        bound = intersections.get(key)
        lower = _endpoint(bound, "lower", active_rules, grants) if bound else ()
        upper = _endpoint(bound, "upper", active_rules, grants) if bound else ()
        observed = dict(lower=bound["lower"], upper=bound["upper"]) if bound else None
        witness, effective = None, None
        if key in empty:
            if not lower or not upper or observed["lower"] <= observed["upper"]:
                raise ValueError("编译器空交集缺少可核对的端点")
            status = "CONFLICT"
            # 一对真实紧端点就能证成矛盾；不声称枚举了全局最小集。
            witness = dict(lower=lower[0], upper=upper[0], kind="conflicting_endpoint_pair")
        elif not bound or pending or pending_grant or key in incomplete:
            status = "UNKNOWN"
        else:
            status, effective = "RANGE", observed
        windows.append(dict(object_id=obj, fragment_id=fragment_id, region=region, layer=layer,
                            metric=metric, unit=unit, status=status, effective_range=effective,
                            observed_bounds=observed, lower_sources=lower, upper_sources=upper,
                            witness=witness, pending=pending, exceptions=tuple(relevant_grants)))
    gaps = tuple(location for entries in unresolved.values() for location in entries)
    return dict(entry=report["entry"], project_id=report["project_id"], revision=report["revision"],
                mode=report["mode"], snapshot_hash=report["snapshot_hash"], catalog_hash=report["catalog_hash"],
                upstream_status=report["status"], upstream_gate=report.get("gate"),
                windows=tuple(windows), not_applicable=tuple(inactive), coverage_gaps=gaps,
                advisory=tuple(advisory), exception_observations=tuple(grants.values()),
                upstream_issues=tuple(report["issues"]), receipt_gaps=tuple(report.get("gaps", ())),
                drift=report.get("drift"), authorizes_write=False)


def precheck(view, catalog, *, exceptions=()):
    """投影真实候选预检；未进行实际规则验证。"""
    return _explain(rules.precheck(view, catalog, exceptions=exceptions))


def stage_full(view, catalog, *, exceptions=(), receipts=(), incremental=None):
    """投影真实全量裁决；保留证据缺口及原门禁，即使已有可行区间。"""
    return _explain(rules.stage_full(view, catalog, exceptions=exceptions, receipts=receipts,
                                     incremental=incremental))
