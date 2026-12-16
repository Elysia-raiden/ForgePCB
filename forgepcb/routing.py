"""编译指定网络的硬约束并检查已保存板上的直线段。"""
from collections import Counter, defaultdict
import json

from . import board
from .nets import required, unique_object
from .placement import length


def compile_rules(spec, stack, names):
    if set(spec) != {"version", "layers", "rules"} or type(spec["version"]) is not int or spec["version"] != 1:
        raise ValueError("仅支持规则集 v1，检查是否含未知字段")
    if type(spec["layers"]) is not int or spec["layers"] != len(stack):
        raise ValueError("声明的叠层数与启用铜层不符")
    if not isinstance(spec["rules"], list) or not spec["rules"]:
        raise ValueError("规则清单为空")
    rules = {}
    by_net = defaultdict(list)
    for item in spec["rules"]:
        rid = required(item, "id")
        source = required(item, "source")
        if rid in rules or set(item) - {"id", "source", "nets", "min", "max", "allow"}:
            raise ValueError(f"{rid}：重复规则或未知字段")
        select = item["nets"]
        if select == "*":
            selected = names
        elif isinstance(select, list) and select and all(isinstance(n, str) for n in select):
            selected = set(select)
            if len(selected) != len(select) or selected - names:
                raise ValueError(f"{rid}：重复或未命中直线段的网络 {sorted(selected - names)[:5]}")
        else:
            raise ValueError(f"{rid}：nets 应为 * 或网络名数组")
        if not selected or not set(item).intersection({"min", "max", "allow"}):
            raise ValueError(f"{rid}：空匹配或缺少约束")
        allowed = item.get("allow", list(range(1, len(stack)+1)))
        if not isinstance(allowed, list) or not allowed or not all(
                type(i) is int and 1 <= i <= len(stack) for i in allowed):
            raise ValueError(f"{rid}：物理层序号无效")
        bounds = {k: length(item[k]) for k in ("min", "max") if k in item}
        if any(v <= 0 for v in bounds.values()):
            raise ValueError(f"{rid}：线宽应为正")
        rules[rid] = {"source": source, "allowed": set(allowed), **bounds}
        for net in selected:
            by_net[net].append(rid)
    compiled = {}
    for net, ids in by_net.items():
        active = [rules[k] for k in ids]
        layers = set.intersection(*(rule["allowed"] for rule in active))
        lo = max((r["min"] for r in active if "min" in r), default=None)
        hi = min((r["max"] for r in active if "max" in r), default=None)
        compiled[net] = {"rules": ids, "allow": sorted(layers), "min_nm": lo, "max_nm": hi,
                         "conflict": not layers or (lo is not None and hi is not None and lo > hi)}
    return compiled, {k: v["source"] for k, v in rules.items()}


def audit(pcb, spec, limit=5):
    names = {trace.net for trace in pcb.traces}
    limits, sources = compile_rules(spec, pcb.copper, names)
    layer_order = {key: i for i, key in enumerate(pcb.copper, 1)}
    failures = Counter()
    samples = defaultdict(list)
    checked = Counter()

    def finding(kind, net, trace=None):
        failures[kind] += 1
        if len(samples[kind]) < limit:
            detail = {"net": net, "constraint": limits[net]}
            if trace:
                detail.update(line=trace.line, id=trace.key, physical_layer=layer_order[trace.layer],
                              width_nm=str(trace.width_nm))
            samples[kind].append(detail)

    for net in sorted(limits):
        if limits[net]["conflict"]:
            finding("conflict", net)
    for t in pcb.traces:
        rule = limits.get(t.net)
        if not rule or rule["conflict"]:
            continue
        checked[t.net] += 1
        if layer_order[t.layer] not in rule["allow"]:
            finding("layer", t.net, t)
        if rule["min_nm"] is not None and t.width_nm < rule["min_nm"]:
            finding("too_narrow", t.net, t)
        if rule["max_nm"] is not None and t.width_nm > rule["max_nm"]:
            finding("too_wide", t.net, t)
    missing = names - limits.keys()
    status = "FAIL" if failures else "UNKNOWN" if missing or pcb.unsupported else "PASS"
    return {"status": status, "scope": "named_copper_lines", "copper_ids": pcb.copper,
            "lines": len(pcb.traces), "checked_lines": sum(checked.values()),
            "traced_nets": len(names), "checked_nets": len(checked), "vias_not_checked": pcb.vias,
            "unmatched_nets": len(missing), "unmatched_sample": sorted(missing)[:limit],
            "unsupported": len(pcb.unsupported), "unsupported_lines": pcb.unsupported[:limit],
            "violations": dict(failures), "sample": dict(samples), "sources": sources}


def check(path, rules, limit):
    spec = json.loads(rules.read_bytes(), object_pairs_hook=unique_object)
    return audit(board.load(path), spec, limit)
