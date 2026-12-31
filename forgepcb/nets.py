"""读取嘉立创双网表，身份、引脚和属性分别比对。"""
from collections import Counter, defaultdict
from dataclasses import dataclass
import json
from hashlib import sha256
from pathlib import Path


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"JSON 键重复：{key}")
        result[key] = value
    return result


@dataclass(frozen=True)
class Part:
    ref: str
    pins: dict[str, str]
    attrs: dict[str, str]


def required(obj, key):
    value = obj[key]
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{key} 缺少有效字符串")
    return value


@dataclass(frozen=True)
class _DuplicateDesignatorFailure:
    designator: str
    # Actual component key, explicit UID, and repeated UID in the visited prefix.
    first: tuple[str, str, bool]
    repeated: tuple[str, str, bool]


def _duplicate_designator_failure(error):
    cause = getattr(error, "_netlist_duplicate_designator", None)
    return cause if type(cause) is _DuplicateDesignatorFailure else None


def parse(raw):
    if raw["version"] != "2.0.0":
        raise ValueError("仅支持 JLCEDA 网表 2.0.0")
    parts, refs = {}, {}
    for key, obj in raw["components"].items():
        props = obj["props"]
        uid, ref = required(props, "Unique ID"), required(props, "Designator")
        previous = refs.get(ref)
        if previous is not None or uid in parts:
            error = ValueError(f"器件身份重复：{ref}；不自动合并")
            if previous is not None:
                previous_key, previous_uid = previous
                # This is the real rejection branch. Do not scan unvisited
                # components (or reinterpret a UID-only failure as a name).
                error._netlist_duplicate_designator = _DuplicateDesignatorFailure(
                    ref, (previous_key, previous_uid, previous_uid == uid),
                    (key, uid, uid in parts))
            raise error
        refs[ref] = (key, uid)
        pins = {}
        for key, pin in obj["pinInfoMap"].items():
            if (not key or pin["number"] != key or not isinstance(pin["net"], str)
                    or (isinstance(key, str) and not key.strip())):
                raise ValueError(f"{ref}.{key} 的引脚标识或网络格式不符")
            pins[key] = pin["net"]
        attrs = {name: props.get(name) for name in
                 ("Device", "Footprint", "Manufacturer Part", "Value", "Add into BOM", "Channel ID")}
        parts[uid] = Part(ref, pins, attrs)
    if not parts or not any(p.pins for p in parts.values()):
        raise ValueError("不能用空网表验证连接")
    return parts


def seal(raw, fingerprint, editor):
    """将本次导出绑定到输入快照。摘要用于发现误混版，不是数字签名。"""
    evidence = dict(fingerprint=fingerprint, editor=editor, schema=1)
    payload = json.dumps([evidence, raw["value"]], ensure_ascii=False, sort_keys=True,
                         separators=(",", ":"), allow_nan=False)
    return evidence | {"sha256": sha256(payload.encode()).hexdigest()}


class EmptyComponents(ValueError):
    """The requested export returned a same-project pair with empty component maps."""


def decode(content, *, diagnose_empty=False):
    raw = json.loads(content, object_pairs_hook=unique_object)
    if type(raw) is not dict or raw.get("ok") is not True:
        raise ValueError("原生网表导出未成功")
    sch, pcb = (raw["value"][k] for k in ("sch", "pcb"))
    if required(sch, "projectId") != required(pcb, "projectId"):
        raise ValueError("原理图与 PCB 不属于同一工程")
    evidence = raw.get("forgepcb")
    if "forgepcb" in raw and evidence != seal(raw, required(evidence, "fingerprint"),
                                              required(evidence, "editor")):
        raise ValueError("导出摘要校验失败，请重新导出")
    if diagnose_empty:
        # An explicitly empty map differs from missing or malformed pin data.
        pair = (("schematic", sch), ("board", pcb))
        empty = [label for label, side in pair if side.get("components") == {}]
        if empty and all(side.get("version") == "2.0.0" for _, side in pair):
            for label, side in pair:
                if label not in empty:
                    parse(side)  # reject an invalid peer before surfacing DRC
            raise EmptyComponents("不能用空网表验证连接：器件清单为空 " + ", ".join(empty))
    return parse(sch), parse(pcb), evidence


def load(path: Path):
    return decode(path.read_bytes())[:2]


def stats(parts):
    counts = Counter(n for part in parts.values() for n in part.pins.values())
    return dict(parts=len(parts), pins=sum(counts.values()), unnamed=counts[""],
                nets=len(counts) - int("" in counts))


def _review_field(record, key, kind, where):
    location = f"{where}.{key}"
    if key not in record:
        raise ValueError(f"原生 DRC/飞线证据 UNKNOWN：缺少 {location}")
    value = record[key]
    if type(value) is not kind:
        expected = {dict: "对象", list: "数组", bool: "布尔值", int: "非负整数"}[kind]
        raise ValueError(f"原生 DRC/飞线证据 UNKNOWN：{location} 必须是{expected}")
    return value


def _review_drc(drc, side):
    check = _review_field(drc, side, dict, "drc")
    passed = _review_field(check, "pass", bool, f"drc.{side}")
    issues = _review_field(check, "issues", list, f"drc.{side}")
    return passed and not issues


def _review_ratlines(drc):
    lines = _review_field(drc, "ratlines", dict, "drc")
    items = _review_field(lines, "items", list, "drc.ratlines")
    more = _review_field(lines, "hasMore", bool, "drc.ratlines")
    for i, row in enumerate(items):
        if type(row) is not dict or not row:
            raise ValueError(f"原生 DRC/飞线证据 UNKNOWN：drc.ratlines.items[{i}] 必须是非空飞线记录")
    empty_total = True
    if "total" in lines:
        total = _review_field(lines, "total", int, "drc.ratlines")
        if total < 0:
            raise ValueError("原生 DRC/飞线证据 UNKNOWN：drc.ratlines.total 必须是非负整数")
        # An optional query-wide count must cover this page and at least one
        # further row if promised; without an offset it need not equal either bound.
        minimum = len(items) + int(more)
        if total < minimum:
            reason = ("为零但当前页或下一页仍有飞线证据" if total == 0
                      else f"{total} 小于分页证据下限 {minimum}")
            raise ValueError(f"原生 DRC/飞线证据 UNKNOWN：drc.ratlines.total {reason}")
        empty_total = total == 0
    return not items and not more and empty_total


def review(drc):
    """Review raw DRC and ratline evidence; malformed data is not a rule failure."""
    if type(drc) is not dict:
        raise ValueError("原生 DRC/飞线证据 UNKNOWN：drc 必须是对象")
    result = {side: _review_drc(drc, side) for side in ("schematic", "layout")}
    result["zero_ratlines"] = _review_ratlines(drc)
    result["status"] = "PASS" if all(result.values()) else "FAIL"
    return result


def review_domains(drc):
    """Read independent fields of the same observation; None means unverified.

    This is diagnostic only: partial results cannot replace strict review
    for sealing or admitting a candidate.
    """
    result = {}
    for key, check in (("schematic", lambda: _review_drc(drc, "schematic")),
                       ("layout", lambda: _review_drc(drc, "layout")),
                       ("zero_ratlines", lambda: _review_ratlines(drc))):
        try:
            result[key] = check() if type(drc) is dict else None
        except ValueError:
            result[key] = None
    values = result.values()
    result["status"] = ("FAIL" if False in values else "UNKNOWN" if None in values else "PASS")
    return result


def review_empty_export(drc):
    """Only on rejected empty exports: unusable rows cannot establish a failure."""
    if type(drc) is not dict:
        return review_domains(drc)
    retained = drc.copy()
    for side in ("schematic", "layout"):
        check = drc.get(side)
        if type(check) is not dict or check.get("pass") is not True:
            continue  # An explicit false is evidence independently of row details.
        issues = check.get("issues")
        if type(issues) is list and issues and not any(
                type(row) is dict and any(type(row.get(k)) is str and row[k].strip()
                                          for k in ("rule", "ruleName", "name", "errorType"))
                for row in issues):
            del retained[side]  # unknown, not an empty passing array
    return review_domains(retained)


def groups(parts):
    nets = defaultdict(set)
    for uid, part in parts.items():
        for key, net in part.pins.items():
            if net:
                nets[net].add((uid, key))
    return {frozenset(ends): name for name, ends in nets.items()}


def _property_differs(left, right):
    # Preserve ordinary value equality; Python treats bools as numbers even
    # within equal JSON containers. Only this attribute comparison is stricter.
    if left != right:
        return True
    pending = [(left, right)]
    while pending:
        a, b = pending.pop()
        if ((type(a) is bool and type(b) in (int, float))
                or (type(b) is bool and type(a) in (int, float))):
            return True
        if type(a) is list and type(b) is list:
            pending.extend(zip(a, b))
        elif type(a) is dict and type(b) is dict:
            pending.extend((a[key], b[key]) for key in a)
    return False


def _changes_with_uid(a, b):
    for uid in sorted(a.keys() - b.keys()):
        yield "removed", a[uid].ref, None
    for uid in sorted(b.keys() - a.keys()):
        yield "added", b[uid].ref, None
    old, new = groups(a), groups(b)
    old_names = {name: key for key, name in old.items()}
    new_names = {name: key for key, name in new.items()}
    renames = {name: new[key] for key, name in old.items()
               if key in new and new[key] != name
               and (new[key] not in old_names or old_names[new[key]] == key)
               and (name not in new_names or new_names[name] == key)}
    for before, after in sorted(renames.items()):
        yield "net_rename", [before, after], None
    for uid in sorted(a.keys() & b.keys(), key=lambda i: b[i].ref):
        x, y = a[uid], b[uid]
        if x.ref != y.ref:
            yield "ref_rename", [x.ref, y.ref], uid
        for field in x.attrs:
            left, right = x.attrs[field], y.attrs[field]
            if _property_differs(left, right):
                yield "property", [y.ref, field, left, right], uid
        for pin in sorted(x.pins.keys() | y.pins.keys()):
            left, right = x.pins.get(pin), y.pins.get(pin)
            if left != right and not (left in renames and renames[left] == right):
                yield "pin", [y.ref, pin, left, right], uid


def changes(a, b):
    """按稳定 ID 对应器件；只有完整端点集相同才认定纯改名。"""
    for kind, detail, _ in _changes_with_uid(a, b):
        yield kind, detail


def compare(a, b, limit=5):
    totals = Counter()
    sample = defaultdict(list)
    pin_ids = []
    ref_rename_ids = []
    property_ids = []
    for kind, detail, uid in _changes_with_uid(a, b):
        totals[kind] += 1
        if len(sample[kind]) < limit:
            sample[kind].append(detail)
            if kind == "pin":
                pin_ids.append(uid)
            elif kind == "ref_rename":
                ref_rename_ids.append(uid)
            elif kind == "property":
                property_ids.append(uid)
    report = {"before": stats(a), "after": stats(b), "counts": dict(totals),
              "sample": dict(sample), "omitted": sum(max(0, n-limit) for n in totals.values())}
    # Match the visible prefix in changes(), using identity from its own side.
    sample_object_ids = {}
    if sample.get("removed"):
        sample_object_ids["removed"] = sorted(a.keys() - b.keys())[:len(sample["removed"])]
    if sample.get("added"):
        sample_object_ids["added"] = sorted(b.keys() - a.keys())[:len(sample["added"])]
    if pin_ids:
        sample_object_ids["pin"] = pin_ids
    if ref_rename_ids:
        sample_object_ids["ref_rename"] = ref_rename_ids
    if property_ids:
        sample_object_ids["property"] = property_ids
    if sample_object_ids:
        report["sample_object_ids"] = sample_object_ids
    return report


def check(sch, pcb, limit=5):
    report = compare(sch, pcb, limit)
    counts = report["counts"]
    # 显示、库属性与引脚连接分开；同版双侧要求位号和网络名严格一致。
    bad = counts.keys() - {"property"}
    report["connectivity"] = "FAIL" if bad else "PASS"
    report["properties"] = "REVIEW" if counts.get("property") else "MATCH"
    return report
