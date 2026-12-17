"""只读比较同一工程的两份规范化事实，不从显示文字推断连接或修改原生文件。

逐父版的持久身份另见 `identity_history`；本模块两快照接口不读取历史。
"""
from collections import defaultdict
from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class Pin:
    """net_id 为工程内持久网络 ID，不是网络名；非连接态必须显式给出。"""
    net_id: str | None
    state: str = "connected"


@dataclass(frozen=True)
class Component:
    """instance 是稳定的层次实例路径。原生 ID 和已核实的迁移别名均限于此路径。"""
    instance: tuple[str, ...]
    native_id: str
    page_id: str
    ref: str
    package: str
    pins: dict[str, Pin]
    aliases: tuple[str, ...] = ()


@dataclass(frozen=True)
class Snapshot:
    """pages 和 nets 以稳定 ID 索引显示名；匿名网的显示名可为空。"""
    project_id: str
    pages: dict[str, str]
    nets: dict[str, str]
    components: tuple[Component, ...]


def _identifier(value):
    if not isinstance(value, str) or not value.strip():
        raise ValueError("身份、脚号与封装必须是非空字符串")


def _index(snapshot, side, ambiguities):
    _identifier(snapshot.project_id)
    for names in (snapshot.pages, snapshot.nets):
        for key, name in names.items():
            _identifier(key)
            if not isinstance(name, str):
                raise ValueError("显示名必须是字符串")
    if not snapshot.components:
        raise ValueError("空工程无法比较身份")
    parts, claims = {}, defaultdict(list)
    for part in snapshot.components:
        if not isinstance(part.instance, tuple) or not isinstance(part.aliases, tuple):
            raise ValueError("层次路径和迁移别名必须是元组")
        for value in (*part.instance, part.native_id, *part.aliases, part.page_id, part.ref, part.package):
            _identifier(value)
        if part.page_id not in snapshot.pages:
            raise ValueError("器件所在页未知")
        for number, pin in part.pins.items():
            _identifier(number)
            if not isinstance(pin, Pin):
                raise ValueError("缺少引脚状态")
            if pin.state == "connected":
                _identifier(pin.net_id)
                if pin.net_id not in snapshot.nets:
                    raise ValueError("引脚引用未知网络")
            elif pin.state not in ("intentional_nc", "unconnected", "unresolved") or pin.net_id is not None:
                raise ValueError("引脚状态与网络矛盾")
        key = part.instance, part.native_id
        for name in (part.native_id, *part.aliases):
            claims[part.instance, name].append(key)
        parts[key] = part
    for (path, name), keys in sorted(claims.items()):
        if len(keys) > 1:
            ambiguities.append(dict(side=side, basis="duplicate_id", instance=list(path),
                                    claim=name, candidates=sorted(k[1] for k in keys)))
    return parts, claims


def _signature(part):
    if not any(pin.state == "connected" for pin in part.pins.values()):
        return None
    if any(pin.state == "unresolved" for pin in part.pins.values()):
        return None
    return part.instance, part.package, tuple(sorted(part.pins.items()))


def _pair(left, right, links, basis, matches, ambiguities):
    """检查双向唯一性，不用遍历顺序打破平局。"""
    reverse = defaultdict(set)
    for key, candidates in links.items():
        for candidate in candidates:
            reverse[candidate].add(key)
    for side, pairs in (("before", links), ("after", reverse)):
        for (path, uid), candidates in sorted(pairs.items()):
            if len(candidates) > 1:
                ambiguities.append(dict(side=side, basis=basis, instance=list(path),
                                        claim=uid, candidates=sorted(k[1] for k in candidates)))
    if ambiguities:
        return
    for key, (other,) in links.items():
        matches[key] = (other, "native_id" if key == other else basis)
        left.remove(key)
        right.remove(other)


def _key(key):
    return dict(instance=list(key[0]), native_id=key[1])


def compare(before: Snapshot, after: Snapshot):
    """返回身份映射、显示与端点差异。PASS 仅表示已比对的封装和端点一致。

    先核对原生身份和迁移别名，再比较剩余对象的封装与完整引脚证据。
    身份冲突时不交付任何映射。无法对齐的对象、空引脚表或未知引脚不构成等价证明。
    """
    if before.project_id != after.project_id:
        raise ValueError("不可跨工程认领身份")
    result = _report(before.project_id)
    issues = result["ambiguities"]
    a, old = _index(before, "before", issues)
    b, new = _index(after, "after", issues)
    if issues:
        return result

    left, right, matches = set(a), set(b), {}
    links = defaultdict(set)
    for token in old.keys() & new.keys():
        links[old[token][0]].add(new[token][0])
    _pair(left, right, links, "alias", matches, issues)
    if issues:
        return result

    by_signature = defaultdict(set)
    for key in right:
        signature = _signature(b[key])
        if signature is not None:
            by_signature[signature].add(key)
    links = {}
    for key in left:
        candidates = by_signature.get(_signature(a[key]))
        if candidates:
            links[key] = candidates
    _pair(left, right, links, "package_endpoints", matches, issues)
    if issues:
        return result

    return _describe(before, after, a, b, left, right, matches, result)


def _report(project_id):
    return dict(project_id=project_id, status="UNKNOWN", mappings=[], ambiguities=[],
                name_changes=[], endpoint_changes=[], package_changes=[], page_changes=[],
                unmatched_before=[], unmatched_after=[])


def _describe(before, after, a, b, left, right, matches, result):
    """记录已给定映射的差异；本函数不负责取得映射或授予权限。"""
    names, endpoints = result["name_changes"], result["endpoint_changes"]
    result["unmatched_before"] = [_key(k) for k in sorted(left)]
    result["unmatched_after"] = [_key(k) for k in sorted(right)]
    for kind, x, y in (("page", before.pages, after.pages), ("net", before.nets, after.nets)):
        for uid in sorted(x.keys() & y.keys()):
            if x[uid] != y[uid]:
                names.append(dict(kind=kind, object_id=uid, before=x[uid], after=y[uid]))

    unresolved = changed = False
    for key, (other, basis) in sorted(matches.items()):
        x, y = a[key], b[other]
        subject = _key(key)
        mapping = subject | dict(after_id=y.native_id, basis=basis)
        if basis == "alias":
            mapping["claims"] = sorted({x.native_id, *x.aliases} & {y.native_id, *y.aliases})
        result["mappings"].append(mapping)
        if x.ref != y.ref:
            names.append(subject | dict(kind="ref", before=x.ref, after=y.ref))
        if x.page_id != y.page_id:
            result["page_changes"].append(subject | dict(before=x.page_id, after=y.page_id))
        if x.package != y.package:
            result["package_changes"].append(subject | dict(before=x.package, after=y.package))
        missing_pins = not (x.pins and y.pins)
        unresolved |= missing_pins
        for number in sorted(x.pins.keys() | y.pins.keys()):
            p, q = x.pins.get(number), y.pins.get(number)
            unknown = missing_pins or any(pin and pin.state == "unresolved" for pin in (p, q))
            unresolved |= unknown
            if p != q:
                changed |= not unknown
                endpoints.append(subject | dict(pin=number, before=asdict(p) if p else None,
                                                after=asdict(q) if q else None))
    if changed or result["package_changes"]:
        result["status"] = "FAIL"
    elif not (left or right or unresolved):
        result["status"] = "PASS"
    return result
