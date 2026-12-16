"""单工况、已规范化快照的只读改版预检。不生成补丁，不证明实铜或实机行为。"""
from dataclasses import asdict, dataclass

from . import boundary, identity


PartKey = tuple[tuple[str, ...], str]  # 层次实例、原生 ID
Endpoint = tuple[tuple[str, ...], str, str]  # 再加物理针号，不转为整数


@dataclass(frozen=True)
class Signal:
    """从接口侧描述的网络语义；限于一个网络在该工况下只有一种外部解释的场景。"""
    role: str
    direction: str
    voltage_mv: int
    reset: str
    power_domain: str
    compatibility: str


@dataclass(frozen=True)
class PinLock:
    net_id: str
    signal: Signal


@dataclass(frozen=True)
class Net:
    signal: Signal
    endpoints: tuple[Endpoint, ...]


@dataclass(frozen=True)
class Pose:
    x_nm: int
    y_nm: int
    angle_mdeg: int
    face: str


@dataclass(frozen=True)
class Device:
    model: str
    package: str
    pin_map: str
    assembly: str


@dataclass(frozen=True)
class Copper:
    """限已分区、单层对象。几何、孔型和连接签名由上游提供，不在此处求交。"""
    net_id: str
    region: str
    layer: str
    geometry: str
    hole: str
    connectivity: str


@dataclass(frozen=True)
class View:
    """只收规范事实。logical 的接口脚须已按核实的映射转为物理针号。"""
    logical: identity.Snapshot
    revision: str
    mode: str
    source: str
    poses: dict[PartKey, Pose]
    devices: dict[PartKey, Device]
    signals: dict[str, Signal]
    copper: dict[str, Copper]


@dataclass(frozen=True)
class Edit:
    """许可精确绑定前后值。器件类对象须同时指定层次；不提供通配符。"""
    kind: str
    object_id: str
    before: Pose | Device | Net | Copper | str
    after: Pose | Device | Net | Copper | str
    instance: tuple[str, ...] = ()


@dataclass(frozen=True)
class Intent:
    project_id: str
    parent_revision: str
    mode: str
    source: str
    interface_source: str
    pinout: dict[Endpoint, PinLock]
    conditions: tuple[str, ...]
    allowed: tuple[Edit, ...] = ()


def _text(*items):
    if any(type(s) is not str or not s.strip() for s in items):
        raise ValueError("标识、语义和来源必须是非空字符串")


def _endpoint(key):
    if type(key) is not tuple or len(key) != 3 or type(key[0]) is not tuple:
        raise ValueError("针脚必须由层次、原生 ID 和物理针号定位")
    _text(*key[0], key[1], key[2])


def _signal(value):
    if type(value) is not Signal or type(value.voltage_mv) is not int:
        raise ValueError("网络需有明确语义和整数毫伏值")
    _text(value.role, value.direction, value.reset, value.power_domain, value.compatibility)


def _validate(kind, value):
    types = dict(pose=Pose, device=Device, net=Net, copper=Copper, ref=str,
                 page_name=str, net_name=str)
    if type(value) is not types.get(kind):
        raise ValueError("未知改版类型或值类型不符")
    if kind == "pose":
        if any(type(n) is not int for n in (value.x_nm, value.y_nm, value.angle_mdeg)):
            raise ValueError("坐标和角度必须是整数纳米和毫度")
        if not 0 <= value.angle_mdeg < 360000 or value.face not in ("front", "back"):
            raise ValueError("面别或角度未规范化")
    elif kind in ("device", "copper"):
        _text(*vars(value).values())
    elif kind == "net":
        _signal(value.signal)
        if type(value.endpoints) is not tuple:
            raise ValueError("端点集合必须为元组")
        for pin in value.endpoints:
            _endpoint(pin)
        if tuple(sorted(set(value.endpoints))) != value.endpoints:
            raise ValueError("网络端点必须唯一且有序")
    elif kind == "ref":
        _text(value)


def _index(view):
    """结构缺失或未解析时没有可安全比较的写入范围。显式空铜表表示确知无铜。"""
    s = view.logical
    keys = {(p.instance, p.native_id) for p in s.components}
    if view.poses.keys() != keys or view.devices.keys() != keys or view.signals.keys() != s.nets.keys():
        return None
    objects, pins = {}, {}
    endpoints = {n: [] for n in s.nets}
    for part in s.components:
        key = part.instance, part.native_id
        if not part.pins or type(view.devices[key]) is not Device or view.devices[key].package != part.package:
            return None
        for kind, value in (("pose", view.poses[key]), ("device", view.devices[key]),
                            ("ref", part.ref)):
            objects[kind, *key] = value
        for number, pin in part.pins.items():
            if pin.state == "unresolved":
                return None
            point = (*key, number)
            pins[point] = pin
            if pin.state == "connected":
                endpoints[pin.net_id].append(point)
    for uid, signal in view.signals.items():
        objects["net", (), uid] = Net(signal, tuple(sorted(endpoints[uid])))
    for uid, copper in view.copper.items():
        _text(uid)
        if type(copper) is not Copper or copper.net_id not in s.nets:
            return None
        objects["copper", (), uid] = copper
    for kind, names in (("page_name", s.pages), ("net_name", s.nets)):
        for uid, name in names.items():
            objects[kind, (), uid] = name
    for (kind, _, _), value in objects.items():
        _validate(kind, value)
    return objects, pins


def _aliases(view):
    return {(c.instance, c.native_id): set(c.aliases) for c in view.logical.components}


def _pin_value(view, pin):
    if pin.state != "connected":
        return dict(state=pin.state, net_id=None, signal=None)
    return asdict(PinLock(pin.net_id, view.signals[pin.net_id]))


def check(before: View, after: View, intent: Intent, limits: boundary.Boundary):
    """只有 PASS 表示所列快照差异符合声明，不授权执行。默认禁止任何未列出的变动。

    只支持身份、引脚集合及对象清单稳定的改版。每个被锁接口应声明全部物理针，
    且父版与候选分别满足外部契约；写入许可不能覆盖外部针义。工况前提只记录，
    不用作已满足的证据。未提供测量输入，实机结论始终为 UNKNOWN。
    """
    _text(intent.project_id, intent.parent_revision, intent.mode, intent.source, intent.interface_source,
          before.revision, before.source, before.mode, after.revision, after.source, after.mode)
    if type(intent.conditions) is not tuple or type(intent.allowed) is not tuple:
        raise ValueError("条件和写入许可须为元组")
    _text(*intent.conditions)
    if len({intent.project_id, before.logical.project_id, after.logical.project_id, limits.project_id}) != 1:
        raise ValueError("不允许跨工程使用接口契约")
    permission = boundary.evaluate(limits, intent.mode, [("permissions", "write")])
    diff = identity.compare(before.logical, after.logical)
    report = dict(status="UNKNOWN", project_id=intent.project_id, mode=intent.mode,
                  parent_revision=before.revision, revision=after.revision,
                  intent_source=intent.source, interface_source=intent.interface_source,
                  conditions=sorted(intent.conditions),
                  observations=dict(before=before.source, candidate=after.source),
                  physical_verification="UNKNOWN", permission=permission["status"],
                  write_fact=permission["permissions"].get("write"),
                  identity=diff, electrical_change=None, changes=[], pins=[], blockers=[])

    def hold(reason):
        report["blockers"].append(reason)
        return report

    if limits.revision != before.revision or intent.parent_revision != before.revision:
        report["status"] = "STALE"
        return hold("parent_revision")
    if before.mode != intent.mode or after.mode != intent.mode:
        return hold("mode")
    if (diff["ambiguities"] or diff["unmatched_before"] or diff["unmatched_after"]
            or diff["page_changes"] or any(m["basis"] != "native_id" for m in diff["mappings"])):
        return hold("identity")
    if _aliases(before) != _aliases(after):
        return hold("aliases")
    old, new = _index(before), _index(after)
    if old is None or new is None:
        return hold("incomplete_snapshot")
    a, left = old
    b, right = new
    if a.keys() != b.keys() or left.keys() != right.keys():
        return hold("object_scope")
    if any(left[p].state != right[p].state and p not in intent.pinout for p in left):
        return hold("connection_state")
    for pin, lock in intent.pinout.items():
        _endpoint(pin)
        if type(lock) is not PinLock:
            raise ValueError("必须明确声明逐针契约")
        _text(lock.net_id)
        _signal(lock.signal)
    ports = {pin[:2] for pin in intent.pinout}
    if not ports or intent.pinout.keys() != {p for p in left if p[:2] in ports}:
        return hold("pinout_coverage")
    allowed = {}
    for edit in intent.allowed:
        if type(edit) is not Edit or type(edit.instance) is not tuple:
            raise ValueError("许可的层次必须为元组")
        _text(edit.kind, *edit.instance, edit.object_id)
        _validate(edit.kind, edit.before)
        _validate(edit.kind, edit.after)
        key = edit.kind, edit.instance, edit.object_id
        if key in allowed or key not in a or a[key] != edit.before:
            return hold("ambiguous_or_stale_permission")
        allowed[key] = edit.after

    for point, lock in sorted(intent.pinout.items()):
        expected = asdict(lock)
        x, y = _pin_value(before, left[point]), _pin_value(after, right[point])
        status = "PASS" if x == y == expected else "FAIL"
        report["pins"].append(dict(instance=list(point[0]), native_id=point[1], pin=point[2],
                                   expected=expected, before=x, after=y, status=status))
    for key in sorted(a):
        if a[key] != b[key]:
            kind, path, uid = key
            change = asdict(Edit(kind, uid, a[key], b[key], path))
            report["changes"].append(change | dict(whitelisted=allowed.get(key) == b[key]))
    changes = report["changes"]
    report["electrical_change"] = any(c["kind"] in ("device", "net", "copper") for c in changes)
    if any(row["status"] == "FAIL" for row in report["pins"]):
        report["blockers"].append("pinout")
    if any(not c["whitelisted"] for c in changes):
        report["blockers"].append("outside_whitelist")
    if changes and permission["status"] == "REJECT":
        report["blockers"].append("write_forbidden")
    if report["blockers"]:
        report["status"] = "FAIL"
    elif changes and permission["status"] == "HOLD":
        return hold("write_unconfirmed")
    else:
        report["status"] = "PASS"
    return report
