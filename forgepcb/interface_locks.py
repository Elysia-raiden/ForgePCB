"""单工况、已规范化快照的只读改版预检。不生成补丁，不证明实铜或实机行为。"""
from dataclasses import asdict, dataclass, replace
import json

from . import boundary, identity, identity_history
from .project import canonical, digest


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
class Binding:
    """仅供 preflight 的 binding 变更；具备迁移证据不等于批准修改。"""
    native_id: str
    aliases: tuple[str, ...]


@dataclass(frozen=True)
class Edit:
    """许可精确绑定前后值。器件类对象须同时指定层次；不提供通配符。"""
    kind: str
    object_id: str
    before: Pose | Device | Net | Copper | Binding | str
    after: Pose | Device | Net | Copper | Binding | str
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
    return _check(before, after, intent, limits)


def _check(before, after, intent, limits, *, bindings=None, operation=None):
    _text(intent.project_id, intent.parent_revision, intent.mode, intent.source, intent.interface_source,
          before.revision, before.source, before.mode, after.revision, after.source, after.mode)
    if type(intent.conditions) is not tuple or type(intent.allowed) is not tuple:
        raise ValueError("条件和写入许可须为元组")
    _text(*intent.conditions)
    if len({intent.project_id, before.logical.project_id, after.logical.project_id, limits.project_id}) != 1:
        raise ValueError("不允许跨工程使用接口契约")
    permission = operation or boundary.evaluate(limits, intent.mode, [("permissions", "write")])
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
    if bindings is not None:
        a.update(bindings[0])
        b.update(bindings[1])
        if before.external.keys() != intent.pinout.keys() or after.external.keys() != intent.pinout.keys():
            return hold("external_coverage")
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
        for value in (edit.before, edit.after):
            if bindings is not None and edit.kind == "binding":
                if type(value) is not Binding or type(value.aliases) is not tuple:
                    raise ValueError("原生身份变更必须给出完整的别名表")
                _text(value.native_id, *value.aliases)
                if tuple(sorted(set(value.aliases))) != value.aliases or value.native_id in value.aliases:
                    raise ValueError("别名必须唯一、有序且不得重复原生 ID")
            else:
                _validate(edit.kind, value)
        key = edit.kind, edit.instance, edit.object_id
        if key in allowed or key not in a or a[key] != edit.before:
            return hold("ambiguous_or_stale_permission")
        allowed[key] = edit.after

    for point, lock in sorted(intent.pinout.items()):
        expected = asdict(lock)
        x, y = _pin_value(before, left[point]), _pin_value(after, right[point])
        if bindings is not None:
            # 同一张网上可有不同角色，不以网络的默认解释冒充逐针读回。
            for observed, view in ((x, before), (y, after)):
                if observed["net_id"] is not None:
                    observed["signal"] = asdict(view.external[point])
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
    if bindings is not None:
        # 网级电气解释也不能借逐针声明原样保留而被放宽。
        if any(before.signals.get(p.net_id) != after.signals.get(p.net_id)
               for p in intent.pinout.values()):
            report["blockers"].append("external_net_signal")
        if before.external != after.external:
            report["electrical_change"] = True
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


@dataclass(frozen=True)
class InterfaceView(View):
    """完整外部针观察，以层次、原生 ID、物理针号索引。

    external 逐针记录角色、方向、电平、默认态、电源域及兼容性；signals 保留
    独立的网级解释。空铜表只表示已明确无铜，不可用来替代缺失的读回。
    """
    external: dict[Endpoint, Signal]

    def fingerprint(self):
        return digest(["interface-view-v1", self.revision, self.mode, self.source,
                       _logical(self.logical), _rows(self.poses), _rows(self.devices),
                       _rows(self.signals), _rows(self.copper), _rows(self.external)])


@dataclass(frozen=True)
class LockSet:
    """可信设计侧独立指定，baseline_hash 是完整父版 InterfaceView 的摘要。

    intent 中器件、逐针和 Net 端点的 ID 一律使用 History.bindings 给出的
    persistent_id，保留实例路径。页、网和铜沿用工程内稳定 ID，不依靠名称。
    binding 类 Edit 明确允许原生 ID / 别名表的精确变换，不蕴含其他写许可。
    """
    parent: identity_history.Head
    baseline_hash: str
    intent: Intent

    def scope_hash(self, after: InterfaceView, *, trusted_migrations=()):
        """供独立审批方绑定所审范围；本方法不签发许可。"""
        i = self.intent
        edits = sorted((asdict(e) for e in i.allowed), key=canonical)
        proofs = sorted((asdict(m) for m in trusted_migrations), key=canonical)
        return digest(["interface-scope-v1", asdict(self.parent), self.baseline_hash,
                       i.project_id, i.parent_revision, i.mode, i.source, i.interface_source,
                       sorted(i.conditions), _rows(i.pinout), edits, after.fingerprint(), proofs])


@dataclass(frozen=True)
class WritePermit:
    """独立核实的操作许可，source、decider 必须对应当前边界的 write 事实。

    时间为同一时基的非负整数，左闭右开。撤销状态和 now 由可信调用方刷新；
    不能从候选自报、缓存的比较结果或工艺许可构造。
    """
    parent: identity_history.Head
    mode: str
    operation: boundary.Operation
    scope_hash: str
    source: str
    decider: str
    granted_at: int
    expires_at: int
    revoked: bool


def _rows(table):
    return [(key, asdict(value)) for key, value in sorted(table.items())]


def _logical(snapshot):
    parts = sorted(snapshot.components, key=lambda p: (p.instance, p.native_id))
    return asdict(replace(snapshot, components=tuple(
        replace(part, aliases=tuple(sorted(part.aliases))) for part in parts)))


def _persistent(view, history, head):
    """全部原生清单先核对再投影，不可因按持久对象反查而丢掉多余的铜或器件。"""
    ids = {(tuple(r["instance"]), r["native_id"]): r["persistent_id"]
           for r in history.bindings(head)}
    parts, bindings = [], {}
    for p in view.logical.components:
        uid = ids[p.instance, p.native_id]
        bindings["binding", p.instance, uid] = Binding(p.native_id, tuple(sorted(p.aliases)))
        parts.append(replace(p, native_id=uid, aliases=()))
    external = {}
    for point, signal in view.external.items():
        _endpoint(point)
        _signal(signal)
        if point[:2] not in ids:
            return None, None
        external[point[0], ids[point[:2]], point[2]] = signal
    return replace(view, logical=replace(view.logical, components=tuple(parts)),
                   poses={(k[0], ids[k]): v for k, v in view.poses.items()},
                   devices={(k[0], ids[k]): v for k, v in view.devices.items()},
                   external=external), bindings


def _permit_blocker(permit, locks, scope_hash, fact, now):
    if permit is None:
        return "missing_permit"
    if type(permit) is not WritePermit or type(permit.revoked) is not bool:
        raise ValueError("需提供明确许可和撤销状态")
    _text(permit.mode, permit.scope_hash, permit.source, permit.decider)
    if any(type(t) is not int or t < 0 for t in (permit.granted_at, permit.expires_at)):
        raise ValueError("许可时刻须为非负整数")
    if permit.revoked:
        return "revoked_permit"
    if not permit.granted_at <= now < permit.expires_at:
        return "inactive_permit"
    if (type(permit.parent) is not identity_history.Head or type(permit.parent.generation) is not int
            or permit.parent != locks.parent or permit.mode != locks.intent.mode
            or permit.operation is not boundary.Operation.WRITE or permit.scope_hash != scope_hash):
        return "permit_scope"
    if not fact or (permit.source, permit.decider) != (fact["source"], fact["decider"]):
        return "permit_provenance"
    return None


def preflight(before: InterfaceView, after: InterfaceView, locks: LockSet, limits: boundary.Boundary,
              *, history: identity_history.History, candidate: identity_history.Revision, now: int,
              permit: WritePermit | None = None, trusted_migrations=(), require=()):
    """只读历史锁预检。check 仍只处理原生身份不变的局部快照，不可替代本入口。

    history 为独立核验的当前账本；candidate 必须带来源所报的父版、代次与快照。
    只在内存试算相邻版，不发布新检查点。require 仅加严操作依赖，始终比较完整
    输入。无变化可在没有写权时通过只读核对；任何 PASS 均不授权执行、写回或投板。
    不验证原生提取、签名、时钟或实物。不完整、越界或未确定时不得据此放行。
    """
    if (type(history) is not identity_history.History or type(candidate) is not identity_history.Revision
            or type(locks) is not LockSet or type(locks.parent) is not identity_history.Head
            or type(locks.intent) is not Intent or type(limits) is not boundary.Boundary
            or type(before) is not InterfaceView or type(after) is not InterfaceView):
        raise ValueError("需要明确的历史、候选版、持久锁和逐针观察")
    if type(now) is not int or now < 0:
        raise ValueError("检查时刻须为非负整数")
    head, intent = locks.parent, locks.intent
    report = dict(status="UNKNOWN", project_id=intent.project_id, parent=asdict(head),
                  revision=after.revision, mode=intent.mode, write_authorized=False,
                  authorizes_execution=False, physical_verification="UNKNOWN", blockers=[],
                  electrical_change=None, pins=[], changes=[], checked_at=now, permit_status="NOT_CHECKED")

    def hold(reason, status="UNKNOWN"):
        report.update(status=status, blockers=[reason])
        return report

    if len({intent.project_id, head.project_id, history.head.project_id, limits.project_id,
            before.logical.project_id, after.logical.project_id, candidate.snapshot.project_id}) != 1:
        return hold("project_mismatch")
    if (head != history.head or type(head.generation) is not int
            or not head.version == intent.parent_revision == limits.revision == before.revision):
        return hold("parent_revision", "STALE")
    if not before.mode == after.mode == intent.mode:
        return hold("mode")
    # 账本 v1 的公开导出中核对完整父版；仅比较版名或活跃 ID 会放过同版换针。
    ledger = json.loads(history.dumps())
    if (ledger["format"] != 1 or canonical(ledger["records"][-1]["observation"]["snapshot"])
            != canonical(_logical(before.logical)) or before.fingerprint() != locks.baseline_hash):
        return hold("baseline_mismatch", "STALE")
    if candidate.version != after.revision or _logical(candidate.snapshot) != _logical(after.logical):
        return hold("candidate_mismatch")
    preview, diff = history.advance(candidate, trusted_migrations=trusted_migrations)
    report["identity"] = diff
    report["identity_preview_only"] = True
    if not diff["recorded"]:
        return hold("identity")
    if _index(before) is None or _index(after) is None:
        return hold("incomplete_snapshot")
    left, old = _persistent(before, history, head)
    right, new = _persistent(after, preview, preview.head)
    if left is None or right is None:
        return hold("external_coverage")
    action = boundary.CheckPermission(boundary.ActionScope(head.project_id, head.version, intent.mode),
                                      boundary.Operation.WRITE)
    operation = boundary.preflight(limits, action, require=require)
    local = _check(left, right, intent, limits, bindings=(old, new), operation=operation)
    # 逐针索引已是持久身份，不把它作为原生 ID 输出。保留原始迁移依据。
    for row in local["pins"]:
        row["persistent_id"] = row.pop("native_id")
    local.pop("identity")
    report.update(local, dependencies=operation["dependencies"],
                  scope_hash=locks.scope_hash(after, trusted_migrations=trusted_migrations))
    if report["changes"]:
        reason = _permit_blocker(permit, locks, report["scope_hash"], report["write_fact"], now)
        report["permit_status"] = "FAIL" if reason else "CURRENT"
        if reason:
            report["blockers"].append(reason)
            report["status"] = "FAIL"
    return report
