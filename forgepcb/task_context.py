"""P02 按任务选取本地只读工程事实。不选路、不执行动作、不签发写许可。

用法：可信采集者构建 Capture，以独立保存的版本及快照外层摘要调用 select。
Task 是待核请求，Access 由可信权限服务提供；捕获与任务不能兼作签发证据。
未知依赖返回缺口；窗口外只沿显式端点、后续通道、回流与验证过的关系展开。
这里的几何筛选为保守包络，不证明铜、净距或实际可布；原件回读见同目录
task_context_original，表达/CLI 属于 P03。
"""
from collections import Counter, defaultdict, deque
from dataclasses import asdict, dataclass
from fractions import Fraction
from hashlib import sha256
from hmac import compare_digest
from urllib.parse import quote

from . import context_budget as projection, events
from .event_inputs import NativeReadback
from .event_native import PadEnd
from .interface_locks import LockSet
from .placement_review import Rect
from .project import canonical, digest
from .source_checks import Source
from .task_context_access import Version, assess, bounded, guard, integer, keys, labels, selection_guard
from .task_context_original import OriginalRequest


@dataclass(frozen=True)
class Window:
    coordinate_ref: str
    layers: tuple[str, ...]
    bounds: Rect

    def __post_init__(self):
        labels(self.coordinate_ref)
        object.__setattr__(self, "layers", keys(self.layers, empty=False))
        if type(self.bounds) is not Rect:
            raise ValueError("需要以 nm 声明的规范窗口")


@dataclass(frozen=True)
class Task:
    version: Version
    goal: str
    action: str
    objects: tuple[str, ...] = ()
    window: Window | None = None
    event_id: str | None = None

    def __post_init__(self):
        if (type(self.version) is not Version or self.goal not in ("route", "inspect", "impact")
                or self.action not in ("read", "check", "propose")
                or (self.window is not None and type(self.window) is not Window)
                or (self.goal == "impact") != (self.event_id is not None)):
            raise ValueError("需要明确的任务目的、范围、事件及预期动作")
        if self.event_id is not None:
            labels(self.event_id)
        object.__setattr__(self, "objects", keys(self.objects))
        if (not self.objects and self.window is None) or len(self.objects) > 128:
            raise ValueError("需要有界的稳定对象或窗口")

    @property
    def selector(self):
        return digest(["P02.task/1", asdict(self)])


@dataclass(frozen=True)
class RouteContext:
    """特定线路段在该模式的上游已核实关系，None 表示分别未知而非空。

    IDs 使用实际 R04a copper/<稳定段>、corridor/<稳定制约>、return/<稳定制约>。
    terminals 必须与当前 R01b 持久身份、物理引脚及同一规范网络吻合。
    """

    copper: str
    mode: str
    source: Source
    downstream: tuple[str, ...] | None
    corridors: tuple[str, ...] | None
    returns: tuple[str, ...] | None
    terminals: tuple[PadEnd, ...] | None

    def __post_init__(self):
        labels(self.copper, self.mode)
        if type(self.source) is not Source or not self.copper.startswith("copper/"):
            raise ValueError("线路关系需要稳定线路段及出处")
        for field, prefix in (("downstream", "copper/"), ("corridors", "corridor/"),
                              ("returns", "return/")):
            value = getattr(self, field)
            if value is not None:
                value = keys(value)
                if any(not k.startswith(prefix) for k in value):
                    raise ValueError("关系引用与规范对象类型不符")
                object.__setattr__(self, field, value)
        if self.terminals is not None:
            if (type(self.terminals) is not tuple or any(type(p) is not PadEnd for p in self.terminals)
                    or len(set(self.terminals)) != len(self.terminals)):
                raise ValueError("关联端点需要完整的稳定器件及字符串脚号")
            object.__setattr__(self, "terminals", tuple(sorted(self.terminals)))


@dataclass(frozen=True)
class RelationFact:
    """同版规范事实，描述限制或回流参考，非搜索结果或连续性判定。

    mode=None 沿用采集者声明的跨工况公共事实；指定 mode 时仅用于该工况。
    对走线查询，corridor 与 constraint 的直接注册依赖是共享占用声明，
    可由任一侧登记。不凭坐标重叠、同名或同网补造声明。
    """

    key: str
    source: Source
    locator: str
    depends_on: tuple[str, ...] | None
    layers: tuple[str, ...]
    bounds: Rect | None = None
    mode: str | None = None

    def __post_init__(self):
        labels(self.key, self.locator)
        if self.mode is not None:
            labels(self.mode)
        if (type(self.source) is not Source
                or self.key.split("/")[0] not in ("corridor", "return", "constraint")
                or "/" not in self.key or self.key.endswith("/")
                or (self.bounds is not None and type(self.bounds) is not Rect)):
            raise ValueError("需要同一坐标平面的明确走廊、回流或限制事实")
        object.__setattr__(self, "layers", keys(self.layers))
        if self.depends_on is not None:
            object.__setattr__(self, "depends_on", keys(self.depends_on))

    def document(self):
        data = asdict(self)
        if self.mode is None:
            # 旧无工况限定的可信采集摘要不因新增可选字段失效。
            del data["mode"]
        return data


@dataclass(frozen=True)
class Origin:
    """选中事实可展开的精确原件定位；原件读取仍须单独授权。"""

    key: str
    request: OriginalRequest

    def __post_init__(self):
        labels(self.key)
        if type(self.request) is not OriginalRequest:
            raise ValueError("需要明确原件回退选择器")


def _index(rows, cls, key):
    if type(rows) is not tuple or any(type(row) is not cls for row in rows):
        raise ValueError("输入未规范化")
    table = {key(row): row for row in rows}
    if len(table) != len(rows):
        raise ValueError("规范事实或关系键重复")
    return dict(sorted(table.items()))


@dataclass(frozen=True)
class Capture:
    """来自可信观察方的原生读回和同版补充事实，不能以任务提供候选代替。"""

    readback: NativeReadback
    coordinate_ref: str
    classification: str
    routes: tuple[RouteContext, ...] = ()
    relations: tuple[RelationFact, ...] = ()
    origins: tuple[Origin, ...] = ()
    locks: LockSet | None = None
    event_log: events.EventLog | None = None

    def prepare(self, mode):
        """返回真实 R04a 快照、版本和整个选择输入的可单独保存摘要。"""
        labels(self.coordinate_ref, mode)
        if type(self.readback) is not NativeReadback or self.classification not in projection.SENSITIVITY:
            raise ValueError("缺可信已分类原生捕获")
        s = self.readback.snapshot()
        parent = self.readback.observation()["parent"]
        v = Version(s.project_id, s.revision, s.fingerprint, mode,
                    parent["version"] if parent else None, parent["digest"] if parent else None)
        routes = _index(self.routes, RouteContext, lambda row: (row.mode, row.copper))
        relations = _index(self.relations, RelationFact, lambda row: row.key)
        origins = _index(self.origins, Origin, lambda row: row.key)
        index = s.index()
        if (any(x.source.revision != v.revision or x.copper not in index for x in routes.values())
                or any(x.source.revision != v.revision for x in relations.values())):
            raise ValueError("不能使用外版或缺线路绑定的补充事实")
        if any(x.request.version != v for x in origins.values()):
            raise ValueError("不能拼接外版原件引用")
        locks = None
        if self.locks is not None:
            if type(self.locks) is not LockSet or self.locks.parent != self.readback.expected:
                raise ValueError("锁不对应同一持久身份")
            i = self.locks.intent
            if (i.project_id, i.parent_revision, i.mode) != (v.project, v.revision, v.mode):
                raise ValueError("锁使用了错误工程、版本或模式")
            locks = [self.locks.baseline_hash, i.source, i.interface_source,
                     [(k, asdict(x)) for k, x in sorted(i.pinout.items())]]
        event_hash = None
        if self.event_log is not None:
            if type(self.event_log) is not events.EventLog or self.event_log.head("native") != s:
                raise ValueError("只使用同一快照域和版本的工程事件")
            event_hash = self.event_log.checkpoint
        stamp = digest(["P02.capture/1", asdict(v), self.coordinate_ref, self.classification,
                        [asdict(x) for x in routes.values()], [x.document() for x in relations.values()],
                        [asdict(x) for x in origins.values()], locks, event_hash])
        return s, v, stamp


def pin_key(component, pin):
    """物理脚号不做整数化，转义仅用于组合键。"""
    labels(component, pin)
    return "pin/" + component + "/" + quote(pin, safe="")


def _overlap(trace, bounds):
    # 用半线宽膨胀窗口，保守包含临边；逐线段检查，不以整条折线外包框猜命中。
    lo = (bounds.x0 * 2 - trace.width_nm, bounds.y0 * 2 - trace.width_nm)
    hi = (bounds.x1 * 2 + trace.width_nm, bounds.y1 * 2 + trace.width_nm)
    for a, b in zip(trace.vertices_nm, trace.vertices_nm[1:]):
        start, end = Fraction(0), Fraction(1)
        for x, y, lower, upper in zip(a, b, lo, hi):
            p, q = 2*x, 2*y
            if p == q:
                if not lower <= p <= upper:
                    break
            else:
                edge = sorted((Fraction(lower - p, q - p), Fraction(upper - p, q - p)))
                start, end = max(start, edge[0]), min(end, edge[1])
                if start > end:
                    break
        else:
            return True
    return False


def _corridor_constraint(left, right):
    return left.startswith("corridor/") and right.startswith("constraint/")


def _occupancies(relations, other_modes):
    """按稳定狭口建立单跳逆索引，不跟踪同网、几何或占用事实的后续依赖。"""
    indexed = defaultdict(dict)
    for row in relations.values():
        for dependency in row.depends_on or ():
            if dependency in other_modes:
                continue
            if _corridor_constraint(row.key, dependency):
                indexed[row.key].setdefault(dependency, row.source)
            elif _corridor_constraint(dependency, row.key):
                # 双写时只保留一条；优先实际登记占用的记录来源。
                indexed[dependency][row.key] = row.source
    registered = {occupant for entries in indexed.values() for occupant in entries}
    unresolved = [row for row in relations.values() if row.key.startswith("constraint/")
                  and row.depends_on is None and row.key not in registered]
    return indexed, unresolved


def _relation_document(row, other_modes, route):
    data = row.document()
    if row.depends_on is not None:
        # 活动工况的选择指纹不含其他工况的引用；占用由可见的规范关系另行计入。
        data["depends_on"] = tuple(key for key in row.depends_on if key not in other_modes
                                   and not (route and (_corridor_constraint(row.key, key)
                                                       or _corridor_constraint(key, row.key))))
    return data


def _facts(capture, snapshot, relations, other_modes, *, route):
    """从 R04a 快照和已核实原生读回重建可投影对象，不接收自报的选中/可信标记。"""
    source = capture.readback.physical.source
    table = {key: (fact, source, "normalized:" + key, {}) for key, fact in snapshot.index().items()}
    if capture.readback.physical.stack is not None:
        for layer in capture.readback.physical.stack.layers:
            key = "layer/" + layer.layer_id
            f = table[key][0]
            table[key] = (f, layer.material, "normalized:" + key, dict(kind=layer.kind))
    observation = capture.readback.observation()["snapshot"]
    ids = {(tuple(x["instance"]), x["native_id"]): x["persistent_id"]
           for x in capture.readback.history.bindings(capture.readback.expected)}
    by_component, terminals = {}, {}
    for component in observation["components"]:
        pid = ids[tuple(component["instance"]), component["native_id"]]
        key = "component/" + pid
        by_component[pid] = component
        table[key][3].update(package=component["package"], instance=component["instance"])
        for number, pin in component["pins"].items():
            k = pin_key(pid, number)
            deps = [key, "placement/" + pid]
            if pin["net_id"] is not None:
                deps.append("net/" + pin["net_id"])
            table[k] = (events.Fact(k, digest(pin), tuple(deps)), source, "normalized:" + k,
                        dict(pin=number, state=pin["state"]))
            terminals[pid, number] = pin

    for row in capture.readback.physical.placements:
        table["placement/" + row.component_id][3].update(asdict(row.pose))
    traces = {"copper/" + t.copper_id: t for t in (capture.readback.physical.traces or ())}
    for key, row in traces.items():
        table[key][3].update(width_nm=row.width_nm, vertices_nm=row.vertices_nm)
    if any(row.key in table for row in capture.relations):
        raise ValueError("不同来源的事实使用了同一稳定键")
    for row in relations.values():
        document = _relation_document(row, other_modes, route)
        f = events.Fact(row.key, digest(document), document["depends_on"])
        table[row.key] = (f, row.source, row.locator,
                          dict(bounds_nm=asdict(row.bounds) if row.bounds else None))

    by_pin, by_part = defaultdict(list), defaultdict(list)
    if capture.locks:
        intent = capture.locks.intent
        for (instance, pid, number), lock in sorted(intent.pinout.items()):
            p = by_component.get(pid)
            if p is None or tuple(p["instance"]) != instance or (pid, number) not in terminals:
                raise ValueError("锁缺当前工程、实例、持久器件或物理脚绑定")
            pin = pin_key(pid, number)
            key = "lock/" + pin
            f = events.Fact(key, digest(asdict(lock)), (pin,))
            # 锁定语义可读，但不透出白名单或写许可；所锁网络身份走受权边。
            observed = terminals[pid, number]
            table[key] = (f, source, "normalized:" + key,
                          dict(signal=asdict(lock.signal), source_ref=intent.interface_source,
                               binding_matches=observed["net_id"] == lock.net_id))
            by_pin[pin].append(key)
            by_part["component/" + pid].append(key)
    return table, traces, terminals, by_pin, by_part


def selection_input(task, *, capture, current, expected_capture, access, now):
    """仅供可信审核方核对当前完整选择的输入摘要。不签发、不返回事实/缺口/游标。

    审核方独立确认这份选择及来源后，才可签发 SelectionApproval 并保存可信锚。
    禁止将此入口暴露给普通查询方，或在处理读请求时以计算结果自动重新授权。
    """
    return _select(task, capture, current, expected_capture, access, now, 1, None, review=True).get("review")


def select(task, *, capture, current, expected_capture, access, now, limit=5, cursor=None):
    """要求可信的当前捕获、范围及独立有效签发。任何 PASS 均不授予写权。"""
    return _select(task, capture, current, expected_capture, access, now, limit, cursor)


def _select(task, capture, current, expected_capture, access, now, limit, cursor, *, review=False):
    def deny(reason, status="DENIED"):
        return dict(status=status, reason=reason, entries=[], writes=0, write_authorized=False)

    if type(task) is not Task or type(current) is not Version or task.version != current:
        return deny("current_version")
    if not integer(limit, 1) or limit > 50:
        return deny("page_limit")
    if reason := guard(access, current.scope(task.selector), now):
        return deny(reason)
    if type(capture) is not Capture:
        return deny("capture_missing")
    try:
        snapshot, version, stamp = capture.prepare(current.mode)
        if version != current or stamp != expected_capture:
            return deny("capture_binding")
        relations = {row.key: row for row in capture.relations if row.mode in (None, version.mode)}
        other_modes = {row.key for row in capture.relations} - relations.keys()
        table, traces, terminals, by_pin, by_part = _facts(
            capture, snapshot, relations, other_modes, route=task.goal == "route")
    except (KeyError, TypeError, ValueError):
        return deny("capture_invalid")
    grant = access.grant
    allowed = set(grant.objects) & set(grant.facts)
    if capture.classification not in grant.classifications or any(k not in allowed for k in task.objects):
        return deny("read_scope")

    window = task.window
    if window is not None and window.coordinate_ref != capture.coordinate_ref:
        return deny("coordinate_frame")
    stack = capture.readback.physical.stack
    if window is not None and stack is not None and not set(window.layers) <= {
            layer.layer_id for layer in stack.layers if layer.kind == "copper"}:
        return deny("window_layers")

    routes = {r.copper: r for r in capture.routes if r.mode == current.mode}
    occupancies, unresolved_occupants = (_occupancies(relations, other_modes)
                                         if task.goal == "route" else ({}, ()))
    origins = {r.key: r.request for r in capture.origins}
    gaps, selected, edges = defaultdict(set), defaultdict(set), defaultdict(set)
    pending = deque()
    route_sources, blocked_dependencies = {}, set()

    def gap(reason, subject=None, ref=None):
        visible = (reason, subject if subject in allowed else None, ref if ref in allowed else None)
        gaps[visible].add((subject, ref))

    def follow(key, why, parent=None):
        if ((why in ("corridor_occupancy", "declared_terminal") or key in relations)
                and (key not in allowed or key not in table)):
            blocked_dependencies.add((parent, key, why))
        if key not in allowed:
            gap("read_scope_gap", parent, key)
        elif key not in table:
            gap("missing_fact", parent, key)
        else:
            if parent is not None:
                edges[parent].add((why, key))
            if key not in selected:
                pending.append(key)
            selected[key].add(why)

    for k in task.objects:
        follow(k, "object")
    window_copper = set()
    if window:
        if stack is None:
            gap("window_stack_unknown")
        for key, trace in traces.items():
            if trace.layer_id in window.layers and _overlap(trace, window.bounds):
                window_copper.add(key)
                follow(key, "window")

    route_roots = set(traces) & set(task.objects)
    if task.goal == "route":
        incident, declared = defaultdict(set), defaultdict(set)
        requested = set(task.objects)
        pin_targets = {k for k in requested if k.startswith(("pin/", "component/"))}

        def add_ends(index, copper, ends):
            for end in ends:
                for target in ("component/" + end.component_id, pin_key(end.component_id, end.pin)):
                    if target in pin_targets:
                        index[target].add(copper)

        if pin_targets:
            for key, trace in traces.items():
                add_ends(incident, key, trace.terminals or ())
                # 原生线段可能位于两端之间而没有直接焊盘端点。有同版声明时
                # 以确知的规范针脚反查分支，不以同网、位号或空间邻近代替。
                use = routes.get(key)
                if use is None or (window is not None and key not in window_copper):
                    continue
                verified = (end for end in use.terminals or ()
                            if terminals.get((end.component_id, end.pin), {}).get("net_id") == trace.net_id)
                add_ends(declared, key, verified)
            for key in sorted(pin_targets):
                for copper in sorted(incident[key]):
                    route_roots.add(copper)
                    follow(copper, "incident_trace", key)
                for copper in sorted(declared[key] - incident[key]):
                    route_roots.add(copper)
                    follow(copper, "declared_terminal", key)
                if not (incident[key] or declared[key]):
                    gap("route_anchor_unknown", key)

        selected_nets = {key[4:] for key in requested if key.startswith("net/")}
        if selected_nets and window is None:
            gap("net_route_scope_unknown")
        # 单纯窗口说明读取哪里，不会将窗内的每一条邻线当成待走网络。
        if not requested:
            gap("route_target_required")
        route_roots.update(k for k in window_copper if traces[k].net_id in selected_nets)
    # Window neighbors inform geometry but do not activate each neighbor's whole net.
    route_scope = set()
    work = list(route_roots & allowed)
    while work:
        key = work.pop()
        if key in route_scope:
            continue
        route_scope.add(key)
        relation = routes.get(key)
        children = (relation.downstream or ()) if relation else ()
        for child in children:
            if child in allowed and child in traces and traces[child].net_id == traces[key].net_id:
                work.append(child)

    if (task.goal == "route" or window) and capture.readback.physical.traces is None:
        gap("trace_coverage_unknown", ref="trace-coverage")
    if (task.goal == "route" or task.action == "propose") and capture.locks is None:
        gap("lock_coverage_unknown")

    def walk(*, occupancy_only=False):
        while pending:
            key = pending.popleft()
            fact = table[key][0]
            shallow = task.goal == "route" and key in traces and key not in route_scope
            if fact.depends_on is None and not shallow:
                gap("dependencies_unknown", key)
            deps = () if shallow else (fact.depends_on or ())
            if ((key.startswith("component/") and key not in task.objects)
                    or (occupancy_only and key.startswith("constraint/"))):
                # 单个远端端点不带出其他针脚；共享狭口的占用只取记录与它的层。
                deps = ()
            for dep in deps:
                follow(dep, "dependency", key)
            for lock in (*by_pin[key], *by_part[key]):
                follow(lock, "interface_lock", key)
            if key.startswith("lock/") and not table[key][3]["binding_matches"]:
                gap("lock_binding_mismatch", key)

            if key in relations:
                for layer in relations[key].layers:
                    follow("layer/" + layer, "layer", key)
            trace = traces.get(key)
            if trace is None:
                continue
            follow("layer/" + trace.layer_id, "layer", key)
            if shallow:
                continue
            follow("net/" + trace.net_id, "net", key)
            for layer in trace.reference_layers or ():
                follow("layer/" + layer, "reference_layer", key)
            if trace.terminals is None:
                gap("terminals_unknown", key)
            for end in trace.terminals or ():
                follow(pin_key(end.component_id, end.pin), "terminal", key)
            if task.goal != "route":
                continue
            use = routes.get(key)
            if use is None:
                gap("route_relations_unknown", key)
                continue
            route_sources[key] = asdict(use.source)
            for links, why in ((use.downstream, "downstream"), (use.corridors, "shared_corridor"),
                               (use.returns, "return_reference"), (use.terminals, "remote_terminal")):
                if links is None:
                    gap(why + "_unknown", key)
                    continue
                for link in links:
                    if why == "remote_terminal":
                        end = (link.component_id, link.pin)
                        k = pin_key(*end)
                        if terminals.get(end, {}).get("net_id") != trace.net_id:
                            gap("terminal_binding_mismatch", key, k)
                            continue
                    else:
                        k = link
                        if why == "downstream" and k in traces and traces[k].net_id != trace.net_id:
                            gap("downstream_net_mismatch", key, k)
                            continue
                    follow(k, why, key)

    walk()
    corridor_layers = [relations[key].layers for key in selected if key.startswith("corridor/")]
    any_layer = any(not layers for layers in corridor_layers)
    selected_layers = {name for layers in corridor_layers for name in layers}
    unknown_registry = [row for row in unresolved_occupants if corridor_layers and (
        not row.layers or any_layer or selected_layers.intersection(row.layers))]
    if unknown_registry:
        # 本工况存在既无可信前向绑定又未知依赖的限制，已声明层也无法排除。
        # 不能证明清单完整，也不能用位置猜关联或披露未授权限制。
        gap("corridor_registry_incomplete")
    if occupancies:
        # 仅对第一阶段真正选中且已获授权的狭口查反向索引。对命中的
        # 占用仍走同一 follow 权限闸，不因可看走廊而获得占用读权。
        for corridor in sorted(occupancies.keys() & selected.keys()):
            for occupant in sorted(occupancies[corridor]):
                follow(occupant, "corridor_occupancy", corridor)
        walk(occupancy_only=True)
    if task.event_id is not None:
        log = capture.event_log
        matches = [e for e in log.events if e.event_id == task.event_id] if log else []
        if len(matches) != 1 or matches[0].after != snapshot:
            return deny("event_not_current")
        event = matches[0]
        impact = events.impact(event.before, event.after)
        if impact.full_recheck:
            # R04a requests full recheck. This is not permission to copy the engineering graph.
            gap("impact_full_recheck")
        else:
            reverse = defaultdict(set)
            for snap in (event.before, event.after):
                for f in snap.facts:
                    for dep in f.depends_on:
                        reverse[dep].add(f.object_id)
            observe = set(impact.observe_ids)
            work = sorted(set(impact.changed_ids) & (set(selected) | set(task.objects)))
            seen = set()
            while work:
                key = work.pop()
                if key in seen:
                    continue
                seen.add(key)
                for child in sorted(reverse[key] & observe):
                    follow(child, "event_impact", key)
                    if child in allowed and child in table:
                        work.append(child)
            walk()

    order = ("object", "window", "incident_trace", "declared_terminal", "downstream", "shared_corridor",
             "corridor_occupancy", "return_reference", "remote_terminal", "terminal",
             "interface_lock", "event_impact")
    ordered = sorted(selected, key=lambda k: (
        min((order.index(x) for x in selected[k] if x in order), default=len(order)), k))
    issues = sorted(gaps, key=lambda x: tuple(v or "" for v in x))
    rows = [("fact", k) for k in ordered] + [("gap", entry) for entry in issues]
    def entry(typ, key):
        if typ == "gap":
            reason, subject, ref = key
            return dict(kind="gap", reason=reason, object_id=subject, ref=ref, count=len(gaps[key]))
        fact, source, locator, data = table[key]
        links = []
        for why, target in sorted(edges[key]):
            link = dict(relation=why, key=target)
            if why in ("downstream", "shared_corridor", "return_reference", "remote_terminal"):
                link["source"] = asdict(routes[key].source)
            elif why == "declared_terminal":
                link["source"] = asdict(routes[target].source)
            elif why == "corridor_occupancy":
                link["source"] = asdict(occupancies[key][target])
            links.append(link)
        original = origins.get(key)
        extra = dict(coordinate_ref=capture.coordinate_ref, units="nm") if (
            key in traces or key in relations or key.startswith("placement/")) else {}
        return dict(kind="fact", object_id=key, value_ref=fact.value_ref, data=data | extra,
                    reasons=sorted(selected[key]), links=links, source=asdict(source), locator=locator,
                    original=asdict(original) if original else None)

    # 在截断之前计算完整、已许可选择范围的依赖摘要；缓存/游标不因无关补充
    # 拓扑本身变化失效。新调用仍需先校验当前捕获的外部可信检查点和权限。
    checksum = sha256(canonical(["P02.dependencies/1", asdict(current), task.selector]).encode("utf-8"))
    for kind, key in rows:
        checksum.update(b"\n")
        checksum.update(canonical(entry(kind, key)).encode("utf-8"))
    dependency_digest = checksum.hexdigest()
    # 签发还绑定不适合发给请求者的差异证据。不要把不可见对象、缺口细节或此
    # 摘要混入公共结果；两个同样显示为单条匿名缺口的变化仍可能要求重新审核。
    review_digest = digest(["P02.selection-input/1", dependency_digest, capture.classification,
                            route_sources,
                            [sorted(gaps[key], key=lambda pair: tuple(x or "" for x in pair))
                             for key in issues],
                            [row.document() for row in sorted(unknown_registry, key=lambda row: row.key)],
                            [(parent, key, why,
                              asdict(occupancies[parent][key]) if why == "corridor_occupancy" else
                              asdict(routes[key].source) if why == "declared_terminal" else None,
                              _relation_document(relations[key], other_modes, task.goal == "route")
                              if key in relations else None)
                             for parent, key, why in sorted(
                                 blocked_dependencies, key=lambda item: (item[0] or "", *item[1:]))]])
    if review:
        return {"review": review_digest}
    if reason := selection_guard(access, now):
        return deny(reason)
    if not compare_digest(review_digest, access.approval.selection_sha256):
        return deny("selection_authorization_stale")
    stamp = digest(["P02.page/3", dependency_digest, access.authorization_sha256, limit])
    offset = 0
    if cursor is not None:
        if (type(cursor) is not tuple or len(cursor) != 2 or cursor[0] != stamp
                or not integer(cursor[1], 1) or cursor[1] % limit or cursor[1] >= len(rows)):
            return deny("cursor_binding")
        offset = cursor[1]
    end = min(offset + limit, len(rows))
    entries, fragments = [], []
    partial = {subject for _, subject, _ in issues if subject is not None}
    for typ, key in rows[offset:end]:
        row = entry(typ, key)
        if typ == "fact":
            _, source, locator, _ = table[key]
            fragments.append(projection.Fragment(key, grant.scope, (key,), "native",
                                                 capture.classification, source, locator, canonical(row),
                                                 current=True,
                                                 coverage="partial" if key in partial else "complete"))
        entries.append(row)
    if fragments and not assess(grant, fragments).admitted:
        return deny("read_budget")
    totals = Counter()
    for issue in issues:
        totals[issue[0]] += len(gaps[issue])
    body = dict(status="UNKNOWN" if issues else "CONTEXT", version=asdict(current), event_id=task.event_id,
                dependency_digest=dependency_digest,
                entries=entries, counts=dict(facts=len(ordered), gaps=sum(totals.values()),
                                            reasons=dict(sorted(totals.items())), omitted=len(rows)-end),
                next_cursor=(stamp, end) if end < len(rows) else None,
                writes=0, write_authorized=False)
    if not bounded(body, grant):
        return deny("read_budget")
    return body
