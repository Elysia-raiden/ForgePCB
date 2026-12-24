"""R06：正交实体和预声明服务扫掠盒的只读布局核对，不生成位置、不证明电气或实物表现。"""
from dataclasses import asdict, dataclass
from itertools import combinations

from .interface_locks import Pose
from .project import digest
from .source_checks import Source


VERSION = "r06:1"
_FACES = ("front", "back")
_ANGLES = (0, 90000, 180000, 270000)
_KINDS = ("connector", "cable", "test", "assembly", "rework")


def _text(*values):
    if any(type(v) is not str or not v.strip() for v in values):
        raise ValueError("标识及来源应为非空字符串")


def _source(value):
    if type(value) is not Source:
        raise ValueError("需要版本化来源")


def _nonnegative(value):
    if value is not None and (type(value) is not int or value < 0):
        raise ValueError("净空须为非负整数 nm，未知用 None")


def _integer(value):
    if type(value) is not int:
        raise ValueError("需要整数规范单位")


def _pose(p):
    if type(p) is not Pose:
        raise ValueError("需要规范化的 R02 位姿")
    for val in (p.x_nm, p.y_nm, p.angle_mdeg):
        _integer(val)
    if p.face not in _FACES or not 0 <= p.angle_mdeg < 360000:
        raise ValueError("未知贴装面或未规范化角度")


def _items(items, kind, key):
    if type(items) is not tuple or any(type(x) is not kind for x in items):
        raise ValueError(f"需要 {kind.__name__} 元组")
    table = {key(x): x for x in items}
    if len(table) != len(items):
        raise ValueError(f"{kind.__name__} 标识重复")
    return {k: table[k] for k in sorted(table)}


@dataclass(frozen=True)
class Rect:
    x0: int
    y0: int
    x1: int
    y1: int

    def __post_init__(self):
        for v in (self.x0, self.y0, self.x1, self.y1):
            _integer(v)
        if self.x0 >= self.x1 or self.y0 >= self.y1:
            raise ValueError("二维包络不得为空")


@dataclass(frozen=True)
class Box:
    """z 区间的局部/全局意义由使用对象决定；None 是未知高度，不代表零高。"""
    xy: Rect
    z_nm: tuple[int, int] | None

    def __post_init__(self):
        if type(self.xy) is not Rect:
            raise ValueError("需要明确二维包络")
        if self.z_nm is not None:
            if type(self.z_nm) is not tuple or len(self.z_nm) != 2:
                raise ValueError("需要上下 z 边界")
            a, b = self.z_nm
            _integer(a)
            _integer(b)
            if a >= b:
                raise ValueError("三维包络不得为空")


@dataclass(frozen=True)
class FaceShape:
    """与面绑定，XY 已在该面零角、规范顶视基下表达；不隐式镜像。"""
    face: str
    source: Source
    envelope: Box

    def __post_init__(self):
        _source(self.source)
        if self.face not in _FACES or type(self.envelope) is not Box:
            raise ValueError("需要面和局部包络")
        if self.envelope.z_nm is not None and self.envelope.z_nm[0] < 0:
            raise ValueError("实体包络 z 使用朝板外的非负坐标")


@dataclass(frozen=True)
class Part:
    object_id: str
    source: Source
    allowed_faces: tuple[str, ...]
    allowed_angles_mdeg: tuple[int, ...]
    shapes: tuple[FaceShape, ...]
    allowed_xy: Rect | None = None
    locked: Pose | None = None

    def __post_init__(self):
        _text(self.object_id)
        _source(self.source)
        if (type(self.allowed_faces) is not tuple or not self.allowed_faces
                or any(f not in _FACES for f in self.allowed_faces)
                or len(set(self.allowed_faces)) != len(self.allowed_faces)):
            raise ValueError("需要明确允许贴装面")
        if (type(self.allowed_angles_mdeg) is not tuple or not self.allowed_angles_mdeg
                or any(type(a) is not int or not 0 <= a < 360000 for a in self.allowed_angles_mdeg)
                or len(set(self.allowed_angles_mdeg)) != len(self.allowed_angles_mdeg)):
            raise ValueError("需要明确允许的朝向")
        models = _items(self.shapes, FaceShape, lambda s: s.face)
        object.__setattr__(self, "shapes", tuple(models.values()))
        object.__setattr__(self, "allowed_faces", tuple(sorted(self.allowed_faces)))
        object.__setattr__(self, "allowed_angles_mdeg", tuple(sorted(self.allowed_angles_mdeg)))
        if self.allowed_xy is not None and type(self.allowed_xy) is not Rect:
            raise ValueError("限定区域需要明确二维边界")
        if self.locked is not None:
            _pose(self.locked)


@dataclass(frozen=True)
class Board:
    """顶侧板面 z=0，底面为 -thickness_nm；z_window_nm 是机壳给的全局高度限界。"""
    source: Source
    outline: Rect
    thickness_nm: int | None
    z_window_nm: tuple[int, int] | None
    edge_gap_nm: int | None
    part_gap_nm: int | None

    def __post_init__(self):
        _source(self.source)
        Box(self.outline, self.z_window_nm)
        _nonnegative(self.thickness_nm)
        if self.thickness_nm == 0:
            raise ValueError("板厚不能为零")
        _nonnegative(self.edge_gap_nm)
        _nonnegative(self.part_gap_nm)


@dataclass(frozen=True)
class Obstacle:
    """支柱、槽、禁放区、保留带等；planar=True 表示明确的投影禁入。"""
    obstacle_id: str
    purpose: str
    source: Source
    box: Box
    faces: tuple[str, ...]
    gap_nm: int | None
    planar: bool
    blocks_access: bool

    def __post_init__(self):
        _text(self.obstacle_id, self.purpose)
        _source(self.source)
        if (type(self.box) is not Box or type(self.faces) is not tuple or not self.faces
                or any(f not in _FACES for f in self.faces) or len(set(self.faces)) != len(self.faces)
                or type(self.planar) is not bool or type(self.blocks_access) is not bool):
            raise ValueError("障碍物需明确侧别、体积/投影和服务作用范围")
        object.__setattr__(self, "faces", tuple(sorted(self.faces)))
        _nonnegative(self.gap_nm)


def _axis(vector):
    if vector is not None and (type(vector) is not tuple or len(vector) != 3
                               or any(type(v) is not int for v in vector)
                               or sum(abs(v) for v in vector) != 1):
        raise ValueError("仅允许明确的坐标轴方向")


@dataclass(frozen=True)
class Need:
    """当前装配/调试模式的服务要求。required_heading 是规范世界坐标方向。"""
    need_id: str
    object_id: str
    kind: str
    source: Source
    required_heading: tuple[int, int, int] | None = None

    def __post_init__(self):
        _text(self.need_id, self.object_id)
        _source(self.source)
        if self.kind not in _KINDS:
            raise ValueError("未知服务类型")
        _axis(self.required_heading)


@dataclass(frozen=True)
class Access:
    """该面、该模式的局部扫掠体及世界坐标可用区；不生成扫掠路径。"""
    need_id: str
    face: str
    source: Source
    volumes: tuple[Box, ...]
    allowed: Box | None
    gap_nm: int | None
    local_heading: tuple[int, int, int] | None = None

    def __post_init__(self):
        _text(self.need_id)
        _source(self.source)
        if (self.face not in _FACES or type(self.volumes) is not tuple
                or any(type(v) is not Box for v in self.volumes)
                or self.allowed is not None and type(self.allowed) is not Box):
            raise ValueError("需要明确服务面与扫掠体")
        if any(v.z_nm is not None and v.z_nm[0] < 0 for v in self.volumes):
            raise ValueError("扫掠体不支持穿板，局部 z 须非负")
        _axis(self.local_heading)
        _nonnegative(self.gap_nm)


@dataclass(frozen=True)
class Scene:
    project_id: str
    parent_revision: str
    mode: str
    source: Source
    board: Board
    parts: tuple[Part, ...]
    obstacles: tuple[Obstacle, ...]
    required_services: tuple[Need, ...]
    services: tuple[Access, ...]
    inventory_complete: bool

    def __post_init__(self):
        _text(self.project_id, self.parent_revision, self.mode)
        _source(self.source)
        if type(self.inventory_complete) is not bool or type(self.board) is not Board:
            raise ValueError("板框和观察覆盖状态需明确")
        parts = _items(self.parts, Part, lambda p: p.object_id)
        needs = _items(self.required_services, Need, lambda n: n.need_id)
        services = _items(self.services, Access, lambda a: (a.need_id, a.face))
        obstacles = _items(self.obstacles, Obstacle, lambda o: o.obstacle_id)
        if (not parts or any(n.object_id not in parts for n in needs.values())
                or any(a.need_id not in needs for a in services.values())):
            raise ValueError("器件清单不能为空，服务需关联已知对象和需求")
        for key, values in (("parts", parts), ("obstacles", obstacles),
                            ("required_services", needs), ("services", services)):
            object.__setattr__(self, key, tuple(values.values()))


@dataclass(frozen=True)
class Positioned:
    object_id: str
    pose: Pose

    def __post_init__(self):
        _text(self.object_id)
        _pose(self.pose)


@dataclass(frozen=True)
class Layout:
    project_id: str
    revision: str
    mode: str
    source: Source
    placements: tuple[Positioned, ...]

    def __post_init__(self):
        _text(self.project_id, self.revision, self.mode)
        _source(self.source)
        table = _items(self.placements, Positioned, lambda p: p.object_id)
        object.__setattr__(self, "placements", tuple(table.values()))


@dataclass(frozen=True)
class Move:
    object_id: str
    project_id: str
    parent_revision: str
    mode: str
    before: Pose
    after: Pose
    source: Source

    def __post_init__(self):
        _text(self.object_id, self.project_id, self.parent_revision, self.mode)
        _pose(self.before)
        _pose(self.after)
        _source(self.source)


def _rotate(x, y, angle):
    if angle == 0:
        return x, y
    if angle == 90000:
        return -y, x
    if angle == 180000:
        return -x, -y
    if angle == 270000:
        return y, -x
    raise ValueError("本检查不近似非正交旋转")


def _world(box, pose, board):
    r = box.xy
    points = [_rotate(x, y, pose.angle_mdeg) for x in (r.x0, r.x1) for y in (r.y0, r.y1)]
    xs, ys = zip(*points)
    xy = Rect(min(xs) + pose.x_nm, min(ys) + pose.y_nm, max(xs) + pose.x_nm, max(ys) + pose.y_nm)
    z = box.z_nm
    if pose.face == "back":
        z = None if z is None or board.thickness_nm is None else (
            -board.thickness_nm - z[1], -board.thickness_nm - z[0])
    return Box(xy, z)


def _inset(outer, inner):
    return min(inner.x0 - outer.x0, inner.y0 - outer.y0, outer.x1 - inner.x1, outer.y1 - inner.y1)


def _zgap(a, b):
    return max(a[0] - b[1], b[0] - a[1])


def _gap(a, b, spatial=False):
    """按分离轴的有符号净空：取各轴间距最大值；不把此量冒充欧氏距离。"""
    x = max(a.xy.x0 - b.xy.x1, b.xy.x0 - a.xy.x1)
    y = max(a.xy.y0 - b.xy.y1, b.xy.y0 - a.xy.y1)
    if spatial:
        return None if a.z_nm is None or b.z_nm is None else max(x, y, _zgap(a.z_nm, b.z_nm))
    return max(x, y)


def _back_relative_failure_gap(a, b, local_a, local_b, minimum):
    """Return only proven violations when a shared bottom-face z offset is unknown."""
    if local_a is None or local_b is None:
        return None
    gap = max(_gap(a, b), _zgap(local_a, local_b))
    return gap if gap < 0 or minimum is not None and gap < minimum else None


def _zinset(outer, inner):
    return None if outer is None or inner is None else min(inner[0] - outer[0], outer[1] - inner[1])


def _back_window_impossible(board, pose, local_z, window, minimum):
    """Only prove that no positive integer board thickness permits this row."""
    if (board.thickness_nm is not None or pose.face != "back"
            or local_z is None or window is None):
        return False
    a, b = local_z
    lower, upper = window
    gap = 0 if minimum is None else minimum
    return max(1, gap - upper - a) > -lower - gap - b


def evaluate(scene: Scene, parent: Layout, proposal: Layout, *, grants: tuple[Move, ...] = ()):
    """只测给定位置。FAIL 拒绝，未知不能放行；父版只作为保留对象，不自动认定合格。"""
    if type(scene) is not Scene or type(parent) is not Layout or type(proposal) is not Layout:
        raise ValueError("需场景、独立父版和候选位姿")
    if {scene.project_id, parent.project_id, proposal.project_id} != {scene.project_id}:
        raise ValueError("不能跨工程评估布局")
    allowed = _items(grants, Move, lambda m: m.object_id)
    old = {p.object_id: p.pose for p in parent.placements}
    new = {p.object_id: p.pose for p in proposal.placements}
    measurements, changes, boxes, service_boxes = [], [], {}, {}
    report = dict(status="UNKNOWN", mode=scene.mode, project_id=scene.project_id, revision=proposal.revision,
                  preserve_revision=parent.revision, version=VERSION,
                  intent_source=asdict(scene.source), parent_source=asdict(parent.source),
                  proposal_source=asdict(proposal.source), input_hash=digest([
                      VERSION, asdict(scene), asdict(parent), asdict(proposal),
                      [asdict(grant) for grant in allowed.values()]]),
                  axes="top_view_integer_nm_signed_separating_axis", checks=measurements, changes=changes,
                  boxes=boxes, service_boxes=service_boxes, planar="UNKNOWN", spatial="UNKNOWN",
                  access="UNKNOWN", physical_verification="NOT_REQUESTED")

    def row(group, code, state, source, subjects=(), **details):
        measurements.append(dict(group=group, code=code, status=state, source=asdict(source),
                                 objects=subjects, **details))

    def margin(group, code, source, subjects, observed, minimum, *, known_lower_bound=None,
               impossible_without_thickness=False, **details):
        # A lower bound can prove failure without identifying the exact minimum.
        bound = minimum if minimum is not None else known_lower_bound
        state = ("FAIL" if observed is not None and (observed < 0 or bound is not None and observed < bound)
                 else "UNKNOWN" if observed is None or minimum is None else "PASS")
        if state == "UNKNOWN" and observed is None and impossible_without_thickness:
            state = "FAIL"
        row(group, code, state, source, subjects, measured_nm=observed, minimum_nm=minimum,
            margin_nm=observed - minimum if observed is not None and minimum is not None else None,
            **details)

    if parent.revision != scene.parent_revision:
        report["status"] = "STALE"
        row("scope", "parent_revision", "STALE", scene.source)
        return report
    if parent.mode != scene.mode or proposal.mode != scene.mode:
        row("scope", "mode_mismatch", "UNKNOWN", scene.source)
        return report
    inventory = {p.object_id for p in scene.parts}
    if old.keys() != new.keys() or old.keys() != inventory:
        row("scope", "object_inventory_mismatch", "UNKNOWN", scene.source,
            tuple(sorted(inventory | old.keys() | new.keys())),
            missing_parent=sorted(inventory - old.keys()), missing_proposal=sorted(inventory - new.keys()),
            unexpected=sorted((old.keys() | new.keys()) - inventory))
        return report
    if not scene.inventory_complete:
        for group in ("planar", "spatial"):
            row(group, "inventory_incomplete", "UNKNOWN", scene.source)
    active_grants = {}
    for key, grant in allowed.items():
        if ((grant.project_id, grant.parent_revision, grant.mode) != (
                scene.project_id, scene.parent_revision, scene.mode) or key not in inventory or old[key] != grant.before):
            row("scope", "stale_or_unmatched_grant", "UNKNOWN", grant.source, (key,))
        else:
            active_grants[key] = grant
    world, assembly, local_heights = {}, {}, {}
    board = scene.board
    slab = None if board.thickness_nm is None else (-board.thickness_nm, 0)
    margin("spatial", "pcb_z_window", board.source, (), _zinset(board.z_window_nm, slab), 0,
           impossible_without_thickness=(slab is None and board.z_window_nm is not None
                                         and (board.z_window_nm[1] < 0 or board.z_window_nm[0] > -1)))
    for part in scene.parts:
        key = part.object_id
        before, pose = old[key], new[key]
        if before != pose:
            grant = allowed.get(key)
            listed = key in active_grants and active_grants[key].after == pose
            changes.append(dict(object_id=key, before=asdict(before), after=asdict(pose), whitelisted=listed,
                                grant_source=asdict(grant.source) if grant else None))
            if not listed:
                row("scope", "pose_delta_not_whitelisted", "FAIL", part.source, (key,))
        if part.locked is not None and (before != part.locked or pose != part.locked):
            row("scope", "locked_pose", "FAIL", part.source, (key,), expected=asdict(part.locked),
                before=asdict(before), after=asdict(pose))
        if pose.face not in part.allowed_faces or pose.angle_mdeg not in part.allowed_angles_mdeg:
            row("scope", "face_or_orientation_not_allowed", "FAIL", part.source, (key,),
                allowed_faces=part.allowed_faces, allowed_angles_mdeg=part.allowed_angles_mdeg,
                after=asdict(pose))
        shape = next((s for s in part.shapes if s.face == pose.face), None)
        if shape is None or pose.angle_mdeg not in _ANGLES:
            code = "shape_missing_for_face" if shape is None else "unsupported_nonorthogonal_pose"
            for group in ("planar", "spatial"):
                row(group, code, "UNKNOWN", shape.source if shape else part.source, (key,))
            continue
        body = _world(shape.envelope, pose, board)
        world[key] = body
        assembly[key] = shape.source
        local_heights[key] = shape.envelope.z_nm
        boxes[key] = dict(envelope=asdict(body), source=asdict(shape.source), face=pose.face)
        margin("planar", "board_edge", board.source, (key,), _inset(board.outline, body.xy),
               board.edge_gap_nm, body_source=asdict(shape.source))
        if part.allowed_xy is not None:
            margin("planar", "placement_window", part.source, (key,), _inset(part.allowed_xy, body.xy), 0)
        margin("spatial", "height_window", board.source, (key,), _zinset(board.z_window_nm, body.z_nm), 0,
               impossible_without_thickness=_back_window_impossible(
                   board, pose, shape.envelope.z_nm, board.z_window_nm, 0),
               body_source=asdict(shape.source))
        for obstacle in scene.obstacles:
            if pose.face in obstacle.faces:
                group = "planar" if obstacle.planar else "spatial"
                margin(group, obstacle.purpose, obstacle.source, (key, obstacle.obstacle_id),
                       _gap(body, obstacle.box, not obstacle.planar), obstacle.gap_nm,
                       body_source=asdict(shape.source))

    for a, b in combinations(world, 2):
        sources = [asdict(assembly[k]) for k in (a, b)]
        if new[a].face == new[b].face:
            margin("planar", "body_clearance", board.source, (a, b), _gap(world[a], world[b]),
                   board.part_gap_nm, body_sources=sources)
        observed = _gap(world[a], world[b], True)
        if observed is None and board.thickness_nm is None and new[a].face == new[b].face == "back":
            observed = _back_relative_failure_gap(world[a], world[b], local_heights[a],
                                                  local_heights[b], board.part_gap_nm)
        margin("spatial", "body_clearance", board.source, (a, b), observed,
               board.part_gap_nm, body_sources=sources)

    service_defs = {(a.need_id, a.face): a for a in scene.services}
    for need in scene.required_services:
        key = need.object_id
        pose = new[key]
        access = service_defs.get((need.need_id, pose.face))
        if access is None or key not in world:
            row("access", "service_or_owner_geometry_missing", "UNKNOWN", need.source, (key,),
                need_id=need.need_id, kind=need.kind)
            continue
        origin = dict(need_id=need.need_id, kind=need.kind, need_source=asdict(need.source),
                      service_source=asdict(access.source))
        if need.required_heading is not None or need.kind in ("connector", "cable"):
            heading = None
            if access.local_heading is not None:
                x, y, z = access.local_heading
                heading = (*_rotate(x, y, pose.angle_mdeg), z if pose.face == "front" else -z)
            state = ("UNKNOWN" if heading is None or need.required_heading is None
                     else "PASS" if heading == need.required_heading else "FAIL")
            row("access", "service_heading", state, need.source, (key,), observed=heading,
                expected=need.required_heading, **origin)
        if not access.volumes or world[key].z_nm is None or not scene.inventory_complete:
            row("access", "service_coverage_or_height_missing", "UNKNOWN", access.source, (key,), **origin)
        allowed_box = access.allowed
        sweeps = [_world(v, pose, board) for v in access.volumes]
        service_boxes[need.need_id] = dict(sweeps=[asdict(v) for v in sweeps], source=asdict(access.source))
        for index, sweep in enumerate(sweeps):
            extra = dict(origin, sweep_index=index)
            sides = _inset(allowed_box.xy, sweep.xy) if allowed_box is not None else None
            vertical = _zinset(allowed_box.z_nm if allowed_box is not None else None, sweep.z_nm)
            margin("access", "service_xy_window", access.source, (key,), sides, access.gap_nm, **extra)
            margin("access", "service_z_window", access.source, (key,), vertical, access.gap_nm,
                   impossible_without_thickness=(
                       _back_window_impossible(
                           board, pose, access.volumes[index].z_nm,
                           allowed_box.z_nm if allowed_box is not None else None, access.gap_nm)
                       or (access.volumes[index].z_nm is None and allowed_box is not None
                           and allowed_box.z_nm is not None and access.gap_nm is not None
                           and allowed_box.z_nm[1] - allowed_box.z_nm[0] <= 2 * access.gap_nm)),
                   **extra)
            for other_id in sorted(new.keys() - {key}):
                if other_id not in world:
                    margin("access", "service_body_clearance", access.source, (key, other_id),
                           None, access.gap_nm, **extra)
                else:
                    observed = _gap(sweep, world[other_id], True)
                    if observed is None and board.thickness_nm is None and pose.face == new[other_id].face == "back":
                        observed = _back_relative_failure_gap(sweep, world[other_id], access.volumes[index].z_nm,
                                                              local_heights[other_id], access.gap_nm)
                    margin("access", "service_body_clearance", assembly[other_id], (key, other_id),
                           observed, access.gap_nm, **extra)
            for obstacle in scene.obstacles:
                if obstacle.blocks_access and pose.face in obstacle.faces:
                    limits = (obstacle.gap_nm, access.gap_nm)
                    lower_bound = max((limit for limit in limits if limit is not None), default=None)
                    clearance = None if None in limits else lower_bound
                    margin("access", "service_" + obstacle.purpose, obstacle.source,
                           (key, obstacle.obstacle_id), _gap(sweep, obstacle.box, not obstacle.planar),
                           clearance, known_lower_bound=lower_bound, **extra)

    def summarize(rows, empty="NOT_REQUESTED"):
        states = {item["status"] for item in rows}
        return "FAIL" if "FAIL" in states else "UNKNOWN" if "UNKNOWN" in states else "PASS" if states else empty

    for group in ("planar", "spatial", "access"):
        report[group] = summarize(r for r in measurements if r["group"] == group)
    report["status"] = summarize(measurements)
    return report
