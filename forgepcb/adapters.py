"""R05b：按能力读取规范事实。只读适配端口，不能用规范视图重建原生文件。"""
from copy import deepcopy
from dataclasses import dataclass
from fractions import Fraction
from hashlib import sha256
import re
from typing import Protocol

from . import identity
from .interface_locks import Pose


_LENGTHS = {"nm": 1, "um": 1000, "mm": 1_000_000, "0.1mm": 100_000, "mil": 25400, "10mil": 254000, "in": 25_400_000}
_ANGLES = {"mdeg": 1, "deg": 1000}
_ACTIONS = frozenset(("read", "check", "generate", "modify", "readback"))
_AXES = ((1, 0), (0, 1), (-1, 0), (0, -1))


def _text(*values):
    if any(type(v) is not str or not v.strip() for v in values):
        raise ValueError("需要明确的标识、版本或来源")


def _pair(value, cls):
    if type(value) is not tuple or len(value) != 2 or any(type(v) is not cls for v in value):
        raise ValueError("需要明确类型的坐标对")


def _integer(value):
    if value.denominator != 1 or not -2**63 <= value < 2**63:
        raise ValueError("不能精确表示为有界规范整数")
    return int(value)


@dataclass(frozen=True)
class Quantity:
    value: str
    unit: str

    def __post_init__(self):
        _text(self.value, self.unit)
        if len(self.value) > 40 or not re.fullmatch(r"[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)", self.value):
            raise ValueError("原始量须为严格十进制字符串")

    def exact(self, dimension: str) -> Fraction:
        scales = {"length": _LENGTHS, "angle": _ANGLES}.get(dimension)
        if scales is None or self.unit not in scales:
            raise ValueError("未知量纲或原始单位")
        return Fraction(self.value) * scales[self.unit]


Point = tuple[Quantity, Quantity]


@dataclass(frozen=True)
class Frame:
    """规范顶视坐标：原点为 nm；原生 +x/+y 以显式有向正交基表示。

    原生角度由 +x 朝 +y 增长；观察面仅作来源记录，不自动决定镜像。
    """
    origin_nm: tuple[int, int]
    x_basis: tuple[int, int]
    y_basis: tuple[int, int]
    observed_face: str

    def __post_init__(self):
        for v in (self.origin_nm, self.x_basis, self.y_basis):
            _pair(v, int)
        if (self.x_basis not in _AXES or self.y_basis not in _AXES
                or abs(self.handedness) != 1 or self.observed_face not in ("front", "back")
                or any(not -2**63 <= n < 2**63 for n in self.origin_nm)):
            raise ValueError("仅支持明确的正交轴交换、符号与观察面")

    @property
    def handedness(self):
        (a, b), (c, d) = self.x_basis, self.y_basis
        return a * d - b * c

    @property
    def offset_mdeg(self):
        return _AXES.index(self.x_basis) * 90000

    def point(self, value: Point) -> tuple[int, int]:
        _pair(value, Quantity)
        x, y = (q.exact("length") for q in value)
        return (_integer(self.origin_nm[0] + self.x_basis[0] * x + self.y_basis[0] * y),
                _integer(self.origin_nm[1] + self.x_basis[1] * x + self.y_basis[1] * y))

    def angle(self, value: Quantity) -> int:
        angle = _integer(value.exact("angle"))
        return (self.offset_mdeg + self.handedness * angle) % 360000

    def native_point(self, value: tuple[int, int], x_unit: str, y_unit: str) -> tuple[Fraction, Fraction]:
        """求逆只用于证据核对，不承诺能以有限小数回写任意规范坐标。"""
        _pair(value, int)
        if x_unit not in _LENGTHS or y_unit not in _LENGTHS:
            raise ValueError("未知原生长度单位")
        x, y = (a - b for a, b in zip(value, self.origin_nm))
        return (Fraction(x * self.x_basis[0] + y * self.x_basis[1], _LENGTHS[x_unit]),
                Fraction(x * self.y_basis[0] + y * self.y_basis[1], _LENGTHS[y_unit]))

    def native_angle(self, angle_mdeg: int, unit: str) -> Fraction:
        if type(angle_mdeg) is not int or not 0 <= angle_mdeg < 360000 or unit not in _ANGLES:
            raise ValueError("需要规范角度和显式原生单位")
        return Fraction((self.handedness * (angle_mdeg - self.offset_mdeg)) % 360000, _ANGLES[unit])


@dataclass(frozen=True, order=True)
class Scope:
    object_kind: str
    region: str
    mode: str

    def __post_init__(self):
        _text(self.object_kind, self.region, self.mode)


@dataclass(frozen=True)
class Capability:
    action: str
    scope: Scope
    evidence: str

    def __post_init__(self):
        if self.action not in _ACTIONS or type(self.scope) is not Scope:
            raise ValueError("能力动作或作用域未知")
        _text(self.evidence)


@dataclass(frozen=True)
class Profile:
    tool: str
    tool_version: str
    adapter_version: str
    capabilities: tuple[Capability, ...]

    def __post_init__(self):
        _text(self.tool, self.tool_version, self.adapter_version)
        if type(self.capabilities) is not tuple or any(type(c) is not Capability for c in self.capabilities):
            raise ValueError("能力需要有证据的明确声明")
        if len({(c.action, c.scope) for c in self.capabilities}) != len(self.capabilities):
            raise ValueError("同一动作和作用域不能重复声明")
        object.__setattr__(self, "capabilities", tuple(sorted(self.capabilities,
                                                           key=lambda c: (c.action, c.scope))))

    def evidence_for(self, action, scope):
        if action not in _ACTIONS or type(scope) is not Scope:
            raise ValueError("请求动作或作用域未知")
        return next((c.evidence for c in self.capabilities if (c.action, c.scope) == (action, scope)), None)


@dataclass(frozen=True)
class Artifact:
    """原生字节、原始位置与编码由调用方提供；不解析路径、不直接访问磁盘。"""
    location: str
    raw: bytes
    encoding: str

    def __post_init__(self):
        _text(self.location, self.encoding)
        if type(self.raw) is not bytes or not self.raw:
            raise ValueError("需要保存非空原生字节")

    @property
    def sha256(self):
        return sha256(self.raw).hexdigest()

    def text(self) -> str:
        """文本适配器可选的严格解码；原始字节不会被规范化。"""
        if self.encoding not in ("utf-8", "utf-8-sig", "utf-16"):
            raise ValueError("文本编码未支持")
        if self.encoding == "utf-16" and not self.raw.startswith((b"\xff\xfe", b"\xfe\xff")):
            raise ValueError("UTF-16 需明确字节序 BOM")
        return self.raw.decode(self.encoding, errors="strict")


@dataclass(frozen=True)
class Opaque:
    """原生图元不可解释；按原工件定位。affected_regions=None 保守视为全局。"""
    native_id: str
    kind: str
    locator: str
    reason: str
    affected_regions: tuple[str, ...] | None = None

    def __post_init__(self):
        _text(self.native_id, self.kind, self.locator, self.reason)
        if self.affected_regions is not None:
            if type(self.affected_regions) is not tuple or not self.affected_regions:
                raise ValueError("未知影响范围用 None，不用空集合")
            _text(*self.affected_regions)
            if len(set(self.affected_regions)) != len(self.affected_regions):
                raise ValueError("影响作用域不能重复")
            object.__setattr__(self, "affected_regions", tuple(sorted(self.affected_regions)))

    def affects(self, scope: Scope) -> bool:
        return self.affected_regions is None or scope.region in self.affected_regions


@dataclass(frozen=True)
class NativeOutline:
    """由直线段围成的外轮廓与内孔/槽轮廓；不近似弧线或把槽视为空。"""
    outer: tuple[Point, ...]
    holes: tuple[tuple[Point, ...], ...]
    locator: str


@dataclass(frozen=True)
class NativePlacement:
    instance: tuple[str, ...]
    native_id: str
    position: Point
    orientation: Quantity
    board_face: str
    layer: str
    locator: str


@dataclass(frozen=True, order=True)
class Gap:
    reason: str
    locator: str
    native_id: str = ""


@dataclass(frozen=True)
class ThicknessLiteral:
    """A saved number and its format declaration, without a verified scale."""
    value: str
    format_declared_unit: str

    def __post_init__(self):
        # Retain format precision, range and positivity checks, not a measurement.
        declared = Quantity(self.value, self.format_declared_unit)
        if _integer(declared.exact("length")) <= 0:
            raise ValueError("层厚原数必须为正")


@dataclass(frozen=True)
class Thickness:
    layer: str
    source: Quantity | ThicknessLiteral
    locator: str

    @property
    def nm(self) -> int | None:
        if type(self.source) is ThicknessLiteral:
            return None
        return _integer(self.source.exact("length"))

    def valid_record(self) -> bool:
        return type(self.source) is ThicknessLiteral or (type(self.source) is Quantity and self.nm > 0)


@dataclass(frozen=True)
class RecordSource:
    """复合原件中生效的记录；定位符指向未改写的原文件行。"""
    kind: str
    native_id: str
    locator: str
    ticket: int
    client: str


@dataclass(frozen=True)
class CanvasSource:
    """原生画布展示元数据，不是图元位置变换或观察面声明。"""
    document_kind: str
    document_id: str
    record: RecordSource
    origin: Point
    y_direction: str
    display_unit: str | None
    sizes: tuple[tuple[str, Quantity], ...] = ()


@dataclass(frozen=True)
class NativeView:
    """格式适配器抽取结果。complete 由适配器显式声明，不能靠数据条数猜测。"""
    tool: str
    tool_version: str
    project_id: str
    revision: str
    source_hash: str
    scope: Scope
    complete: bool
    frame: Frame | None = None
    layers: tuple[tuple[str, int], ...] = ()
    outline: NativeOutline | None = None
    placements: tuple[NativePlacement, ...] | None = None
    logical: identity.Snapshot | None = None
    opaque: tuple[Opaque, ...] = ()
    gaps: tuple[Gap, ...] = ()
    related: tuple[Artifact, ...] = ()
    records: tuple[RecordSource, ...] = ()
    thicknesses: tuple[Thickness, ...] = ()
    canvases: tuple[CanvasSource, ...] = ()
    stale: bool = False


class Adapter(Protocol):
    profile: Profile

    def extract(self, artifact: Artifact, scope: Scope, *, action: str) -> NativeView: ...


@dataclass(frozen=True)
class Outline:
    outer_nm: tuple[tuple[int, int], ...]
    holes_nm: tuple[tuple[tuple[int, int], ...], ...]
    source: NativeOutline

    @property
    def rectangular(self):
        if len(self.outer_nm) != 4 or self.holes_nm:
            return False
        xs, ys = zip(*self.outer_nm)
        return len(set(xs)) == len(set(ys)) == 2 and all(
            (x == u) != (y == v)
            for (x, y), (u, v) in zip(self.outer_nm, (*self.outer_nm[1:], self.outer_nm[0]))
        )


@dataclass(frozen=True)
class Placement:
    source: NativePlacement
    pose: Pose
    physical_layer: int


@dataclass(frozen=True)
class Observation:
    """READ 表示可消费的只读投影，不代表设计、物理验证或写入许可通过。"""
    status: str
    reason: tuple[str, ...]
    action: str
    profile: Profile
    scope: Scope
    artifact: Artifact
    project_id: str
    revision: str
    capability_evidence: str | None = None
    frame: Frame | None = None
    layers: tuple[tuple[str, int], ...] = ()
    outline: Outline | None = None
    placements: tuple[Placement, ...] | None = None
    logical: identity.Snapshot | None = None
    opaque: tuple[Opaque, ...] = ()
    gaps: tuple[Gap, ...] = ()
    rounding_error_nm: int | None = None
    rounding_error_mdeg: int | None = None
    related: tuple[Artifact, ...] = ()
    records: tuple[RecordSource, ...] = ()
    thicknesses: tuple[Thickness, ...] = ()
    canvases: tuple[CanvasSource, ...] = ()


def _layers(values):
    if type(values) is not tuple:
        raise ValueError("需要明确层映射")
    layer_ids, indices = set(), set()
    for pair in values:
        if type(pair) is not tuple or len(pair) != 2:
            raise ValueError("层条目须为原生 ID 和物理序号")
        uid, index = pair
        _text(uid)
        if type(index) is not int or uid in layer_ids or index in indices:
            raise ValueError("原生层与物理层须一一对应")
        layer_ids.add(uid)
        indices.add(index)
    if indices != set(range(len(indices))):
        raise ValueError("物理层须从顶至底连续编号，从 0 起")
    return tuple(sorted(values, key=lambda row: row[1]))


def _ring(frame, points):
    if type(points) is not tuple:
        raise ValueError("需要有序顶点")
    ring = tuple(frame.point(point) for point in points)
    if len(ring) > 1 and ring[0] == ring[-1]:
        ring = ring[:-1]
    if len(ring) < 3 or len(set(ring)) != len(ring):
        raise ValueError("重复或缺失轮廓顶点")
    twice_area = sum(x * v - y * u for (x, y), (u, v) in zip(ring, (*ring[1:], ring[0])))
    if not twice_area:
        raise ValueError("轮廓为空或退化")
    return ring


def _outline(frame, outline):
    if type(outline) is not NativeOutline or type(outline.holes) is not tuple:
        raise ValueError("需要外轮廓和明确的内轮廓表")
    _text(outline.locator)
    return Outline(_ring(frame, outline.outer),
                   tuple(_ring(frame, ring) for ring in outline.holes), outline)


def _placement(frame, layer_map, part):
    if type(part) is not NativePlacement or type(part.instance) is not tuple:
        raise ValueError("器件需要原生层次身份")
    _text(*part.instance, part.native_id, part.locator, part.layer)
    if part.board_face not in ("front", "back") or part.layer not in layer_map:
        raise ValueError("面别未知或未核对层号")
    if type(part.orientation) is not Quantity:
        raise ValueError("角度需有明确原生单位")
    layer = layer_map[part.layer]
    if layer != (0 if part.board_face == "front" else len(layer_map) - 1):
        raise ValueError("装配面与物理层矛盾")
    x, y = frame.point(part.position)
    return Placement(part, Pose(x, y, frame.angle(part.orientation), part.board_face), layer)


def read(adapter: Adapter, artifact: Artifact, scope: Scope, *, project_id: str, revision: str,
         action: str = "read") -> Observation:
    """分别按 read / readback 协商，拒绝其余动作，不打开 GUI 或更改文件。"""
    if action not in ("read", "readback"):
        raise ValueError("该端口只支持读取和重新读回")
    _text(project_id, revision)
    profile = adapter.profile
    if type(profile) is not Profile or type(artifact) is not Artifact:
        raise ValueError("必须提供版本化适配器和原件")
    permission = profile.evidence_for(action, scope)
    report = dict(action=action, profile=profile, scope=scope, artifact=artifact, project_id=project_id,
                  revision=revision, capability_evidence=permission)
    if permission is None:
        return Observation("UNKNOWN", ("undeclared_capability",), **report)
    try:
        native = adapter.extract(artifact, scope, action=action)
    except Exception as exc:
        return Observation("ERROR", ("extraction_error", type(exc).__name__), **report)
    if type(native) is not NativeView:
        return Observation("ERROR", ("invalid_native_view",), **report)
    for field, cls in (("related", Artifact), ("records", RecordSource),
                       ("gaps", Gap), ("thicknesses", Thickness), ("canvases", CanvasSource)):
        items = getattr(native, field)
        if type(items) is not tuple or any(type(item) is not cls for item in items):
            return Observation("ERROR", ("invalid_native_evidence", field), **report)
    report["related"] = native.related
    if native.stale is not False or (native.project_id, native.revision, native.tool, native.tool_version, native.source_hash,
        native.scope) != (project_id, revision, profile.tool, profile.tool_version, artifact.sha256, scope):
        return Observation("STALE", ("source_identity_or_scope",), gaps=native.gaps or (
            Gap("source_identity_or_scope", artifact.location),), **report)

    report["records"] = native.records
    report["canvases"] = native.canvases
    problems, gaps = [], list(native.gaps)
    if gaps:
        problems.append("native_evidence_gaps")
    if native.complete is not True:
        problems.append("incomplete_view")
    if type(native.opaque) is not tuple or any(type(o) is not Opaque for o in native.opaque):
        problems.append("unknown_opaque_inventory")
    else:
        report["opaque"] = tuple(sorted(native.opaque, key=lambda o: (
            o.native_id, o.kind, o.locator, o.reason, o.affected_regions or ())))
        if len({(o.native_id, o.locator) for o in native.opaque}) != len(native.opaque):
            problems.append("ambiguous_opaque_identity")
        if any(o.affects(scope) for o in native.opaque):
            problems.append("unsupported_native_objects")
    if scope.object_kind == "logical":
        try:
            if type(native.logical) is not identity.Snapshot or native.logical.project_id != project_id:
                raise ValueError("逻辑工程身份不明")
            logical = deepcopy(native.logical)
            if identity.compare(logical, logical)["status"] != "PASS":
                problems.append("unknown_logical_identity_or_pins")
            report["logical"] = logical
        except (ValueError, TypeError, AttributeError):
            problems.append("invalid_logical_view")
    elif scope.object_kind in ("outline", "placement", "geometry"):
        if type(native.frame) is not Frame:
            problems.append("missing_coordinate_frame")
        else:
            report["frame"] = native.frame
            try:
                report["layers"] = _layers(native.layers)
                if native.thicknesses:
                    ids = [t.layer for t in native.thicknesses]
                    if (len(set(ids)) != len(ids) or not set(ids) <= dict(report["layers"]).keys()
                            or any(not t.valid_record() for t in native.thicknesses)):
                        raise ValueError("未知层厚或物理层")
                    report["thicknesses"] = native.thicknesses
            except ValueError:
                problems.append("unknown_layer_map")
            if scope.object_kind in ("outline", "geometry"):
                try:
                    report["outline"] = _outline(native.frame, native.outline)
                    report["rounding_error_nm"] = 0
                except ValueError:
                    problems.append("invalid_or_unknown_outline")
                    if type(native.outline) is NativeOutline and type(native.outline.locator) is str:
                        gaps.append(Gap("invalid_or_unknown_outline", native.outline.locator))
            if scope.object_kind in ("placement", "geometry"):
                if type(native.placements) is not tuple or not report.get("layers"):
                    problems.append("unknown_placements_or_layer_map")
                else:
                    poses, duplicate = {}, {}
                    for part in native.placements:
                        try:
                            row = _placement(native.frame, dict(report["layers"]), part)
                            key = part.instance, part.native_id
                            if key in poses:
                                duplicate.setdefault(key, {poses[key].source.locator}).add(part.locator)
                            else:
                                poses[key] = row
                        except ValueError:
                            problems.append("invalid_or_unknown_placement")
                            if (type(part) is NativePlacement and type(part.locator) is str
                                    and type(part.native_id) is str):
                                gaps.append(Gap("invalid_or_unknown_placement", part.locator, part.native_id))
                    if duplicate:
                        problems.append("ambiguous_placement_identity")
                        gaps.extend(Gap("ambiguous_placement_identity", locator, uid)
                                    for (_, uid), locators in duplicate.items() for locator in locators)
                    report["placements"] = tuple(poses[k] for k in sorted(poses.keys() - duplicate.keys()))
                    if not any(p in problems for p in ("invalid_or_unknown_placement",
                                                        "ambiguous_placement_identity")):
                        report.update(rounding_error_nm=0, rounding_error_mdeg=0)
    else:
        problems.append("unsupported_object_kind")
    if problems:
        # 零误差表示全部请求项精确转换；即使有部分成功也不覆盖缺项。
        report.pop("rounding_error_nm", None)
        report.pop("rounding_error_mdeg", None)
    return Observation("UNKNOWN" if problems else "READ", tuple(sorted(set(problems))),
                       gaps=tuple(sorted(set(gaps))), **report)


def mutation_blockers(observation: Observation, action: str) -> tuple[str, ...]:
    """只说明阻塞，不提供写入入口；即使投影已知也不会给出授权。"""
    if action not in ("generate", "modify"):
        raise ValueError("仅检查生成或修改的阻塞原因")
    blockers = ["read_only_adapter_port"]
    if observation.profile.evidence_for(action, observation.scope) is None:
        blockers.append("undeclared_capability")
    if observation.profile.evidence_for("readback", observation.scope) is None:
        blockers.append("missing_readback_capability")
    if observation.status != "READ":
        blockers.append("incomplete_or_stale_observation")
    if any(o.affects(observation.scope) for o in observation.opaque):
        blockers.append("unsupported_influence")
    if observation.outline is None or not observation.outline.rectangular:
        blockers.append("unverified_mutation_extent")
    return tuple(sorted(blockers))
