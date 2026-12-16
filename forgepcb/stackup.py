"""R05e：对具来源的有限包络表做保守查验。不计算真实阻抗，不代表工艺/投板批准。"""
from dataclasses import asdict, dataclass
from itertools import combinations
import re

from .project import digest
from .rules import Interval
from .source_checks import Source


VERSION = "r05e:1"


def _text(*values):
    if any(type(v) is not str or not v.strip() for v in values):
        raise ValueError("标识必须是明确的非空字符串")


def _source(*items):
    if any(type(item) is not Source for item in items):
        raise ValueError("需要带版本的明确来源")


def _positive(value):
    if type(value) is not int or value <= 0:
        raise ValueError("需要正整数规范单位")


def _closed(interval):
    if type(interval) is not Interval or interval.lower is None or interval.upper is None:
        raise ValueError("需要完整的整数闭区间")
    _positive(interval.lower)


def _contains(outer, inner):
    return outer.lower <= inner.lower and inner.upper <= outer.upper


def _clip(a, b):
    lo, hi = max(a.lower, b.lower), min(a.upper, b.upper)
    return Interval(lo, hi) if lo <= hi else None


@dataclass(frozen=True)
class Window:
    """名义几何整数域；线宽、边到边间距均为 nm，单端间距为 None。"""
    width_nm: Interval
    gap_nm: Interval | None

    def __post_init__(self):
        _closed(self.width_nm)
        if self.gap_nm is not None:
            _closed(self.gap_nm)

    def cut(self, other):
        if (self.gap_nm is None) != (other.gap_nm is None):
            return None
        width = _clip(self.width_nm, other.width_nm)
        if width is None:
            return None
        if self.gap_nm is None:
            return Window(width, None)
        gap = _clip(self.gap_nm, other.gap_nm)
        return Window(width, gap) if gap is not None else None

    @property
    def cardinality(self):
        width = self.width_nm.upper - self.width_nm.lower + 1
        return width if self.gap_nm is None else width * (self.gap_nm.upper - self.gap_nm.lower + 1)


@dataclass(frozen=True)
class Scope:
    """刻意只比较精确工况，不推断其他区域、层、拓扑或频点的适用性。"""
    project_id: str
    revision: str
    object_id: str
    region: str
    mode: str
    signal_layer: str
    reference_layers: tuple[str, ...]
    topology: str
    frequency_hz: int

    def __post_init__(self):
        _text(self.project_id, self.revision, self.object_id, self.region, self.mode, self.signal_layer)
        _positive(self.frequency_hz)
        if type(self.reference_layers) is not tuple or self.topology not in ("single", "differential"):
            raise ValueError("需明确参考层和拓扑")
        _text(*self.reference_layers)
        if len(set(self.reference_layers)) != len(self.reference_layers) or len(self.reference_layers) > 2:
            raise ValueError("仅支持 1 或 2 个不同参考层")
        object.__setattr__(self, "reference_layers", tuple(sorted(self.reference_layers)))

    def window_fits(self, window):
        return (window.gap_nm is not None) == (self.topology == "differential")


@dataclass(frozen=True)
class Fabrication:
    scope: Scope
    process_id: str
    source: Source
    order: Source | None
    supplier_limit: Window
    order_limit: Window | None
    layer_counts: tuple[int, ...]
    recommendation: Window | None = None
    user_limit: Window | None = None
    user_limit_source: Source | None = None

    def __post_init__(self):
        _text(self.process_id)
        _source(self.source)
        if self.order is not None:
            _source(self.order)
        if self.user_limit_source is not None:
            _source(self.user_limit_source)
        if type(self.scope) is not Scope or type(self.supplier_limit) is not Window:
            raise ValueError("需要工艺作用域与供方的有限硬边界")
        for window in (self.supplier_limit, self.order_limit, self.recommendation, self.user_limit):
            if window is not None and (type(window) is not Window or not self.scope.window_fits(window)):
                raise ValueError("工艺区间维度与声明拓扑不符")
        if type(self.layer_counts) is not tuple or not self.layer_counts:
            raise ValueError("需显式允许层数")
        for n in self.layer_counts:
            _positive(n)
        if len(set(self.layer_counts)) != len(self.layer_counts):
            raise ValueError("层数重复")
        object.__setattr__(self, "layer_counts", tuple(sorted(self.layer_counts)))

    @property
    def fingerprint(self):
        return digest(asdict(self))


@dataclass(frozen=True)
class Layer:
    """厚度容差保留区间；介质相对介电常数标为 ppm，在 Scope 指定频点提供。"""
    layer_id: str
    kind: str
    thickness_nm: Interval
    material: Source
    er_ppm: Interval | None = None

    def __post_init__(self):
        _text(self.layer_id)
        _closed(self.thickness_nm)
        _source(self.material)
        if self.kind not in ("copper", "dielectric") or self.kind == "copper" and self.er_ppm is not None:
            raise ValueError("未知层类型或铜层不应给介电常数")
        if self.er_ppm is not None:
            _closed(self.er_ppm)


@dataclass(frozen=True)
class Mask:
    source: Source
    present: bool
    thickness_nm: Interval | None = None
    er_ppm: Interval | None = None
    material: Source | None = None

    def __post_init__(self):
        _source(self.source)
        if type(self.present) is not bool:
            raise ValueError("阻焊须显式声明是否存在")
        if not self.present and any(v is not None for v in (self.thickness_nm, self.er_ppm, self.material)):
            raise ValueError("无阻焊时不提供阻焊材料属性")
        if self.thickness_nm is not None:
            _closed(self.thickness_nm)
        if self.er_ppm is not None:
            _closed(self.er_ppm)
        if self.material is not None:
            _source(self.material)


@dataclass(frozen=True)
class Stackup:
    scope: Scope
    source: Source
    layers: tuple[Layer, ...]
    mask: Mask | None

    def __post_init__(self):
        _source(self.source)
        if (type(self.scope) is not Scope or type(self.layers) is not tuple
                or any(type(layer) is not Layer for layer in self.layers)):
            raise ValueError("需按物理顺序声明叠层")
        if len({layer.layer_id for layer in self.layers}) != len(self.layers):
            raise ValueError("层标识重复")
        if self.mask is not None and type(self.mask) is not Mask:
            raise ValueError("阻焊应为明确记录")

    @property
    def fingerprint(self):
        return digest(asdict(self))


@dataclass(frozen=True)
class Cell:
    """调用方提供覆盖整个几何单元及其声明容差的阻抗外包络，全为 mΩ。"""
    geometry: Window
    impedance_mohm: Interval
    locator: str

    def __post_init__(self):
        _text(self.locator)
        _closed(self.impedance_mohm)
        if type(self.geometry) is not Window:
            raise ValueError("需要明确几何单元")


@dataclass(frozen=True)
class Reference:
    """已声明计算域和生产容差的资料。表由上游提供，本模块不核实物理包络。"""
    scope: Scope
    source: Source
    model: str
    fabrication_hash: str
    stackup_hash: str
    geometry_context: Source
    domain: Window
    width_tolerance_nm: int
    gap_tolerance_nm: int | None
    cells: tuple[Cell, ...]

    def __post_init__(self):
        _source(self.source, self.geometry_context)
        _text(self.model, self.fabrication_hash, self.stackup_hash)
        if any(not re.fullmatch("[0-9a-f]{64}", h) for h in (self.fabrication_hash, self.stackup_hash)):
            raise ValueError("工艺或叠层摘要格式无效")
        if type(self.scope) is not Scope or type(self.domain) is not Window or not self.scope.window_fits(self.domain):
            raise ValueError("参考表需要匹配拓扑的计算域")
        if type(self.width_tolerance_nm) is not int or self.width_tolerance_nm < 0:
            raise ValueError("线宽容差须为非负整数纳米")
        if self.domain.gap_nm is not None:
            if type(self.gap_tolerance_nm) is not int or self.gap_tolerance_nm < 0:
                raise ValueError("间距容差须为非负整数纳米")
        elif self.gap_tolerance_nm is not None:
            raise ValueError("单端不提供差分间距容差")
        if self.width_tolerance_nm >= self.domain.width_nm.lower or (
                self.domain.gap_nm is not None and self.gap_tolerance_nm >= self.domain.gap_nm.lower):
            raise ValueError("声明容差导致几何进入非正区间")
        if type(self.cells) is not tuple or len(self.cells) > 128 or any(type(c) is not Cell for c in self.cells):
            raise ValueError("只接受至多 128 个显式几何单元")
        if len({c.locator for c in self.cells}) != len(self.cells):
            raise ValueError("参考条目来源定位重复")
        if any(self.domain.cut(c.geometry) != c.geometry for c in self.cells):
            raise ValueError("参考单元不得越出声明计算域")
        if any(a.geometry.cut(b.geometry) is not None for a, b in combinations(self.cells, 2)):
            raise ValueError("参考单元重叠，不能择优使用")
        object.__setattr__(self, "cells", tuple(sorted(self.cells, key=lambda c: c.locator)))

    @property
    def fingerprint(self):
        return digest(asdict(self))


def _stack_gap(scope, fabrication, stackup, add):
    layers = stackup.layers
    if len(layers) < 3 or any(layer.kind != ("copper" if i % 2 == 0 else "dielectric")
                             for i, layer in enumerate(layers)) or layers[-1].kind != "copper":
        add("unknown_or_unsupported_layer_sequence", stackup.source)
        return
    positions = {layer.layer_id: i for i, layer in enumerate(layers) if layer.kind == "copper"}
    if len(positions) not in fabrication.layer_counts:
        add("layer_count_outside_process", fabrication.source)
    for layer in (scope.signal_layer, *scope.reference_layers):
        if layer not in positions:
            add("missing_copper_layer", stackup.source, layer=layer)
    if not scope.reference_layers:
        add("reference_layers_unconfirmed", stackup.source)
    elif {scope.signal_layer, *scope.reference_layers} <= positions.keys():
        signal = positions[scope.signal_layer]
        if any(abs(positions[r] - signal) != 2 for r in scope.reference_layers):
            add("reference_layers_outside_supported_topology", stackup.source)
    for layer in layers:
        if layer.kind == "dielectric" and layer.er_ppm is None:
            add("dielectric_constant_unknown", layer.material, layer=layer.layer_id)
    mask = stackup.mask
    if mask is None:
        add("mask_unconfirmed", stackup.source)
    elif mask.present and (mask.thickness_nm is None or mask.er_ppm is None or mask.material is None):
        add("mask_material_or_tolerance_unknown", mask.source)


def _evaluate(action, scope, geometry, fabrication, stackup, reference, geometry_context, target):
    if type(scope) is not Scope:
        raise ValueError("需明确工程、版本、对象和工况")
    if geometry is not None and type(geometry) is not Window:
        raise ValueError("需规范化几何区间")
    for item, kind in ((fabrication, Fabrication), (stackup, Stackup), (reference, Reference),
                       (geometry_context, Source)):
        if item is not None and type(item) is not kind:
            raise ValueError("资料类型与接口不符")
    if target is not None:
        _closed(target)
    provenance = dict(fabrication=fabrication.fingerprint if fabrication else None,
                      stackup=stackup.fingerprint if stackup else None,
                      reference=reference.fingerprint if reference else None,
                      geometry_context=digest(asdict(geometry_context)) if geometry_context else None,
                      request=digest([VERSION, action, asdict(scope), asdict(geometry) if geometry else None,
                                      asdict(target) if target else None]))
    report = dict(provider_version=VERSION, action=action, scope=asdict(scope),
                  status="UNKNOWN", reason=[], provenance=provenance, input_hash=digest(provenance),
                  geometry_nm=asdict(geometry) if geometry else None,
                  geometry_context=asdict(geometry_context) if geometry_context else None,
                  fabrication=asdict(fabrication) if fabrication else None,
                  stackup=asdict(stackup) if stackup else None, target_mohm=asdict(target) if target else None,
                  reference=dict(source=asdict(reference.source), model=reference.model,
                                 domain_nm=asdict(reference.domain),
                                 width_tolerance_nm=reference.width_tolerance_nm,
                                 gap_tolerance_nm=reference.gap_tolerance_nm) if reference else None,
                  effective_process_nm=None, evaluated_nm=None, coverage="NONE",
                  clipped_to_process=False, clipped_to_model=False, envelope_mohm=None,
                  cells=[], candidates=[], physical_verification="NOT_REQUESTED")

    def add(reason, source=None, **details):
        report["reason"].append(dict(code=reason, object_id=scope.object_id, region=scope.region,
                                     source=asdict(source) if source else None, **details))

    def finish(status=None):
        if status is not None:
            report["status"] = status
        return report

    required = ((geometry, "geometry_unknown"), (fabrication, "fabrication_unknown"),
                (stackup, "stackup_unknown"), (reference, "reference_unknown"),
                (geometry_context, "geometry_context_unknown"))
    for value, reason in required:
        if value is None:
            add(reason)
    if action == "REVERSE" and target is None:
        add("target_unknown")
    for supplied, name in ((fabrication, "fabrication"), (stackup, "stackup"), (reference, "reference")):
        if supplied is not None and supplied.scope != scope:
            add(name + "_scope_mismatch", supplied.source,
                fields=sorted(key for key in vars(scope) if getattr(scope, key) != getattr(supplied.scope, key)))
    if geometry is not None and not scope.window_fits(geometry):
        add("geometry_dimension_missing_or_unsupported")
    if report["reason"]:
        return finish()
    if fabrication.order is None or fabrication.order_limit is None:
        add("order_capability_unconfirmed", fabrication.source)
    if fabrication.user_limit is not None and fabrication.user_limit_source is None:
        add("user_limit_source_unconfirmed", fabrication.source)
    _stack_gap(scope, fabrication, stackup, add)
    if report["reason"]:
        return finish("OUTSIDE_PROCESS" if all(r["code"] == "layer_count_outside_process"
                                               for r in report["reason"]) else None)

    effective = fabrication.supplier_limit.cut(fabrication.order_limit)
    if effective is not None and fabrication.user_limit is not None:
        effective = effective.cut(fabrication.user_limit)
    if effective is None:
        add("process_limits_disjoint", fabrication.source,
            order_source=asdict(fabrication.order),
            user_limit_source=asdict(fabrication.user_limit_source) if fabrication.user_limit_source else None)
        return finish("CONFLICT")
    report["effective_process_nm"] = asdict(effective)
    in_process = effective.cut(geometry)
    if in_process is None or action == "FORWARD" and in_process != geometry:
        add("geometry_outside_process", fabrication.source)
        return finish("OUTSIDE_PROCESS")
    report["clipped_to_process"] = in_process != geometry
    stale = [k for k, expected, observed in (
        ("fabrication", reference.fabrication_hash, fabrication.fingerprint),
        ("stackup", reference.stackup_hash, stackup.fingerprint),
        ("geometry_context", reference.geometry_context, geometry_context)) if expected != observed]
    if stale:
        add("reference_dependencies_changed", reference.source, changed=stale)
        return finish("STALE")
    in_model = reference.domain.cut(in_process)
    if in_model is None or action == "FORWARD" and in_model != in_process:
        add("geometry_outside_model_domain", reference.source)
        return finish("OUTSIDE_MODEL")
    report["clipped_to_model"] = in_model != in_process
    report["evaluated_nm"] = asdict(in_model)
    clipped = [(piece, cell) for cell in reference.cells if (piece := in_model.cut(cell.geometry)) is not None]
    covered = sum(piece.cardinality for piece, _ in clipped)
    report["coverage"] = ("COMPLETE" if covered == in_process.cardinality
                          else "PARTIAL" if covered else "NONE")
    if report["coverage"] != "COMPLETE":
        add("reference_coverage_incomplete", reference.source, covered_points=covered,
            feasible_points=in_process.cardinality)
    possible = False
    for piece, cell in clipped:
        recommended = None if fabrication.recommendation is None else fabrication.recommendation.cut(piece)
        row = dict(geometry_nm=asdict(piece), impedance_mohm=asdict(cell.impedance_mohm),
                   locator=cell.locator, recommended_nm=asdict(recommended) if recommended else None)
        report["cells"].append(row)
        if target is not None:
            if _contains(target, cell.impedance_mohm):
                report["candidates"].append(row)
            elif _clip(target, cell.impedance_mohm) is not None:
                possible = True
    if action == "FORWARD":
        if report["coverage"] != "COMPLETE":
            return finish()
        report["envelope_mohm"] = dict(lower=min(cell.impedance_mohm.lower for _, cell in clipped),
                                       upper=max(cell.impedance_mohm.upper for _, cell in clipped))
        return finish("ESTIMATE")
    if possible:
        add("target_overlaps_uncertain_envelope", reference.source)
    if report["candidates"]:
        return finish("CANDIDATES")
    if report["coverage"] == "COMPLETE" and not possible:
        add("no_candidate_in_fully_covered_domain", reference.source)
        return finish("NO_SOLUTION")
    return finish()


def forward(scope: Scope, geometry: Window | None, *, fabrication: Fabrication | None,
            stackup: Stackup | None, reference: Reference | None, geometry_context: Source | None):
    """正查需整个几何区在工艺、计算域及参考表覆盖内。返回包络，不插值。"""
    return _evaluate("FORWARD", scope, geometry, fabrication, stackup, reference, geometry_context, None)


def reverse(scope: Scope, geometry: Window | None, target_mohm: Interval | None, *,
            fabrication: Fabrication | None, stackup: Stackup | None, reference: Reference | None,
            geometry_context: Source | None):
    """仅返回整包络落在目标内的宽/距区间。超域和缺覆盖不等同于无解。"""
    return _evaluate("REVERSE", scope, geometry, fabrication, stackup, reference, geometry_context, target_mohm)


def evidence_state(previous, current):
    """旧结果只可引用同一输入指纹；状态不代表实物复验。"""
    old, new = previous["provenance"], current["provenance"]
    different = sorted(k for k in old.keys() | new.keys() if old.get(k) != new.get(k))
    status = ("STALE" if different or previous["input_hash"] != current["input_hash"]
              else "CURRENT" if previous["status"] in ("ESTIMATE", "CANDIDATES") else "UNKNOWN")
    return dict(status=status, changed=different)
