"""R04a 原生域的规范化实物读回；不解析原生文件、不核实实际导通或规则合格。

仅支持单板叠层、器件位姿和有持久身份的单层线铜。不猜测参考层、端点、
身份或邻近规则范围。跨线的规则必须声明其真正涉及的全部对象。
"""
from dataclasses import asdict, dataclass
import re

from .events import Fact
from .identity_history import Head
from .interface_locks import Pose
from .project import digest
from .source_checks import Source
from .stackup import Layer, Mask


def _id(value):
    if type(value) is not str or not value.strip() or value != value.strip():
        raise ValueError("需要稳定、非空的规范 ID")
    return value


def _sha(value):
    if type(value) is not str or not re.fullmatch("[0-9a-f]{64}", value):
        raise ValueError("需要明确的独立 SHA-256")


def _ordered(rows, cls, key):
    if type(rows) is not tuple or any(type(row) is not cls for row in rows):
        raise ValueError(f"需要规范化的 {cls.__name__} 元组")
    order = tuple(sorted(rows, key=key))
    if len({key(row) for row in order}) != len(order):
        raise ValueError("物理对象身份重复")
    return order


@dataclass(frozen=True)
class Placed:
    component_id: str  # 身份账本中的 persistent_id，不能用位号或原生短名替代
    pose: Pose

    def __post_init__(self):
        _id(self.component_id)
        if (type(self.pose) is not Pose
                or any(type(n) is not int for n in (self.pose.x_nm, self.pose.y_nm, self.pose.angle_mdeg))
                or not 0 <= self.pose.angle_mdeg < 360000 or self.pose.face not in ("front", "back")):
            raise ValueError("需要规范化的 nm/mdeg 位姿及贴装面")


@dataclass(frozen=True, order=True)
class PadEnd:
    component_id: str
    pin: str

    def __post_init__(self):
        _id(self.component_id)
        _id(self.pin)


@dataclass(frozen=True)
class Trace:
    copper_id: str  # 上游已核实的同域持久段 ID，不由几何或位置匹配
    net_id: str
    layer_id: str
    width_nm: int
    vertices_nm: tuple[tuple[int, int], ...]
    terminals: tuple[PadEnd, ...] | None
    reference_layers: tuple[str, ...] | None  # None 未知，() 已明确不使用参考层

    def __post_init__(self):
        for value in (self.copper_id, self.net_id, self.layer_id):
            _id(value)
        if type(self.width_nm) is not int or self.width_nm <= 0:
            raise ValueError("线宽须为正整数 nm")
        pts = self.vertices_nm
        if (type(pts) is not tuple or len(pts) < 2
                or any(type(p) is not tuple or len(p) != 2 or any(type(n) is not int for n in p)
                       for p in pts) or any(a == b for a, b in zip(pts, pts[1:]))):
            raise ValueError("需要非退化的整数坐标折线")
        object.__setattr__(self, "vertices_nm", min(pts, pts[::-1]))
        if self.terminals is not None:
            object.__setattr__(self, "terminals", _ordered(self.terminals, PadEnd, lambda p: (p.component_id, p.pin)))
        refs = self.reference_layers
        if refs is not None:
            if type(refs) is not tuple:
                raise ValueError("参考层必须是明确的 ID 元组")
            for layer in refs:
                _id(layer)
            if len(set(refs)) != len(refs) or self.layer_id in refs:
                raise ValueError("参考层重复或与信号层相同")
            object.__setattr__(self, "reference_layers", tuple(sorted(refs)))


@dataclass(frozen=True)
class PhysicalStack:
    layers: tuple[Layer, ...]  # 顶到底，支持交替铜/介质；材料须带版本
    mask: Mask | None

    def __post_init__(self):
        layers = self.layers
        _ordered(layers, Layer, lambda row: row.layer_id)
        if (len(layers) < 3 or len(layers) % 2 != 1
                or any(layer.kind != ("dielectric" if i % 2 else "copper") for i, layer in enumerate(layers))):
            raise ValueError("需要有效的有序铜/介质叠层")
        if self.mask is not None and type(self.mask) is not Mask:
            raise ValueError("需要明确的阻焊事实或未知")


@dataclass(frozen=True)
class PhysicalReadback:
    """已确认的独立读回。expected SHA-256 由使用方单独传入，不从这里产生信任。

    identity 将输入绑至工程、修订、身份代次和历史摘要；parent_sha256 将
    同身份但不同物理事实的分叉分开。source 是读回产物出处，不是文件保存通知。
    traces 为完整支持范围内的清单，None 是未知而非无铜。缺位姿或叠层都阻止复用。
    """
    identity: Head
    source: Source
    parent_sha256: str | None
    stack: PhysicalStack | None
    placements: tuple[Placed, ...]
    traces: tuple[Trace, ...] | None

    def __post_init__(self):
        if type(self.identity) is not Head or type(self.source) is not Source or self.source.revision != self.identity.version:
            raise ValueError("独立读回须绑定身份账本的同一修订")
        if self.parent_sha256 is not None:
            _sha(self.parent_sha256)
        if self.stack is not None and type(self.stack) is not PhysicalStack:
            raise ValueError("需要规范物理叠层")
        object.__setattr__(self, "placements", _ordered(self.placements, Placed, lambda row: row.component_id))
        if self.traces is not None:
            object.__setattr__(self, "traces", _ordered(self.traces, Trace, lambda row: row.copper_id))

    def fingerprint(self):
        return digest(["forgepcb.native-readback/1", asdict(self)])

    def facts(self, *, components, nets, expected_sha256):
        """components 为已核实持久器件及原生引脚表；不接受手填变化及依赖清单。"""
        _sha(expected_sha256)
        if self.fingerprint() != expected_sha256:
            raise ValueError("物理读回不符独立摘要")
        placements = {row.component_id: row.pose for row in self.placements}
        if placements.keys() - components.keys():
            raise ValueError("位姿没有当前持久器件绑定")
        rows = [Fact("placement/" + k, digest(asdict(placements[k])), ("component/" + k,))
                if k in placements else Fact("placement/" + k, "missing", None)
                for k in sorted(components)]
        layer_ids, layer_kinds = (), {}
        if self.stack is None:
            rows.append(Fact("stackup", "missing", None))
        else:
            layer_ids = tuple(row.layer_id for row in self.stack.layers)
            layer_kinds = {row.layer_id: row.kind for row in self.stack.layers}
            rows.extend(Fact("layer/" + layer.layer_id, digest(asdict(layer)),
                             None if layer.kind == "dielectric" and layer.er_ppm is None else ())
                        for layer in self.stack.layers)
            mask = self.stack.mask
            mask_args = None if mask is None else asdict(mask)
            if mask_args is not None:
                del mask_args["source"]  # 读回出处变化不等于物理属性变化
            mask_known = mask is not None and (not mask.present or
                                               None not in (mask.thickness_nm, mask.er_ppm, mask.material))
            rows.extend((Fact("solder-mask", digest(mask_args), () if mask_known else None),
                         Fact("stackup", digest(layer_ids), ("solder-mask",) +
                              tuple("layer/" + layer for layer in layer_ids))))
        if self.traces is None:
            return rows + [Fact("trace-coverage", "missing", None)]
        for trace in self.traces:
            if trace.net_id not in nets:
                raise ValueError("线铜引用未知网络")
            for end in trace.terminals or ():
                pin = components.get(end.component_id, {}).get(end.pin)
                if pin is None or pin["state"] != "connected" or pin["net_id"] != trace.net_id:
                    raise ValueError("线铜端点不属于当前持久器件及物理脚网络")
            span = ()
            refs = trace.reference_layers
            edges = None
            if layer_ids:
                used = (trace.layer_id, *(refs or ()))
                if any(layer_kinds.get(k) != "copper" for k in used):
                    raise ValueError("线铜或参考层不属于当前叠层的铜层")
                pos = [layer_ids.index(k) for k in used]
                span = layer_ids[min(pos):max(pos) + 1]
                if refs is not None and trace.terminals is not None:
                    edges = {"layer/" + k for k in span}
                    edges.update("placement/" + end.component_id for end in trace.terminals)
                    if trace.layer_id in (layer_ids[0], layer_ids[-1]):
                        edges.add("solder-mask")
                    edges = tuple(edges)
            copper = "copper/" + trace.copper_id
            rows += [Fact(copper, digest([asdict(trace), span]), edges),
                     Fact("rule-input/" + trace.copper_id, "native-trace-input:1", (copper,))]
        return rows
