"""逐脚引出的输入适配；只解析当前几何，不按别名、显示文字或遍历次序猜测身份。"""
from collections.abc import Mapping
from dataclasses import dataclass
from math import isfinite

from .clearance import Copper
from .search import DIRECTIONS


@dataclass(frozen=True)
class Escape:
    """兼容旧双列通道和交错孔位。身份同 identity.Component，空路径表示根实例。

    endpoints 为目标封装完整的 (物理脚号, 网络 ID) 对，保留重复以便拒绝歧义。
    此模式要求 footprints 均标注 instance 和 native_id；pad.net、widths 和
    order 用同一套网络 ID。身份与网络 ID 由调用方独立提供，不从 ref 反推。
    """
    instance: tuple[str, ...]
    native_id: str
    endpoints: tuple[tuple[str, str], ...]
    steps: int


@dataclass(frozen=True)
class EscapeEndpoint:
    """物理脚号保留原字符串。start 是焊盘中心，end 是目标格点，均为板上 mil。

    direction 为网格八邻域单位向量，steps 为正整数。end 必须等于 start
    吸附到网格后沿 direction 走 steps 格的位置。两者均为独立声明，不从输入补全。
    默认仅预留通道；reserve_via=True 才另外在 end 预留规则指定的贯通孔。
    """
    pin: str
    net: str
    layer: int
    start: tuple[float, float]
    direction: tuple[int, int]
    steps: int
    end: tuple[float, float]
    reserve_via: bool = False


@dataclass(frozen=True)
class EscapePlan:
    """同一稳定实例中，目标对象的每个物理脚必须恰好声明一次。"""
    instance: tuple[str, ...]
    native_id: str
    endpoints: tuple[EscapeEndpoint, ...]


def _text(value):
    if not isinstance(value, str) or not value.strip():
        raise ValueError("引出身份、脚号和网络必须为非空字符串")
    return value


def _key(instance, native_id):
    if not isinstance(instance, (list, tuple)):
        raise ValueError("缺少有效的引出实例路径")
    return tuple(map(_text, instance)), _text(native_id)


def _pins(pairs):
    pins = {}
    for pair in pairs:
        if not isinstance(pair, (tuple, list)) or len(pair) != 2:
            raise ValueError("引出端点需要物理脚号和网络")
        number, net = map(_text, pair)
        if number in pins:
            raise ValueError("引出端点脚号重复")
        pins[number] = net
    if not pins:
        raise ValueError("缺少引出端点")
    return pins


def _steps(value):
    if type(value) is not int or value <= 0:
        raise ValueError("引出步数必须为正整数")
    return value


def bind(board, footprints, widths, rules, escape):
    """返回旧双列输入和已核对的逐脚声明；旧位号字典仅限未标注稳定身份的几何。"""
    if footprints is None:
        raise ValueError("缺少封装几何")
    if escape is None or (isinstance(escape, Mapping) and not escape):
        return [(part, 0) for part in footprints], []
    _validate(board, footprints, widths, rules)
    legacy = isinstance(escape, Mapping)
    parts, pins, plans = {}, {}, []
    for part in footprints:
        if legacy:
            if "instance" in part or "native_id" in part:
                raise ValueError("已标注身份的几何不能按位号引出")
            key = _text(part.get("ref"))
        else:
            key = _key(part.get("instance"), part.get("native_id"))
        if key in parts:
            raise ValueError(f"引出对象歧义：{key}")
        parts[key] = part
        if not legacy:
            pins[key] = _pins((p.get("num"), p.get("net")) for p in part["pads"])

    steps = {}
    if legacy:
        steps = {_text(ref): _steps(n) for ref, n in escape.items()}
        if steps.keys() - parts.keys():
            raise ValueError("旧引出位号未命中")
    else:
        if not isinstance(escape, (tuple, list)) or not escape:
            raise ValueError("需要非空的引出声明序列")
        for spec in escape:
            if not isinstance(spec, (Escape, EscapePlan)) or not isinstance(spec.endpoints, (tuple, list)):
                raise ValueError("引出声明或端点格式错误")
            key = _key(spec.instance, spec.native_id)
            if key not in parts or key in steps:
                raise ValueError(f"引出对象未命中或重复声明：{key}")
            if isinstance(spec, Escape):
                if _pins(spec.endpoints) != pins[key]:
                    raise ValueError(f"引出端点与封装不符：{key}")
                steps[key] = _steps(spec.steps)
            else:
                if not all(isinstance(ep, EscapeEndpoint) for ep in spec.endpoints):
                    raise ValueError(f"逐脚引出端点格式错误：{key}")
                if _pins((ep.pin, ep.net) for ep in spec.endpoints) != pins[key]:
                    raise ValueError(f"引出端点与封装不符：{key}")
                pads = {p["num"]: p for p in parts[key]["pads"]}
                for ep in spec.endpoints:
                    plans.append(_plan(key, pads[ep.pin], ep, rules.step))
                steps[key] = 0
    return [(part, steps.get(key, 0)) for key, part in parts.items()], plans


def _pair(value, valid):
    return isinstance(value, (tuple, list)) and len(value) == 2 and all(map(valid, value))


def _plan(key, pad, ep, step):
    label = (*key, ep.pin)
    if (type(ep.layer) is not int or ep.layer != pad["layer"]
            or not _pair(ep.start, _finite) or tuple(ep.start) != tuple(pad["boardAt"])):
        raise ValueError(f"引出端点起点或层与焊盘不符：{label}")
    if not _pair(ep.direction, lambda v: type(v) is int) or tuple(ep.direction) not in DIRECTIONS:
        raise ValueError(f"引出方向须为八邻域单位向量：{label}")
    if type(ep.reserve_via) is not bool:
        raise ValueError(f"是否预留引出孔须显式为布尔值：{label}")
    count = _steps(ep.steps)
    start = tuple(round(v/step) for v in ep.start)
    end = tuple(a + d*count for a, d in zip(start, ep.direction))
    if not _pair(ep.end, _finite) or tuple(ep.end) != tuple(v*step for v in end):
        raise ValueError(f"引出终点与起点、方向或步数不符：{label}")
    return label, ep.net, ep.layer, start, end, tuple(ep.direction), count, ep.reserve_via


def add_reservations(plans, pads, corridors, reserves, widths, rules, board):
    """分开检查并提交通道和申请的孔位。两者都不生成实际铜。"""
    if not plans:
        return
    step, gap = rules.step, rules.clearance
    radius = rules.diameter/2

    def xy(p):
        return p[0]*step, p[1]*step

    def line(net, width, a, b, layer, name):
        return Copper(net, layer, name, (xy(a), xy(b)), width/2)

    def via(net, point, name):
        return Copper(net, 3, name, (xy(point),), radius)

    def blocked(a, b):
        return (a.net != b.net or (a.layer == b.layer == 3)) and a.gap(b) < gap

    def edge_violation(shape):
        return any(min(x, y, board["width"]-x, board["height"]-y) < rules.edge + shape.radius
                   for x, y in shape.vertices)

    pad_shapes = [
        Copper(net, 1, "焊盘", ((x-w/2, y-h/2), (x+w/2, y-h/2), (x+w/2, y+h/2), (x-w/2, y+h/2)), 0)
        for net, x, y, w, h in pads
    ]
    # 旧双列通道和孔位仍按原契约生成；有逐脚声明时才做以下新增预检。
    others = [line(net, width, points[0], points[-1], points[0][2], "旧双列预留")
              for net, width, points in corridors]
    others.extend(via(net, (x, y), "旧双列孔位") for net, x, y in reserves)
    for name, net, layer, start, end, _, _, reserve_via in plans:
        channel = line(net, widths[net], start, end, layer, str(name))
        shapes = [channel, via(net, end, str(name))] if reserve_via else [channel]
        if any(map(edge_violation, shapes)):
            raise ValueError(f"引出通道或预留孔板边净距不足：{name}")
        if any((shape.layer == 3 or shape.net != pad.net) and shape.gap(pad) < gap
               for shape in shapes for pad in pad_shapes) or any(
                blocked(shape, other) for shape in shapes for other in others):
            raise ValueError(f"引出受阻或净距不足：{name}")
        others.extend(shapes)

    # 通过物理预检后再展开格点。未申请孔位的通道只进入 corridors。
    for _, net, layer, (x, y), (u, v), (dx, dy), count, reserve_via in plans:
        corridors.append((net, widths[net], [(x+dx*k, y+dy*k, layer) for k in range(count+1)]))
        if reserve_via:
            reserves.append((net, u, v))


def _finite(value):
    try:
        return type(value) in (int, float) and isfinite(value)
    except OverflowError:
        return False


def _validate(board, footprints, widths, rules):
    """检查引出所依赖的尺寸，避免坏坐标进入取整或障碍膨胀。"""
    if (not widths or not all(_finite(d) and d > 0 for d in (
            board.get("width"), board.get("height"), rules.diameter, rules.drill, *widths.values()))
            or rules.drill >= rules.diameter
            or not all(_finite(d) and d >= 0 for d in (rules.edge, rules.clearance))):
        raise ValueError("引出板框或布线规则尺寸无效")
    if not isinstance(footprints, (list, tuple)):
        raise ValueError("缺少引出封装")
    occupied = set()
    for part in footprints:
        pads = part.get("pads") if isinstance(part, Mapping) else None
        if not isinstance(pads, (list, tuple)) or not pads:
            raise ValueError("缺少引出焊盘")
        for pad in pads:
            xy = pad.get("boardAt") if isinstance(pad, Mapping) else None
            if not isinstance(xy, (list, tuple)) or len(xy) != 2 or not all(map(_finite, xy)):
                raise ValueError("引出焊盘坐标无效")
            if (type(pad.get("layer")) is not int or pad["layer"] != 1 or pad.get("hole", True) not in (None, 0)
                    or _text(pad.get("net")) not in widths):
                raise ValueError("引出焊盘层、孔或网络不受支持")
            for pos, size in zip(xy, ("width", "height")):
                d = pad.get(size)
                if not _finite(d) or d <= 0 or min(pos, board[size]-pos) < rules.edge+d/2:
                    raise ValueError("引出焊盘尺寸或板边净距无效")
            cell = tuple(round(v/rules.step) for v in xy)
            if cell in occupied:
                raise ValueError("引出焊盘网格端点重合")
            occupied.add(cell)
