"""小板终检：独立于搜索网格，直接比较连续的线段、圆盘和轴对齐矩形（mil）。"""
from collections.abc import Mapping
from dataclasses import dataclass
from itertools import combinations
from math import hypot, isfinite, ulp
from fractions import Fraction
from decimal import Context, Decimal, localcontext
from functools import cached_property
from typing import NamedTuple


def _half_extent(value):
    half = value / 2
    if half * 2 != value:
        raise ValueError("铜尺寸无法准确折半")
    return half


def point_distance(p, a, b):
    # Choose the same origin for both traversal directions.
    if (a[0], a[1]) > (b[0], b[1]):
        a, b = b, a
    x, y = p[0]-a[0], p[1]-a[1]
    dx, dy = b[0]-a[0], b[1]-a[1]
    dot = x*dx + y*dy
    if dot <= 0:
        return hypot(x, y)
    if dot >= dx*dx + dy*dy:
        return hypot(p[0]-b[0], p[1]-b[1])
    return abs(x*dy-y*dx) / hypot(dx, dy)


def _squared(p, a, b):
    x, y = p[0]-a[0], p[1]-a[1]
    dx, dy = b[0]-a[0], b[1]-a[1]
    dot = x*dx + y*dy
    length2 = dx*dx + dy*dy
    if dot <= 0:
        return x*x + y*y
    if dot >= length2:
        return (x-dx)**2 + (y-dy)**2
    return (x*dy - y*dx)**2 / length2


def _centre_squared(left, right):
    if left.contains(right.vertices[0]) or right.contains(left.vertices[0]):
        return 0
    best = None
    for a, b in left.exact_edges:
        for c, d in right.exact_edges:
            if cross(a,b,c)*cross(a,b,d) < 0 and cross(c,d,a)*cross(c,d,b) < 0:
                return 0
            value = min(_squared(a,c,d), _squared(b,c,d), _squared(c,a,b), _squared(d,a,b))
            best = value if best is None else min(best, value)
    return best


def _measure(left, right, limit):
    """Use the approximate gap only when safely away from the boundary."""
    if left.normal_scale and right.normal_scale:
        gap = left.gap(right)
        if abs(gap-limit) > 32 * max(left.precision, right.precision, ulp(limit)):
            return gap, (gap > limit) - (gap < limit)
    centre = _centre_squared(left, right)
    radius = Fraction(left.radius) + Fraction(right.radius)
    threshold = (radius + Fraction(limit)) ** 2
    if centre == threshold:
        return float(limit), 0
    # Rationalise sqrt(centre) - radius before rounding the reported gap.
    # Only the signed, exact squared comparison determines acceptance.
    with localcontext(Context(prec=40)):
        def dec(q):
            return Decimal(q.numerator) / Decimal(q.denominator)
        denominator = dec(centre).sqrt() + dec(radius)
        gap = float(dec(centre - radius**2) / denominator) if denominator else 0.0
    return gap, 1 if centre > threshold else -1


def cross(a, b, p):
    return (b[0]-a[0])*(p[1]-a[1]) - (b[1]-a[1])*(p[0]-a[0])


def distance(a, b, c, d):
    if cross(a,b,c)*cross(a,b,d) < 0 and cross(c,d,a)*cross(c,d,b) < 0:
        return 0
    return min(point_distance(a,c,d), point_distance(b,c,d),
               point_distance(c,a,b), point_distance(d,a,b))


@dataclass(frozen=True)
class Copper:
    net: str
    layer: int  # 3 表示贯通两面
    name: str
    vertices: tuple
    radius: float

    def contains(self, p):
        return len(self.vertices) == 4 and all(
            a <= v <= b for a, v, b in zip(self.vertices[0], p, self.vertices[2]))

    def edges(self):
        if len(self.vertices) == 4:
            return list(zip(self.vertices, self.vertices[1:]+self.vertices[:1]))
        return [(self.vertices[0], self.vertices[-1])]

    @cached_property
    def normal_scale(self):
        # Intersections multiply two determinants. Keep fourth powers in range.
        return all(not x or 2.0**-180 <= abs(x) <= 2.0**180
                   for point in self.vertices for x in point)

    @cached_property
    def precision(self):
        return max(ulp(self.radius), *(ulp(x) for point in self.vertices for x in point))

    @cached_property
    def exact_edges(self):
        return tuple((tuple(map(Fraction, a)), tuple(map(Fraction, b))) for a, b in self.edges())

    def gap(self, other):
        if self.contains(other.vertices[0]) or other.contains(self.vertices[0]):
            return -self.radius-other.radius
        large, small = sorted((self.radius, other.radius), reverse=True)
        return min(distance(a,b,c,d) for a,b in self.edges()
                   for c,d in other.edges()) - large - small


class Pad(NamedTuple):
    """板坐标轴对齐矩形。仅历史五元组内部接口省略层时取顶面。"""
    net: str
    x: float
    y: float
    width: float
    height: float
    layer: int = 1

    def copper(self, name):
        x, y, w, h = self.x, self.y, _half_extent(self.width), _half_extent(self.height)
        return Copper(self.net, self.layer, name,
                      ((x-w,y-h), (x+w,y-h), (x+w,y+h), (x-w,y+h)), 0)


def finite(value):
    try:
        return type(value) in (int, float) and isfinite(value)
    except OverflowError:
        return False


def _point(xy):
    return isinstance(xy, (tuple, list)) and len(xy) == 2 and all(map(finite, xy))


def _text(value):
    return isinstance(value, str) and bool(value.strip())


def validate_pads(board, footprints, rules, *, two_sided_smd):
    """在取整和连续终检前核对矩形模型。此处不把层号当成贯通孔掩码。"""
    if type(two_sided_smd) is not bool:
        raise ValueError("双面贴片能力须显式为布尔值")
    if (not isinstance(board, Mapping) or (two_sided_smd and (
            type(board.get("layers")) is not int or board["layers"] != 2))
            or not all(finite(d) and d > 0 for d in (
                board.get("width"), board.get("height"), rules.diameter, rules.drill))
            or rules.drill >= rules.diameter
            or not all(finite(d) and d >= 0 for d in (rules.edge, rules.clearance))):
        raise ValueError("板框或布线规则尺寸无效")
    if not isinstance(footprints, (list, tuple)) or (two_sided_smd and not footprints):
        raise ValueError("缺少封装")
    for part in footprints:
        pads = part.get("pads") if isinstance(part, Mapping) else None
        if not isinstance(pads, (list, tuple)) or not pads:
            raise ValueError("缺少焊盘")
        for pad in pads:
            if not isinstance(pad, Mapping) or not _point(pad.get("boardAt")):
                raise ValueError("焊盘坐标无效")
            layer = pad.get("layer")
            if (type(layer) is not int or layer not in ((1, 2) if two_sided_smd else (1,))
                    or pad.get("hole", True) not in (None, 0) or not _text(pad.get("net"))):
                raise ValueError("焊盘层、孔或网络不受支持")
            if two_sided_smd and (
                    pad.keys() - {"num", "net", "boardAt", "width", "height", "layer", "hole", "shape"}
                    or pad.get("shape", "rect") not in ("rect", "RECT")
                    or (pad["hole"] is not None and not finite(pad["hole"]))
                    or not _text(pad.get("num"))):
                raise ValueError("双面模式仅支持带脚号的轴对齐矩形贴片焊盘")
            for pos, size in zip(pad["boardAt"], ("width", "height")):
                d = pad.get(size)
                if not finite(d) or d <= 0 or min(pos, board[size]-pos) < rules.edge+d/2:
                    raise ValueError("焊盘尺寸或板边净距无效")


def verify(board, geometry, tracks, vias, rules, *, two_sided_smd=False):
    """按实际铜层验净距和连通；仅显式双面模式允许底面矩形焊盘。"""
    if two_sided_smd is not False:
        if (not isinstance(geometry, Mapping) or not isinstance(geometry.get("units"), Mapping)
                or geometry["units"].get("pcb") != "mil"):
            raise ValueError("仅支持 mil 几何")
        validate_pads(board, geometry.get("footprints"), rules, two_sided_smd=two_sided_smd)
    elif (not isinstance(board, Mapping)
            or not all(finite(d) and d > 0 for d in (
                board.get("width"), board.get("height"), rules.diameter, rules.drill))
            or rules.drill >= rules.diameter
            or not all(finite(d) and d >= 0 for d in (rules.edge, rules.clearance))):
        raise ValueError("板框或布线规则尺寸无效")
    elif (isinstance(geometry, Mapping) and isinstance(geometry.get("units"), Mapping)
            and "pcb" in geometry["units"] and geometry["units"]["pcb"] != "mil"):
        raise ValueError("仅支持 mil 几何")
    shapes = []
    first_boolean_pad = None
    for index, part in enumerate(geometry["footprints"]):
        for p in part["pads"]:
            if not two_sided_smd and not _text(p.get("net")):
                raise ValueError("焊盘网络须为非空白文本")
            x, y = p["boardAt"]
            # Copper corners no longer retain the type of the pad centre.
            if first_boolean_pad is None and (type(x) is bool or type(y) is bool):
                first_boolean_pad = len(shapes)
            pad = Pad(p["net"], x, y, p["width"], p["height"], p["layer"])
            if not two_sided_smd and (type(pad.layer) is not int or pad.layer != 1
                                      or p["hole"] or not (pad.width > 0 and pad.height > 0)
                                      or type(pad.width) is bool or type(pad.height) is bool
                                      or p.get("shape", "rect") not in ("rect", "RECT")):
                raise ValueError("仅支持顶层矩形贴片焊盘")
            label = part.get("ref", index) if two_sided_smd else part["ref"]
            shapes.append(pad.copper(f"{label}.{p['num']}"))
    for i, t in enumerate(tracks):
        if not two_sided_smd and not _text(t.get("net")):
            raise ValueError("线段网络须为非空白文本")
        if two_sided_smd and (not isinstance(t, Mapping) or not _text(t.get("net"))
                              or set(t) != {"net", "points", "layer", "width"}
                              or not isinstance(t.get("points"), (tuple, list))
                              or len(t["points"]) != 2 or not all(map(_point, t["points"]))
                              or type(t.get("layer")) is not int or not finite(t.get("width"))):
            raise ValueError("线段坐标、尺寸或层错误")
        a, b = t["points"]
        if (not two_sided_smd and "layer" in t and "width" in t
                and (type(t["layer"]) is not int or not finite(t["width"]))):
            raise ValueError("线段尺寸或层错误")
        if tuple(a) == tuple(b) or t["layer"] not in (1, 2) or not t["width"] > 0:
            raise ValueError("线段尺寸或层错误")
        shapes.append(Copper(t["net"], t["layer"], f"走线{i}", (a, b), _half_extent(t["width"])))
    for i, v in enumerate(vias):
        if not two_sided_smd and not _text(v.get("net")):
            raise ValueError("过孔网络须为非空白文本")
        if two_sided_smd and (not isinstance(v, Mapping) or set(v) != {"net", "at", "diameter", "drill"}
                              or not _point(v["at"]) or not _text(v["net"])
                              or not finite(v["diameter"]) or not finite(v["drill"])):
            raise ValueError("仅支持标准贯通孔")
        if v["diameter"] != rules.diameter or v["drill"] != rules.drill:
            raise ValueError("过孔规格错误")
        shapes.append(Copper(v["net"], 3, f"过孔{i}", (v["at"],), _half_extent(v["diameter"])))

    groups = list(range(len(shapes)))
    for index, shape in enumerate(shapes):
        if index == first_boolean_pad:
            raise ValueError("焊盘坐标无效")
        for x, y in shape.vertices:
            if type(x) is bool or type(y) is bool:
                raise ValueError(f"{shape.name} 板边净距或坐标异常")
            if not all(map(isfinite, (x,y,shape.radius))) or min(
                    x, y, board["width"]-x, board["height"]-y) < rules.edge+shape.radius:
                raise ValueError(f"{shape.name} 板边净距或坐标异常")
    closest = None
    for i, j in combinations(range(len(shapes)), 2):
        a, b = shapes[i], shapes[j]
        if not a.layer & b.layer:
            continue
        # 即便同网也不允许孔落焊盘或孔间距不足；两个独立焊盘不能重叠。
        if a.net != b.net or (len(a.vertices) != 2 and len(b.vertices) != 2):
            gap, comparison = _measure(a, b, rules.clearance)
            if comparison < 0 or (rules.clearance == 0 and comparison == 0):
                raise ValueError(f"{a.name}/{b.name} 净距不足：{gap:.4f} mil")
            closest = gap if closest is None else min(closest, gap)
        elif groups[i] != groups[j] and _measure(a, b, 0)[1] < 0:
            old, new = groups[j], groups[i]
            groups = [new if k == old else k for k in groups]
    for net in sorted({s.net for s in shapes}):
        if len({g for s,g in zip(shapes, groups) if s.net == net}) != 1:
            raise ValueError(f"{net} 存在断路或孤立铜段")
    return {"objects": len(shapes), "min_checked_gap_mil": closest, "status": "PASS"}
