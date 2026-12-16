"""小板终检：独立于搜索网格，直接比较连续的线段、圆盘和轴对齐矩形（mil）。"""
from dataclasses import dataclass
from itertools import combinations
from math import hypot, isfinite


def point_distance(p, a, b):
    x, y = p[0]-a[0], p[1]-a[1]
    dx, dy = b[0]-a[0], b[1]-a[1]
    t = max(0, min(1, (x*dx+y*dy)/(dx*dx+dy*dy))) if dx or dy else 0
    return hypot(x-dx*t, y-dy*t)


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

    def gap(self, other):
        if self.contains(other.vertices[0]) or other.contains(self.vertices[0]):
            return -self.radius-other.radius
        return min(distance(a,b,c,d) for a,b in self.edges()
                   for c,d in other.edges()) - self.radius-other.radius


def verify(board, geometry, tracks, vias, rules):
    shapes = []
    for part in geometry["footprints"]:
        for p in part["pads"]:
            x, y = p["boardAt"]
            w, h = p["width"]/2, p["height"]/2
            if p["layer"] != 1 or p["hole"] or not (w > 0 and h > 0):
                raise ValueError("仅支持顶层矩形贴片焊盘")
            shapes.append(Copper(p["net"], 1, f"{part['ref']}.{p['num']}",
                                 ((x-w,y-h), (x+w,y-h), (x+w,y+h), (x-w,y+h)), 0))
    for i, t in enumerate(tracks):
        a, b = t["points"]
        if a == b or t["layer"] not in (1, 2) or not t["width"] > 0:
            raise ValueError("线段尺寸或层错误")
        shapes.append(Copper(t["net"], t["layer"], f"走线{i}", (a, b), t["width"]/2))
    for i, v in enumerate(vias):
        if v["diameter"] != rules.diameter or v["drill"] != rules.drill:
            raise ValueError("过孔规格错误")
        shapes.append(Copper(v["net"], 3, f"过孔{i}", (v["at"],), v["diameter"]/2))

    groups = list(range(len(shapes)))
    for shape in shapes:
        for x, y in shape.vertices:
            if not all(map(isfinite, (x,y,shape.radius))) or min(
                    x, y, board["width"]-x, board["height"]-y) < rules.edge+shape.radius:
                raise ValueError(f"{shape.name} 板边净距或坐标异常")
    closest = None
    for i, j in combinations(range(len(shapes)), 2):
        a, b = shapes[i], shapes[j]
        if not a.layer & b.layer:
            continue
        gap = a.gap(b)
        # 即便同网也不允许孔落焊盘或孔间距不足；两个独立焊盘不能重叠。
        if a.net != b.net or (len(a.vertices) != 2 and len(b.vertices) != 2):
            if gap < rules.clearance:
                raise ValueError(f"{a.name}/{b.name} 净距不足：{gap:.4f} mil")
            closest = gap if closest is None else min(closest, gap)
        elif gap < 0 and groups[i] != groups[j]:
            old, new = groups[j], groups[i]
            groups = [new if k == old else k for k in groups]
    for net in sorted({s.net for s in shapes}):
        if len({g for s,g in zip(shapes, groups) if s.net == net}) != 1:
            raise ValueError(f"{net} 存在断路或孤立铜段")
    return {"objects": len(shapes), "min_checked_gap_mil": closest, "status": "PASS"}
