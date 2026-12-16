"""双层小板路由。使用顶面矩形 SMD 焊盘和贯通过孔，所有几何以 mil 计。"""
from collections import defaultdict
from dataclasses import dataclass
from math import ceil, floor, hypot, sqrt

from .search import NoRoute, search


@dataclass(frozen=True)
class Rules:
    step: int = 10
    clearance: int = 10
    edge: int = 16
    diameter: int = 26
    drill: int = 12
    tight_bounds: bool = False


def cells(x, y, half_w, half_h, radius, step):
    """到矩形（或点）距离小于 radius 的格点。"""
    for i in range(ceil((x-half_w-radius)/step), floor((x+half_w+radius)/step)+1):
        dx = max(abs(i*step-x)-half_w, 0)
        for j in range(ceil((y-half_h-radius)/step), floor((y+half_h+radius)/step)+1):
            dy = max(abs(j*step-y)-half_h, 0)
            if dx*dx + dy*dy < radius*radius:
                yield i, j


def obstacles(pads, paths, vias, net, width, rules):
    blocked, no_via = set(), set()
    step, gap = rules.step, rules.clearance
    # 点到线段的最近点若在段内，垂足到较近端点 ≤ 半个对角步长；
    # 距离上界由直角三角形给出，不能把两条边直接相加堵死窄通道。
    half_step = step / sqrt(2)
    def pad_radius(d):
        return hypot(d,half_step) if rules.tight_bounds else d+half_step
    r = width/2
    vr = rules.diameter/2
    for name, x, y, w, h in pads:
        no_via.update(cells(x, y, w/2, h/2, vr+gap, step))
        if name != net:
            blocked.update((i, j, 1) for i, j in cells(x, y, w/2, h/2, r+gap+half_step, step))
    for name, other_width, points in paths:
        if name == net:
            continue
        for i, j, side in points:
            no_via.update(cells(i*step, j*step, 0, 0, pad_radius(vr+gap+other_width/2), step))
            # 两段不相交时至少一个最近点在端点；相交时需覆盖两个半步。
            radius = (max(pad_radius(gap+r+other_width/2), 2*half_step+1e-9)
                      if rules.tight_bounds else gap+r+other_width/2+2*half_step)
            blocked.update((a, b, side) for a, b in cells(i*step, j*step, 0, 0, radius, step))
    for name, i, j in vias:
        no_via.update(cells(i*step, j*step, 0, 0, 2*vr+gap, step))
        if name != net:
            for a, b in cells(i*step, j*step, 0, 0, pad_radius(vr+r+gap), step):
                blocked.update(((a, b, 1), (a, b, 2)))
    return blocked, no_via


def tracks(paths, step):
    # 共享树的接入点必须保留为显式端点，而非落在折线段中间。
    ends = {point for _, _, points in paths for point in (points[0], points[-1])}
    result = []
    for net, width, points in paths:
        start = points[0]
        for i in range(1, len(points)):
            p, q = points[i-1], points[i]
            if p[2] != q[2]:
                start = q
                continue
            if i+1 < len(points) and q not in ends:
                nxt = points[i+1]
                if nxt[2] == q[2] and (q[0]-p[0], q[1]-p[1]) == (nxt[0]-q[0], nxt[1]-q[1]):
                    continue
            xy = [[x*step, y*step] for x, y, _ in (start, q)]
            result.append(dict(net=net, width=width, layer=q[2], points=xy))
            start = q
    return result


def route(board, geometry, widths, order, rules=Rules(), *, escape=None, via_cost=280000):
    if board["layers"] != 2 or geometry["units"]["pcb"] != "mil":
        raise ValueError("仅支持以 mil 表示的双层板")
    if set(order) != widths.keys() or len(order) != len(widths):
        raise ValueError("布线优先级与线宽规则不匹配")
    step = rules.step
    margin = ceil((rules.edge+max(rules.diameter, max(widths.values()))/2)/step)
    bounds = margin, margin, floor(board["width"]/step)-margin, floor(board["height"]/step)-margin
    pads, paths, vias, stats = [], [], [], {}
    reserve, corridors = [], []
    endpoints = defaultdict(set)
    for part in geometry["footprints"]:
        escape_steps = (escape or {}).get(part["ref"],0)
        if escape_steps:
            columns = sorted({pad["boardAt"][0] for pad in part["pads"]})
            if (len(columns) != 2 or type(escape_steps) is not int or escape_steps < 0
                    or 2*(escape_steps+6)*step >= columns[1]-columns[0]):
                raise ValueError("内侧引出只适用于两列焊盘，且两侧引出不能相遇")
            rows = sorted({pad["boardAt"][1] for pad in part["pads"]})
        for pad in part["pads"]:
            if pad["layer"] != 1 or pad["hole"] or pad["net"] not in widths:
                raise ValueError(f"{part['ref']} 的焊盘层、孔或网络不受支持")
            x, y = pad["boardAt"]
            net, w, h = pad["net"], pad["width"], pad["height"]
            i, j = round(x/step), round(y/step)
            if abs(x-i*step)+widths[net]/2 > w/2 or abs(y-j*step)+widths[net]/2 > h/2:
                raise ValueError(f"{part['ref']}.{pad['num']} 无法接入网格，请减小步长")
            pads.append((net, x, y, w, h))
            if escape_steps:
                direction = 1 if x == columns[0] else -1
                length = escape_steps+6*(rows.index(y)%2)
                stub = [(i+direction*k,j,1) for k in range(length+1)]
                corridors.append((net,widths[net],stub))
                reserve.append((net,stub[-1][0],j))
            endpoints[net].add((i, j, 1))
    for net in order:
        todo = endpoints[net].copy()
        if len(todo) < 2:
            raise ValueError(f"{net} 没有足够的可用端点")
        tree = {min(todo)}
        todo -= tree
        expanded = 0
        width = widths[net]
        possible = [p for p in reserve if p[0] not in stats and p[0] != net]
        channels = [p for p in corridors if p[0] not in stats and p[0] != net]
        blocked, no_via = obstacles(pads, paths+channels, vias+possible, net, width, rules)
        while todo:
            def distance(p):
                return min(hypot(p[0]-x, p[1]-y) for x, y, _ in tree), p

            start = min(todo, key=distance)
            try:
                path = search(bounds, blocked, no_via, start, tree, via_cost=via_cost)
            except NoRoute as error:
                raise ValueError(f"{net} 在 {start} 搜索失败：{error}") from error
            expanded += path.expanded
            points = path.points
            for a, b in zip(points, points[1:]):
                if a[2] != b[2]:
                    i, j = a[:2]
                    if (i, j) in no_via:
                        raise ValueError(f"{net} 单条路径的过孔过近")
                    vias.append((net, i, j))
                    no_via.update(cells(i*step, j*step, 0, 0, rules.diameter+rules.clearance, step))
            paths.append((net, width, points))
            tree.update(points)
            todo -= tree
        stats[net] = expanded
    holes = [dict(net=n, at=[i*step, j*step], diameter=rules.diameter, drill=rules.drill)
             for n, i, j in vias]
    return tracks(paths, step), holes, stats
