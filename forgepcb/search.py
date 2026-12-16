"""双层八邻域 A*。同一格点不同来向的剩余代价可能不同。"""
from dataclasses import dataclass
import heapq
from math import inf


DIRECTIONS = ((1, 0), (1, 1), (0, 1), (-1, 1), (-1, 0), (-1, -1), (0, -1), (1, -1))
Point = tuple[int, int, int]


class NoRoute(ValueError):
    def __init__(self, cause, expanded):
        self.cause = cause
        self.expanded = expanded
        super().__init__(f"{cause}，已展开 {expanded} 个状态")


@dataclass(frozen=True)
class Path:
    points: list[Point]
    cost: int
    expanded: int


def octile(dx, dy):
    """以千分之一代价单位计价，正交步 10，斜步 14.142。"""
    return 10000 * max(dx, dy) + 4142 * min(dx, dy)


def search(bounds, blocked, no_via, start, goals, *, via_cost=280000, budget=250000):
    """从表贴焊盘接入已有树；障碍由上游根据线宽膨胀，坐标为闭区间格点。"""
    left, bottom, right, top = bounds

    def free(point):
        x, y, layer = point
        return layer in (1, 2) and left <= x <= right and bottom <= y <= top and point not in blocked

    if not free(start):
        raise NoRoute("起点被阻挡", 0)
    targets = {p for p in goals if free(p)}
    if not targets:
        raise NoRoute("没有可用终点", 0)
    if via_cost is not None and via_cost <= 0:
        raise ValueError("换层代价必须为正")
    xs, ys, layers = zip(*targets)
    x0, x1, y0, y1 = min(xs), max(xs), min(ys), max(ys)
    sides = set(layers)

    def estimate(x, y, layer):
        # 到目标包围框的距离 + 必要换层下界，不锁死到任意一个目标点。
        return octile(max(0, x0-x, x-x1), max(0, y0-y, y-y1)) + (
            via_cost if via_cost and layer not in sides else 0)

    first = (*start, -1)
    queue = [(estimate(*start), 0, first)]
    best, prev = {first: 0}, {first: None}
    expanded = 0
    while queue:
        _, cost, state = heapq.heappop(queue)
        if cost != best[state]:
            continue
        if expanded >= budget:
            raise NoRoute("搜索预算耗尽", expanded)
        expanded += 1
        x, y, layer, incoming = state
        if (x, y, layer) in targets:
            path = []
            while state is not None:
                path.append(state[:3])
                state = prev[state]
            return Path(path[::-1], cost, expanded)

        def visit(nx, ny, side, direction, step):
            key = (nx, ny, side, direction)
            candidate = cost + step
            if candidate < best.get(key, inf) and free(key[:3]):
                best[key], prev[key] = candidate, state
                heapq.heappush(queue, (candidate + estimate(nx, ny, side), candidate, key))

        for d, (dx, dy) in enumerate(DIRECTIONS):
            turn = abs(d-incoming) if incoming >= 0 else 0
            bend = min(turn, 8-turn)
            if bend <= 2:
                step = (14142 if dx and dy else 10000) + (0, 24000, 200000)[bend]
                visit(x+dx, y+dy, layer, d, step)
        if via_cost and (x, y) not in no_via and incoming != -2:
            visit(x, y, 3-layer, -2, via_cost)
    raise NoRoute("当前网格无可达路径", expanded)
