import unittest

from forgepcb.search import NoRoute, search


def exhaustive(start, end, obstacles):
    # 独立枚举 3×3 棋盘上的简单路径。小图上穷举，不调用待测代价函数。
    best = float("inf")

    def walk(path, cost):
        nonlocal best
        if cost >= best:
            return
        if path[-1] == end:
            best = cost
            return
        x, y = path[-1]
        for nx in range(max(0, x-1), min(3, x+2)):
            for ny in range(max(0, y-1), min(3, y+2)):
                if (nx, ny) in obstacles or (nx, ny) in path:
                    continue
                u, v = nx-x, ny-y
                step = 14142 if u*v else 10000
                if len(path) > 1:
                    dx, dy = x-path[-2][0], y-path[-2][1]
                    dot = dx*u + dy*v
                    if dot < 0:
                        continue
                    if dot == 0:
                        step += 200000
                    elif u != dx or v != dy:
                        step += 24000
                walk(path+[(nx, ny)], cost+step)

    walk([start], 0)
    return best


class SearchTests(unittest.TestCase):
    def test_direction_matters(self):
        obstacles = {(0, 1, 1), (0, 2, 1), (2, 2, 1)}
        path = search((0, 0, 4, 3), obstacles, set(), (0, 0, 1), {(4, 3, 1)}, via_cost=None)
        self.assertEqual(path.cost, 76426)
        self.assertEqual(path.points[1], (1, 0, 1))

    def test_all_128_obstacle_masks(self):
        cells = [(x, y) for x in range(3) for y in range(3) if (x,y) not in [(0,0), (2,2)]]
        for mask in range(128):
            walls = {p for i, p in enumerate(cells) if mask & (1 << i)}
            best = exhaustive((0, 0), (2, 2), walls)
            try:
                result = search((0, 0, 2, 2), {(*p, 1) for p in walls}, set(),
                                (0, 0, 1), {(2, 2, 1)}, via_cost=None)
            except NoRoute:
                self.assertEqual(best, float("inf"), mask)
            else:
                self.assertEqual(result.cost, best, mask)

    def test_cross_layer_and_no_via(self):
        walls = {(2, y, 1) for y in range(3)}
        blocked = {(0, 1), (4, 1)}
        path = search((0, 0, 4, 2), walls, blocked, (0, 1, 1), {(4, 1, 1)})
        self.assertEqual(path.points, [(0,1,1), (1,1,1), (1,1,2), (2,1,2), (3,1,2), (3,1,1), (4,1,1)])
        with self.assertRaisesRegex(NoRoute, "无可达"):
            search((0, 0, 4, 2), walls, blocked, (0, 1, 1), {(4, 1, 1)}, via_cost=None)

    def test_budget_and_endpoints(self):
        for start, goals, cause in [((-1,0,1), {(1,1,1)}, "起点"), ((0,0,1), set(), "终点"),
                                    ((0,0,1), {(3,3,1)}, "预算")]:
            with self.assertRaisesRegex(NoRoute, cause):
                search((0, 0, 3, 3), set(), set(), start, goals, budget=1)
