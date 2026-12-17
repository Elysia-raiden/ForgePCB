"""顶面轴对齐机械包络（mm）和独立的原生位姿读回（mil）。锁定位姿按原始需求比较。"""
from decimal import Decimal
from itertools import combinations
from math import hypot, isfinite

from .constraints import scaled_integer
from .resources import exact


def finite(values):
    return all(type(v) in (int,float) and isfinite(v) for v in values)


def gap(a,b):
    return hypot(max(0,b[0]-a[2],a[0]-b[2]),max(0,b[1]-a[3],a[1]-b[3]))


def check(layout, poses, sizes):
    exact(layout,"board_mm locked_mm edge_mm gap_mm keepouts_mm")
    w,h = layout["board_mm"]
    edge,space = layout["edge_mm"], layout["gap_mm"]
    if not finite([w,h,edge,space]) or min(w,h,edge,space) <= 0:
        raise ValueError("尺寸与间距应为有限正数")
    if sizes.keys() != poses.keys() or not poses:
        raise ValueError("位姿与器件包络集合不一致")
    issues, boxes = [], {}
    for ref,locked in layout["locked_mm"].items():
        if ref not in poses or locked != poses[ref]:
            issues.append(["locked",ref,locked,poses.get(ref)])
    for ref,(x,y,a) in poses.items():
        dx,dy = sizes[ref]
        if not finite([x,y,a,dx,dy]) or min(dx,dy)<=0 or a not in (0,90,180,270):
            raise ValueError(f"{ref} 无有效轴对齐包络")
        if a in (90,270):
            dx,dy = dy,dx
        box = x-dx/2,y-dy/2,x+dx/2,y+dy/2
        boxes[ref] = box
        available = min(box[0],box[1],w-box[2],h-box[3])
        if available < edge-1e-9:
            issues.append(["edge",ref,available,edge])
    for a,b in combinations(boxes,2):
        distance = gap(boxes[a],boxes[b])
        if distance < space-1e-9:
            issues.append(["clearance",a,b,distance,space])
    for i,area in enumerate(layout["keepouts_mm"]):
        x,y,u,v = area
        if not finite(area) or not (0<=x<u<=w and 0<=y<v<=h):
            raise ValueError(f"禁放区 {i} 越界或为空")
        for ref,box in boxes.items():
            distance = gap(box,area)
            if distance < space-1e-9:
                issues.append(["keepout",ref,i,distance,space])
    return dict(status="FAIL" if issues else "PASS",scope="component_boxes_2d",
                boxes=boxes,issues=issues,clearance_3d="UNKNOWN")


_FRAME = {"frame": "native_top", "length_unit": "mil", "angle_unit": "deg"}
_NATIVE_LAYERS = {"T": 1, "B": 2}


def _identity(value):
    if not isinstance(value, str) or not value or value.strip() != value or not value.isprintable():
        raise ValueError("位号和稳定身份必须是规范化非空字符串")
    return value


def _side_index(sides, expected, locks):
    exact(sides, "coordinates native_layers items")
    layers = sides["native_layers"]
    if sides["coordinates"] != _FRAME:
        raise ValueError("需要原生顶视共用原点、mil、deg")
    if layers != _NATIVE_LAYERS or any(type(n) is not int for n in layers.values()):
        raise ValueError("仅支持双层原生映射 T=1、B=2")
    if (not isinstance(expected, dict) or not expected or not isinstance(locks, dict)
            or not isinstance(sides["items"], (list, tuple))):
        raise ValueError("需要非空设计、锁清单和逐件面别声明")
    by_ref, ids = {}, set()
    for part in sides["items"]:
        exact(part, "ref object_id layer locked")
        ref, uid = _identity(part["ref"]), _identity(part["object_id"])
        if ref in by_ref or uid in ids:
            raise ValueError(f"{ref} 面别声明位号或身份重复：{uid}")
        if part["layer"] not in ("T", "B") or part["locked"] is not (ref in locks):
            raise ValueError(f"{ref} 面别未知或与锁清单不符")
        by_ref[ref] = part
        ids.add(uid)
    if by_ref.keys() != expected.keys() or locks.keys() - by_ref.keys():
        raise ValueError("面别声明未精确覆盖设计或锁清单")
    return by_ref


def _pose(ref, pose):
    if (not isinstance(pose, (list, tuple)) or len(pose) != 3 or
            any(type(v) not in (int, float) or not -10**12 <= v <= 10**12 for v in pose)):
        raise ValueError(f"{ref} 位姿应为有限数值三元组")
    x, y, angle = map(str, pose)
    return Decimal(x), Decimal(y), scaled_integer(angle, "deg") % 360_000


def _check_side(row, part, expected, locks):
    ref = part["ref"]
    if _identity(row["object_id"]) != part["object_id"]:
        raise ValueError(f"{ref} 原生稳定身份与面别声明不符")
    if type(row["layer"]) is not int or row["layer"] != _NATIVE_LAYERS[part["layer"]]:
        raise ValueError(f"{ref} 原生层与面别不符")
    if row["locked"] is not part["locked"]:
        raise ValueError(f"{ref} 原生锁定状态不符")
    x, y, angle = _pose(ref, expected[ref])
    rx, ry, rotation = _pose(ref, (row["x"], row["y"], row["angle"]))
    if rotation != angle or max(abs(rx-x), abs(ry-y)) > Decimal(".001"):
        raise ValueError(f"{ref} 原生位姿不符")
    if ref in locks:
        lx, ly, la = _pose(ref, locks[ref])
        # 同时约束设计与实读位置，避免两次舍入容差叠加后越过原始锁。
        scale = Decimal(".0254")
        if la != angle or any(max(abs(u*scale-lx), abs(v*scale-ly)) > Decimal(".00001")
                              for u, v in ((x, y), (rx, ry))):
            raise ValueError(f"{ref} 原生锁定位姿不符")


def readback(rows, expected, locks, *, sides=None):
    """三参沿用顶面读回。expected、locks 按本版位号给出 mil 和 mm 位姿，角度均为度。

    双面模式需独立设计声明 sides：coordinates 同 assembly_plan 的 native_top/mil/deg，
    native_layers 固定为 {"T": 1, "B": 2}，items 逐件给出 ref、object_id、layer
    (T/B)、locked (bool)。两面共用原点，X 向右、Y 向上，禁止将底视显示值代入。
    rows 须额外带同版原生证据中的 object_id (Unique ID)，不可按位号从声明回填；
    旧导出脚本的 poses 单独不足以核对双面。此处不验证来源版本或机械包络。
    """
    declared = None
    if sides is not None:
        declared = _side_index(sides, expected, locks)
        if not isinstance(rows, (list, tuple)):
            raise ValueError("需要原生位姿行序列")
    seen = set()
    for item in rows:
        if declared is not None:
            exact(item, "ref object_id x y angle layer locked")
            _identity(item["ref"])
        ref = item["ref"]
        if ref in seen or ref not in expected:
            raise ValueError(f"原生位号缺失或重复：{ref}")
        seen.add(ref)
        if declared is not None:
            _check_side(item, declared[ref], expected, locks)
            continue
        x,y,a = expected[ref]
        if not finite([item["x"],item["y"],item["angle"]]) or (
                item["layer"]!=1 or item["angle"]%360!=a%360 or
                max(abs(x-item["x"]),abs(y-item["y"]))>.001):
            raise ValueError(f"{ref} 原生位姿不符")
        if ref in locks:
            lx,ly,la = locks[ref]
            if (item["locked"] is not True or a!=la or
                    max(abs(x*.0254-lx),abs(y*.0254-ly))>.00001):
                raise ValueError(f"{ref} 原生锁定状态或位置不符")
    if seen!=expected.keys() or locks.keys()-seen:
        raise ValueError("客户端回读位号集合不符")
    return dict(status="PASS",parts=len(rows),locked=len(locks))
