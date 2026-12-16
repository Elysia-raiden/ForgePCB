"""顶面轴对齐机械包络，单位 mm。锁定位姿按原始需求比较而非重新居中。"""
from itertools import combinations
from math import hypot, isfinite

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


def readback(rows, expected, locks):
    """客户端坐标为 mil；允许读回小数舍入，不允许锁定对象换面、解锁或旋转。"""
    seen = set()
    for item in rows:
        ref = item["ref"]
        if ref in seen or ref not in expected:
            raise ValueError(f"原生位号缺失或重复：{ref}")
        seen.add(ref)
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
