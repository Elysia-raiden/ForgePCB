"""独立核对保存和重开的底面 GND 实铺；仅一个无孔、无描边的实心矩形。

POUR 是边界设置；POURED 是另存的缓存结果，须以原生父键和重开的独立
几何交叉印证。本模块不重铺、不补设计，无法解码的布尔/弧/热焊盘结果
不得被当作实铜。守卫只在指纹绑定后的联合构建中放行这对已验证记录。
"""
from decimal import Decimal
from fractions import Fraction
import json
from itertools import pairwise

from . import board, ground_role, native_poses, nets


MARGIN_MIL = 22
_BOUNDARY_FIELDS = {"groupId", "keepIsland", "layerId", "locked", "name", "netName",
                    "order", "partitionId", "path", "pourType", "width", "zIndex"}


class UnknownPour(ValueError):
    """没有证明实铺，不等于板上没有铜或物理不可行。"""


def _unknown(reason):
    raise UnknownPour(f"底面地铜 UNKNOWN：{reason}")


def _number(value):
    if type(value) not in (int, float, Decimal):
        raise ValueError("覆铜坐标不是明确数值")
    dec = Decimal(str(value))
    if (not dec.is_finite() or not -10**12 <= dec <= 10**12
            or dec.as_tuple().exponent < -32 or len(dec.as_tuple().digits) > 45):
        _unknown("坐标超出支持的精确数值范围")
    return Fraction(dec)


def _rect(paths, *, reopened=False):
    """存盘复杂路径总有外数组；重开 API 可省单路径的外数组。"""
    if type(paths) is not list or not paths:
        _unknown("缺少实际闭合路径")
    if not reopened and type(paths[0]) is not list:
        _unknown("保存的复杂路径缺少外层数组")
    if type(paths[0]) is list:
        if len(paths) != 1:
            _unknown("不支持覆铜中的弧、洞或多轮廓")
        paths = paths[0]
    if len(paths) == 7 and paths[0] == "R":
        x, y, w, h, angle, radius = map(_number, paths[1:])
        if w > 0 and h > 0 and not (angle or radius):
            return x, y-h, x+w, y
    elif len(paths) == 11 and paths[2] == "L":
        values = (*paths[:2], *paths[3:])
        ring = tuple(zip(map(_number, values[::2]), map(_number, values[1::2])))
        corners = set(ring[:-1])
        xs, ys = sorted({p[0] for p in corners}), sorted({p[1] for p in corners})
        if (ring[0] == ring[-1] and len(corners) == 4 and len(xs) == len(ys) == 2
                and all((a == x) != (b == y) for (a,b),(x,y) in pairwise(ring))):
            return xs[0], ys[0], xs[1], ys[1]
    _unknown("仅支持单个精确轴对齐的闭合实铺矩形")


def _solid(fills, *, reopened=False):
    if type(fills) is not list or len(fills) != 1 or type(fills[0]) is not dict:
        _unknown("缺少唯一、已实铺的记录")
    fill = fills[0]
    if (set(fill) != {"id", "strokeWidth", "fill", "path"}
            or fill["fill"] is not True or _number(fill["strokeWidth"]) != 0):
        _unknown("未证明无描边的实体填充")
    return native_poses._text(fill["id"]), _rect(fill["path"], reopened=reopened)


def _saved(records, *, expected_net="GND"):
    if len(records["POUR"]) > 1 or len(records["POURED"]) > 1:
        raise ValueError("保存的 PCB 含未核验图元或指令：额外覆铜边界或实铺")
    if not records["POUR"] or not records["POURED"]:
        _unknown("保存的边界和 POURED 实铺必须分别存在")
    (owner, parent), = records["POUR"].items()
    (key, result), = records["POURED"].items()
    native_poses._text(owner)
    if board.decode(key) != ["POURED", owner]:
        raise ValueError("保存的 PCB 含未核验图元或指令：实铺未绑定当前边界")
    if (parent.keys() - _BOUNDARY_FIELDS or parent.get("partitionId") not in (None, "")
            or parent.get("groupId") not in (None, "", 0, "0")
            or parent.get("keepIsland") is not False or parent.get("netName") != expected_net
            or type(parent.get("layerId")) is not int or parent["layerId"] != 2):
        raise ValueError("保存的覆铜边界网、实际层或分组配置不符")
    mode = parent.get("pourType")
    if (type(mode) is not dict or mode.keys() != {"pourType", "fineness"}
            or mode["pourType"] != "SOLID" or _number(mode["fineness"]) < 0
            or _number(parent["width"]) < 0):
        _unknown("保存的边界不是支持的实心覆铜模式")
    if set(result) != {"pourFill"}:
        _unknown("未识别的 POURED 几何字段")
    return owner, _rect(parent["path"]), _solid(result["pourFill"])


def _reopened(observations, fingerprint, *, expected_net="GND"):
    _, _, evidence = nets.decode(observations)
    if not evidence or type(evidence["schema"]) is not int or evidence["fingerprint"] != fingerprint:
        raise ValueError("底面地铜导出不是当前保存版本")
    value = json.loads(observations, parse_float=Decimal, object_pairs_hook=nets.unique_object)["value"]
    ground = value.get("groundGeometry")
    if ground is None:
        _unknown("同版导出仅有计数或缺少独立重开几何")
    if (type(ground) is not dict or set(ground) != {
            "schema", "pour_id", "parent_id", "net", "layer", "boundary", "fills"}
            or type(ground["schema"]) is not int or ground["schema"] != 1):
        _unknown("独立覆铜导出模式不受支持")
    uid = native_poses._text(ground["pour_id"])
    if (ground["parent_id"] != uid or ground["net"] != expected_net
            or type(ground["layer"]) is not int or ground["layer"] != 2):
        raise ValueError("重开覆铜网、实际层或父归属不符")
    fill = _solid(ground["fills"], reopened=True)
    if type(value.get("groundFills")) is not int or value["groundFills"] != 1:
        raise ValueError("重开实铺计数与几何不一致")
    return uid, _rect(ground["boundary"], reopened=True), fill


def _gap2(a, b):
    x,y,u,v = a
    X,Y,U,V = b
    return max(0, X-u, x-U)**2 + max(0, Y-v, y-V)**2


def _point_segment2(p, a, b):
    ds = tuple(v-u for u,v in zip(a,b))
    ps = tuple(v-u for u,v in zip(a,p))
    norm2 = sum(d*d for d in ds)
    if norm2 == 0:
        raise ValueError("实铺净距需要非退化保存线段")
    along = min(1,max(0,sum(q*d for q,d in zip(ps,ds))/norm2))
    return sum((q-d*along)**2 for q,d in zip(ps,ds))


def _segment_box2(a, b, box):
    begin, end = 0, 1
    for p,q,lo,hi in zip(a,b,box[:2],box[2:]):
        if p == q:
            if not lo <= p <= hi:
                begin,end = 1,0
        else:
            u,v = sorted(((lo-p)/(q-p),(hi-p)/(q-p)))
            begin,end = max(begin,u),min(end,v)
    if begin <= end:
        return 0
    x,y,u,v = box
    return min(_gap2(box, (*a,*a)), _gap2(box, (*b,*b)),
               *(_point_segment2(p,a,b) for p in ((x,y),(x,v),(u,y),(u,v))))


def _inside(a, b):
    return b[0] <= a[0] < a[2] <= b[2] and b[1] <= a[1] < a[3] <= b[3]


def _contact(a, b):
    return max(a[0],b[0]) < min(a[2],b[2]) and max(a[1],b[1]) < min(a[3],b[3])


def _board_rect(records, outline):
    """单矩形板框独立于设计尺寸，避免浮点读回掩盖板边净距。"""
    edges = [r for r in records["POLY"].values() if r.get("polyType") == "BOARD_OUTLINE"]
    if len(edges) != 1:
        _unknown("未证明唯一的保存 PCB 板框")
    perimeter, = edges
    layer = records["LAYER"].get('["LAYER",11]', {})
    if (type(perimeter.get("layerId")) is not int or perimeter["layerId"] != 11
            or perimeter.get("netName") not in (None, "") or perimeter.get("partitionId")
            or layer.get("layerType") not in ("OUTLINE", "BOARD_OUTLINE") or layer.get("use") is not True):
        raise ValueError("保存 PCB 板框的层身份与原生声明不符")
    frame = _rect([perimeter["path"]])
    w,h = map(_number, (outline["width"], outline["height"]))
    if frame != (0,0,w,h):
        raise ValueError("保存 PCB 板框与独立板框尺寸不符")
    return frame


def verify(records, *, fingerprint, observations, saved_pads, outline, rules, ground_target=None):
    """只消费已经独立绑定的实读 PAD_NET/焊盘与保存 PCB 记录。

    此函数的调用者另验其他铜图元、所请求的走线/孔、板框和整板连接。
    没有可证明的矩形之外的填充即停止，不以采样或外接盒替代实际铜。
    """
    native_poses._layers(records)
    expected_net = ground_role.net_name(ground_target)
    own, boundary, (fill_id, region) = _saved(records, expected_net=expected_net)
    if (own, boundary, (fill_id, region)) != _reopened(observations, fingerprint, expected_net=expected_net):
        raise ValueError("磁盘与重开覆铜的身份、边界或实铺几何不同")
    _,_,w,h = _board_rect(records, outline)
    margin = MARGIN_MIL
    if boundary != (margin, margin, w-margin, h-margin):
        raise ValueError("保存覆铜边界与独立板框及覆铜约束不符")
    edge, gap = map(_number, (rules.edge,rules.clearance))
    if not (_inside(region,boundary) and _inside(region,(edge,edge,w-edge,h-edge)) and min(edge,gap) >= 0):
        raise ValueError("实铺铜超出边界或板边净距")
    touch = 0
    anchored = False
    for key, (net, layer, x,y,w,h) in saved_pads.items():
        if layer != 2:
            continue
        x,y,w,h = map(_number,(x,y,w,h))
        pad = (x-w/2,y-h/2,x+w/2,y+h/2)
        if net == expected_net:
            contacts = _contact(region,pad)
            touch += contacts
            if ground_target is not None and key == ground_target.endpoint:
                anchored = contacts
        else:
            dist = _gap2(region,pad)
            if dist == 0 or dist < gap**2:
                raise ValueError("实际覆铜与异网底面焊盘净距不足")
    for via in records["VIA"].values():
        if via["netName"] != expected_net:
            x,y,d = map(_number,(via["centerX"],via["centerY"],via["viaDiameter"]))
            dist = _gap2(region,(x,y,x,y))
            if dist < (gap+d/2)**2 or dist == (d/2)**2:
                raise ValueError("实际覆铜与异网贯通过孔净距不足")
    for line in records["LINE"].values():
        if line["layerId"] == 2 and line["netName"] != expected_net:
            a = tuple(map(_number,(line["startX"],line["startY"])))
            b = tuple(map(_number,(line["endX"],line["endY"])))
            r = _number(line["width"])/2
            dist = _segment_box2(a,b,region)
            if dist < (gap+r)**2 or dist == r**2:
                raise ValueError("实际覆铜与异网底面线段净距不足")
    if ground_target is not None and not anchored:
        raise ValueError("底面实铺没有与独立声明的底面网络端点正面积接触")
    if not touch:
        raise ValueError("底面实铺没有与已证明的底面 GND 焊盘正面积接触")
    return dict(status="PASS", scope="single_solid_rectangular_ground", layer=2, net=expected_net,
                boundary=1, solid=1, touching_ground_pads=touch)
