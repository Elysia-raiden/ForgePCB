"""Seal 前核对已请求的原始导出覆盖；不授权设计变更或制造。"""
from math import isfinite

from . import ground_role


def ground_count(value):
    """只在请求地铜时调用。布尔、零和被字符串化的数都不是计数证据。"""
    count = value.get("groundFills")
    if type(count) is not int or count <= 0:
        raise ValueError("导出覆盖 UNKNOWN：value.groundFills 必须是正整数")
    return count


def _require(ok, field, reason):
    if not ok:
        raise ValueError(f"导出覆盖 UNKNOWN：{field}：{reason}")


def _number(value):
    return type(value) is int or (type(value) is float and isfinite(value))


def _identifier(value):
    return type(value) is str and bool(value) and value.isprintable() and value.strip() == value


def _params(row, start, length, field):
    _require(len(row) >= start + length, field + f"[{len(row)}]", "原始路径参数不全")
    for i in range(start, start + length):
        _require(_number(row[i]), field + f"[{i}]", "原始路径参数必须是有限数值")


def _primitive(row, field):
    # 只核公开适配器现有 R、L、ARC 观测的完整参数。既不计算几何，也不要求
    # 观察的线段闭合，不限定矩形的角度、圆角，不从形状或坐标推断实际铜。
    _require(type(row) is list and bool(row), field, "缺少原始轮廓")
    if row[0] == "R":
        _require(len(row) == 7, field, "矩形原始记录需要六项参数")
        _params(row, 1, 6, field)
        return
    _params(row, 0, 2, field)
    _require(len(row) > 2, field + "[2]", "缺少原始线段或弧")
    i = 2
    while i < len(row):
        tag = row[i]
        if tag == "L":
            # 一条 L 可携带多对坐标，直到下一条原生命令。
            _params(row, i + 1, 2, field)
            i += 3
            while i < len(row) and _number(row[i]):
                _params(row, i, 2, field)
                i += 2
        elif tag == "ARC":
            _params(row, i + 1, 3, field)
            i += 4
        else:
            _require(False, field + f"[{i}]", "未识别的原始路径命令")


def _path(value, field):
    _require(type(value) is list and bool(value), field, "缺少原始路径")
    if type(value[0]) is list:
        for i, row in enumerate(value):
            _primitive(row, field + f"[{i}]")
    else:
        _primitive(value, field)


def ground_request(target, *, geometry):
    """Validate an explicit target before passing it to a native export."""
    if not geometry:
        raise ValueError("明确覆铜目标需要同版几何导出")
    return ground_role.parse(target).wire()


def ground_geometry(value, count, *, target=None, sides=None):
    """核对已请求的 v1 底面目标网原始读回；原样保留所有轮廓与弧，不作实铜裁决。"""
    target = ground_role.parse(target) if target is not None else None
    if target is not None:
        try:
            stream = iter(sides)
        except TypeError:
            stream = iter(())
        missing = object()
        for _ in range(2):
            side = next(stream, missing)
            _require(side is not missing, "value.groundGeometry.net", "缺少目标的同版双网表")
            ground_role.check_netlists((side,), target)
        _require(next(stream, missing) is missing, "value.groundGeometry.net", "目标只接受同版双网表")
    expected_net = ground_role.net_name(target)
    loc = "value.groundGeometry"
    result = value.get("groundGeometry")
    _require(type(result) is dict, loc, "请求几何但没有原生观测对象")
    keys = ("schema", "pour_id", "parent_id", "net", "layer", "boundary", "fills")
    _require(not result.keys() - set(keys), loc, "未识别的几何字段")
    for key in keys:
        _require(key in result, loc + "." + key, "缺少几何字段")
    _require(type(result["schema"]) is int and result["schema"] == 1,
             loc + ".schema", "不支持的原始观测版本")
    _require(_identifier(result["pour_id"]), loc + ".pour_id", "缺少原生覆铜 ID")
    for key, ok in (("parent_id", _identifier(result["parent_id"]) and result["parent_id"] == result["pour_id"]),
                    ("net", result["net"] == expected_net),
                    ("layer", type(result["layer"]) is int and result["layer"] == 2)):
        _require(ok, loc + "." + key, "重开覆铜网、实际层或父归属不符")
    _path(result["boundary"], loc + ".boundary")
    fills = result["fills"]
    _require(type(fills) is list and bool(fills), loc + ".fills", "缺少原始实铺记录")
    _require(count == len(fills), "value.groundFills", "计数与原始实铺记录数不一致")
    ids = set()
    for i, row in enumerate(fills):
        where = loc + f".fills[{i}]"
        fields = ("id", "fill", "strokeWidth", "path")
        _require(type(row) is dict and not row.keys() - set(fields), where, "未知或无效的实铺记录字段")
        for field in fields:
            _require(field in row, where + "." + field, "缺少实铺字段")
        uid = row["id"]
        _require(_identifier(uid) and uid not in ids, where + ".id", "缺少或重复的原生实铺 ID")
        ids.add(uid)
        _require(type(row["fill"]) is bool, where + ".fill", "缺少明确的原始填充标志")
        width = row["strokeWidth"]
        _require(_number(width) and width >= 0, where + ".strokeWidth", "宽度必须是有限非负数值")
        _path(row["path"], where + ".path")
