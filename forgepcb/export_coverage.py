"""Seal 前核对已请求的原始导出覆盖；不授权设计变更或制造。"""


def ground_count(value):
    """只在请求地铜时调用。布尔、零和被字符串化的数都不是计数证据。"""
    count = value.get("groundFills")
    if type(count) is not int or count <= 0:
        raise ValueError("导出覆盖 UNKNOWN：value.groundFills 必须是正整数")
    return count
