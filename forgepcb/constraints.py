"""把各来源的闭区间硬约束编译为整数纳米可行域。"""
from dataclasses import dataclass
from decimal import Decimal
import re


def scaled_integer(value: str, unit: str) -> int:
    """有符号长度或角度。拒绝无法精确表示的精度，不偷偷取整。"""
    scale = {"mm": 1_000_000, "mil": 25_400, "um": 1000, "nm": 1, "deg": 1000}
    if unit not in scale:
        raise ValueError(f"未知单位 {unit}")
    if not isinstance(value, str) or len(value) > 40 or not re.fullmatch(
            r"[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)", value.strip()):
        raise ValueError("数值应为十进制数")
    num, den = Decimal(value).as_integer_ratio()
    result, rem = divmod(num * scale[unit], den)
    if rem or not -(2**63) <= result < 2**63:
        raise ValueError("超出整数纳米或毫度的精度或范围")
    return result


@dataclass(frozen=True)
class Bound:
    source: str
    value: str
    unit: str

    def nm(self) -> int:
        if self.unit == "deg":
            raise ValueError(f"{self.source}: 角度不是长度")
        nm = scaled_integer(self.value, self.unit)
        if nm <= 0 or Decimal(self.value) > 1000000000:
            raise ValueError(f"{self.source}: 无效尺寸")
        return nm


def intersect(lower: list[Bound], upper: list[Bound]) -> dict:
    if not lower or not upper:
        return {"status": "UNKNOWN", "reason": "缺少区间边界"}
    lo = max(lower, key=Bound.nm)
    hi = min(upper, key=Bound.nm)
    return {
        "status": "PASS" if lo.nm() <= hi.nm() else "FAIL",
        "min_nm": lo.nm(), "max_nm": hi.nm(),
        "min_sources": [b.source for b in lower if b.nm() == lo.nm()],
        "max_sources": [b.source for b in upper if b.nm() == hi.nm()],
    }
