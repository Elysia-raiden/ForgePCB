"""把各来源的闭区间硬约束编译为整数纳米可行域。"""
from dataclasses import dataclass
from decimal import Decimal


@dataclass(frozen=True)
class Bound:
    source: str
    value: str
    unit: str

    def nm(self) -> int:
        scale = {"mm": 1_000_000, "mil": 25_400, "um": 1000, "nm": 1}
        if self.unit not in scale:
            raise ValueError(f"{self.source}: 未知长度单位 {self.unit}")
        value = Decimal(self.value)
        if not value.is_finite() or not 0 < value <= 1000000000:
            raise ValueError(f"{self.source}: 无效尺寸")
        num, den = value.as_integer_ratio()
        full, rem = divmod(num * scale[self.unit], den)
        if rem:
            raise ValueError(f"{self.source}: 超出纳米精度")
        return full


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
