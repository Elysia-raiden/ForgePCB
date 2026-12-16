"""5 V 无稳态定时器：从需求枚举标称阻容，输出引脚级设计。"""
from dataclasses import asdict, dataclass
import math
from pathlib import Path
import json

from .nets import unique_object


@dataclass(frozen=True)
class Spec:
    supply_v: float
    frequency_hz: float
    board_mm: list[float]
    connector_y_mm: float

    def __post_init__(self):
        if not isinstance(self.board_mm, list) or len(self.board_mm) != 2:
            raise ValueError("board_mm 应为 [宽, 高]")
        for v in (self.supply_v, self.frequency_hz, self.connector_y_mm, *self.board_mm):
            if type(v) not in (int, float) or not math.isfinite(v):
                raise ValueError("需求参数必须是有限数值")
        if self.supply_v != 5 or not 0.5 <= self.frequency_hz <= 10:
            raise ValueError("首版仅支持 5 V、0.5–10 Hz")
        w, h = self.board_mm
        if not (30 <= w <= 80 and 22 <= h <= 60 and 6 <= self.connector_y_mm <= h-6):
            raise ValueError("板框超出样例范围或左侧接线区净空不足")

    @classmethod
    def read(cls, source: Path):
        return cls(**json.loads(source.read_bytes(), object_pairs_hook=unique_object))


E24 = (10, 11, 12, 13, 15, 16, 18, 20, 22, 24, 27, 30,
       33, 36, 39, 43, 47, 51, 56, 62, 68, 75, 82, 91)


def select(hz):
    """优先保证频率误差在 1% 内，再偏好接近 55% 的高电平占空比。"""
    values = [base * unit for unit in (100, 1000, 10000) for base in E24]
    candidates = []
    for cap_nf in (100, 220, 470, 1000, 2200):
        for ra in values:
            for rb in values:
                if rb < 10000 or not 0.52 <= (ra+rb)/(ra+2*rb) <= 0.60:
                    continue
                f = 1e9 / (math.log(2) * (ra + 2*rb) * cap_nf)
                duty = (ra+rb) / (ra+2*rb)
                error = abs(f/hz - 1)
                score = (max(error - .01, 0), abs(duty - .55), error, cap_nf)
                candidates.append((score, ra, rb, cap_nf, f, duty))
    _, ra, rb, nf, predicted, duty = min(candidates)
    if abs(predicted/hz - 1) > .05:
        raise ValueError("当前阻容库不能留出足够的频率裕量")
    return ra, rb, nf, predicted, duty


def design(spec):
    ra, rb, nf, predicted, duty = select(spec.frequency_hz)
    parts = {}

    def add(ref, value, package, *nodes):
        parts[ref] = dict(value=value, package=package,
                          pins={str(i): n for i, n in enumerate(nodes, 1)})

    add("U1", "TLC555CD", "SOIC8", "GND", "TIME", "OUT", "VCC", "CTRL", "TIME", "DIS", "VCC")
    add("J1", "5V/OUT/GND", "LAND3", "VCC", "OUT", "GND")
    add("R1", f"{ra}R", "R0603", "VCC", "DIS")
    add("R2", f"{rb}R", "R0603", "DIS", "TIME")
    add("C1", f"{nf}nF", "C0805", "TIME", "GND")
    add("C2", "10nF", "C0603", "CTRL", "GND")
    add("C3", "100nF", "C0603", "VCC", "GND")
    add("C4", "1000nF", "C0805", "VCC", "GND")
    return {"requirements": asdict(spec), "nominal_hz": predicted, "nominal_high": duty,
            "parts": parts}


# 独立的验收表：按网络端点检查，而不是让生成器重新生成预期图纸。
EXPECTED = {
    "VCC": "U1.8 U1.4 J1.1 R1.1 C3.1 C4.1",
    "GND": "U1.1 J1.3 C1.2 C2.2 C3.2 C4.2",
    "DIS": "U1.7 R1.2 R2.1", "TIME": "U1.2 U1.6 R2.2 C1.1",
    "CTRL": "U1.5 C2.1", "OUT": "U1.3 J1.2",
}


def verify_pins(parts):
    actual = {}
    for ref, pins in parts.items():
        for pin, name in pins.items():
            actual.setdefault(name, set()).add(f"{ref}.{pin}")
    expected = {k: set(v.split()) for k, v in EXPECTED.items()}
    for name in sorted(expected.keys() | actual.keys()):
        delta = expected.get(name, set()) ^ actual.get(name, set())
        if delta:
            raise ValueError(f"{name} 引脚与独立验收表不符：{sorted(delta)}")
    if set(parts) != {s.split(".")[0] for pins in expected.values() for s in pins}:
        raise ValueError("器件清单不符")
