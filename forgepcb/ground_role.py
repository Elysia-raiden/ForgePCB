"""Exact ground pour intent; never infer from spelling or from a readback."""
from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class GroundTarget:
    net: str
    object_id: str
    pin: str

    def __post_init__(self):
        if not all(type(v) is str and bool(v) and v.isprintable() and v.strip() == v
                   for v in (self.net, self.object_id, self.pin)):
            raise ValueError("覆铜目标需要原名网络、稳定身份及精确字符串脚号")

    @property
    def endpoint(self):
        return self.object_id, self.pin

    def wire(self):
        return asdict(self)


def parse(value):
    if type(value) is not dict or value.keys() != {"net", "object_id", "pin"}:
        raise ValueError("覆铜目标需要唯一的 net/object_id/pin 声明")
    return GroundTarget(**value)


def net_name(target):
    return "GND" if target is None else target.net


def check_design(design, target):
    """Verify before generation against the independently bound sides and complete design pins."""
    sides = design["pcb"]["sides"]
    pads = {(sides[p["id"]]["object_id"], number): (net, sides[p["id"]]["layer"])
            for p in design["parts"] for number, net in p["pins"].items()}
    if target is None:
        if ("GND", 2) not in pads.values():
            raise ValueError("双面覆铜缺少精确默认 GND 的底面端点；请独立声明目标")
    elif pads.get(target.endpoint) != (target.net, 2):
        raise ValueError("已声明覆铜目标不属于该原名网络及底面稳定端点")


def check_netlists(sides, target):
    """Require each native side's exact anchor; builder additionally checks all design pins."""
    if target is not None and any(target.object_id not in side or
                                  side[target.object_id].pins.get(target.pin) != target.net for side in sides):
        raise ValueError("双侧原生网表的覆铜目标网络/稳定端点不符")
