"""局部块声明和两个旧生成器的样例适配。坐标、字号均用目标文档原生单位。

Block.targets 是 (稳定身份, 角色) 序列，不是位号表。原生记录 ID 由调用者另行
绑定；同一声明可在重命名、换页或重新生成记录后复用。Text 可用 ${身份} 引用
本块当前显示文字。只有下面的旧样例适配知道样例的别名和版式。
"""
from dataclasses import dataclass
from string import Template


@dataclass(frozen=True)
class Text:
    x: float
    y: float
    size: float
    text: str
    bold: bool = False


@dataclass(frozen=True)
class Silk:
    dx: float
    dy: float
    size: float
    marks: tuple[Text, ...] = ()  # 相对器件中心


@dataclass(frozen=True)
class Symbol:
    size: float


@dataclass(frozen=True)
class Port:
    size: float
    field: str
    align: str | None = None
    rotation: int | None = None
    dx: float | None = None  # 指定时相对端口原点；未指定的轴保持不变
    dy: float | None = None
    relative_to_field: bool = False  # 旧电源标志以原属性为基准
    visible: bool | None = True


@dataclass(frozen=True)
class Wire:
    size: float
    dx: float
    dy: float
    align: str


@dataclass(frozen=True)
class Trunk:
    """声明主 WIRE、标签锚点和拟归并分支；声明本身不证明它们同网。"""
    owner: str
    line: str
    branches: tuple[str, ...] = ()
    net: str | None = None
    endpoints: tuple["Pin", ...] = ()


@dataclass(frozen=True)
class Pin:
    instance: str  # 稳定器件身份
    number: str    # 逐字匹配；"1"、"01" 和 1 绝不互换


@dataclass(frozen=True)
class Terminal:
    native: str    # 目标端口 COMPONENT 的原生记录 ID
    net: str
    pin: Pin


@dataclass(frozen=True)
class InstanceFact:
    page: str | int | None  # None 仅用于 PCB
    native: str
    pins: tuple[tuple[str, str], ...] = ()  # 精确脚号、稳定网 ID


@dataclass(frozen=True)
class PortFact:
    page: str | int
    net: str
    pin: Pin
    at: tuple[float, float]


@dataclass(frozen=True)
class SegmentFact:
    native: str
    start: tuple[float, float]
    end: tuple[float, float]


@dataclass(frozen=True)
class WireFact:
    page: str | int
    net: str
    lines: tuple[SegmentFact, ...]
    anchor: str | None = None  # 主 WIRE 已核实的标注 LINE
    endpoints: tuple[Pin, ...] = ()


@dataclass(frozen=True)
class Evidence:
    """调用者独立采集的当前片段事实，不能从 Block、Trunk 或显示网名反造。

    instances 按稳定器件身份索引；ports/wires 按当前页原生记录 ID 索引。
    native_page 为当前片段 DOCHEAD 的原生 id（无 id 的源格式可用 uuid）。
    """
    page: str | int | None
    native_page: str
    instances: dict[str, InstanceFact]
    ports: dict[str, PortFact]
    wires: dict[str, WireFact]


@dataclass(frozen=True)
class Block:
    id: str
    targets: tuple[tuple[str, str], ...]
    roles: dict[str, Silk | Symbol | Port | Wire]
    notes: tuple[Text, ...] = ()


# 旧 emit 只传本次样例生成的属性。别名仅限于相应声明，不作跨版身份依据。
# 稳定身份来自 timer_board.emission。位号别名仅供未写入 Unique ID 的旧记录。
_TIMER = {
    "gge2": ("U1", "oscillator", "chip"), "gge3": ("J1", "header", "header"),
    "gge4": ("R1", "ra", "resistor"), "gge5": ("R2", "rb", "resistor"),
    "gge6": ("C1", "ct", "timing"), "gge7": ("C2", "cf", "filter"),
    "gge8": ("C3", "bypass", "supply"), "gge9": ("C4", "bulk", "supply"),
}
_TIMER_SILK = {
    "chip": Silk(0, -143, 40, (Text(-168, 75, 36, "1"),)),
    "header": Silk(0, 178, 40, (Text(124, 100, 36, "+5V"), Text(124, 0, 36, "OUT"),
                               Text(124, -100, 36, "GND"))),
    "resistor": Silk(114, 0, 40), "timing": Silk(0, -86, 40),
    "filter": Silk(124, 0, 40), "supply": Silk(0, 80, 40),
}
# emit.materialize 为控制板样例分配的 Unique ID；原生记录 ID 与其分开绑定。
_CONTROL = {
    "gge1": ("U1", "mcu", "chip", "core"),
    "gge2": ("J1", "debug", "south", "interfaces"),
    "gge3": ("J2", "console", "north", "interfaces"),
    "gge4": ("J3", "sensor", "south", "interfaces"),
    "gge5": ("J4", "gpio_a", "short", "interfaces"),
    "gge6": ("J5", "gpio_b", "long", "interfaces"),
    "gge7": ("C1", "bypass", "small", "core"),
    "gge8": ("C2", "bulk", "large", "core"),
    "gge9": ("C3", "reset", "small", "core"),
    "gge10": ("R1", "clock", "east", "core"),
    "gge11": ("R2", "data", "west", "core"),
}
_CONTROL_SILK = {
    "chip": Silk(0, -168, 36), "south": Silk(0, -79, 36), "north": Silk(0, 79, 36),
    "short": Silk(0, 208, 36), "long": Silk(0, 358, 36), "small": Silk(-87, 0, 36),
    "large": Silk(-102, 0, 36), "east": Silk(88, 0, 36), "west": Silk(-88, 0, 36),
}
_TITLES = {
    "core": Text(85, 727, 22, "ForgePCB    /    01    MCU 与电源", True),
    "interfaces": Text(85, 727, 22, "ForgePCB    /    02    调试与扩展接口", True),
}
_PORTS = {"VCC": "supply_up", "GND": "supply_down"}
_SIGNALS = ("SDA IO02 IO03 NRST IO07 IO08 CON_TX CON_RX IO11 IO12 IO13 "
            "IO14 IO15 IO16 IO17 SWDIO SWCLK SCL").split()


def _part(uid, fields, control, instances):
    ref = fields.get("Designator", {}).get("value")
    if not ref:
        return None
    # 优先使用 emit 的声明。未知或相互冲突的身份不能借显示位号套用样例。
    attrs = instances.get(uid, {}).get("attrs", {}) if instances is not None else {}
    stable = [v for k, v in attrs.items() if k == "Unique ID"]
    if "Unique ID" in fields:
        stable.append(fields["Unique ID"]["value"])
    if stable and any(i != stable[0] for i in stable):
        raise ValueError(f"标注器件身份冲突：{uid}")
    table = _CONTROL if control else _TIMER
    entry = table.get(stable[0]) if stable else next((row for row in table.values() if row[0] == ref), None)
    if not entry:
        return None
    return entry[1:] if control else (*entry[1:], None)

def _sample(properties, *, control, pcb, instances=None):
    roles = _CONTROL_SILK if control else _TIMER_SILK
    ports = dict(_PORTS)
    if not pcb:
        size = 11 if control else 12
        roles = {"symbol": Symbol(11 if control else 13),
                 "supply_up": Port(size, "Global Net Name", "CENTER_BOTTOM", dy=5, relative_to_field=True),
                 "supply_down": Port(size, "Global Net Name", "CENTER_TOP", dy=-5, relative_to_field=True)}
        if control:
            # 旧接口没有可靠的端口方向身份；保留原朝向，不按页号或横坐标翻转。
            ports.update(dict.fromkeys(_SIGNALS, "signal"))
            roles["signal"] = Port(11, "Name", visible=None)
    targets, owners, pages = [], {}, set()
    for uid, fields in properties.items():
        if not pcb and "Global Net Name" in fields:
            role = ports.get(fields["Global Net Name"]["value"])
            if not role:
                continue
            key = f"port:{uid}"
        else:
            part = _part(uid, fields, control, instances)
            if not part:
                continue
            key, role, page = part
            if page:
                pages.add(page)
            if not pcb:
                role = "symbol"
        targets.append((key, role))
        owners[key] = uid
    if not pcb and len(pages) > 1:
        raise ValueError("旧样例页声明冲突")
    notes = tuple(_TITLES[p] for p in pages) if not pcb else ()
    return targets, owners, roles, notes


def board(properties, *, control=False, instances=None):
    targets, owners, roles, _ = _sample(properties, control=control, pcb=True, instances=instances)
    return Block("control" if control else "timer", tuple(targets), roles), owners


def controller(properties, instances=None):
    targets, owners, roles, notes = _sample(properties, control=True, pcb=False, instances=instances)
    return Block("controller", tuple(targets), roles, notes), owners


def _trunk(doc, properties, alias):
    # 旧回调仅可装饰唯一原生 WIRE；同名多记录没有独立网证，全部保持原样。
    groups = [uid for uid, fields in properties.items()
              if fields.get("NET", {}).get("value") == alias]
    if len(groups) != 1:
        return None
    owner, = groups
    choices = []
    for h, b in doc:
        if h["type"] == "LINE" and b["lineGroup"] == owner and b["startY"] == b["endY"]:
            width = abs(b["endX"] - b["startX"])
            if width:
                choices.append((width, h["id"]))
    longest = max((w for w, _ in choices), default=0)
    matches = [line for w, line in choices if w == longest]
    if len(matches) != 1:
        raise ValueError(f"定时器标注缺少水平主干或主干有歧义：{alias}")
    return Trunk(owner, matches[0])

def timer(doc, properties, frequency):
    instances = {h["id"]: b for h, b in doc if h["type"] == "COMPONENT"}
    targets, owners, roles, _ = _sample(properties, control=False, pcb=False, instances=instances)
    roles["trunk"] = Wire(12, 0, 5, "CENTER_BOTTOM")
    for alias, key in (("DIS", "discharge"), ("CTRL", "control"), ("TIME", "timing"), ("OUT", "out")):
        trunk = _trunk(doc, properties, alias)
        if trunk is not None:
            targets.append((key, "trunk"))
            owners[key] = trunk
    notes = (
        Text(82, 755, 24, "ForgePCB    /    TLC555CD", True),
        Text(82, 720, 16, f"5 V     ·     {frequency:g} Hz     ·     无稳态振荡器", True),
        Text(82, 655, 15, "01    定时网络", True),
        Text(82, 624, 13, "${ra}、${rb} 和 ${ct} 决定输出周期"),
        Text(82, 469, 15, "02    电源旁路", True),
        Text(82, 438, 13, "${bypass} 靠近 ${oscillator} 的 8 脚放置"),
        Text(82, 283, 15, "03    ${header} 手焊接口", True),
        Text(82, 252, 13, "1   +5 V       2   ${out}       3   GND"),
    )
    notes = tuple(t for t in notes if all(k in owners for k in Template(t.text).get_identifiers()))
    return Block("timer", tuple(targets), roles, notes), owners
