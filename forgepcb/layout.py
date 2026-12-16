"""将无稳态电路块转换为双层板和原理图几何。PCB 单位 mil，原点在左下角。"""
from .timer import Spec, verify_pins


def mil(mm):
    return round(mm / .0254, 4)


def footprint(name):
    if name == "SOIC8":
        # TI D0008A 推荐焊盘中心距、节距与外接矩形。顶视 1 脚在左上。
        pads = []
        for i in range(4):
            y = 75 - i*50
            for num, x in [(1+i, -mil(2.7)), (8-i, mil(2.7))]:
                pads.append([num, x, y, mil(1.55), mil(.6)])
        return dict(name="SOIC8_D", designator="U", pads=pads, outline=[-75, -96, 75, 96])
    if name == "LAND3":
        return dict(name="LAND3", designator="J", outline=[-52, -144, 52, 144],
                    pads=[[i, 0, 100*(2-i), 86, 64] for i in (1, 2, 3)])
    if name not in ("R0603", "C0603", "C0805"):
        raise ValueError(f"不支持的封装 {name}")
    x, w, h = (40, 40, 54) if name == "C0805" else (30, 32, 34)
    return dict(name=name, designator=name[0], pads=[[1, -x, 0, w, h], [2, x, 0, w, h]],
                outline=[-x-5, -h/2, x+5, h/2])


def symbol(ref):
    if ref == "U1":
        return dict(name="TLC555CD", designator="U", pitch=600, halfW=400, pins=[
            "2:TRIG:I:L", "6:THRES:I:L", "7:DISCH:C:L", "8:VDD:W:L",
            "1:GND:W:R", "5:CONT:P:R", "3:OUT:O:R", "4:RESET:I:R"])
    if ref == "J1":
        return dict(name="LAND3", designator="J",
                    pins=["1:VCC:P:R", "2:OUT:P:R", "3:GND:P:R"])
    return "RES" if ref.startswith("R") else "CAP"


def schematic(parts, geometry=None):
    # 定时链在左、输出在右；显式连接每个分支，不依赖同名悬空线。
    place = {"U1": [730, 560, 0], "J1": [1190, 590, 180],
             "R1": [460, 680, 270], "R2": [460, 530, 270],
             "C1": [460, 360, 270], "C2": [960, 530, 0],
             "C3": [700, 810, 0], "C4": [980, 810, 0]}
    place = {ref:[x-65, y-80, angle] for ref,(x,y,angle) in place.items()}
    wires, flags = [], []
    if geometry is None:
        return dict(place=place, wires=wires, flags=flags)
    tips = {p["ref"]: {str(k["num"]): k["sheetAt"] for k in p["pins"]} for p in geometry["parts"]}
    u = tips["U1"]
    dis = [tips["R1"]["2"][0], u["7"][1]]
    time = [tips["C1"]["1"][0], u["2"][1]]
    fork = [u["2"][0]-80, time[1]]
    for name, branches in {
        "DIS": [[tips["R1"]["2"], dis], [tips["R2"]["1"], dis], [dis, u["7"]]],
        "TIME": [[tips["R2"]["2"], time], [tips["C1"]["1"], time], [time, fork],
                 [fork, u["2"]], [fork, [fork[0], u["6"][1]], u["6"]]],
        "CTRL": [[u["5"], tips["C2"]["1"]]], "OUT": [[u["3"], tips["J1"]["2"]]],
    }.items():
        for points in branches:
            wires.append(dict(net=name, points=points, label=False))
    for part in parts:
        ref = part["id"]
        x, y, _ = place[ref]
        for pin, start in tips[ref].items():
            net = part["pins"][pin]
            if net in ("VCC", "GND"):
                if start[0] == x:
                    end = [x, start[1]+(40 if start[1] > y else -40)]
                else:
                    end = [start[0]+(55 if start[0] > x else -55), start[1]]
                flags.append(dict(net=net, at=end, kind="up" if net == "VCC" else "down"))
                wires.append(dict(net=net, points=[start, end], label=False))
    return dict(place=place, wires=wires, flags=flags)


def prepare(circuit):
    spec = Spec(**circuit["requirements"])
    verify_pins({r: p["pins"] for r, p in circuit["parts"].items()})
    parts = [dict(id=r, value=p["value"], pins=p["pins"], symbol=symbol(r),
                  footprint=footprint(p["package"])) for r, p in circuit["parts"].items()]
    for part in parts:
        if part["id"] == "U1":
            part["pinoutSource"] = "https://www.ti.com/lit/ds/symlink/tlc555.pdf Table 4-1, D0008A"
    w, h = map(mil, spec.board_mm)
    # 局部布局跟随定时器中心，电源旁路靠近 8 脚，接线区独立锁定左边。
    x, y = round(w/20)*10, round(h/20)*10 + 5
    place = {"U1": [x, y, 0], "J1": [90, mil(spec.connector_y_mm), 0],
             "C3": [x+100, y+155, 0], "C4": [x-30, y+155, 0],
             "R1": [x+250, y+75, 0], "R2": [x+250, y-5, 180],
             "C1": [x-240, y+25, 180], "C2": [x+240, y-95, 0]}
    return dict(name="ForgeTimer", board=dict(width=w, height=h, layers=2), parts=parts,
                powers={"VCC": "up", "GND": "down"}, sch=schematic(parts),
                pcb=dict(place=place, tracks=[], vias=[]))
