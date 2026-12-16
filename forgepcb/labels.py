"""定时器版式：仅用于新建工程的单页模板。"""
from hashlib import sha256


def add(doc, kind, body):
    ticket = max(h["ticket"] for h,_ in doc)+1
    ident = sha256(f"{kind}:{ticket}".encode()).hexdigest()[:16]
    doc.append((dict(type=kind, ticket=ticket, id=ident), body))


def silk(doc, instances, properties):
    offsets = {"J1":(0,178), "U1":(0,-143), "R1":(114,0), "R2":(114,0),
               "C1":(0,-86), "C2":(124,0), "C3":(0,80), "C4":(0,80)}
    for uid, fields in properties.items():
        attr = fields.get("Designator")
        if not attr or attr["value"] not in offsets:
            continue
        ref = attr["value"]
        x, y = instances[uid]["x"],instances[uid]["y"]
        dx,dy = offsets[ref]
        attr.update(x=x+dx,y=y+dy,fontSize=40,strokeWidth=6,angle=0,origin="CENTER_MIDDLE")
        extra = []
        if ref == "J1":
            extra = [(124,100,"+5V"), (124,0,"OUT"), (124,-100,"GND")]
        if ref == "U1":
            extra = [(-168,75,"1")]
        for ax,ay,text in extra:
            add(doc, "STRING", dict(partitionId="", groupId="", layerId=3, x=x+ax, y=y+ay,
                                    text=text, fontFamily="default", fontSize=36, strokeWidth=6,
                                    bold=False, italic=False, origin="CENTER_MIDDLE", angle=0,
                                    reverse=False, expansion=0, mirror=False, locked=False, zIndex=20))


def schematic(doc, properties, frequency):
    for fields in properties.values():
        if "Global Net Name" in fields:
            attr = fields["Global Net Name"]
            vcc = attr["value"] == "VCC"
            attr.update(fontSize=12, valueVisible=True, align="CENTER_BOTTOM" if vcc else "CENTER_TOP",
                        y=attr["y"] + (5 if vcc else -5))
        if fields.get("Designator",{}).get("value") in {"U1","J1","R1","R2","C1","C2","C3","C4"}:
            for name in ("Name","Designator"):
                fields[name].update(fontSize=13)
    # 一个有名网络只在最长水平线段上标一次，分支仍然以导线端点相接。
    locations = {}
    for h,b in doc:
        if h["type"] != "LINE" or b["startY"] != b["endY"]:
            continue
        net = properties.get(b["lineGroup"],{}).get("NET",{}).get("value")
        if net not in {"DIS","CTRL","TIME","OUT"}:
            continue
        width = abs(b["endX"]-b["startX"])
        if width > locations.get(net,(0,))[0]:
            locations[net] = width,b["lineGroup"],(b["startX"]+b["endX"])/2,b["startY"]
    if set(locations) != {"DIS","CTRL","TIME","OUT"}:
        raise ValueError("定时器标注缺少水平主干")
    # 不能只删除支线上的 NET；客户端按 WIRE 而非相同坐标继承网名。
    owners = {uid: locations[name][1] for uid, fields in properties.items()
              if (name := fields.get("NET",{}).get("value")) in locations}
    dropped = {uid for uid, owner in owners.items() if uid != owner}
    kept = []
    for h,b in doc:
        if h["type"] == "LINE" and b["lineGroup"] in owners:
            b["lineGroup"] = owners[b["lineGroup"]]
        if h["type"] == "WIRE" and h["id"] in dropped:
            continue
        if h["type"] == "ATTR" and b and b.get("parentId") in dropped:
            continue
        if h["type"] == "ATTR" and b and b["key"] == "NET" and b["value"] in locations:
            _,_,x,y = locations[b["value"]]
            b.update(x=x,y=y+5,align="CENTER_BOTTOM",fontSize=12,valueVisible=True)
        kept.append((h,b))
    doc[:] = kept
    for x,y,size,content in [
            (82,755,24,"ForgePCB    /    TLC555CD"),
            (82,720,16,f"5 V     ·     {frequency:g} Hz     ·     无稳态振荡器"),
            (82,655,15,"01    定时网络"),
            (82,624,13,"R1、R2 和 C1 决定输出周期"),
            (82,469,15,"02    电源旁路"),
            (82,438,13,"C3 靠近 U1 的 8 脚放置"),
            (82,283,15,"03    J1 手焊接口"),
            (82,252,13,"1   +5 V       2   OUT       3   GND")]:
        add(doc,"TEXT",dict(zIndex=30, x=x, y=y, yAxisDirection="up", rotation=0,
                            value=content, color=None, fillColor=None, fontFamily=None,
                            fontSize=size, strikeout=False, underline=False, italic=False,
                            fontWeight=size>=15, align="LEFT_BOTTOM", locked=False))


def control_page(doc, properties, page):
    title = "01    MCU 与电源" if page==1 else "02    调试与扩展接口"
    add(doc,"TEXT",dict(zIndex=30,x=85,y=727,yAxisDirection="up",rotation=0,
                        value=f"ForgePCB    /    {title}",color=None,fillColor=None,fontFamily=None,
                        fontSize=22,strikeout=False,underline=False,italic=False,
                        fontWeight=True,align="LEFT_BOTTOM",locked=False))
    instances = {h["id"]:b for h,b in doc if h["type"]=="COMPONENT"}
    for uid,fields in properties.items():
        if "Global Net Name" in fields:
            attr = fields["Global Net Name"]
            if attr["value"] in ("VCC","GND"):
                vcc = attr["value"]=="VCC"
                attr.update(valueVisible=True,fontSize=11,align="CENTER_BOTTOM" if vcc else "CENTER_TOP",
                            y=attr["y"]+(5 if vcc else -5))
            else:
                name = fields["Name"]
                name["fontSize"] = 11
                if page==1 and instances[uid]["x"]==470:
                    instances[uid]["rotation"] = 180
                    name.update(x=425,align="RIGHT_MIDDLE")
        if "Designator" in fields:
            for key in ("Designator","Name"):
                fields[key].update(fontSize=11)


def control_silk(instances,properties):
    offsets = {"U1":(0,-168),"J1":(0,-79),"J2":(0,79),"J3":(0,-79),
               "J4":(0,208),"J5":(0,358),"C1":(-87,0),"C2":(-102,0),"C3":(-87,0),
               "R1":(88,0),"R2":(-88,0)}
    for uid,fields in properties.items():
        if "Designator" in fields:
            attr = fields["Designator"]
            dx,dy = offsets[attr["value"]]
            attr.update(x=instances[uid]["x"]+dx,y=instances[uid]["y"]+dy,
                        fontSize=36,strokeWidth=6,angle=0,origin="CENTER_MIDDLE")
