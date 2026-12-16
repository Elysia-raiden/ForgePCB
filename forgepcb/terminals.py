"""控制板引出线检查。只接受一脚一线一端口的两页模板。"""
from collections import Counter

from . import emit


def expected(circuit, geometry):
    endpoints = {}
    for item in geometry["parts"]:
        ref = item["ref"]
        binding = circuit["parts"][ref]
        sheet = binding["sheet"]
        if sheet != item["sheet"]:
            raise ValueError(f"{ref} 页码与指定分区不符")
        for p in item["pins"]:
            net = binding["pins"][p["num"]]
            x,y = p["sheetAt"]
            if not (40<x<1250 and 40<y<850):
                raise ValueError(f"{ref}.{p['num']} 引脚超出图纸")
            point = sheet,x,y
            if point in endpoints:
                raise ValueError(f"{point} 引脚重叠")
            endpoints[point] = net,f"{ref}.{p['num']}"
    target = {f"{r}.{k}" for r,p in circuit["parts"].items() for k in p["pins"]}
    if {key for _,key in endpoints.values()} != target or len(target)!=len(endpoints):
        raise ValueError("几何引脚与元件清单不符")
    return endpoints


def verify(endpoints, wires, markers):
    remaining = dict(endpoints)
    marks = Counter(markers)
    by_net = {}
    for sheet,net,a,b in wires:
        source, target = (sheet,*a),(sheet,*b)
        if source not in endpoints:
            source,target = target,source
        if source not in remaining or source==target or target in endpoints:
            raise ValueError(f"第 {sheet} 页 {net} 引出线起点异常或重复")
        name, pin = remaining.pop(source)
        if name!=net:
            raise ValueError(f"第 {sheet} 页 {pin} 应为 {name}，实际 {net}")
        key = (*target,net)
        if marks[key] != 1:
            raise ValueError(f"第 {sheet} 页 {pin} 缺失、重复或错位的端口 {net}：{target[1:]}")
        marks[key] -= 1
        by_net.setdefault(net,set()).add(sheet)
    if remaining or +marks:
        raise ValueError(f"存在未连接端点：{list(remaining.values())[:3]} 或孤立端口 {list(+marks)[:3]}")
    if any(sheets!={1,2} for sheets in by_net.values()):
        raise ValueError("两页网络覆盖不一致")
    return dict(status="PASS",ends=len(endpoints),nets=len(by_net),sheets=2)


def saved(paths, endpoints):
    wires,markers = [],[]
    for sheet,path in enumerate(paths,1):
        docs = emit.sections(path,"SCH_PAGE",saved=True)
        doc = next(d for d in docs if d[0][1]["docType"]=="SCH_PAGE")
        props = emit.properties(doc)
        for h,b in doc:
            if h["type"]=="LINE":
                name = props[b["lineGroup"]]["NET"]["value"]
                wires.append((sheet,name,(b["startX"],b["startY"]),(b["endX"],b["endY"])))
            if h["type"]=="COMPONENT":
                attr = props[h["id"]].get("Global Net Name")
                if attr:
                    markers.append((sheet,b["x"],b["y"],attr["value"]))
    return verify(endpoints,wires,markers)
