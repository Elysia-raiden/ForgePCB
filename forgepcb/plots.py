"""只接受定时器案例实际使用的嘉立创 4:6 mm 输出子集，不作为通用 CAM 解析器。"""
from collections import Counter
import re
from zipfile import BadZipFile, ZipFile

from .timer import verify_pins


def mm6(mil):
    return round(mil*25400)


def board_pads(design):
    pads = {}
    for part in design["parts"]:
        ref = part["id"]
        x, y, angle = design["pcb"]["place"][ref]
        if angle not in (0,180):
            raise ValueError("只支持水平贴装方向")
        sign = 1 if angle == 0 else -1
        for num, dx, dy, w, h in part["footprint"]["pads"]:
            key = ref, str(num)
            if key in pads:
                raise ValueError("设计焊盘编号重复")
            pads[key] = part["pins"][str(num)], x+sign*dx, y+sign*dy, w, h, angle
    return pads


def ipc_check(path, pads, vias):
    lines = path.read_text(encoding="utf-8-sig").strip().splitlines()
    if not lines or lines[-1] != "999" or "P  UNITS  CUST 0" not in lines:
        raise ValueError("IPC 单位或结束标识缺失")
    seen, holes, mapping = set(), [], {}
    for line in lines:
        if line.startswith("327"):
            m = re.fullmatch(r"327(\S+)\s+(\S+)\s+-(\d+)\s+PA01X\s*(\d+)Y\s*(\d+)"
                             r"X(\d+)Y(\d+)R(\d+)\s+S2", line)
            if not m:
                raise ValueError("未知 IPC 贴片记录")
            net, ref, num, x, y, w, h, a = m.groups()
            key = ref, num
            if key in seen or key not in pads:
                raise ValueError(f"IPC 焊盘未知或重复：{ref}.{num}")
            seen.add(key)
            mapping.setdefault(ref, {})[num] = net
            name, *dims, angle = pads[key]
            if (net != name or int(a) != angle or
                    any(abs(int(v)-10*d) > .501 for v,d in zip((x,y,w,h),dims))):
                raise ValueError(f"IPC 焊盘与设计不符：{ref}.{num}")
        elif line.startswith("317"):
            m = re.fullmatch(r"317(\S+)\s+VIA\s+-\s+D(\d+)PA00X\s*(\d+)Y\s*(\d+)X(\d+)Y\s+S3",line)
            if not m:
                raise ValueError("未知 IPC 过孔记录")
            holes.append((m[1], *map(int, m.groups()[1:])))
    verify_pins(mapping)
    expected = [(v["net"], *(round(x*10) for x in (v["drill"], *v["at"], v["diameter"])))
                for v in vias]
    if seen != pads.keys() or Counter(expected) != Counter(holes):
        raise ValueError("IPC 焊盘或过孔集合与设计不符")
    return len(seen)


def drill(text, vias):
    lines = text.strip().splitlines()
    if (not lines or lines[-1] != "M30" or ";TYPE=PLATED" not in lines
            or "METRIC,LZ,0000.000000" not in lines or "G90" not in lines):
        raise ValueError("钻孔单位、模式或结束标识不符")
    tools, points, tool = {}, [], None
    for line in lines:
        if line.startswith(";") or line in {"M48", "METRIC,LZ,0000.000000", "%", "G05", "G90", "M30"}:
            continue
        if m := re.fullmatch(r"(T\d+)C(\d+(?:\.\d+)?)",line):
            if m[1] in tools:
                raise ValueError("钻孔刀具重复定义")
            tools[m[1]] = round(float(m[2])*1e6)
        elif line in tools:
            tool = tools[line]
        elif m := re.fullmatch(r"X(\d+\.\d+)Y(\d+\.\d+)",line):
            points.append((tool, *(round(float(v)*1e6) for v in m.groups())))
        else:
            raise ValueError("未知钻孔记录")
    if Counter(points) != Counter((mm6(v["drill"]), *map(mm6,v["at"])) for v in vias):
        raise ValueError("孔径或孔位不符")
    return len(points)


def section(text, name):
    start, end = f"G04 {name} Start*", f"G04 {name} End*"
    if text.count(start) != 1 or text.count(end) != 1 or text.index(start) >= text.index(end):
        raise ValueError(f"缺少唯一的 {name} 区段")
    return text.split(start)[1].split(end)[0].strip().splitlines()


def flashes(text, name):
    points = []
    for line in section(text,name):
        if re.fullmatch(r"G54D\d+\*",line):
            continue
        m = re.fullmatch(r"G01X(\d+)Y(\d+)D03\*",line)
        if not m:
            raise ValueError(f"{name} 闪光记录异常")
        points.append(tuple(map(int,m.groups())))
    return sorted(points)


def compare_points(points, expected):
    if len(points) != len(expected) or any(abs(a-c)>2 or abs(b-d)>2
            for (a,b),(c,d) in zip(sorted(points),sorted(expected))):
        raise ValueError("光绘闪光中心或数量不符")


def segment(a,b,width):
    return min(a,b),max(a,b),width


def segments(text, name):
    apertures = {key:round(float(v)*1e6) for key,v in re.findall(r"%ADD(\d+)C,([\d.]+)\*%",text)}
    old = width = None
    for line in section(text,name):
        if m := re.fullmatch(r"G54D(\d+)\*",line):
            width = apertures[m[1]]
            continue
        m = re.fullmatch(r"G01X(\d+)Y(\d+)D0([12])\*",line)
        if not m or not width:
            raise ValueError(f"{name} 线段格式或光圈异常")
        point = int(m[1]),int(m[2])
        if m[3] == "1":
            if old is None:
                raise ValueError("缺少光绘起点")
            yield segment(old,point,width)
        old = point


def parse_zip(path):
    files = {}
    try:
        with ZipFile(path) as z:
            if sum(i.file_size for i in z.infolist()) > 16*1024*1024:
                raise ValueError("超过小板解析上限")
            for entry in z.infolist():
                key = entry.filename.rsplit(".",1)[-1].upper()
                if key == "DRL":
                    key = entry.filename
                if key in files:
                    raise ValueError(f"重复图层 {key}")
                raw = z.read(entry)
                if key in ("TXT","JSON"):
                    continue
                text = raw.decode("utf-8-sig").strip()
                if not key.endswith(".DRL") and not (
                        "%FSLAX46Y46*%" in text and "%MOMM*%" in text and text.endswith("M02*")):
                    raise ValueError(f"{key} 光绘单位、坐标格式或文件尾不符")
                files[key] = text
    except BadZipFile as exc:
        raise ValueError("光绘包损坏") from exc
    return files


def verify(path, design, pads):
    files = parse_zip(path)
    required = {"GTL","GBL","GTO","GBO","GTS","GBS","GTP","GKO",
                "Drill_PTH_Through.DRL","Drill_PTH_Through_Via.DRL"}
    if files.keys() != required:
        raise ValueError(f"图层清单有差异：{sorted(files.keys() ^ required)}")
    vias = design["pcb"]["vias"]
    for key in required:
        if key.endswith(".DRL"):
            drill(files[key],vias)
    w,h = (mm6(design["board"][k]) for k in ("width","height"))
    frame = [(0,0),(0,h),(w,h),(w,0),(0,0)]
    if Counter(segments(files["GKO"],"Rect")) != Counter(
            segment(a,b,254000) for a,b in zip(frame,frame[1:])):
        raise ValueError("板框尺寸或轮廓不符")
    centers = [(mm6(x),mm6(y)) for _,x,y,*_ in pads.values()]
    for key in ("GTL","GTS","GTP"):
        compare_points(flashes(files[key],"Pad"),centers)
    for layer,key in enumerate(("GTL","GBL"),1):
        compare_points(flashes(files[key],"Via"), [tuple(map(mm6,v["at"])) for v in vias])
        expected = [segment(tuple(map(mm6,t["points"][0])),tuple(map(mm6,t["points"][1])),mm6(t["width"]))
                    for t in design["pcb"]["tracks"] if t["layer"] == layer]
        if Counter(segments(files[key],"Track")) != Counter(expected):
            raise ValueError(f"{key} 走线几何与设计不符")
    copper = section(files["GBL"],"Copper")
    if not copper.count("G36*") or copper.count("G36*") != copper.count("G37*"):
        raise ValueError("底层缺少完整填充区记录")
    return {"layers":8, "holes":len(vias), "tracks":len(design["pcb"]["tracks"]),
            "pad_centers":len(centers), "bottom_regions":copper.count("G36*")}
