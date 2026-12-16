"""针对定时器 4:6 公制光绘，比较实际文字笔画和顶层阻焊开窗外接框。"""
import re

from .clearance import Copper
from .plots import section, segments


def rectangles(mask):
    if not any(line.startswith("%AMRoundRect*1,1,$1,$2,$3*") and
               "*20,1,$1,$2,$3,$4,$5,0*" in line for line in mask.splitlines()):
        raise ValueError("阻焊层不是受支持的圆角矩形宏")
    widths = {}
    for row in mask.splitlines():
        m = re.fullmatch(r"%ADD(\d+)RoundRect,([\d.X-]+)\*%",row)
        if m:
            diameter,x1,y1,x2,y2 = (round(float(v)*1e6) for v in m[2].split("X"))
            if not (diameter > 0 and x1 == -x2 and y1 == y2 and x2 > 0 and y2 > 0):
                raise ValueError("不支持的开窗几何")
            widths[m[1]] = x2+diameter/2, y2+diameter/2
    size = None
    for line in section(mask,"Pad"):
        if m := re.fullmatch(r"G54D(\d+)\*",line):
            size = widths.get(m[1])
            continue
        m = re.fullmatch(r"G01X(\d+)Y(\d+)D03\*",line)
        if not m or not size:
            raise ValueError("无法确定阻焊开窗范围")
        x,y = map(int,m.groups())
        dx,dy = size
        yield Copper("",1,"阻焊",((x-dx,y-dy),(x+dx,y-dy),(x+dx,y+dy),(x-dx,y+dy)),0)


def check(silk, mask, clearance_nm=100000):
    if any(tag in text for text in (silk,mask) for tag in ("%LPC", "%IPNEG", "%SR", "%LM", "%LR")):
        raise ValueError("不支持的极性、镜像或阵列变换")
    for layer, expected in ((silk,"Text"), (mask,"Pad")):
        if re.findall(r"^G04 (.+) Start\*$",layer,re.MULTILINE) != [expected]:
            raise ValueError("丝印或阻焊包含未支持的绘制区段")
    openings = list(rectangles(mask))
    strokes = list(segments(silk,"Text"))
    if not openings or not strokes:
        raise ValueError("丝印笔画或开窗为空")
    gaps = []
    for a,b,width in strokes:
        line = Copper("",1,"丝印",(a,b),width/2)
        gaps.append(min(line.gap(box) for box in openings))
    return dict(strokes=len(strokes), openings=len(openings), min_gap_nm=round(min(gaps)),
                clearance_nm=clearance_nm, violations=sum(v < clearance_nm for v in gaps))
