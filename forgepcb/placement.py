"""以原生顶视坐标核对贴装表。底面器件不在导入时再次镜像。"""
import codecs
import csv
from dataclasses import dataclass, asdict
import io
from pathlib import Path
import re

from . import nets
from .constraints import scaled_integer


def length(text):
    match = re.fullmatch(r"([+-]?(?:\d+(?:\.\d*)?|\.\d+))\s*(mm|mil|um|nm)", text.strip())
    if not match:
        raise ValueError(f"坐标缺少单位或无法识别：{text!r}")
    return scaled_integer(*match.groups())


@dataclass(frozen=True)
class BoardFrame:
    """原生坐标 X 向右、Y 向上；板框视图从左上角起，Y 向下。"""
    left_nm: int
    top_nm: int
    width_nm: int

    def __post_init__(self):
        if self.width_nm <= 0:
            raise ValueError("板宽必须为正")

    def view(self, x, y, *, bottom=False):
        x -= self.left_nm
        return (self.width_nm - x if bottom else x, self.top_nm - y)

    def native(self, x, y, *, bottom=False):
        return self.left_nm + (self.width_nm - x if bottom else x), self.top_nm - y


@dataclass(frozen=True)
class Pose:
    ref: str
    x_nm: int
    y_nm: int
    layer: str
    rotation_mdeg: int


def read(path: Path, netlist=None):
    raw = path.read_bytes()
    encoding = "utf-16" if raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)) else "utf-8-sig"
    text = raw.decode(encoding)
    if "\0" in text:
        raise ValueError("坐标表包含空字符；UTF-16 必须带 BOM")
    rows = csv.DictReader(io.StringIO(text, newline=""), delimiter="\t", strict=True)
    header = rows.fieldnames or []
    required = {"Designator", "Mid X", "Mid Y", "Layer", "Rotation"}
    if len(header) != len(set(header)) or not required.issubset(header):
        raise ValueError("贴装表缺少必需列或存在重复列")
    positions = {}
    explicit_ids = []
    for row in rows:
        ref, layer = row["Designator"], row["Layer"]
        try:
            if None in row or None in row.values() or not ref.strip() or ref in positions:
                raise ValueError("位号为空、重复或列数不符")
            if layer not in ("T", "B"):
                raise ValueError("未知贴装面")
            angle = scaled_integer(row["Rotation"], "deg") % 360000
            positions[ref] = Pose(ref, length(row["Mid X"]), length(row["Mid Y"]), layer, angle)
            if "Unique ID" in header:
                explicit_ids.append((rows.line_num, ref, row["Unique ID"]))
        except ValueError as exc:
            raise ValueError(f"坐标表第 {rows.line_num} 行 {ref}：{exc}") from exc
    if not positions:
        raise ValueError("空坐标表")
    if netlist:
        sch, pcb = nets.load(netlist)
        if nets.check(sch, pcb, 0)["connectivity"] != "PASS":
            raise ValueError("网表两侧不一致，不能用于身份映射")
        if {p.ref for p in pcb.values()} != positions.keys():
            raise ValueError("坐标表与网表的位号集合不一致")
        if explicit_ids:
            uid_by_ref = {p.ref: uid for uid, p in pcb.items()}
            for line_num, ref, uid in explicit_ids:
                if uid != uid_by_ref[ref]:
                    raise ValueError(f"坐标表第 {line_num} 行 {ref}：明示 Unique ID 与 PCB 网表身份不一致")
        positions = {uid: positions[p.ref] for uid, p in pcb.items()}
    return positions


def compare(old, new, *, limit=5, offset=0, by_uid=False):
    differences = []
    for key in sorted(old.keys() | new.keys(), key=lambda k: ((new.get(k) or old[k]).ref, k)):
        a, b = old.get(key), new.get(key)
        if a == b:
            continue
        if a and b:
            fields = [f for f in asdict(a) if getattr(a, f) != getattr(b, f)]
        else:
            fields = ["added" if b else "removed"]
        change = {"fields": fields, "before": asdict(a) if a else None,
                  "after": asdict(b) if b else None}
        if by_uid:
            change["object_id"] = key
        differences.append(change)
    return {"identity": "Unique ID" if by_uid else "Designator",
            "frame": "native", "before": len(old), "after": len(new),
            "count": len(differences), "offset": offset,
            "changes": differences[offset:offset + limit]}
