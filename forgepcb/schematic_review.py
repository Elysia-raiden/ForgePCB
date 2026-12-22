"""R05c 局部原理图只读核对。呈现、原生渲染、重开后的电气事实是独立证据。

仅接收 R05b 坐标归一后的 nm 图元和已提取的稳定身份。不渲染、不猜字体大小、
不由文本/坐标推断电气连通，也不写入 EDA。None 表示缺覆盖，() 表示明确空集合。
"""
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
from itertools import combinations
import re

from . import identity
from .project import canonical, digest
from .receipts import CheckResult, Finding


def _name(*values):
    if any(type(x) is not str or not x.strip() for x in values):
        raise ValueError("缺少稳定标识或定位")


def _point(p):
    if type(p) is not tuple or len(p) != 2 or any(type(v) is not int for v in p):
        raise ValueError("坐标应为 nm 整数对")


def _sha(value):
    return type(value) is str and bool(re.fullmatch(r"[a-f0-9]{64}", value))


@dataclass(frozen=True)
class Box:
    low: tuple[int, int]
    high: tuple[int, int]

    def __post_init__(self):
        _point(self.low)
        _point(self.high)
        if any(a >= b for a, b in zip(self.low, self.high)):
            raise ValueError("包络必须有正面积")

    def contains(self, point):
        return all(a <= b <= c for a, b, c in zip(self.low, point, self.high))

    def overlaps(self, other):
        return all(max(a, b) < min(c, d) for a,b,c,d in zip(
            self.low, other.low, self.high, other.high))


@dataclass(frozen=True)
class Stroke:
    id: str
    a: tuple[int, int]
    b: tuple[int, int]

    def __post_init__(self):
        _name(self.id)
        _point(self.a)
        _point(self.b)
        if sum(a != b for a, b in zip(self.a, self.b)) != 1:
            raise ValueError("当前仅支持非零正交线段；不支持时上游应标为未覆盖")

    @property
    def length_nm(self):
        return sum(abs(a-b) for a,b in zip(self.a, self.b))

    def has(self, point):
        return all(min(a,b) <= x <= max(a,b) for a,b,x in zip(self.a,self.b,point))

    def covers_ink(self, box):
        return any(box.low[axis] < self.a[axis] == self.b[axis] < box.high[axis]
                   and max(min(self.a[1-axis], self.b[1-axis]), box.low[1-axis])
                   < min(max(self.a[1-axis], self.b[1-axis]), box.high[1-axis])
                   for axis in (0, 1))

    def crossing(self, other):
        horizontal, vertical = (self,other) if self.a[1] == self.b[1] else (other,self)
        p = (vertical.a[0], horizontal.a[1])
        if (horizontal.a[1] == horizontal.b[1] and vertical.a[0] == vertical.b[0]
                and horizontal.has(p) and vertical.has(p)):
            return p
        return None


@dataclass(frozen=True)
class Glyph:
    id: str
    ink: Box | None  # 真实字形外包络，不由字符数估计
    label_key: str = ""  # 纯显示文本，用于区域内重复提示
    owner: str = ""  # 属于本符号的标注允许落在自己的符号边界内


@dataclass(frozen=True)
class Symbol:
    id: str
    box: Box | None


@dataclass(frozen=True)
class Junction:
    id: str
    point: tuple[int, int]
    members: tuple[str, ...]


@dataclass(frozen=True)
class Trace:
    """声明应画出的连续路径；仅检查线段，不从电气网名补齐视觉路径。"""
    id: str
    start: tuple[int, int]
    end: tuple[int, int]
    members: tuple[str, ...]


@dataclass(frozen=True)
class Region:
    id: str
    style: str  # high_pin / power / analog / connector
    wires: tuple[str, ...]
    lead_groups: tuple[tuple[str, ...], ...] = ()
    pin_pitch_nm: int | None = None
    max_lead_pitches: int | None = None
    traces: tuple[Trace, ...] = ()
    glyph_ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class Page:
    id: str
    geometry_ref: str
    artifact_sha256: str
    bounds: Box | None
    symbols: tuple[Symbol, ...] | None
    glyphs: tuple[Glyph, ...] | None
    wires: tuple[Stroke, ...] | None
    junctions: tuple[Junction, ...] | None
    regions: tuple[Region, ...] | None


@dataclass(frozen=True)
class Sheet:
    project: str
    revision: str
    artifact_sha256: str
    page_ids: tuple[str, ...]

    def __post_init__(self):
        _name(self.project, self.revision)
        if (not _sha(self.artifact_sha256) or type(self.page_ids) is not tuple
                or not self.page_ids or len(set(self.page_ids)) != len(self.page_ids)):
            raise ValueError("需要工件摘要和唯一页清单")
        _name(*self.page_ids)


@dataclass(frozen=True)
class Canvas:
    """从重开的原生工件获取的画布及容器清单；未取得真实画布不能伪填。"""
    sheet: Sheet
    container: str  # single / multi
    native_ref: str
    page_refs: tuple[tuple[str, str], ...]

    @property
    def fingerprint(self):
        return digest(asdict(self))


@dataclass(frozen=True)
class VisualReview:
    canvas_hash: str
    reader: str
    independent: bool
    scope_pages: tuple[str, ...]
    review_ref: str
    issues: tuple[tuple[str, str, str], ...] = ()  # 页、对象、观察


@dataclass(frozen=True)
class Port:
    id: str
    page: str
    link: str  # 稳定跨页绑定 ID，不是画布上的同名文本
    net: str


@dataclass(frozen=True)
class Topology:
    sheet: Sheet
    snapshot: identity.Snapshot
    ports: tuple[Port, ...] | None
    evidence_ref: str
    complete: bool
    reopened: bool = False  # 只有实际重新打开工件读取的观察值设置


def _index(items):
    rows = {}
    for item in items:
        _name(item.id)
        if item.id in rows:
            raise ValueError("重复对象 ID")
        rows[item.id] = item
    return rows


def _result(sheet, check, findings, refs, gaps, inputs):
    verdict = "FAIL" if findings else "UNKNOWN" if gaps else "PASS"
    refs = tuple(sorted(set(refs)))
    findings = tuple(sorted(findings, key=Finding.order))
    gap = "；".join(sorted(set(gaps)))
    return CheckResult(sheet.revision, check, "schematic", "COMPLETED", verdict,
                       refs, findings, gap=gap, input_hash=digest(inputs),
                       output_hash=digest([verdict, refs, [asdict(f) for f in findings], gap]))


def _finding(rule, page, ids, observation="", margin=None):
    return Finding(rule, tuple(f"{page}/{i}" for i in ids), page, rule,
                   "blocking" if rule.startswith("SCHEM.ELEC.") else "important",
                   margin, "nm" if margin is not None else "", observed=observation)


def _trace(trace, wires, joins):
    # 相交未显式连接的线段不能补出阅读路径。合法 T 接已通过规范几何检查。
    _point(trace.start)
    _point(trace.end)
    if not trace.members or trace.start == trace.end:
        raise ValueError("阅读路径需要不同端点及明确线段范围")
    selected = {name: wires[name] for name in trace.members if name in wires}
    axes = defaultdict(set)
    for name, w in selected.items():
        axes[w.a].add(name)
        axes[w.b].add(name)
    neighbors = defaultdict(set)
    for incident in axes.values():
        for name in incident:
            neighbors[name].update(incident)
    anchors = {point: axes[point].copy() for point in (trace.start, trace.end)}
    # Junctions contribute edges per record; a coordinate alone cannot merge records.
    for j in joins:
        incident = selected.keys() & j.members
        for name in incident:
            neighbors[name].update(incident)
        if j.point in anchors:
            anchors[j.point].update(incident)
    visited, pending = set(), list(anchors[trace.start])
    while pending:
        name = pending.pop()
        if name not in visited:
            visited.add(name)
            pending.extend(neighbors[name] - visited)
    return bool(visited & anchors[trace.end])


def geometry(sheet, pages):
    """原生规范图元的局部确定性检查；不代表独立读图或电气验收。"""
    refs, gaps, findings, metrics = [], [], [], {}
    pages = tuple(pages)
    pm = _index(pages)
    if set(pm) != set(sheet.page_ids):
        gaps.append("图元范围与页清单不一致")
    for page_id in sorted(set(pm) & set(sheet.page_ids)):
        p = pm[page_id]
        if not p.geometry_ref or p.artifact_sha256 != sheet.artifact_sha256:
            gaps.append(f"{page_id}:缺少当前工件图元来源")
            continue
        refs.append(p.geometry_ref)
        if any(x is None for x in (p.bounds, p.symbols, p.glyphs, p.wires, p.regions, p.junctions)):
            gaps.append(f"{page_id}:图元或页面边界未完整提取")
        symbols, glyphs, wires = (_index(rows or ()) for rows in (p.symbols,p.glyphs,p.wires))
        joins, regions = (_index(rows or ()) for rows in (p.junctions,p.regions))
        if symbols and not regions:
            gaps.append(f"{page_id}:缺符号区表达契约")

        def issue(rule, *ids, observed="", margin=None):
            findings.append(_finding(f"SCHEM.GEOM.{rule}", page_id, ids, observed, margin))

        boxes = {}
        for shape in (*symbols.values(), *glyphs.values()):
            box = shape.ink if isinstance(shape, Glyph) else shape.box
            if box is None:
                gaps.append(f"{page_id}/{shape.id}:缺字形或符号包络")
            else:
                if p.bounds and not (p.bounds.contains(box.low) and p.bounds.contains(box.high)):
                    issue("OUTSIDE", shape.id)
                boxes[shape.id] = box
        if set(symbols) & set(glyphs) or set(wires) & (set(symbols) | set(glyphs)):
            raise ValueError("页面图元 ID 冲突")
        for a,b in combinations(glyphs,2):
            if a in boxes and b in boxes and boxes[a].overlaps(boxes[b]):
                issue("TEXT_OVERLAP", a,b)
        for a,g in glyphs.items():
            if a not in boxes:
                continue
            for b in symbols:
                if g.owner != b and b in boxes and boxes[a].overlaps(boxes[b]):
                    issue("TEXT_SYMBOL", a,b)
            for b,w in wires.items():
                if w.covers_ink(boxes[a]):
                    issue("TEXT_WIRE", a,b)
        for a,b in combinations(symbols,2):
            if a in boxes and b in boxes and boxes[a].overlaps(boxes[b]):
                issue("SYMBOL_OVERLAP", a,b)

        valid = []
        for j in joins.values():
            _point(j.point)
            if len(set(j.members)) < 2:
                raise ValueError("接点需要至少两条独立线段")
            if p.wires is None:
                continue
            if not all(name in wires and wires[name].has(j.point) for name in j.members):
                issue("JOINT_GAP", j.id, *j.members, observed=canonical(j.point))
            else:
                valid.append(j)
        crosses = []
        for a,b in combinations(wires.values(),2):
            pt = a.crossing(b)
            if (pt is not None and (pt not in (a.a,a.b) or pt not in (b.a,b.b))
                    and p.junctions is not None
                    and not any(j.point == pt and {a.id,b.id} <= set(j.members) for j in valid)):
                crosses.append((a.id,b.id))
                issue("CROSSING", a.id,b.id, observed=canonical(pt))
        if p.bounds:
            for w in wires.values():
                if not p.bounds.contains(w.a) or not p.bounds.contains(w.b):
                    issue("OUTSIDE", w.id)

        for r in regions.values():
            if r.style not in ("high_pin", "power", "analog", "connector"):
                raise ValueError("不支持的区域表达风格")
            group = set(r.wires)
            key = f"{page_id}/{r.id}"
            metrics[key] = dict(style=r.style, excess_lead_nm=0 if r.style == "high_pin" else None,
                                crossings=None if p.junctions is None or p.wires is None else sum(
                                    a in group and b in group for a,b in crosses),
                                broken_paths=0 if r.style != "high_pin" else None)
            if p.wires is None or not group <= wires.keys():
                gaps.append(f"{key}:缺区域线段覆盖")
                metrics[key]["excess_lead_nm"] = None
                metrics[key]["broken_paths"] = None
                continue
            if r.style == "high_pin":
                scale = (r.pin_pitch_nm, r.max_lead_pitches)
                if not r.lead_groups or any(type(n) is not int or n < 1 for n in scale):
                    gaps.append(f"{key}:缺针距比例或扇出分组")
                    metrics[key]["excess_lead_nm"] = None
                else:
                    limit = scale[0]*scale[1]
                    for lead in r.lead_groups:
                        if not lead or not set(lead) <= group or len(lead) != len(set(lead)):
                            raise ValueError("扇出分组超出区域或重复")
                        excess = sum(wires[w].length_nm for w in lead) - limit
                        if excess > 0:
                            issue("LONG_LEAD", r.id, *lead, margin=-excess)
                            metrics[key]["excess_lead_nm"] += excess
                # A repeated selection is still the same glyph, not another object.
                selected_glyph_ids = tuple(dict.fromkeys(i for i in r.glyph_ids if i in glyphs))
                labels = Counter(glyphs[i].label_key for i in selected_glyph_ids if glyphs[i].label_key)
                if not set(r.glyph_ids) <= glyphs.keys():
                    gaps.append(f"{key}:缺区域文字标注")
                for k, count in sorted(labels.items()):
                    if count > 1:
                        issue("REPEATED_LABEL", r.id, *(i for i in selected_glyph_ids
                              if glyphs[i].label_key == k), observed=k)
            if r.style in ("power","analog","connector"):
                if not r.traces or p.junctions is None:
                    gaps.append(f"{key}:缺关键阅读路径或接点覆盖")
                    metrics[key]["broken_paths"] = None
                else:
                    for t in _index(r.traces).values():
                        if not set(t.members) <= group:
                            raise ValueError("阅读路径超出区域")
                        if not _trace(t, wires, valid):
                            issue("TRACE_GAP", r.id,t.id, observed=canonical((t.start,t.end)))
                            metrics[key]["broken_paths"] += 1
    if not metrics:
        gaps.append("无可核对的局部表达区域")
    return _result(sheet, "schematic.geometry", findings, refs, gaps,
                   [asdict(sheet), [asdict(p) for p in sorted(pages, key=lambda p: p.id)]]), metrics


def visual(sheet, canvas=None, review=None, *, generator):
    """画布容器和页数经核对后，只引用独立读图结果；不会替代几何或电气回执。"""
    _name(generator)
    findings, refs, gaps = [], [], []
    if (canvas is None or canvas.sheet != sheet or not canvas.native_ref
            or canvas.container != ("single" if len(sheet.page_ids) == 1 else "multi")
            or len(canvas.page_refs) != len(sheet.page_ids)
            or {page for page,_ in canvas.page_refs} != set(sheet.page_ids)
            or any(not ref for _,ref in canvas.page_refs)):
        gaps.append("缺完整的当前原生画布或页容器不符")
    else:
        refs = [canvas.native_ref, *(ref for _,ref in canvas.page_refs)]
        if (review is None or review.canvas_hash != canvas.fingerprint
                or review.independent is not True or not review.reader or review.reader == generator
                or not review.review_ref or len(review.scope_pages) != len(sheet.page_ids)
                or set(review.scope_pages) != set(sheet.page_ids)):
            gaps.append("缺独立读图、画布绑定或逐页覆盖")
        else:
            refs.append(review.review_ref)
            for page, obj, observation in review.issues:
                if page not in sheet.page_ids:
                    raise ValueError("独立审图问题超出页清单")
                _name(obj, observation)
                findings.append(_finding("SCHEM.VISUAL.CONFIRMED", page, (obj,), observation))
    return _result(sheet, "schematic.visual", findings, refs, gaps,
                   [asdict(sheet), asdict(canvas) if canvas else None,
                    asdict(review) if review else None, generator])


def electrical(sheet, expected=None, reopened=None):
    """只比对独立端点预期与重开后的原生连通事实，不使用符号坐标、线段、文字或渲染。"""
    refs, gaps, findings = [], [], []
    inputs = [asdict(sheet), asdict(expected) if expected else None,
              asdict(reopened) if reopened else None]
    if (expected is None or reopened is None or expected.sheet.project != sheet.project
            or reopened.sheet != sheet or reopened.reopened is not True
            or not expected.evidence_ref or not reopened.evidence_ref
            or expected.evidence_ref == reopened.evidence_ref):
        gaps.append("缺独立预期或当前原生重开读回")
        return _result(sheet, "schematic.electrical", findings, refs, gaps, inputs)
    if any(t.snapshot.project_id != sheet.project or set(t.snapshot.pages) != set(t.sheet.page_ids)
           for t in (expected,reopened)):
        gaps.append("端点事实的项目或页覆盖不符")
        return _result(sheet, "schematic.electrical", findings, refs, gaps, inputs)

    refs = [expected.evidence_ref, reopened.evidence_ref]
    complete = expected.complete is True and reopened.complete is True
    if not complete or not expected.snapshot.components or not reopened.snapshot.components:
        gaps.append("端点覆盖不足")
    else:
        delta = identity.compare(expected.snapshot, reopened.snapshot)
        for row in delta["package_changes"]:
            findings.append(_finding("SCHEM.ELEC.PACKAGE", "netlist", (canonical(row["instance"]),row["native_id"]),
                                     canonical(row)))
        before, after = ({(c.instance,c.native_id): c for c in t.snapshot.components}
                         for t in (expected,reopened))
        matched = {(tuple(row["instance"]),row["native_id"]): row["after_id"] for row in delta["mappings"]}
        for row in delta["endpoint_changes"]:
            # R01b 的变化表也含未知差异，单独验证变更两侧确有引脚清单。
            instance = tuple(row["instance"])
            key = instance,row["native_id"]
            if (not before[key].pins or not after[instance,matched[key]].pins
                    or any(pin and pin["state"] == "unresolved" for pin in (row["before"],row["after"]))):
                gaps.append("原生端点状态未解析")
            elif delta["status"] == "FAIL":
                key = canonical([row["instance"],row["native_id"],row["pin"]])
                findings.append(_finding("SCHEM.ELEC.ENDPOINT", "netlist", (key,), canonical(row)))
        if delta["status"] == "UNKNOWN" or delta["unmatched_before"] or delta["unmatched_after"]:
            gaps.append("电气对象尚未一一对齐")

    if not complete or expected.ports is None or reopened.ports is None:
        gaps.append("缺跨页端口覆盖")
    else:
        old, new = (_index(t.ports) for t in (expected,reopened))
        for t, index in ((expected,old),(reopened,new)):
            for port in index.values():
                _name(port.page,port.link,port.net)
                if port.page not in t.snapshot.pages or port.net not in t.snapshot.nets:
                    raise ValueError("端口事实引用未知页或网络")
        links = defaultdict(list)
        for port in old.values():
            links[port.link].append(port)
        if any(len({p.page for p in members}) < 2 or len({p.net for p in members}) != 1
               for members in links.values()):
            gaps.append("预期跨页绑定缺对端或网络断言冲突")
        for key in sorted(old.keys() | new.keys()):
            a,b = old.get(key), new.get(key)
            if a != b:
                findings.append(_finding("SCHEM.ELEC.PORT", (a or b).page, (key,), canonical([
                    asdict(p) if p else None for p in (a,b)])))
    return _result(sheet, "schematic.electrical", findings, refs, gaps, inputs)
