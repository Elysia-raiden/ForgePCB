"""Bound saved schematic line and marker facts; no render, re-open, or net inference."""

from collections import Counter, defaultdict
from dataclasses import dataclass
from math import isfinite
import re

from . import adapters, schematic_review as review, terminals
from .project import digest
from .receipts import Finding


_SHA = re.compile(r"[0-9a-f]{64}")
_COORDINATES = ("startX", "startY", "endX", "endY")
_LINE_FIELDS = frozenset((*_COORDINATES, "lineGroup", "docType", "parentId",
                          "groupId", "locked", "zIndex"))
_KNOWN = frozenset(("DOCHEAD", "META", "CANVAS", "COMPONENT", "ATTR", "WIRE", "LINE",
                   "TEXT", "RECT", "CIRCLE", "ELLIPSE", "ARC", "POLY", "BEZIER"))


@dataclass(frozen=True)
class Location:
    sheet: int
    path: str
    line: int
    kind: str
    id: str | None


@dataclass(frozen=True)
class Group:
    source: Location
    label: str | None
    label_source: Location | None


@dataclass(frozen=True)
class Line:
    source: Location
    group: Location | None
    start: tuple
    end: tuple
    scope_supported: bool


@dataclass(frozen=True)
class Marker:
    source: Location
    attribute: Location
    label: str
    point: tuple


@dataclass(frozen=True)
class PageFacts:
    sheet: int
    path: str
    uuid: str | None
    sha256: str
    binding_basis: str
    groups: tuple[Group, ...]
    lines: tuple[Line, ...]
    markers: tuple[Marker, ...]


@dataclass(frozen=True)
class PageInput:
    sheet: int
    path: str
    uuid: str
    sha256: str
    unit: str | None = None
    frame: adapters.Frame | None = None
    # Regions/Trace coordinates are independently declared in normalized nm.
    regions: tuple[review.Region, ...] = ()


@dataclass(frozen=True)
class GeometryInput:
    """Caller-held declaration, distinct from the captured record observation.

    The caller supplies an admitted same-cut declaration and its locator. A
    label/digest is checked for correspondence here, not authenticated.
    """

    source: str
    project: str
    revision: str
    pages: tuple[PageInput, ...]


@dataclass(frozen=True)
class Gap:
    code: str
    path: str | None = None
    source: Location | None = None
    region: str | None = None


@dataclass(frozen=True)
class LocatedFinding:
    finding: Finding
    native_sources: tuple[Location, ...]
    declaration_source: str


@dataclass(frozen=True)
class RegionMetrics:
    page: str
    region: str
    excess_lead_nm: int | None
    broken_paths: int | None
    declaration_source: str


@dataclass(frozen=True)
class GeometryReport:
    state: str
    pages: tuple[PageFacts, ...]
    findings: tuple[LocatedFinding, ...]
    metrics: tuple[RegionMetrics, ...]
    gaps: tuple[Gap, ...]
    visual_state: str = "UNKNOWN"


def _text(value):
    return type(value) is str and bool(value.strip())


def _number(value):
    try:
        return type(value) in (int, float) and isfinite(value)
    except OverflowError:
        return False


def _local_scope(body):
    group = body.get("groupId")
    return (body.get("docType", "SCH_PAGE") == "SCH_PAGE"
            and body.get("parentId") in (None, "")
            and (group in (None, "") or type(group) is int and group == 0))


def _raw(page, gaps):
    def location(row):
        return Location(page.sheet, page.path, row.line, row.kind, row.id)

    def gap(code, row):
        gaps.append(Gap(code, page.path, location(row)))

    # The current bound reader rejects invalid histories. Keep the consumer
    # conservative if an ambiguous local identity arrives in a partial view.
    counts = Counter(row.id for row in page.rows if row.id is not None)
    index, attrs = {}, defaultdict(list)
    for row in page.rows:
        if row.id is not None and counts[row.id] != 1:
            gap("AMBIGUOUS_LOCAL_ROW_ID", row)
            continue
        if row.id is not None:
            index[row.id] = row
        if row.kind not in _KNOWN:
            gap("UNCLASSIFIED_NATIVE_ROW", row)
        if row.kind == "ATTR":
            owner, key = row.body.get("parentId"), row.body.get("key")
            if _text(owner) and key in ("NET", "Global Net Name"):
                attrs[owner, key].append(row)

    def label(host, key):
        rows = attrs[host.id, key]
        if not rows:
            return None, None
        if len(rows) != 1:
            for row in rows:
                gap("AMBIGUOUS_LOCAL_LABEL", row)
            return None, None
        row, = rows
        value = row.body.get("value")
        if type(value) is not str:
            gap("UNSUPPORTED_LABEL_LITERAL", row)
            return None, None
        return value, location(row)

    groups, lines, markers = [], [], []
    for row in page.rows:
        if row.id is None or row.id not in index:
            continue
        if row.kind == "WIRE":
            groups.append(Group(location(row), *label(row, "NET")))
        elif row.kind == "LINE":
            values = tuple(row.body.get(k) for k in _COORDINATES)
            if not all(_number(n) for n in values):
                gap("UNSUPPORTED_LINE_COORDINATES", row)
                continue
            group_id = row.body.get("lineGroup")
            host = index.get(group_id) if _text(group_id) else None
            if (host is None or host.kind != "WIRE" or not _local_scope(host.body)
                    or host.body.get("lineGroup") not in (None, "")):
                gap("LOCAL_WIRE_GROUP_UNPROVEN", row)
                host = None
            supported = _local_scope(row.body) and row.body.keys() <= _LINE_FIELDS
            if not supported:
                gap("UNSUPPORTED_LINE_SCOPE_OR_FIELDS", row)
            lines.append(Line(location(row), location(host) if host else None, values[:2], values[2:],
                              supported))
        elif row.kind == "COMPONENT":
            value, source = label(row, "Global Net Name")
            if source is None:
                continue
            point = row.body.get("x"), row.body.get("y")
            if not all(_number(n) for n in point):
                gap("UNSUPPORTED_MARKER_COORDINATES", row)
                continue
            markers.append(Marker(location(row), source, value, point))
    return PageFacts(page.sheet, page.path, page.uuid, page.sha256, page.binding_basis,
                     tuple(groups), tuple(lines), tuple(markers))


def _cut(item):
    return item.sheet, item.path, item.uuid, item.sha256


def _accepted(pages, supplied):
    return (type(supplied) is GeometryInput and all(_text(value) for value in
            (supplied.source, supplied.project, supplied.revision))
            and supplied.source not in {p.path for p in pages}
            and type(supplied.pages) is tuple and len(supplied.pages) == len(pages)
            and all(type(p) is PageInput and _text(p.uuid) and type(p.regions) is tuple
                    for p in supplied.pages)
            and tuple(map(_cut, pages)) == tuple(map(_cut, supplied.pages)))


def _stroke(line, declared):
    if line.group is None or not line.scope_supported:
        raise ValueError("unverified local group or shape")
    # emit.sections decodes numbers; do not claim exact geometry for decimals
    # whose original spelling/precision did not survive the saved parse.
    def point(values):
        if any(type(n) is not int for n in values):
            raise ValueError("only exact integer source coordinates")
        return declared.frame.point(tuple(adapters.Quantity(str(n), declared.unit) for n in values))
    return review.Stroke(line.source.id, point(line.start), point(line.end))


def _evaluate(sheet, facts, declared, source, gaps, findings, metrics):
    def skip(code, region=None, location=None):
        gaps.append(Gap(code, facts.path, location, region))

    if type(declared.frame) is not adapters.Frame or not _text(declared.unit):
        skip("DECLARED_SCALE_OR_FRAME_MISSING")
        return
    if not declared.regions:
        skip("REGION_DECLARATION_MISSING")
        return
    ids = Counter(r.id for r in declared.regions if type(r) is review.Region and _text(r.id))
    lines = {line.source.id: line for line in facts.lines}
    for region in declared.regions:
        if type(region) is not review.Region or not _text(region.id) or ids.get(region.id) != 1:
            skip("REGION_DECLARATION_UNPROVEN")
            continue
        try:
            if (type(region.wires) is not tuple or not region.wires
                    or any(not _text(wid) for wid in region.wires)
                    or len(set(region.wires)) != len(region.wires) or region.id in region.wires):
                raise ValueError
            selected = tuple(lines.get(wid) for wid in region.wires)
            if any(line is None for line in selected):
                skip("DECLARED_REGION_LINE_MISSING", region.id)
                continue
            strokes = []
            for line in selected:
                try:
                    strokes.append(_stroke(line, declared))
                except (TypeError, ValueError, ArithmeticError):
                    skip("UNSUPPORTED_DECLARED_LINE_GEOMETRY", region.id, line.source)
            if len(strokes) != len(selected):
                continue
            junctions = None
            if region.style != "high_pin":
                if (len(strokes) != 1 or type(region.traces) is not tuple or not region.traces
                        or any(type(trace) is not review.Trace or trace.members != region.wires
                               for trace in region.traces)):
                    skip("DECLARED_PATH_JUNCTIONS_UNVERIFIED", region.id)
                    continue
                only, = strokes
                # A junction must name >=2 members. This isolated test asks
                # whether ONE specified segment reaches two independently
                # declared points. No other line may supply either end.
                for trace in region.traces:
                    if any(only.has(p) and p not in (only.a, only.b)
                           for p in (trace.start, trace.end)):
                        raise ValueError("interior trace endpoint outside narrow comparison")
                junctions = ()
            else:
                if (type(region.lead_groups) is not tuple or not region.lead_groups
                        or type(region.pin_pitch_nm) is not int or region.pin_pitch_nm <= 0
                        or type(region.max_lead_pitches) is not int or region.max_lead_pitches <= 0):
                    skip("DECLARED_LEAD_SCALE_OR_GROUP_UNVERIFIED", region.id)
                    continue
            # Do not turn label text into a glyph or invent page/symbol boxes.
            page = review.Page(facts.uuid, facts.path, sheet.artifact_sha256,
                               None, None, None, tuple(strokes), junctions, (region,))
            check, measured = review.geometry(sheet, (page,))
        except (ValueError, TypeError, KeyError, ArithmeticError):
            skip("REGION_DECLARATION_UNSUPPORTED", region.id)
            continue
        values = measured[f"{facts.uuid}/{region.id}"]
        metrics.append(RegionMetrics(facts.uuid, region.id, values["excess_lead_nm"],
                                     values["broken_paths"], source))
        for finding in check.findings:
            if finding.rule == "SCHEM.GEOM.LONG_LEAD":
                # Finding normalizes and sorts objects, not declaration order.
                region_key = f"{facts.uuid}/{region.id}"
                raw = tuple(lines[obj[len(facts.uuid)+1:]].source for obj in finding.objects
                            if obj != region_key)
            elif finding.rule == "SCHEM.GEOM.TRACE_GAP":
                raw = tuple(line.source for line in selected)
            else:
                continue
            findings.append(LocatedFinding(finding, raw, source))


def project(pages: tuple, *, supplied: GeometryInput | None = None) -> GeometryReport:
    """Project the admitted in-memory reader result; no paths are opened."""
    gaps, findings, metrics = [], [], []
    if (type(pages) is not tuple or not pages
            or any(type(p) is not terminals.SavedPage or not _text(p.path)
                   or type(p.sha256) is not str or not _SHA.fullmatch(p.sha256) for p in pages)
            or len({p.sheet for p in pages}) != len(pages)
            or len({p.path for p in pages}) != len(pages)
            or len({p.uuid for p in pages if p.uuid is not None}) != sum(p.uuid is not None for p in pages)):
        return GeometryReport("UNKNOWN", (), (), (), (Gap("BOUND_PAGE_INVENTORY_UNPROVEN"),))
    raw = tuple(_raw(p, gaps) for p in pages)
    gaps.append(Gap("NO_NATIVE_GLYPH_SYMBOL_OR_CANVAS_EVIDENCE"))
    if supplied is None:
        gaps.append(Gap("GEOMETRY_DECLARATION_MISSING"))
    elif not _accepted(pages, supplied):
        gaps.append(Gap("GEOMETRY_DECLARATION_CUT_UNVERIFIED"))
    else:
        cut = tuple(map(_cut, pages))
        sheet = review.Sheet(supplied.project, supplied.revision, digest(cut), tuple(p.uuid for p in pages))
        for facts, declared in zip(raw, supplied.pages, strict=True):
            _evaluate(sheet, facts, declared, supplied.source, gaps, findings, metrics)
    return GeometryReport("FAIL" if findings else "UNKNOWN", raw, tuple(findings),
                          tuple(metrics), tuple(gaps))
