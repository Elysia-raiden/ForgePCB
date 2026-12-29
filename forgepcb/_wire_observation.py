"""Read-only, cut-local observations of saved schematic wires; no electrical graph."""

from collections import Counter, defaultdict
from dataclasses import dataclass
from decimal import Decimal
from fractions import Fraction
from hashlib import sha256
import json

from . import emit, terminals


Point = tuple[Fraction, Fraction]
_LINE = frozenset(('startX', 'startY', 'endX', 'endY', 'lineGroup', 'docType', 'parentId',
                   'groupId', 'locked', 'zIndex', 'yAxisDirection', 'strokeColor',
                   'strokeStyle', 'strokeWidth', 'fillColor', 'fillStyle'))
_LABEL_KEYS = {'NET': 'WIRE', 'Global Net Name': 'COMPONENT'}
_RELATION_LIMIT = 500_000


@dataclass(frozen=True)
class Cut:
    sheet: int
    path: str
    uuid: str
    sha256: str
    binding_basis: str


@dataclass(frozen=True)
class Source:
    cut: Cut
    line: int
    kind: str
    id: str | None

    @property
    def locator(self):
        return f'{self.cut.path}:{self.line}'


@dataclass(frozen=True)
class EndRef:
    line: Source
    side: str


@dataclass(frozen=True)
class Segment:
    source: Source
    wire: Source | None
    start: Point | None
    end: Point | None
    axis: str | None
    comparable: bool


@dataclass(frozen=True)
class End:
    ref: EndRef
    point: Point | None
    axis: str | None
    # None means no comparison. Empty tuples only describe this bounded geometry.
    coincident_ends: tuple[EndRef, ...] | None
    same_wire_neighbors: tuple[EndRef, ...] | None
    on_interiors: tuple[Source, ...] | None


@dataclass(frozen=True)
class Junction:
    source: Source  # explicit JUNCTION row only; never a derived vertex
    point: Point | None
    axis: str | None


@dataclass(frozen=True)
class NetLabel:
    source: Source
    owner: Source | None
    attribute: str
    literal: str | None  # retains empty string separately from unavailable literal
    text_point: Point | None  # explicit ATTR display position, not an electrical anchor
    text_axis: str | None
    owner_point: Point | None  # COMPONENT placement only, never a pin coordinate
    owner_axis: str | None


@dataclass(frozen=True)
class Gap:
    code: str
    source: Source | None = None


@dataclass(frozen=True)
class Observation:
    cut: Cut
    canvas_axis: str | None
    canvas_origin: Point | None
    wires: tuple[Source, ...]
    segments: tuple[Segment, ...]
    ends: tuple[End, ...]
    junctions: tuple[Junction, ...]
    labels: tuple[NetLabel, ...]
    gaps: tuple[Gap, ...]
    coordinates: str = 'saved_page_native_exact'
    connectivity: str = 'UNKNOWN'


def point(x, y) -> Point:
    """Canonical exact saved page pair. No scaling, snapping or float conversion."""
    def exact(value):
        if type(value) is int and value.bit_length() <= 424:
            return Fraction(value)
        if type(value) is Decimal and value.is_finite():
            d = value.as_tuple()
            if len(d.digits) <= 96 and abs(d.exponent) <= 128 and abs(value.adjusted()) <= 128:
                return Fraction(value)
        if (type(value) is Fraction and value.numerator.bit_length() <= 768
                and value.denominator.bit_length() <= 768):
            return value
        raise ValueError('unverified exact schematic coordinate')
    return exact(x), exact(y)


def _constant(_):
    raise ValueError('non-finite JSON number in bounded schematic row')


def _physical_row(text):
    if not text.endswith('|'):
        raise ValueError('unverified native row framing')
    head, body = text[:-1].split('||', 1)
    header = json.loads(head, object_pairs_hook=emit.unique_object, parse_constant=_constant)
    value = json.loads(body, object_pairs_hook=emit.unique_object,
                       parse_float=Decimal, parse_constant=_constant)
    if type(header) is not dict or type(value) is not dict:
        raise ValueError('unverified saved native row')
    return header, value


def _rows(page, raw):
    if (type(page) is not terminals.SavedPage or type(page.sheet) is not int or page.sheet < 1
            or not terminals._relative(page.path) or not terminals._text(page.uuid)
            or type(raw) is not bytes or not 0 < len(raw) <= terminals._MAX_PAGE_BYTES
            or sha256(raw).hexdigest() != page.sha256 or not page.rows
            or any(type(row) is not terminals.SavedRow or type(row.line) is not int for row in page.rows)):
        raise ValueError('unverified saved page or digest')
    start = page.rows[0].line
    if start < 1 or tuple(row.line for row in page.rows) != tuple(range(start, start + len(page.rows))):
        raise ValueError('unverified saved page line coverage')
    content = raw.decode('utf-8-sig')
    if not content.endswith(('|', '\n')) and content.endswith('}'):
        content += '|'
    original = content.splitlines()
    cut = Cut(page.sheet, page.path, page.uuid, page.sha256, page.binding_basis)
    end = start - 1 + len(page.rows)
    if end < len(original) and _physical_row(original[end])[0].get('type') != 'DOCHEAD':
        raise ValueError('incomplete saved page rows')
    rows, seen = [], set()
    for i, (text, saved) in enumerate(zip(original[start-1:end], page.rows, strict=True)):
        head, body = _physical_row(text)
        if (head.get('type') != saved.kind or head.get('id') != saved.id
                or (i == 0) != (saved.kind == 'DOCHEAD')):
            raise ValueError('saved row locator does not match original')
        if i == 0 and (body.get('docType'), body.get('uuid')) != ('SCH_PAGE', cut.uuid):
            raise ValueError('saved page identity does not match original')
        if saved.id is not None:
            if not terminals._text(saved.id) or saved.id in seen:
                raise ValueError('ambiguous saved row identity')
            seen.add(saved.id)
        rows.append((Source(cut, saved.line, saved.kind, saved.id), body))
    return cut, tuple(rows)


def _axis(b, inherited=None):
    value = b.get('yAxisDirection', inherited)
    return value if value in ('up', 'down') else None


def _scope(b, *, attribute=False):
    if b.get('partitionId') not in (None, ''):
        return False
    group = b.get('groupId')
    return (b.get('docType', 'SCH_PAGE') == 'SCH_PAGE' and
            (attribute or b.get('parentId') in (None, '')) and
            (group in (None, '') or type(group) is int and group == 0))


def _point(b, x='x', y='y'):
    try:
        return point(b.get(x), b.get(y))
    except ValueError:
        return None


def _inside(p, a, b):
    return (p != a and p != b and all(min(x, y) <= n <= max(x, y) for n, x, y in zip(p, a, b))
            and (p[0]-a[0])*(b[1]-a[1]) == (p[1]-a[1])*(b[0]-a[0]))


def observe(page: terminals.SavedPage, raw: bytes) -> Observation:
    """Observe one admitted page/raw cut; open no file and create no electrical edges."""
    cut, rows = _rows(page, raw)
    by_id = {s.id: (s, b) for s, b in rows if s.id is not None}
    canvas = next((b for s, b in rows if s.kind == 'CANVAS'), {})
    axis = _axis(canvas)
    origin = _point(canvas, 'originX', 'originY')
    groups, segments, junctions, labels, gaps = {}, [], [], [], []

    def issue(code, source=None):
        gaps.append(Gap(code, source))

    for s, b in rows:
        if s.kind == 'WIRE':
            if s.id is None or not _scope(b) or b.get('lineGroup') not in (None, ''):
                issue('UNVERIFIED_WIRE_SCOPE', s)
            else:
                groups[s.id] = s

    duplicates = Counter((b.get('parentId'), b.get('key')) for s, b in rows if s.kind == 'ATTR'
                         and type(b.get('parentId')) is str and type(b.get('key')) is str)
    for s, b in rows:
        if s.kind == 'LINE':
            start, end = _point(b, 'startX', 'startY'), _point(b, 'endX', 'endY')
            group = b.get('lineGroup')
            wire = groups.get(group) if type(group) is str else None
            direction = _axis(b, axis)
            scope_ok = (s.id is not None and _scope(b) and b.keys() <= _LINE and direction is not None
                        and (axis is None or direction == axis))
            if not scope_ok:
                issue('UNVERIFIED_LINE_SCOPE_FIELDS_OR_AXIS', s)
            if wire is None:
                issue('UNVERIFIED_LOCAL_WIRE', s)
            if start is None or end is None:
                issue('UNVERIFIED_LINE_POINT', s)
            elif start == end:
                issue('DEGENERATE_LINE', s)
            segments.append(Segment(s, wire, start, end, direction,
                                    scope_ok and wire is not None and None not in (start, end) and start != end))
        elif s.kind == 'JUNCTION':
            direction = _axis(b, axis)
            allowed = {'x', 'y', 'docType', 'parentId', 'groupId', 'locked', 'zIndex',
                       'yAxisDirection', 'partitionId'}
            position = _point(b) if _scope(b) and s.id is not None and b.keys() <= allowed else None
            if position is None or direction is None or axis not in (None, direction):
                issue('UNVERIFIED_EXPLICIT_JUNCTION_POINT', s)
                position = None
            junctions.append(Junction(s, position, direction))
        elif s.kind in ('NET_LABEL', 'NETLABEL'):
            issue('UNVERIFIED_STANDALONE_LABEL_RECORD', s)
        elif s.kind == 'ATTR' and type(b.get('key')) is str and b['key'] in _LABEL_KEYS:
            key, parent = b['key'], b.get('parentId')
            owner, owner_body = by_id.get(parent, (None, {})) if type(parent) is str else (None, {})
            if (owner is None or owner.kind != _LABEL_KEYS[key] or not _scope(owner_body)
                    or not _scope(b, attribute=True) or duplicates[parent, key] != 1
                    or (key == 'NET' and parent not in groups)):
                issue('UNVERIFIED_LABEL_OWNER', s)
                owner, owner_body = None, {}
            text = b.get('value')
            if type(text) is not str:
                issue('UNVERIFIED_LABEL_LITERAL', s)
                text = None
            loc, text_axis = _point(b), _axis(b, axis)
            host_loc = _point(owner_body) if owner and owner.kind == 'COMPONENT' else None
            labels.append(NetLabel(s, owner, key, text, loc, text_axis, host_loc,
                                   _axis(owner_body, axis) if host_loc is not None else None))

    comparable = tuple(s for s in segments if s.comparable)
    bounded = len(comparable)**2 * 2 <= _RELATION_LIMIT
    if not bounded:
        issue('GEOMETRIC_RELATION_LIMIT')
    by_point = defaultdict(list)
    if bounded:
        for line in comparable:
            for side, p in (('start', line.start), ('end', line.end)):
                by_point[line.axis, p].append((EndRef(line.source, side), line.wire))
    ends = []
    for line in segments:
        for side, p in (('start', line.start), ('end', line.end)):
            ref = EndRef(line.source, side)
            overlap = neighbors = inside = None
            if bounded and line.comparable:
                pool = by_point[line.axis, p]
                overlap = tuple(other for other, _ in pool if other != ref)
                neighbors = tuple(other for other, wire in pool if other != ref and wire == line.wire)
                inside = tuple(other.source for other in comparable if other != line and other.axis == line.axis
                               and _inside(p, other.start, other.end))
            ends.append(End(ref, p, line.axis, overlap, neighbors, inside))
    return Observation(cut, axis, origin, tuple(groups.values()), tuple(segments), tuple(ends),
                       tuple(junctions), tuple(labels), tuple(gaps))
