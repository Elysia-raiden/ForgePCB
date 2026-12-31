"""Finite, source-backed two-face copper comparisons, not connectivity or DRC."""

from collections import Counter
from dataclasses import asdict, dataclass
from decimal import Context, Decimal, ROUND_HALF_EVEN, localcontext
from fractions import Fraction
from itertools import combinations
from math import isqrt
import re

from . import board, clearance, native_file_pads, pcb_preflight


_SCOPE = "saved_two_face_rectangles_lines_through_vias_only"
_MAX_OBJECTS = 256
_EXACT_MAGNITUDE = 10**12
_MAX_DENOMINATOR = 10**24
_NUMBER = re.compile(r"[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]{1,3})?")
_EDGES = ("left", "bottom", "right", "top")
_ERRORS = (AttributeError, ArithmeticError, IndexError, KeyError, TypeError, ValueError)


class _ExactNumberUnverified(ValueError):
    pass


def _q(text):
    if type(text) is not str or len(text) > 56 or not _NUMBER.fullmatch(text):
        raise _ExactNumberUnverified
    value = Decimal(text)
    if not -_EXACT_MAGNITUDE <= value <= _EXACT_MAGNITUDE or value.as_tuple().exponent < -24:
        raise _ExactNumberUnverified
    return Fraction(value)


def _coords(values, size):
    if type(values) not in (list, tuple) or len(values) != size:
        raise ValueError
    return tuple(map(_q, values))


def _limits(thresholds):
    # Only the independently validated D2 value is accepted by the public
    # entry. The topology and numeric domain are checked again here.
    from .native_file_clearance_rules import ClearanceThresholds
    if (type(thresholds) is not ClearanceThresholds or thresholds.native_layers != (("T", 1), ("B", 2))
            or any(type(layer) is not int for _, layer in thresholds.native_layers)):
        raise ValueError
    sizes = tuple(getattr(thresholds, key) for key in ("edge", "clearance", "diameter", "drill"))
    if any(type(v) is not Fraction or not 0 <= v <= _EXACT_MAGNITUDE or v.denominator > _MAX_DENOMINATOR
           for v in sizes) or not 0 < thresholds.drill < thresholds.diameter:
        raise ValueError
    return thresholds


@dataclass(frozen=True)
class _Distance:
    """An exact signed measure: sqrt(square) - subtract, in mil."""
    square: Fraction
    subtract: Fraction

    @classmethod
    def rational(cls, value):
        return cls(Fraction(0), -value)

    def after(self, requirement):
        return _Distance(self.square, self.subtract + requirement)

    def compare(self, other):
        a, b, delta = self.square, other.square, self.subtract - other.subtract
        if not delta:
            return (a > b) - (a < b)
        if delta < 0:
            return -other.compare(self)
        # Compare sqrt(a) to sqrt(b)+delta, with positive delta.
        rest = a - b - delta**2
        if rest < 0:
            return -1
        lhs, rhs = rest**2, 4 * delta**2 * b
        return (lhs > rhs) - (lhs < rhs)

    def display(self):
        """Snap text only; ordering and all comparisons remain exact."""
        n, d = isqrt(self.square.numerator), isqrt(self.square.denominator)
        rational = (Fraction(n, d) - self.subtract
                    if (n*n, d*d) == (self.square.numerator, self.square.denominator) else None)
        with localcontext(Context(prec=76, rounding=ROUND_HALF_EVEN)):
            decimal = lambda r: Decimal(r.numerator) / Decimal(r.denominator)
            shown = (decimal(rational) if rational is not None
                     else decimal(self.square).sqrt() - decimal(self.subtract)).quantize(Decimal("1e-12"))
        exact = rational is not None and Fraction(shown) == rational
        return format(shown if shown else abs(shown), "f"), exact

    def expression(self):
        return dict(distance_squared_mil2=str(self.square), subtracted_mil=str(self.subtract))


_ZERO = _Distance.rational(Fraction(0))


def _point_segment_square(p, a, b):
    v = b[0]-a[0], b[1]-a[1]
    delta = p[0]-a[0], p[1]-a[1]
    length = v[0]**2 + v[1]**2
    t = max(0, min(1, (delta[0]*v[0] + delta[1]*v[1]) / length)) if length else 0
    return (delta[0]-t*v[0])**2 + (delta[1]-t*v[1])**2


def _segment_square(a, b, c, d):
    # Same crossing classifier as clearance.distance; retain rational
    # point-to-segment squared measures rather than taking binary square roots.
    if clearance.cross(a, b, c)*clearance.cross(a, b, d) < 0 and (
            clearance.cross(c, d, a)*clearance.cross(c, d, b) < 0):
        return Fraction(0)
    return min(_point_segment_square(a, c, d), _point_segment_square(b, c, d),
               _point_segment_square(c, a, b), _point_segment_square(d, a, b))


def _gap(first, second):
    if first.contains(second.vertices[0]) or second.contains(first.vertices[0]):
        square = Fraction(0)
    else:
        square = min(_segment_square(a, b, c, d) for a, b in first.edges() for c, d in second.edges())
    return _Distance(square, first.radius + second.radius)


@dataclass(frozen=True)
class _Object:
    copper: clearance.Copper
    kind: str
    source: dict
    origins: tuple
    net_witnesses: tuple
    drill: Fraction | None = None

    def public(self):
        return dict(kind=self.kind, object_id=self.source["object_id"], net_name=self.copper.net,
                    native_layers=[layer for layer in (1, 2) if layer & self.copper.layer],
                    source=self.source, origins=list(self.origins), net_witnesses=list(self.net_witnesses))


def _issue(state, input_name, code, reason, location=None, related=()):
    return dict(state=state, input=input_name, code=code, reason=reason, location=location, related=list(related))


def _upstream(row, input_name):
    return _issue("UNVERIFIED", input_name, row.get("code", "CLEARANCE_SOURCE_UNVERIFIED"),
                  row.get("reason", "原件覆盖未核"), row.get("location"), row.get("related", ()))


class _Sources:
    def __init__(self, snapshot):
        self.raw = snapshot.pcb.data
        self.pcb, self.origins, self.records = pcb_preflight._captured_native_records(
            snapshot.pcb.data, snapshot.entry.data, snapshot.pcb.relative_path, snapshot.entry.relative_path)
        if self.pcb != snapshot.pcb.document_id:
            raise ValueError

    def require(self, locator, kind, *, domain="PCB", document=None, key=None):
        container = document if document is not None else self.pcb
        if type(locator) is not dict or (locator["kind"], locator["domain"], locator["document"]) != (
                kind, domain, container):
            raise ValueError
        if key is not None and locator["object_id"] != key:
            raise ValueError
        at = self.origins.on(container, locator["object_id"])
        if at.line is None or asdict(at) != locator:
            raise ValueError
        return locator["object_id"]

    def witness(self, locator, name):
        if locator["kind"] not in ("NET", "PAD_NET"):
            raise ValueError
        kind = locator["kind"]
        key = self.require(locator, kind)
        original = self.records[kind][key]
        if kind == "NET":
            if pcb_preflight._net_declaration(key, original) != name:
                raise ValueError
        elif original["padNet"] != name:
            raise ValueError
        return locator


def _numeric_routes(sources, outline, frame):
    """Per-object intake for finite comparisons only, not the preview gate."""
    records, origins, pcb = sources.records, sources.origins, sources.pcb
    result = dict(state="UNVERIFIED", items=[], counts=dict(lines=0, vias=0), issues=[])
    items, notes = result["items"], result["issues"]

    def note(error):
        notes.append(error.issue)

    # A missing/disputed stack or frame is global. Never salvage one of
    # these shapes using an assumed layer or coordinate system.
    try:
        if pcb_preflight._layer_and_frame(records, outline, origins, pcb) != frame:
            raise pcb_preflight._Unknown("BOARD_OUTLINE", "用于量算的原生板框不一致", origins.on(pcb))
    except pcb_preflight._Unknown as error:
        note(error)
        return result

    blocked = set()
    for checker in (origins.net_lifecycle_issues, origins.copper_lifecycle_issues):
        for key, error in checker(pcb):
            blocked.add(key)
            note(error)
    libraries = {}
    try:
        libraries = pcb_preflight._captured_footprints(sources.raw, pcb, origins)
        other = {kind: rows for kind, rows in records.items() if kind not in ("LINE", "VIA", "NET")}
        pcb_preflight._check_records(other, libraries, origins, pcb)
    except pcb_preflight._Unknown as error:
        note(error)

    pad_rows, pad_names = [], {}
    try:
        # Use exact saved owner/footprint/string pin bindings; solder shape is
        # not used as evidence for the native name.
        pcb_preflight._associations(records, libraries, origins, pcb, None, captured=pad_rows, missing=[])
    except pcb_preflight._Unknown as error:
        note(error)
    else:
        for _, _, _, key, _, name in sorted(pad_rows, key=lambda row: row[3]):
            if name and key not in blocked:
                pad_names.setdefault(name, origins.on(pcb, key))

    declarations = {}
    for key, row in records["NET"].items():
        if key in blocked:
            continue
        try:
            pcb_preflight._check_records({"LAYER": records["LAYER"], "NET": {key: row}}, {}, origins, pcb)
            name = pcb_preflight._net_declaration(key, row)
            declarations[name] = {key: row}
        except pcb_preflight._Unknown as error:
            note(error)
        except pcb_preflight._NATIVE_ERRORS:
            note(pcb_preflight._Unknown("NET_EVIDENCE", "保存网名声明不受支持", origins.on(pcb, key)))

    for kind in ("LINE", "VIA"):
        for key, row in records[kind].items():
            if key in blocked:
                continue
            try:
                allowed = {key: row}
                pcb_preflight._check_records({"LAYER": records["LAYER"], kind: allowed}, {}, origins, pcb)
                one = []
                names = pcb_preflight._native_shapes(
                    {"LINE": {}, "VIA": {}, kind: allowed}, origins, pcb, frame, captured=one,
                    retain_outside_for_edge=True)
                if not names:  # an admitted non-copper decorative LINE
                    continue
                name = names[0][1]
                evidence, = pcb_preflight._copper_net_evidence(
                    {"NET": declarations.get(name, {})}, names, pad_names, origins, pcb)
                item, = one
                items.append(dict(item, net_witnesses=evidence["witnesses"]))
            except pcb_preflight._Unknown as error:
                note(error)
            except pcb_preflight._NATIVE_ERRORS:
                note(pcb_preflight._Unknown("SAVED_COPPER_INPUT_UNVERIFIED",
                                            "原始铜件的载荷或原行未核", origins.on(pcb, key)))
    if not items and not notes:
        note(pcb_preflight._Unknown("NO_SAVED_LINE_VIA_INPUTS", "未发现可量算的非空保存走线或贯通过孔",
                                    origins.on(pcb)))
    if items and not notes:
        result["state"] = "OBSERVED"
    lines = sum(row["kind"] == "LINE" for row in items)
    result["counts"] = dict(lines=lines, vias=len(items)-lines)
    return result


def _pad(row, assignment, sources):
    claim = (row["owner_id"], row["pin"], row["local_pad_id"])
    owner, pin, local = claim
    if ((assignment["owner_id"], assignment["pin"], assignment["local_pad_id"]) != claim
            or row["state"] not in ("MATCH", "MISMATCH")
            or any(row[k] != assignment[k] for k in ("native_layer", "component_source", "pad_net_source", "pad_source"))):
        raise ValueError
    layer = row["native_layer"]
    if type(layer) is not int or layer not in (1, 2):
        raise ValueError
    key = sources.require(row["pad_net_source"], "PAD_NET")
    if board.decode(key) != ["PAD_NET", owner, pin, local]:
        raise ValueError
    sources.require(row["component_source"], "COMPONENT", key=owner)
    sources.require(row["pad_source"], "PAD", domain="FOOTPRINT", document=assignment["footprint"], key=local)
    name = pcb_preflight.native_poses._text(assignment["pcb_pad_net"])
    witness = sources.witness(row["pad_net_source"], name)
    x, y, u, v = _coords(row["bounds_mil"], 4)
    if (not x < u or not y < v
            or _coords(row["center_mil"], 2) != ((x+u)/2, (y+v)/2)
            or _coords(row["size_mil"], 2) != (u-x, v-y)):
        raise ValueError
    copper = clearance.Copper(name, layer, key, ((x, y), (u, y), (u, v), (x, v)), Fraction(0))
    return _Object(copper, "PAD", row["pad_net_source"], (row["component_source"], row["pad_source"]), (witness,))


def _line_or_via(row, sources):
    kind, locator = row["kind"], row["source"]
    if kind not in ("LINE", "VIA"):
        raise ValueError
    key = sources.require(locator, kind, key=row["object_id"])
    name = pcb_preflight.native_poses._text(row["net_name"])
    saved = sources.records[kind][key]
    if saved["netName"] != name or type(row["net_witnesses"]) is not list or not row["net_witnesses"]:
        raise ValueError
    witnesses = tuple(sources.witness(source, name) for source in row["net_witnesses"])
    if kind == "LINE":
        layer, width = row["native_layer"], _q(row["width_mil"])
        a, b = (_coords(point, 2) for point in row["points_mil"])
        if (type(layer) is not int or layer not in (1, 2) or saved["layerId"] != layer or a == b or width <= 0
                or (a, b, width) != ((saved["startX"], saved["startY"]), (saved["endX"], saved["endY"]), saved["width"])):
            raise ValueError
        return _Object(clearance.Copper(name, layer, key, (a, b), width/2), kind, locator, (), witnesses)
    point, drill, diameter = _coords(row["at_mil"], 2), _q(row["drill_diameter_mil"]), _q(row["outer_diameter_mil"])
    layers = row["native_layers"]
    if (type(layers) is not list or any(type(layer) is not int for layer in layers)
            or layers != [1, 2] or not 0 < drill < diameter or saved["viaType"] != "NORMAL"
            or (point, drill, diameter) != ((saved["centerX"], saved["centerY"]), saved["holeDiameter"],
                                            saved["viaDiameter"])):
        raise ValueError
    return _Object(clearance.Copper(name, 3, key, (point,), diameter/2), kind, locator, (), witnesses, drill)


def _collect(sources, rectangle, assignments, route, issues):
    pads = {}
    assignment_rows = assignments["items"]
    assignment_keys = Counter((r["owner_id"], r["pin"]) for r in assignment_rows)
    for row in assignment_rows:
        key = row["owner_id"], row["pin"]
        if assignment_keys[key] == 1:
            pads[key] = row
    pad_rows = rectangle["items"]
    route_rows = route["items"]
    keys = Counter(source["object_id"]
                   for source in [*(r["pad_net_source"] for r in pad_rows), *(r["source"] for r in route_rows)])
    objects = []
    for row, is_pad in [(r, True) for r in pad_rows] + [(r, False) for r in route_rows]:
        loc = row["pad_net_source"] if is_pad else row["source"]
        try:
            if keys[loc["object_id"]] != 1:
                raise ValueError
            obj = (_pad(row, pads[row["owner_id"], row["pin"]], sources) if is_pad
                   else _line_or_via(row, sources))
            objects.append(obj)
        except _ExactNumberUnverified:
            issues.append(_issue("UNVERIFIED", "coverage", "SAVED_COPPER_PRECISION_UNVERIFIED",
                                 "铜原件数值超出此处的精确 mil 范围", loc))
        except _ERRORS:
            issues.append(_issue("UNVERIFIED", "coverage", "SAVED_COPPER_INPUT_UNVERIFIED",
                                 "铜原语身份、原行、网名见证或精确数值未核", loc))
    counts = Counter(obj.kind for obj in objects)
    expected = {"PAD": (rectangle.get("coverage") or {}).get("total"),
                "LINE": sum(row.get("layerId") in (1, 2) for row in sources.records["LINE"].values()),
                "VIA": len(sources.records["VIA"])}
    complete = (
        rectangle["state"] in ("MATCH", "MISMATCH") and assignments["state"] == "OBSERVED"
        and route["state"] == "OBSERVED"
        and all(type(v) is int and v >= 0 and counts[k] == v for k, v in expected.items())
        and counts["PAD"] > 0 and counts["LINE"] + counts["VIA"] > 0
        and len(assignment_rows) == len(pad_rows) == len(sources.records["PAD_NET"])
        and route["counts"] == dict(lines=counts["LINE"], vias=counts["VIA"])
    )
    return sorted(objects, key=lambda obj: (obj.kind, obj.copper.name)), expected, counts, complete


def _comparison(input_name, code, reason, measure, required, objects, *, equal=False, no_touch=False):
    delta = measure.after(required)
    ordering = delta.compare(_ZERO)
    failed = ordering != 0 if equal else ordering < 0 or no_touch and measure.compare(_ZERO) == 0
    measured, measured_exact = measure.display()
    margin, margin_exact = delta.display()
    required_text, required_exact = _Distance.rational(required).display()
    loc = objects[0].source
    related = [obj.source for obj in objects[1:]] + [src for obj in objects for src in obj.origins]
    return dict(_issue("MISMATCH" if failed else "MATCH", input_name, code, reason, loc, related),
                objects=[obj.public() for obj in objects],
                comparison="EXACT_VALUE" if equal else "MINIMUM_NO_TOUCH" if no_touch else "MINIMUM",
                measured_mil=measured, required_mil=required_text,
                # Direction comes from the exact relation, not rounded text
                # or the verdict (equality and no-touch have different rules).
                margin_mil=margin, margin_sign=ordering,
                precision=dict(places=12, measured_exact=measured_exact,
                               required_exact=required_exact, margin_exact=margin_exact),
                exact=dict(measure.expression(), required_mil=str(required), margin=delta.expression()))


def _measure(objects, frame, rules, result):
    coverage, issues, worst = result["coverage"], result["issues"], result["worst_known"]
    best = {}

    def note(bucket, ordering, finding):
        if finding["state"] == "MISMATCH":
            issues.append(finding)
        if bucket not in best or ordering.compare(best[bucket]) < 0:
            best[bucket], worst[bucket] = ordering, finding

    for obj in objects:
        shape = obj.copper
        measures = [min(c[i] - frame[i] for c in shape.vertices) for i in (0, 1)]
        measures += [min(frame[i+2] - c[i] for c in shape.vertices) for i in (0, 1)]
        i = measures.index(min(measures))
        signed = _Distance.rational(measures[i] - shape.radius)
        mark = _comparison("board_edge", "COPPER_BOARD_EDGE", "铜形到板边", signed, rules.edge, (obj,))
        mark["edge"] = _EDGES[i]
        note("edge", signed.after(rules.edge), mark)
        coverage["edge_checked"] += 1
        if obj.kind == "VIA":
            coverage["vias_checked"] += 1
            for label, dimension in (("diameter", shape.radius*2), ("drill", obj.drill)):
                target = getattr(rules, label)
                mark = _comparison("via_dimensions", "THROUGH_VIA_DIMENSION", "保存贯通过孔尺寸",
                                   _Distance.rational(dimension), target, (obj,), equal=True)
                mark["dimension"] = label
                note("via_" + label, _Distance.rational(-abs(dimension-target)), mark)

    for left, right in combinations(objects, 2):
        a, b = left.copper, right.copper
        same_face = a.layer & b.layer
        if not same_face:
            coverage["pairs_excluded_face"] += 1
            continue
        if a.net == b.net and "LINE" in (left.kind, right.kind):
            coverage["pairs_excluded_same_net_line"] += 1
            continue
        observed = _gap(a, b)
        mark = _comparison("pairwise", "COPPER_PAIR_SPACING", "同面铜形间隔", observed, rules.clearance,
                           (left, right), no_touch=True)
        mark["native_layers"] = [layer for layer in (1, 2) if layer & same_face]
        note("pair", observed.after(rules.clearance), mark)
        coverage["pairs_checked"] += 1


def check(snapshot, *, outline, thresholds) -> dict:
    """Compare actual whole-source reports from one snapshot after independent rule admission."""
    result = dict(scope=_SCOPE, state="UNVERIFIED", evaluated=False, issues=[], worst_known={},
                  coverage=dict(complete=False, inputs={}, edge_checked=0, vias_checked=0, pairs_checked=0,
                                pairs_excluded_face=0, pairs_excluded_same_net_line=0))
    issues = result["issues"]
    if thresholds is None:
        issues.append(_issue("UNVERIFIED", "clearance_rules", "INDEPENDENT_CLEARANCE_RULES_MISSING",
                             "没有可用的独立同版净距阈值"))
        return result
    try:
        rules = _limits(thresholds)
    except _ERRORS:
        issues.append(_issue("UNVERIFIED", "clearance_rules", "CLEARANCE_RULE_NUMERIC_SCOPE_UNVERIFIED",
                             "规则数值或适用面的范围未核"))
        return result
    pads = native_file_pads.inspect(snapshot, outline=outline, compare=("board_frame", "rectangular_copper"),
                                   partial_assignments=True)
    real_frame = pads["comparisons"]["board_frame"]
    if real_frame["state"] != "MATCH":
        for row in real_frame["issues"]:
            issue = _upstream(row, "board_frame")
            if real_frame["state"] == row.get("state") == "MISMATCH":
                issue.update(state="MISMATCH", observed_size_mil=real_frame["observed_size_mil"],
                             expected_size_mil=real_frame["expected_size_mil"])
                result.update(state="MISMATCH", observed_fingerprint=pads["observed_fingerprint"])
            issues.append(issue)
        if not issues:
            issues.append(_issue("UNVERIFIED", "board_frame", "BOUND_CLEARANCE_FRAME_REQUIRED",
                                 "缺具有原行的独立同版板框"))
        return result
    try:
        frame = _coords(real_frame["observed_bounds_mil"], 4)
        if not frame[0] < frame[2] or not frame[1] < frame[3]:
            raise ValueError
        sources = _Sources(snapshot)
        sources.require(real_frame["location"], "POLY")
        originals = snapshot.entry, *snapshot.pages, snapshot.pcb
        extents = native_file_pads._outline(snapshot, originals, outline, [], compare=True)
        if extents is None:
            raise ValueError
    except _ERRORS:
        issues.append(_issue("UNVERIFIED", "board_frame", "CLEARANCE_FRAME_OR_SOURCE_UNVERIFIED",
                             "精确板框或原行未核", real_frame.get("location")))
        return result
    result["observed_fingerprint"] = snapshot.observed_fingerprint
    rectangles = pads["comparisons"]["rectangular_copper"]
    issues.extend(_upstream(row, "coverage") for row in rectangles["issues"] if row["state"] == "UNVERIFIED")
    try:
        traces = _numeric_routes(sources, extents, frame)
        route_issues = [_upstream(row, "coverage") for row in traces["issues"]]
        # Global native layer admission precedes dependent coverage diagnostics.
        # Retain every issue and leave previously known hard errors ahead.
        layer_blockers = [row for row in route_issues if row["code"] in ("LAYER_EVIDENCE", "LAYER_STACK")]
        if layer_blockers:
            first_unverified = next((i for i, row in enumerate(issues) if row["state"] == "UNVERIFIED"),
                                    len(issues))
            issues[first_unverified:first_unverified] = layer_blockers
        issues.extend(row for row in route_issues if row["code"] not in ("LAYER_EVIDENCE", "LAYER_STACK"))
        objects, expected, actual, complete = _collect(sources, rectangles, pads["assignments"], traces, issues)
    except _ERRORS:
        issues.append(_issue("UNVERIFIED", "coverage", "SAVED_COPPER_INVENTORY_UNVERIFIED",
                             "保存铜输入清单无法复核", real_frame.get("location")))
        return result
    result["coverage"]["inputs"] = {k.lower(): dict(expected=expected[k], admitted=actual[k]) for k in expected}
    if not complete:
        issues.append(_issue("UNVERIFIED", "coverage", "SAVED_COPPER_COVERAGE_INCOMPLETE",
                             "部分局部铜原语未获完整读证", real_frame.get("location")))
    if len(objects) > _MAX_OBJECTS:
        issues.append(_issue("UNVERIFIED", "coverage", "CLEARANCE_OBJECT_LIMIT",
                             "精确局部量算的原语数超限", real_frame.get("location")))
        return result
    result["coverage"]["complete"] = complete
    _measure(objects, frame, rules, result)
    result["evaluated"] = bool(result["coverage"]["edge_checked"])
    result["state"] = ("MISMATCH" if any(row["state"] == "MISMATCH" for row in issues) else
                       "MATCH" if complete else "UNVERIFIED")
    return result
