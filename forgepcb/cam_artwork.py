"""Read-only observation of the EasyEDA Pro 4:6 mm GTP/GKO subset.

This is a diagnostic, not the timer manufacturing verifier. A plotted feature
at a supplied pad center is evidence of presence, not acceptable dimensions,
electrical connectivity, trusted provenance, or release approval.
"""

from argparse import ArgumentParser
from collections import Counter
from dataclasses import dataclass
from decimal import Decimal
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path, PurePosixPath
import re
from zipfile import BadZipFile, ZipFile
from zlib import error as ZipInflateError


MAX_SOURCE = 16 * 1024 * 1024
MAX_LAYER = 256 * 1024
MAX_COMMANDS = 12_000
REGISTRATION_TOLERANCE_NM = 1_300  # Rounded 0.1 mil pad readback plus Gerber grid.
OUTLINE_TOLERANCE_NM = 2
BOUNDS = 9_999_999_999
_DIGEST = re.compile(r"[0-9a-f]{64}")
_D = r"\d{1,4}(?:\.\d{1,6})?"
_APERTURE = re.compile(rf"%ADD([1-9]\d{{0,3}})([CRO]),({_D})(?:X({_D}))?\*%")
_MOVE = re.compile(r"G01X(-?\d{1,10})Y(-?\d{1,10})D0([123])\*")
_SELECT = re.compile(r"G54D([1-9]\d{0,3})\*")
_LAYER_HEADER = {"GTP": "TopPasteMaskLayer", "GKO": "BoardOutlineLayer"}

Point = tuple[int, int]


def _require(test, problem):
    if not test:
        raise ValueError(problem)


def _nm(literal):
    return int(Decimal(literal) * 1_000_000)


def _cross(a, b, p):
    return (b[0] - a[0]) * (p[1] - a[1]) - (b[1] - a[1]) * (p[0] - a[0])


def _on(a, b, p):
    return (_cross(a, b, p) == 0 and
            all(min(u, v) <= w <= max(u, v) for u, v, w in zip(a, b, p)))


def _intersects(a, b, c, d):
    x, y, z, w = _cross(a, b, c), _cross(a, b, d), _cross(c, d, a), _cross(c, d, b)
    return ((x * y < 0 and z * w < 0) or _on(a, b, c) or _on(a, b, d)
            or _on(c, d, a) or _on(c, d, b))


@dataclass(frozen=True)
class _Region:
    ring: tuple[Point, ...]

    @property
    def edges(self):
        return zip(self.ring, self.ring[1:])

    def location(self, p):
        """1 = strict interior, 0 = boundary, -1 = outside (integer winding)."""
        inside = False
        for a, b in self.edges:
            if _on(a, b, p):
                return 0
            side = _cross(a, b, p)
            if a[1] <= p[1] < b[1] and side > 0 or b[1] <= p[1] < a[1] and side < 0:
                inside = not inside
        return 1 if inside else -1


def _make_region(points):
    _require(4 <= len(points) <= 129 and points[0] == points[-1] and len(set(points[:-1])) == len(points) - 1,
             "positive region must be a single simple closed ring")
    region = _Region(tuple(points))
    edges = list(region.edges)
    _require(sum(a[0] * b[1] - a[1] * b[0] for a, b in edges) != 0, "zero-area region")
    for i, (a, b) in enumerate(edges):
        c = edges[(i + 1) % len(edges)][1]
        _require(not _on(a, b, c) and not _on(b, c, a), "overlapping adjacent region edges")
        for j in range(i + 2, len(edges) - (i == 0)):
            _require(not _intersects(a, b, *edges[j]), "self-intersecting region")
    return region


@dataclass(frozen=True)
class _Flash:
    at: Point
    form: str
    w: int
    h: int

    def location(self, p):
        x, y = (abs(2 * (u-v)) for u, v in zip(p, self.at))
        if self.form == "R":
            margin = min(self.w - x, self.h - y)
        else:
            # Doubled coordinates avoid fractional radii at the 1 nm grid.
            x = max(0, x - max(0, self.w - self.h))
            y = max(0, y - max(0, self.h - self.w))
            margin = min(self.w, self.h) ** 2 - x*x - y*y
        return (margin > 0) - (margin < 0)


@dataclass(frozen=True)
class _Artwork:
    selectors: tuple[str, ...]
    flashes: tuple[_Flash, ...]
    regions: tuple[_Region, ...]
    strokes: tuple[tuple[Point, Point, int], ...]


def _parse(raw, role):
    _require(len(raw) <= MAX_LAYER, "layer exceeds the small-board limit")
    lines = [x.strip() for x in raw.decode("ascii").splitlines() if x.strip()]
    _require(len(lines) <= MAX_COMMANDS and lines and lines[-1] == "M02*" and lines.count("M02*") == 1,
             "expected one complete layer stream")
    for label, word in (("Layer", f"G04 Layer: {_LAYER_HEADER[role]}*"),
                        ("Scale", "G04 Scale: 100 percent, Rotated: No, Reflected: No*")):
        family = [line for line in lines if re.match(rf"G04\s+{label}\s*:", line, re.IGNORECASE)]
        _require(family == [word], "unknown or conflicting layer identity or orientation")
    _require(lines.count("%FSLAX46Y46*%") == lines.count("%MOMM*%") == 1,
             "unknown unit or coordinate format")
    options = [x.removeprefix("G04 Object Configs: ").removesuffix("*").split(",") for x in lines
               if x.startswith("G04 Object Configs: ") and x.endswith("*")]
    _require(len(options) <= 1 and (not options or all(re.fullmatch(r"[A-Za-z]{1,40}", x) for x in options[0])),
             "ambiguous object selector declaration")
    config = tuple(options[0]) if options else ()
    formats, tools, flash, region, stroke = set(), {}, [], [], []
    current = last = ring = None
    vertices = 0
    for line in lines[:-1]:
        if re.fullmatch(r"G04 [^*]*\*", line) or line == "G75*":
            continue
        if line in {"%FSLAX46Y46*%", "%MOMM*%"}:
            _require(last is None and current is None and ring is None, "late coordinate setup")
            formats.add(line)
            continue
        if m := _APERTURE.fullmatch(line):
            key, form, w, h = m.groups()
            _require(key not in tools and (form == "C") == (h is None), "invalid or repeated aperture")
            w, h = _nm(w), _nm(h or w)
            _require(w > 0 and h > 0 and ring is None, "zero aperture or aperture definition inside a region")
            tools[key] = form, w, h
            continue
        _require(len(formats) == 2, "drawing before coordinate setup")
        if m := _SELECT.fullmatch(line):
            _require(m[1] in tools and ring is None, "unknown aperture or selection inside region")
            current = tools[m[1]]
        elif line == "G36*":
            _require(role == "GTP" and ring is None, "unsupported region role or nesting")
            ring = []
        elif line == "G37*":
            _require(ring is not None, "unmatched region end")
            region.append(_make_region(ring))
            ring = None
        elif m := _MOVE.fullmatch(line):
            pos, op = (int(m[1]), int(m[2])), m[3]
            _require(all(abs(x) <= BOUNDS for x in pos), "point outside 4:6 coordinate range")
            if ring is not None:
                _require((op == "2" and not ring or op == "1" and bool(ring))
                         and len(ring) <= 128 and vertices < 4_096, "unknown region contour or vertex limit")
                ring.append(pos)
                vertices += 1
                continue
            if op == "3" and role == "GTP" and current:
                flash.append(_Flash(pos, *current))
            elif op == "1" and role == "GKO" and last is not None and last != pos and current and current[0] == "C":
                stroke.append((last, pos, current[1]))
            elif op != "2":
                raise ValueError("unsupported plotting command for this layer")
            last = pos
        else:
            # Do not silently skip clear polarity, macros, step repeats, arcs or extra transforms.
            raise ValueError("unsupported plotting statement")
    _require(ring is None, "open region at end of layer")
    return _Artwork(config, tuple(flash), tuple(region), tuple(stroke))


def _read_layers(raw):
    _require(type(raw) is bytes and len(raw) <= MAX_SOURCE, "ZIP exceeds the small-board limit")
    out = {}
    try:
        with ZipFile(BytesIO(raw)) as z:
            seen = z.infolist()
            _require(len(seen) <= 64 and sum(i.file_size for i in seen) <= MAX_SOURCE, "ZIP member limit exceeded")
            for i in seen:
                key = PurePosixPath(i.filename).suffix.removeprefix(".").upper()
                if key not in _LAYER_HEADER or i.is_dir():
                    continue
                _require(key not in out and i.file_size <= MAX_LAYER, f"duplicate or oversized {key} layer")
                out[key] = z.read(i)
    except (BadZipFile, EOFError, NotImplementedError, RuntimeError, ZipInflateError) as exc:
        raise ValueError("unreadable Gerber ZIP") from exc
    return out


def _rows(rows):
    _require(type(rows) is list and len(rows) <= 128, "invalid expectation rows")
    out = {}
    for row in rows:
        _require(type(row) is list and len(row) == 3, "invalid expectation row")
        name, x, y = row
        _require(type(name) is str and re.fullmatch(r"[A-Za-z0-9_.-]{1,45}", name) and name not in out
                 and type(x) is int and type(y) is int and max(abs(x), abs(y)) <= BOUNDS,
                 "invalid or duplicate expectation point")
        out[name] = (x, y)
    _require(len(set(out.values())) == len(out), "multiple names for one expectation point")
    return out


def _near(a, b, tolerance):
    return max(abs(u - v) for u, v in zip(a, b)) <= tolerance


def _check_frame(plot, board):
    if not plot.strokes:
        return "EMPTY"
    w, h = board
    corners = [(0, 0), (0, h), (w, h), (w, 0)]
    seen, observed = Counter(), {}
    for a, b, _ in plot.strokes:
        ia = [i for i, p in enumerate(corners) if _near(a, p, OUTLINE_TOLERANCE_NM)]
        ib = [i for i, p in enumerate(corners) if _near(b, p, OUTLINE_TOLERANCE_NM)]
        if len(ia) != 1 or len(ib) != 1:
            return "MISMATCH"
        for i, p in ((ia[0], a), (ib[0], b)):
            if observed.setdefault(i, p) != p:
                return "MISMATCH"  # Exact shared endpoints; tolerance is for dimensions only.
        seen[tuple(sorted((ia[0], ib[0])))] += 1
    return "OBSERVED" if seen == Counter({(0, 1): 1, (1, 2): 1, (2, 3): 1, (0, 3): 1}) else "MISMATCH"


def inspect(gerber_zip: bytes, pcb_original: bytes, expectation: dict) -> dict:
    """Bind supplied bytes and compare the observed shapes against supplied points."""
    keys = {"schema", "gerber_sha256", "pcb_sha256", "board_extent_nm", "anchors", "targets"}
    _require(type(expectation) is dict and expectation.keys() == keys and type(expectation["schema"]) is int
             and expectation["schema"] == 1, "unsupported CAM observation expectation")
    for key, content in (("gerber_sha256", gerber_zip), ("pcb_sha256", pcb_original)):
        value = expectation[key]
        _require(type(value) is str and _DIGEST.fullmatch(value) and type(content) is bytes and content
                 and len(content) <= MAX_SOURCE and sha256(content).hexdigest() == value,
                 "original bytes do not match the supplied cut")
    board = expectation["board_extent_nm"]
    _require(type(board) is list and len(board) == 2 and all(type(v) is int and 0 < v <= BOUNDS for v in board),
             "invalid expected rectangular board extent")
    anchors, targets = _rows(expectation["anchors"]), _rows(expectation["targets"])
    pts = list(anchors.values())
    _require(len(pts) >= 3 and any(_cross(pts[0], pts[1], p) for p in pts[2:]) and bool(targets)
             and not (anchors.keys() & targets.keys()) and not (set(pts) & set(targets.values())),
             "need independent, non-collinear flash anchors and separate target points")
    _require(all(0 <= x <= board[0] and 0 <= y <= board[1] for x, y in (*pts, *targets.values())),
             "expectation point outside the registered board")

    raw = _read_layers(gerber_zip)
    parsed, report = {}, {}
    for key in _LAYER_HEADER:
        if key not in raw:
            report[key] = {"state": "NOT_EXPORTED"}
        else:
            try:
                layer = parsed[key] = _parse(raw[key], key)
            except (ValueError, ArithmeticError) as exc:
                report[key] = {"state": "UNINTERPRETABLE", "reason": str(exc)}
            else:
                report[key] = {"state": "OBSERVED", "selectors": list(layer.selectors),
                               "flash_count": len(layer.flashes), "region_count": len(layer.regions),
                               "stroke_count": len(layer.strokes)}
    if frame := parsed.get("GKO"):
        report["GKO"]["state"] = _check_frame(frame, board)

    registered = False
    pad_results = {key: {"state": "UNKNOWN"} for key in targets}
    if paste := parsed.get("GTP"):
        features = [*paste.flashes, *paste.regions]
        hits = [[i for i, g in enumerate(features) if g.location(p) >= 0] for p in pts]
        registered = (all(len(x) == 1 and isinstance(g := features[x[0]], _Flash)
                          and _near(p, g.at, REGISTRATION_TOLERANCE_NM) and g.location(p) == 1 for p, x in zip(pts, hits))
                      and len({x[0] for x in hits}) == len(pts))
        if not registered:
            report["GTP"]["state"] = "UNREGISTERED"
        else:
            assigned = {key: [i for i, g in enumerate(features) if g.location(p) >= 0] for key, p in targets.items()}
            uses = Counter(i for values in assigned.values() for i in values)
            uses.update(x[0] for x in hits)
            for key, found in assigned.items():
                state = "UNOBSERVED"
                if found and (len(found) != 1 or uses[found[0]] != 1 or features[found[0]].location(targets[key]) == 0):
                    state = "AMBIGUOUS"
                elif found:
                    state = "FLASH" if found[0] < len(paste.flashes) else "REGION"
                pad_results[key] = {"state": state}

    visible = all(v["state"] in {"FLASH", "REGION"} for v in pad_results.values())
    return {"state": "OBSERVED" if visible and report["GKO"]["state"] == "OBSERVED" else "HOLD",
            "registered_anchors": registered, "source_pcb_sha256": expectation["pcb_sha256"],
            "source_gerber_sha256": expectation["gerber_sha256"], "layers": report, "top_paste_targets": pad_results,
            "engineering_approval": False, "scope": "drawn_artwork_only"}


def _limited_read(path, size=MAX_SOURCE):
    with path.open("rb") as f:
        value = f.read(size + 1)
    _require(len(value) <= size, "local input exceeds size limit")
    return value


def main(argv=None):
    p = ArgumentParser(description=__doc__)
    p.add_argument("--gerber", type=Path, required=True)
    p.add_argument("--pcb", type=Path, required=True)
    p.add_argument("--expect", type=Path, required=True)
    args = p.parse_args(argv)

    def unique(pairs):
        value = dict(pairs)
        _require(len(value) == len(pairs), "duplicate expectation key")
        return value

    try:
        expectation = json.loads(_limited_read(args.expect, 64 * 1024), object_pairs_hook=unique)
        result = inspect(_limited_read(args.gerber), _limited_read(args.pcb), expectation)
    except (OSError, ValueError) as exc:
        p.exit(2, f"CAM observation unavailable: {exc}\n")
    print(json.dumps(result, ensure_ascii=False))
    return 0 if result["state"] == "OBSERVED" else 1


if __name__ == "__main__":
    raise SystemExit(main())
