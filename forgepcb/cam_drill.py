"""Compare explicit through-drill exports with a saved native board; read only."""

from argparse import ArgumentParser
from dataclasses import dataclass
from decimal import Decimal, ROUND_HALF_UP
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import re
from zipfile import BadZipFile, ZipFile
from zlib import error as ZipInflateError

from . import board, native_poses as poses, saved_symbol_pins as saved
from .cam_artwork import MAX_LAYER, MAX_SOURCE, _limited_read, _require


_ROLES = {"through": "PTH_Through", "vias": "PTH_Through_Via"}
_FILENAME = {f"Drill_{v}.DRL": k for k, v in _ROLES.items()}
# LZ implied-decimal integers have a different meaning from explicit mm.
_VALUE = r"-?(?:0|[1-9][0-9]{0,3})\.[0-9]{1,6}"
_TOOL = r"T[0-9]{1,3}"
_PAIR = re.compile(fr"X({_VALUE})Y({_VALUE})")
_DIA = re.compile(fr"({_TOOL})C({_VALUE})")
_MAX_HITS = 2048
_BOARD_RECORDS = frozenset({
    "ACTIVE_LAYER", "ATTR", "CANVAS", "COMPONENT", "D3_ATTRIBUTE", "DOCHEAD", "LAYER",
    "LAYER_PHYS", "LINE", "META", "NET", "PAD_NET", "PANELIZE", "POLY", "POUR",
    "POURED", "PREFERENCE", "PRIMITIVE", "RULE", "RULE_TEMPLATE", "SILK_OPTS", "VIA",
})
_FOOTPRINT_RECORDS = frozenset({
    "ACTIVE_LAYER", "ATTR", "CANVAS", "DOCHEAD", "ELE_PLACEHOLDER", "FILL",
    "LAYER", "LAYER_PHYS", "META", "PAD", "POLY", "PREFERENCE",
})


@dataclass(frozen=True)
class Hole:
    ref: str
    kind: str
    owner: str
    pad: str | None
    diameter_nm: int


@dataclass(frozen=True)
class Hit:
    tool: str
    diameter_nm: int
    line: int


def _pin(raw, expected):
    return type(raw) is bytes and 0 < len(raw) <= MAX_SOURCE and sha256(raw).hexdigest() == expected


def _nm(value):
    return int(Decimal(value) * 1_000_000)


def _saved_nm(mil):
    return int((poses._number(mil) * 25_400).quantize(Decimal(1), rounding=ROUND_HALF_UP))


def _drill_members(raw):
    found = {}
    try:
        with ZipFile(BytesIO(raw)) as z:
            members = z.infolist()
            _require(len(members) <= 64 and sum(i.file_size for i in members) <= MAX_SOURCE, "drill ZIP exceeds limits")
            for i in members:
                if i.is_dir() or not i.filename.casefold().endswith(".drl"):
                    continue
                role = _FILENAME.get(i.filename)
                _require(role is not None and role not in found and 0 < i.file_size <= MAX_LAYER,
                         "unknown, duplicate or oversized drill member")
                found[role] = z.read(i)
    except (BadZipFile, EOFError, NotImplementedError, RuntimeError, ZipInflateError) as exc:
        raise ValueError("unreadable drill ZIP") from exc
    _require(found.keys() == _ROLES.keys(), "both explicit drill roles are required")
    return found


def _parse_drl(data, role):
    lines = data.decode("ascii").splitlines()
    _require(0 < len(lines) <= _MAX_HITS + 512 and lines.count("%") == 1 and lines[-1:] == ["M30"],
             "unsupported drill framing")
    start = lines.index("%")
    for label, value in {"TYPE": ";TYPE=PLATED", "Layer": f";Layer: {_ROLES[role]}"}.items():
        family = re.compile(fr"^;\s*{label}\b", re.IGNORECASE)
        _require([s for s in lines if family.match(s)] == [value] and value in lines[:start],
                 f"missing, repeated or wrong plated drill role: {role}")
    program = [s for s in lines[:start] if not s.startswith(";")]
    _require(program[:2] == ["M48", "METRIC,LZ,0000.000000"] and lines[start+1:start+3] == ["G05", "G90"],
             "only the observed decimal-mm absolute drill form is supported")
    tools = {}
    for s in program[2:]:
        m = _DIA.fullmatch(s)
        _require(m is not None and m[1] not in tools and 0 < _nm(m[2]) <= 10_000_000, "invalid or duplicate drill tool")
        tools[m[1]] = _nm(m[2])
    _require(0 < len(tools) <= 32, "drill tool count outside bounds")
    seen, selected, hits = set(), None, {}
    for i, s in enumerate(lines[start+3:-1], start+4):
        if s in tools:
            selected = s
            continue
        match = _PAIR.fullmatch(s)
        _require(selected is not None and match is not None, f"unexpected {role} drill command at line {i}")
        xy = (_nm(match[1]), _nm(match[2]))
        _require(xy not in hits and len(hits) < _MAX_HITS, f"repeated or oversized {role} drill coordinates")
        seen.add(selected)
        hits[xy] = Hit(selected, tools[selected], i)
    _require(bool(hits) and seen == tools.keys(), f"empty drill data or unused tools: {role}")
    return hits


def _footprints(pcb, ident, required):
    result = {}
    for sec in saved._sections((("saved.epcb2", pcb),), {ident: "PCB"}):
        kind, name = sec[:2]
        if kind == "PCB":
            for line, head, _ in saved._rows(sec):
                _require(head["type"] in _BOARD_RECORDS, f"unsupported saved PCB record at line {line}")
            continue
        if kind != "FOOTPRINT" or name not in required:
            continue
        pads = {}
        for line, head, row in saved._rows(sec):
            tag = head["type"]
            _require(tag in _FOOTPRINT_RECORDS, f"unsupported footprint record at line {line}")
            if tag == "PAD":
                _require(type(row) is dict and type(row.get("num")) is str and head["id"] not in pads,
                         "ambiguous footprint PAD")
                pads[head["id"]] = row
        _require(name not in result and bool(pads), "missing or duplicate footprint definition")
        result[name] = pads
    _require(result.keys() == required, "saved footprint references do not resolve")
    return result


def _saved_holes(pcb, ident):
    record = poses._read_saved(pcb, ident, strict_layer_keys=True).project(poses=False)
    poses._layers(record)
    canvas, = record["CANVAS"].values()
    _require(canvas["unit"] == "mil" and canvas["originX"] == canvas["originY"] == 0,
             "saved PCB lacks the zero-origin mil frame")
    _require(len(record["PANELIZE"]) <= 1 and all(p.get("on") is False for p in record["PANELIZE"].values()),
             "active or unverified native panelization")
    components = poses._saved_components(record)
    by_owner = {owner: {} for _, owner, _ in components.values()}
    for key in record["PAD_NET"]:
        kind, owner, number, pad = board.decode(key)
        _require(kind == "PAD_NET" and owner in by_owner and pad not in by_owner[owner], "ambiguous PAD_NET ownership")
        by_owner[owner][pad] = number
    link = {owner: {} for owner in by_owner}
    for attr in record["ATTR"].values():
        if attr.get("key") == "Footprint" and attr.get("parentId") in link:
            owner = attr["parentId"]
            _require(not link[owner], "duplicate footprint attribution")
            link[owner]["Footprint"] = attr["value"]
    names = {owner: poses._saved_field(body.get("attrs", {}), link[owner], "Footprint")
             for _, owner, body in components.values()}
    pads = _footprints(pcb, ident, set(names.values()))
    holes = {}

    def add(x_mil, y_mil, hole):
        xy = (_saved_nm(x_mil), _saved_nm(y_mil))
        _require(xy not in holes and 0 < hole.diameter_nm <= 10_000_000 and len(holes) < _MAX_HITS,
                 "coincident or unsupported saved holes")
        holes[xy] = hole

    for owner, row in record["VIA"].items():
        _require(row["viaType"] == "NORMAL" and row.get("partitionId") in (None, "") and
                 row.get("groupId") in (None, 0) and row.get("unusedInnerLayers") in (None, []) and
                 0 < row["holeDiameter"] < row["viaDiameter"], "unsupported or non-through saved via")
        add(row["centerX"], row["centerY"], Hole(owner, "via", owner, None, _saved_nm(row["holeDiameter"])))
    for ref, (_, owner, part) in components.items():
        fp = pads[names[owner]]
        _require(by_owner[owner] == {key: value["num"] for key, value in fp.items()}, "component PAD_NET roster differs from its footprint")
        for pid, pad in fp.items():
            h = pad["hole"]
            if h is None:
                continue
            _require(type(h) is dict and set(h) == {"holeType", "width", "height"} and
                     h["holeType"] == "ROUND" and h["width"] == h["height"], "slotted or ambiguous saved hole shape")
            if h["width"] == 0 and pad["layerId"] in (1, 2):
                continue  # explicit surface-pad zero-hole placeholder
            _require(h["width"] > 0 and pad["plated"] is True and pad["layerId"] == 12 and
                     pad["padOffsetX"] == pad["padOffsetY"] == 0 and part["layerId"] == 1 and
                     part.get("groupId") in (None, 0) and part["angle"] in (0, 180), "unsupported physical component hole or transform")
            number = by_owner[owner][pid]
            sign = 1 if part["angle"] == 0 else -1
            add(poses._number(part["x"]) + sign * poses._number(pad["centerX"]),
                poses._number(part["y"]) + sign * poses._number(pad["centerY"]),
                Hole(f"{ref}.{number}", "component", owner, pid, _saved_nm(h["width"])))
    _require({v.kind for v in holes.values()} == {"component", "via"}, "both saved through-hole classes are required")
    return holes


def _compare(saved_holes, found):
    issues, counts = [], {}
    vias = {xy: h for xy, h in saved_holes.items() if h.kind == "via"}
    overlap = {xy for xy in found["vias"].keys() & found["through"].keys()
               if found["vias"][xy].diameter_nm == found["through"][xy].diameter_nm}
    for role, expected in (("through", saved_holes), ("vias", vias)):
        actual = found[role]
        counts[role] = {"expected": len(expected), "observed": len(actual)}
        for xy in sorted(expected.keys() | actual.keys()):
            p, q = expected.get(xy), actual.get(xy)
            if p is not None and q is not None and p.diameter_nm == q.diameter_nm:
                continue
            issues.append({"role": role, "xy_nm": xy, "saved_ref": p.ref if p else None, "drawn_line": q.line if q else None,
                           "expected_diameter_nm": p.diameter_nm if p else None, "observed_diameter_nm": q.diameter_nm if q else None})
    return {"state": "OBSERVED" if not issues else "HOLD", "role_counts": counts,
            "saved_class_counts": {"via": len(vias), "component": len(saved_holes) - len(vias)},
            "same_via_points_in_both_files": len(overlap), "unique_verified_holes": len(saved_holes) if not issues else None,
            "issues": issues}


def inspect(archive, pcb, pin):
    """Match literal archived hole geometry. Pins select bytes, not a source issuer."""
    _require(type(pin) is dict and set(pin) == {"schema", "zip_sha256", "pcb_sha256", "pcb_id"} and
             pin["schema"] == "forgepcb.cam-drill-observation/1", "invalid drill observation expectation")
    _require(type(pin["pcb_id"]) is str and re.fullmatch(r"[0-9a-f]{16}", pin["pcb_id"]), "invalid PCB document ID")
    _require(_pin(archive, pin["zip_sha256"]) and _pin(pcb, pin["pcb_sha256"]), "ZIP or saved PCB does not match its explicit pin")
    try:
        found = {role: _parse_drl(data, role) for role, data in _drill_members(archive).items()}
        model = _saved_holes(pcb, pin["pcb_id"])
    except (KeyError, TypeError, AttributeError, ArithmeticError, RecursionError) as exc:
        raise ValueError("unsupported native drill record shape") from exc
    report = _compare(model, found)
    return report | {"scope": "literal_plated_hole_coordinates_and_diameters", "geometry_unit": "nm",
                     "same_cut": "PINNED_BYTES_ONLY", "pcb_sha256": pin["pcb_sha256"], "zip_sha256": pin["zip_sha256"],
                     "engineering_approval": False, "authorizes_write": False, "authorizes_fabrication": False}


def main(argv=None):
    cli = ArgumentParser(description=__doc__)
    cli.add_argument("--gerber", type=Path, required=True)
    cli.add_argument("--pcb", type=Path, required=True)
    cli.add_argument("--expect", type=Path, required=True)
    args = cli.parse_args(argv)
    try:
        pin = board.decode(_limited_read(args.expect, 65_536))
        result = inspect(_limited_read(args.gerber), _limited_read(args.pcb), pin)
    except (OSError, ValueError, RecursionError) as exc:
        cli.exit(2, f"CAM drill observation unavailable: {exc}\n")
    print(json.dumps(result, ensure_ascii=True))
    return 0 if result["state"] == "OBSERVED" else 1


if __name__ == "__main__":
    raise SystemExit(main())
