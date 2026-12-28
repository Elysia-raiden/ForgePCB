"""CU-02: audit same-revision raw pour data independently of physical authority.

Physical use requires metrology pinned by the accepting caller before
candidate generation, plus a late binding to the saved version and original
observation. A digest is a binding, not provenance or a signature. This module
does not make either original or expected digest from a request or design.

A matching or geometrically equivalent observation is not a physical pass.
The sole physical subset is the existing exact, single, no-stroke solid
rectangle. A PCB-only receipt cannot approve contact or manufacture.
"""
from dataclasses import dataclass
from decimal import Decimal, Inexact, localcontext
from hashlib import sha256
import json
from pathlib import Path
import re
import stat

from . import board, build_routing, ground_role, native_poses, native_pour, nets, project


PCB_RECEIPT = "forgepcb-pcb-pour-observation-v1"
WORLD_METROLOGY = "forgepcb-pour-metrology-v1"
WORLD_CHECKPOINT = "forgepcb-pour-checkpoint-v1"
_DOMAINS = ("saved_boundary", "saved_fill", "saved_stroke_width",
            "reopened_boundary", "reopened_fill", "reopened_stroke_width", "board_world", "pad_world")
_COORDINATES = tuple(d for d in _DOMAINS if not d.endswith("stroke_width"))
_BASIS = ("source", "version", "units", "coordinates", "world_layer")
_STAGES = (*_BASIS, "full_export", "pad_world", "registration")


@dataclass(frozen=True)
class GroundTrust:
    """Original metrology file and SHA-256 held by the accepting caller."""

    path: Path
    sha256: str


@dataclass(frozen=True)
class _PinnedMetrology:
    path: Path
    data: bytes
    sha256: str


@dataclass(frozen=True)
class GroundEvidence:
    """Late original observation and checkpoint; no power to set metrology."""

    observations_sha256: str | None = None
    checkpoint: bytes | None = None


class UnprovenGround(native_pour.UnknownPour):
    """Stop publication, preserving the independent findings for review."""

    def __init__(self, report):
        self.report = report
        result = report["physical"]
        super().__init__(f"底面地铜 UNKNOWN [{result['location']}]：{result['reason']}")


class _Gap(ValueError):
    def __init__(self, location, reason):
        self.location, self.reason = location, reason


class _Conflict(_Gap):
    pass


@dataclass(frozen=True)
class _Raw:
    owner: str
    parent: str
    net: str
    layer: int
    boundary: tuple
    fills: tuple


def _require(ok, where, reason, *, conflict=False):
    if not ok:
        raise (_Conflict if conflict else _Gap)(where, reason)


def _keys(row, keys, where):
    _require(type(row) is dict and set(row) == set(keys), where, "missing or unsupported fields")


def _hex(value):
    return type(value) is str and bool(re.fullmatch(r"[0-9a-f]{64}", value))


def _text(value, where):
    _require(type(value) is str and value and value.isprintable() and value.strip() == value,
             where, "missing exact identity")
    return value


def _num(value, where):
    _require(type(value) in (int, Decimal) and Decimal(value).is_finite(), where, "not an exact finite number")
    return value


def _pin(data, expected, where):
    _require(type(data) is bytes and _hex(expected), where, "independently pinned original bytes are required")
    _require(sha256(data).hexdigest() == expected, where, "does not match the independent receipt digest")


def _json(raw, where):
    try:
        item = json.loads(raw, parse_float=Decimal, object_pairs_hook=nets.unique_object)
    except (ArithmeticError, RecursionError, TypeError, ValueError):
        raise _Gap(where, "invalid or ambiguous JSON") from None
    _require(type(item) is dict, where, "expected an object")
    return item


def _path(rows, where, *, reopened=False):
    _require(type(rows) is list and rows, where, "no native path")
    if reopened and type(rows[0]) is not list:
        rows = [rows]  # The only path normalization: one outer array on the runtime side.
    result = []
    for i, row in enumerate(rows):
        loc = f"{where}[{i}]"
        _require(type(row) is list and row, loc, "empty or mixed subpath")
        result.append(tuple(_text(v, f"{loc}[{j}]") if type(v) is str else _num(v, f"{loc}[{j}]")
                            for j, v in enumerate(row)))
    return tuple(result)


def _raw(owner, parent, net, layer, boundary, fills, where, *, reopened=False):
    owner, parent, net = (_text(x, f"{where}.{k}") for k, x in
                          (("pour_id", owner), ("parent_id", parent), ("net", net)))
    _require(parent == owner, where + ".parent_id", "result does not belong to its pour", conflict=True)
    _require(type(layer) is int and layer > 0, where + ".layer", "missing native layer")
    _require(type(fills) is list and fills, where + ".fills", "no actual fill/stroke records")
    rows, ids = [], set()
    for i, row in enumerate(fills):
        loc = f"{where}.fills[{i}]"
        _keys(row, ("id", "fill", "strokeWidth", "path"), loc)
        ident = _text(row["id"], loc + ".id")
        _require(ident not in ids, loc + ".id", "duplicate fill/stroke ID", conflict=True)
        ids.add(ident)
        _require(type(row["fill"]) is bool, loc + ".fill", "missing exact fill flag")
        rows.append((ident, row["fill"], _num(row["strokeWidth"], loc + ".strokeWidth"),
                     _path(row["path"], loc + ".path", reopened=reopened)))
    return _Raw(owner, parent, net, layer, _path(boundary, where + ".boundary", reopened=reopened), tuple(rows))


def _saved_raw(saved):
    domains = {k: [] for k in ("POUR", "POURED")}
    for row in saved.board.values():
        if row.body is not None and row.kind in domains:
            domains[row.kind].append(row)
    for kind, found in domains.items():
        _require(bool(found), f"saved.{kind}", "no saved record")
        _require(len(found) == 1, f"saved.{kind}", "expected exactly one record", conflict=True)
    boundary, = domains["POUR"]
    result, = domains["POURED"]
    where = f"saved.POURED@{result.line}"
    parent = board.decode(result.key)
    _require(type(parent) is list and len(parent) == 2 and parent[0] == "POURED",
             where + ".parent_id", "wrong native parent key", conflict=True)
    _require(parent[1] == boundary.key, where + ".parent_id",
             "result does not belong to its pour", conflict=True)
    _keys(result.body, ("pourFill",), where)
    return _raw(boundary.key, parent[1], boundary.body.get("netName"), boundary.body.get("layerId"),
                boundary.body.get("path"), result.body["pourFill"], "saved")


def _runtime(data, expected, fingerprint, pcb_id):
    _pin(data, expected, "reopened.receipt")
    obj = _json(data, "reopened.receipt")
    if obj.get("format") == PCB_RECEIPT:
        _keys(obj, ("format", "editor", "pcb_id", "fingerprint_before", "fingerprint_after", "groundGeometry"),
              "reopened.receipt")
        _require(obj["pcb_id"] == pcb_id and obj["fingerprint_before"] == obj["fingerprint_after"] == fingerprint,
                 "reopened.revision", "project/document identity or before/after fingerprint differs")
        geometry, scope, editor = obj["groundGeometry"], "pcb_only", obj["editor"]
    else:
        try:
            _, _, bind = nets.decode(data)
        except (ArithmeticError, AttributeError, KeyError, TypeError, ValueError):
            raise _Gap("reopened.seal", "unverified original full export") from None
        _require(bind is not None and type(bind["schema"]) is int and bind["schema"] == 1
                 and bind["fingerprint"] == fingerprint, "reopened.revision", "stale or unsealed export")
        geometry, scope, editor = obj["value"].get("groundGeometry"), "full_export", bind["editor"]
        count = obj["value"].get("groundFills")
        if type(geometry) is dict and type(geometry.get("fills")) is list:
            _require(type(count) is int and count == len(geometry["fills"]), "reopened.groundFills",
                     "count disagrees with original geometry", conflict=True)
    _keys(geometry, ("schema", "pour_id", "parent_id", "net", "layer", "boundary", "fills"),
          "reopened.groundGeometry")
    _require(type(geometry["schema"]) is int and geometry["schema"] == 1, "reopened.groundGeometry.schema",
             "unsupported observation schema")
    return scope, _text(editor, "reopened.editor"), _raw(
        *(geometry[k] for k in ("pour_id", "parent_id", "net", "layer", "boundary", "fills")),
        "reopened", reopened=True)


def _equal(left, right):
    for key in ("owner", "parent", "net", "layer", "boundary"):
        _require(getattr(left, key) == getattr(right, key), f"raw.{key}",
                 "saved/reopened values differ", conflict=True)
    _require(len(left.fills) == len(right.fills), "raw.fills", "different number of fill/stroke rows", conflict=True)
    for i, (saved, reopened) in enumerate(zip(left.fills, right.fills, strict=True)):
        for field, a, b in zip(("id", "fill", "strokeWidth", "path"), saved, reopened, strict=True):
            _require(a == b, f"raw.fills[{i}].{field}", "saved/reopened values differ", conflict=True)


def require_saved_export_ground(root, files, payload, geometry):
    """Bind exported v1 geometry to the frozen saved board before sealing.

    The adapter's collection is nested under a pour but individual rows
    carry no independent parent/layer. Counts and equal requested net
    names cannot establish ownership of those rows.
    """
    try:
        board_path, = (p for p in files if p.lower().endswith(".epcb2"))
        entry_path, = (p for p in files if p.lower().endswith(".eprj3"))
        entry = native_poses._object(native_poses._saved_bytes(root, files, entry_path))
        pcb_id, = entry["profile"]["pcbs"]
        document = native_poses._read_saved(native_poses._saved_bytes(root, files, board_path), pcb_id,
                                            strict_layer_keys=True)
        saved = _saved_raw(document)
        layer = document.board.get(board.normalized(project.canonical(["LAYER", saved.layer])))
        _require(saved.layer == 2 and layer is not None and layer.kind == "LAYER" and layer.body is not None
                 and layer.body.get("layerType") == "BOTTOM" and layer.body.get("use") is True,
                 "saved.layers", "保存版未证明所选层为启用的底铜")
        exact = _json(payload, "reopened.receipt")["value"]["groundGeometry"]
        sealed = _json(project.canonical(geometry), "sealed.groundGeometry")
        keys = ("pour_id", "parent_id", "net", "layer", "boundary", "fills")
        reopened = _raw(*(exact[k] for k in keys), "reopened", reopened=True)
        _equal(saved, reopened)
        # The actual receipt uses the Python-serialized value. Do not silently
        # round a valid exact original into something else at publication.
        _equal(reopened, _raw(*(sealed[k] for k in keys), "sealed", reopened=True))
    except _Gap as exc:
        raise ValueError(f"导出覆盖 UNKNOWN：value.groundGeometry：{exc.location}：{exc.reason}") from None
    except (ArithmeticError, AttributeError, KeyError, OSError, RecursionError, TypeError, ValueError):
        raise ValueError("导出覆盖 UNKNOWN：value.groundGeometry：无法核对冻结版保存原件") from None


def _rectangle_equivalence(saved, reopened, records, expected_net):
    # Only representation may differ. Never ignore the boundary/result
    # identity, actual layer, net, fill bit, line width or extra paths.
    for field in ("owner", "parent", "net", "layer"):
        _require(getattr(saved, field) == getattr(reopened, field), f"equivalence.{field}",
                 "重开覆铜网、实际层或父归属不符", conflict=True)
    try:
        shape = native_pour._saved(records, expected_net=expected_net)
    except native_pour.UnknownPour as exc:
        raise _Gap("saved.POURED", str(exc)) from None
    try:
        _require(len(reopened.fills) == 1, "reopened.fills", "缺少唯一矩形实铺")
        ident, fill, stroke, paths = reopened.fills[0]
        _require(fill is True and native_pour._number(stroke) == 0, "reopened.fills[0]",
                 "重开实铺不是无描边实体填充")
        runtime = (reopened.owner, native_pour._rect([list(row) for row in reopened.boundary]),
                   (ident, native_pour._rect([list(row) for row in paths])))
    except native_pour.UnknownPour as exc:
        raise _Gap("reopened.groundGeometry", str(exc)) from None
    _require(shape == runtime, "equivalence.rectangles", "磁盘与重开覆铜的身份、边界或实铺几何不同",
             conflict=True)
    return shape


def _unknown(where, reason):
    return {"status": "UNKNOWN", "location": where, "reason": reason}


def _attempt(report, key, fn, *, ok="PASS", contradiction="UNKNOWN"):
    try:
        value = fn()
    except _Conflict as exc:
        report[key] = _unknown(exc.location, exc.reason) | {"status": contradiction}
    except _Gap as exc:
        report[key] = _unknown(exc.location, exc.reason)
    except native_pour.UnknownPour as exc:
        report[key] = _unknown(key, str(exc))
    except (ArithmeticError, AttributeError, KeyError, OSError, RecursionError, TypeError, ValueError) as exc:
        report[key] = _unknown(key, str(exc))
    else:
        report[key] = {"status": ok}
        return value
    return None


def _original(path):
    meta = path.lstat()
    _require(stat.S_ISREG(meta.st_mode) and not (
        getattr(meta, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT),
        "basis.source", "metrology original must be a plain file")
    return path.read_bytes()


def _metrology(data):
    basis = _json(data, "basis.source")
    _require(basis.get("format") == WORLD_METROLOGY
             and not basis.keys() - {"format", "pcb_id", "editor", "units", "coordinates",
                                     "world_layer", "rectangles_mil", "world_pads", "ground_target"},
             "basis.source.format", "expected an independent original metrology file")
    _text(basis.get("pcb_id"), "basis.source.pcb_id")
    return basis


def pin_metrology(trust, *, candidate_dir=None):
    """Freeze the accepting party's original before candidate admission or read-only review."""
    try:
        _require(type(trust) is GroundTrust, "basis.source", "an explicit accepting-party pin is required")
        original = Path(trust.path)
        _require(not original.is_symlink(), "basis.source", "metrology original cannot be a symlink")
        path = original.resolve(strict=True)
        _require(candidate_dir is None or not path.is_relative_to(Path(candidate_dir).resolve()),
                 "basis.source", "metrology original must be outside candidate outputs")
        data = _original(path)
        _pin(data, trust.sha256, "basis.source.sha256")
        _metrology(data)
        return _PinnedMetrology(path, data, trust.sha256)
    except (_Gap, OSError, TypeError, ValueError) as exc:
        where = exc.location if isinstance(exc, _Gap) else "basis.source"
        why = exc.reason if isinstance(exc, _Gap) else str(exc)
        raise ValueError(f"底面地铜 UNKNOWN [{where}]：{why}") from exc


def _still_pinned(metrology):
    try:
        _require(_original(metrology.path) == metrology.data,
                 "basis.source", "metrology original changed since admission")
    except OSError as exc:
        raise _Gap("basis.source", "metrology original is no longer accessible") from exc
    return True


def keep_metrology(metrology, *, candidate_dir=None):
    """Only an already pinned, unchanged original can enter or finish review."""
    try:
        _require(type(metrology) is _PinnedMetrology, "basis.source",
                 "the accepting party must pin the original metrology first")
        _require(candidate_dir is None or not metrology.path.is_relative_to(candidate_dir),
                 "basis.source", "metrology original must be outside candidate outputs")
        _still_pinned(metrology)
    except _Gap as exc:
        raise ValueError(f"底面地铜 UNKNOWN [{exc.location}]：{exc.reason}") from exc


def _authority(metrology, checkpoint, observation_digest, fingerprint, pcb_id, saved_hashes):
    _require(type(metrology) is _PinnedMetrology, "basis.receipt",
             "the accepting party did not pin original metrology before review")
    _still_pinned(metrology)
    _pin(metrology.data, metrology.sha256, "basis.source.sha256")
    basis = _metrology(metrology.data)
    bind = _json(checkpoint, "basis.receipt")
    _keys(bind, ("format", "metrology_sha256", "pcb_id", "fingerprint_before",
                 "fingerprint_after", "observation_sha256"), "basis.receipt")
    _require(bind["format"] == WORLD_CHECKPOINT, "basis.receipt", "unsupported checkpoint format")
    _require(bind["metrology_sha256"] == metrology.sha256
             and metrology.sha256 not in {observation_digest, fingerprint, *saved_hashes},
             "basis.source.sha256", "checkpoint does not name the accepting party's original metrology")
    _require(basis["pcb_id"] == bind["pcb_id"] == pcb_id
             and bind["fingerprint_before"] == bind["fingerprint_after"] == fingerprint
             and bind["observation_sha256"] == observation_digest, "basis.binding",
             "checkpoint or metrology is not for this board, saved version and original observation")
    return basis


def _version(basis, editor):
    versions = basis.get("editor")
    _keys(versions, ("saved", "reopened"), "basis.editor")
    _require(versions["saved"] == versions["reopened"] == editor, "basis.editor",
             "saved or reopened editor build is missing or differs")
    return True


def _domains(basis, key, domains, value):
    rows = basis.get(key)
    _keys(rows, domains, f"basis.{key}")
    for domain in domains:
        _require(rows[domain] == value, f"basis.{key}.{domain}", f"independent {value} mapping not established")
    return True


def _world_layer(basis, saved, document, target):
    layer = basis.get("world_layer")
    expected = target.wire() if target is not None else None
    _require((basis.get("ground_target") == expected if target is not None else "ground_target" not in basis),
             "basis.ground_target", "independent metrology does not identify the frozen ground target")
    _require(type(layer) is int and layer == saved.layer == 2 and saved.net == ground_role.net_name(target),
             "basis.world_layer", "independent bottom copper mapping for the exact ground target is missing or differs")
    # Labels, numeric IDs and the separate authority are not enough if the
    # current PCB's active physical stack does not corroborate the role.
    layers = {"LAYER": {}, "LAYER_PHYS": {}}
    for row in document.board.values():
        if row.kind in layers and row.body is not None:
            layers[row.kind][row.key] = row.body
    try:
        native_poses._layers(layers)
    except (KeyError, TypeError, ValueError) as exc:
        raise _Gap("saved.layers", "saved physical stack does not prove layer 2 is bottom copper") from exc
    return True


def _box(v, where):
    _require(type(v) is list and len(v) == 4, where, "missing independent world rectangle")
    values = tuple(_num(x, where) for x in v)
    _require(values[0] < values[2] and values[1] < values[3], where, "degenerate independent rectangle")
    return values


def _registration(basis, saved, shape, records, outline):
    data = basis.get("rectangles_mil")
    _keys(data, ("outline", "boundary", "fill_id", "solid", "stroke_width"), "basis.rectangles_mil")
    _, boundary, (fill_id, solid) = shape
    _require(outline is not None, "basis.rectangles_mil.outline", "no independently declared board dimensions")
    _require(native_pour._board_rect(records, outline) == _box(data["outline"], "basis.rectangles_mil.outline"),
             "basis.rectangles_mil.outline", "world outline differs")
    _require(boundary == _box(data["boundary"], "basis.rectangles_mil.boundary"), "basis.rectangles_mil.boundary",
             "raw boundary differs from absolute world reference; no scale inferred")
    _require(fill_id == data["fill_id"] and solid == _box(data["solid"], "basis.rectangles_mil.solid"),
             "basis.rectangles_mil.solid", "raw actual fill differs from absolute world reference; no scale inferred")
    _require(_num(data["stroke_width"], "basis.rectangles_mil.stroke_width") == saved.fills[0][2] == 0,
             "basis.rectangles_mil.stroke_width", "independent zero stroke not established")
    return True


def _full_export(observations):
    sch, pcb, _ = nets.decode(observations)
    netlist = nets.check(sch, pcb, limit=0)
    _require(netlist["connectivity"] == "PASS" and netlist["properties"] == "MATCH", "reopened.netlists",
             "full export's schematic and PCB nets or properties differ")
    drc = _json(observations, "reopened.receipt")["value"].get("drc")
    _require(type(drc) is dict, "reopened.drc", "lack of full export DRC evidence")
    _require(nets.review(drc)["status"] == "PASS", "reopened.drc",
             "full export DRC did not pass; count or zero ratlines does not override it")
    return sch, pcb


def _native_pads(records, raw, netlists):
    """Read complete PAD_NET/native rectangular pads without using design."""
    sch, pcb = netlists
    attrs = {key: {} for key in records["COMPONENT"]}
    for row in records["ATTR"].values():
        if row.get("key") in ("Unique ID", "Designator", "Footprint"):
            owner = board.normalized(row["parentId"])
            _require(owner in attrs and row["key"] not in attrs[owner], "saved.ATTR",
                     "orphan or ambiguous pad owner binding")
            attrs[owner][row["key"]] = row["value"]

    libraries = build_routing._footprints(raw)
    for ident, footprint in libraries.items():
        build_routing._check_footprint_records(footprint, ident)
    owners, uids = {}, set()
    with localcontext() as ctx:
        ctx.prec = 48
        ctx.traps[Inexact] = True
        for owner, body in records["COMPONENT"].items():
            embedded = body["attrs"]
            uid, ref, footprint = (native_poses._saved_field(embedded, attrs[owner], k)
                                   for k in ("Unique ID", "Designator", "Footprint"))
            side = body.get("layerId")
            _require(uid not in uids and type(side) is int and side in (1, 2) and not (
                body.get("pinSwap") or body.get("layerIdReplacements") or body.get("partitionId")
                or embedded.get("Footprints") or embedded.get("Reuse Block")
                or any(body.get(k, False) is not False for k in ("mirror", "isMirror"))),
                "saved.COMPONENT", "unknown native instance, layer, or pad coordinate override")
            # Only the established same-face footprint subtype is supported.
            # No world layer is inferred by remapping a library's local pad.
            pads = build_routing._template(libraries[footprint], side)
            _require(pads and all(parts[uid].ref == ref and set(parts[uid].pins) == set(pads)
                                  for parts in (sch, pcb)), "saved.FOOTPRINT", "native pad inventory differs from export")
            owners[owner] = (uid, side, body, pads)
            uids.add(uid)
        _require(bool(owners) and set(sch) == set(pcb) == uids, "saved.COMPONENT", "incomplete native pad identities")
        expected = {(uid, pin) for uid, _, _, pads in owners.values() for pin in pads}
        actual = {}
        for key, row in records["PAD_NET"].items():
            tag, owner, pin, local = board.decode(key)
            uid, side, body, pads = owners[owner]
            net = row["padNet"]
            pad = uid, pin
            _require(tag == "PAD_NET" and pad not in actual and not row.get("partitionId")
                     and not row.keys() - {"padNet", "padLen", "propagationDelay", "partitionId", "attrsMap"}
                     and pads[pin][0] == local and all(parts[uid].pins[pin] == net for parts in (sch, pcb)),
                     "saved.PAD_NET", "unverified exact pin, local pad, owner or net")
            actual[pad] = (net, side, *build_routing._placed(body, pads[pin][1]))
    _require(expected == actual.keys(), "saved.PAD_NET", "incomplete saved pad coverage")
    return actual


def _pads(basis, saved_pads):
    # Independent per-instance world evidence must match actual native readback.
    rows = basis.get("world_pads")
    _require(type(rows) is list and rows, "basis.world_pads", "no independent world-layer pad inventory")
    pads = {}
    for i, row in enumerate(rows):
        where = f"basis.world_pads[{i}]"
        _keys(row, ("object_id", "pin", "net", "world_layer", "rect_mil"), where)
        key = _text(row["object_id"], where+".object_id"), _text(row["pin"], where+".pin")
        layer, rect = row["world_layer"], row["rect_mil"]
        _require(key not in pads and type(layer) is int and layer in (1, 2), where,
                 "duplicate pad or unknown actual world layer")
        _require(type(rect) is list and len(rect) == 4, where+".rect_mil", "missing center and dimensions")
        xywh = tuple(_num(n, where+".rect_mil") for n in rect)
        _require(min(xywh[2:]) > 0, where+".rect_mil", "non-positive pad dimensions")
        pads[key] = (_text(row["net"], where+".net"), layer, *xywh)
    _require(pads == saved_pads, "basis.world_pads", "world-layer mapping or independently read pad coverage differs")
    return saved_pads


def audit(root, *, fingerprint, observations, observations_sha256=None,
          metrology=None, checkpoint=None, outline=None, rules=None, ground_target=None):
    """Report raw equality, exact rectangle equivalence, and physical scope.

    For a PCB-only receipt, the original independent producer records its
    exact editor build, PCB document ID and equal before/after fingerprint.
    Full export uses the existing sealed envelope. Supply the original
    out-of-band SHA-256 for either; the embedded revision does not attest origin.

    For physical checks the accepting caller must pre-pin the metrology original
    with pin_metrology. It declares editor builds, board, units/frame, world
    layer, absolute outline/boundary/solid and complete world pads. The late
    checkpoint can only bind that immutable pin to the actual board, observed
    before/after save fingerprint and original receipt; it cannot supply the
    metrology. Neither checksum nor this in-process API authenticates a producer.
    Current supported map is native-top mil identity, no conversion. A caller
    requesting physical checks must additionally supply the independent outline
    and rules; actual pad coverage is re-read and matched to the separate world
    receipt, not supplied through design. No downstream release is implied.
    """
    report = {
        "raw": _unknown("saved.revision", "same saved version not verified"),
        "equivalence": _unknown("equivalence", "independent coordinate domains not established"),
        "evidence": {key: _unknown("basis."+key, "not independently established") for key in _STAGES},
        "physical": _unknown("physical", "raw correspondence and independent authority are required"),
    }
    def freeze():
        folder = Path(root)
        meta = folder.lstat()
        _require(stat.S_ISDIR(meta.st_mode) and not (
            getattr(meta, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT),
            "saved.root", "the project root must be a plain directory")
        return folder, project.snapshot(folder)

    frozen = _attempt(report, "raw", freeze)
    if frozen is None:
        report["physical"] = report["raw"].copy()
        return report
    root, before = frozen

    def compare():
        _require(_hex(fingerprint) and project.digest(before) == fingerprint, "saved.revision",
                 "saved fingerprint differs from independently expected version")
        project.validate(root, before)
        board_path, = (p for p in before if p.lower().endswith(".epcb2"))
        entry_path, = (p for p in before if p.lower().endswith(".eprj3"))
        entry = native_poses._object(native_poses._saved_bytes(root, before, entry_path))
        pcb_id, = entry["profile"]["pcbs"]
        saved_bytes = native_poses._saved_bytes(root, before, board_path)
        document = native_poses._read_saved(saved_bytes, pcb_id)
        actual = _saved_raw(document)
        scope, editor, reopened = _runtime(observations, observations_sha256, fingerprint, pcb_id)
        return document, saved_bytes, actual, reopened, scope, editor, pcb_id

    checked = _attempt(report, "raw", compare, contradiction="MISMATCH")
    if checked is not None:
        doc, saved_bytes, saved, reopened, scope, editor, pcb_id = checked
        _attempt(report, "raw", lambda: _equal(saved, reopened), ok="MATCH", contradiction="MISMATCH")
        report["raw"].update(scope=scope, fill_records=len(saved.fills), fingerprint=fingerprint)
        ev = report["evidence"]
        basis = _attempt(ev, "source", lambda: _authority(
            metrology, checkpoint, observations_sha256, fingerprint, pcb_id, before.values()))
        if basis is not None:
            ev["source"].update(metrology_sha256=metrology.sha256, pcb_id=pcb_id,
                                fingerprint=fingerprint, observation_sha256=observations_sha256)
            _attempt(ev, "version", lambda: _version(basis, editor))
            _attempt(ev, "units", lambda: _domains(basis, "units", _DOMAINS, "mil"))
            _attempt(ev, "coordinates", lambda: _domains(basis, "coordinates", _COORDINATES, "native_top"))
            _attempt(ev, "world_layer", lambda: _world_layer(basis, saved, doc, ground_target))
            # Do not interpret any path as physical until the coordinate domains are established.
            if all(ev[key]["status"] == "PASS" for key in _BASIS):
                def equivalent():
                    records = doc.project(poses=False)
                    return records, _rectangle_equivalence(saved, reopened, records, ground_role.net_name(ground_target))

                pair = _attempt(report, "equivalence", equivalent, ok="EQUIVALENT", contradiction="MISMATCH")
                records = None
                if pair is not None:
                    records, shape = pair
                    registered = _attempt(ev, "registration", lambda: _registration(
                        basis, saved, shape, records, outline))
                    if registered is None:
                        records = None
                else:
                    ev["registration"] = report["equivalence"] | {"status": "UNKNOWN"}
                if scope == "full_export":
                    netlists = _attempt(ev, "full_export", lambda: _full_export(observations))
                    pads = None if netlists is None else _attempt(ev, "pad_world", lambda: _pads(
                        basis, _native_pads(doc.project(poses=False), saved_bytes, netlists)))
                    if records is not None and pads is not None:
                        def physical():
                            _require(rules is not None, "physical.rules", "no independently declared clearance rules")
                            build_routing._check_pcb_records(records, checked_pour=True)
                            return native_pour.verify(records, fingerprint=fingerprint, observations=observations,
                                                      saved_pads=pads, outline=outline, rules=rules,
                                                      ground_target=ground_target)

                        verified = _attempt(report, "physical", physical)
                        if verified is not None:
                            report["physical"] = verified
                else:
                    ev["full_export"] = _unknown("physical.scope", "PCB-only matching is not a full native export")
                    ev["pad_world"] = ev["full_export"].copy()
        if report["physical"].get("location") == "physical":
            reason = next((ev[key] for key in (*_BASIS, "registration", "full_export", "pad_world")
                           if ev[key]["status"] != "PASS"), None)
            if reason is not None:
                report["physical"] = reason | {"status": "UNKNOWN"}
    else:
        report["physical"] = report["raw"] | {"status": "UNKNOWN"}
    try:
        stable = project.snapshot(root) == before
    except (OSError, ValueError):
        stable = False
    if not stable:
        report["raw"] = _unknown("saved.revision", "saved project changed during readback")
        report["equivalence"] = report["raw"].copy()
        report["evidence"] = {key: _unknown("saved.revision", "saved project changed") for key in _STAGES}
        report["physical"] = _unknown("saved.revision", "saved project changed")
    elif report["evidence"]["source"]["status"] == "PASS":
        try:
            _still_pinned(metrology)
        except _Gap as exc:
            reason = _unknown(exc.location, exc.reason)
            report["evidence"]["source"] = reason
            report["equivalence"] = reason.copy()
            report["physical"] = reason.copy()
    return report
