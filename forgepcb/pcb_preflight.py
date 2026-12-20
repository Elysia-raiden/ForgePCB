"""Read-only preflight for the generated, not yet poured, two-sided PCB stage."""
from contextlib import ExitStack
from dataclasses import asdict, dataclass
from decimal import Decimal, Inexact, localcontext
from fractions import Fraction
from hashlib import sha256
import os
from pathlib import Path
import re
import stat

from . import board, build_routing, native_pour, native_poses, project


_UNVERIFIED = (
    "pour_geometry_and_contact", "actual_pad_contact_and_clearance",
    "same_version_saved_reopen_and_export", "design_conformance_and_electrical_connectivity",
    "write_authority_and_manufacturing",
)
_NATIVE_ERRORS = (ValueError, KeyError, TypeError, AttributeError, ArithmeticError, RecursionError)


@dataclass(frozen=True)
class _At:
    path: str | None = None
    line: int | None = None
    domain: str | None = None
    document: str | None = None
    kind: str | None = None
    object_id: str | None = None


class _Unknown(ValueError):
    def __init__(self, code, message, at=_At(), related=()):
        self.issue = dict(code=code, reason=message, location=asdict(at))
        if related:
            self.issue["related"] = [asdict(row) for row in related]


def _is_link(info):
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def _ident(info):
    return info.st_dev, info.st_ino, stat.S_IFMT(info.st_mode)


def _read(root, key, identity):
    """Open an enumerated in-stage file, never a path supplied by native data."""
    relative = Path(key)
    if relative.is_absolute() or ".." in relative.parts or not relative.parts:
        raise ValueError("源路径超出 stage")
    if os.open in os.supports_dir_fd and hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_DIRECTORY"):
        with ExitStack() as stack:
            def open_fd(path, flags, **kw):
                desc = os.open(path, flags, **kw)
                stack.callback(os.close, desc)
                return desc

            dirs = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY
            anchor = open_fd(root, dirs)
            if _ident(os.fstat(anchor)) != identity:
                raise ValueError("stage 目录身份已经变化")
            for name in relative.parts[:-1]:
                anchor = open_fd(name, dirs, dir_fd=anchor)
            fd = open_fd(relative.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=anchor)
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise ValueError("stage 原生源不是常规文件")
            with os.fdopen(fd, "rb", closefd=False) as source:
                return source.read()

    # Portable: reject reparse points at every component and compare the
    # open handle to the observed regular file before consuming any content.
    if _ident(root.lstat()) != identity:
        raise ValueError("stage 目录身份已经变化")
    path = root
    for name in relative.parts:
        path = path / name
        info = path.lstat()
        if _is_link(info):
            raise ValueError("stage 原生源包含链接或目录联接")
    if not stat.S_ISREG(info.st_mode):
        raise ValueError("stage 原生源不是常规文件")
    with path.open("rb") as source:
        if (_ident(os.fstat(source.fileno())) != _ident(info) or _ident(path.lstat()) != _ident(info)
                or _ident(root.lstat()) != identity):
            raise ValueError("stage 原生源在打开期间变化")
        return source.read()


def _inputs(root):
    info = root.lstat()
    if not stat.S_ISDIR(info.st_mode) or _is_link(info):
        raise _Unknown("STAGE_SCOPE", "stage 必须是实际目录，不能是链接或目录联接")
    paths = [p.relative_to(root).as_posix() for p in project.native_files(root)]
    pcbs = [p for p in paths if p.lower().endswith(".epcb2")]
    entries = [p for p in paths if p.lower().endswith(".eprj3")]
    if len(pcbs) != 1 or len(entries) != 1 or "/" in entries[0]:
        raise _Unknown("STAGE_SCOPE", "需要唯一的板文件和唯一的根 .eprj3 入口")
    return _ident(info), pcbs[0], entries[0]


class _Origins:
    """Physical-row locators; authoritative acceptance and replay stay in the native reader."""
    def __init__(self, raw, path):
        self.path = path
        self.lines, self.headers, self.active = {}, {}, {}
        self.board_kinds = {}
        scope = _At(path)
        for number, text in enumerate(raw.decode("utf-8-sig").split("\n"), 1):
            if not text.strip():
                continue
            header, _, payload = text.rstrip("\r").partition("||")
            here = _At(path, number, scope.domain, scope.document)
            try:
                head = native_poses._object(header)
                kind, key = head["type"], head.get("id")
                if type(kind) is not str:
                    continue
                if kind == "DOCHEAD":
                    doc = native_poses._object(payload.removesuffix("|"))
                    domain, uuid = doc.get("docType"), doc.get("uuid")
                    if type(domain) is str and type(uuid) is str:
                        scope = here = _At(path, number, domain, uuid, kind, uuid)
                        self.headers[uuid] = scope
                elif type(key) is str:
                    key = board.normalized(key)
                    here = _At(path, number, scope.domain, scope.document, kind, key)
                    ticket, index = head.get("ticket"), (scope.document, key)
                    if type(ticket) is int:
                        if scope.domain == "PCB":
                            self.board_kinds.setdefault(index, {}).setdefault(kind, here)
                        if index not in self.active or ticket > self.active[index][0]:
                            self.active[index] = ticket, here
            except _NATIVE_ERRORS:
                pass  # still retain the line; this pass does not approve any record
            finally:
                self.lines[number] = here

    def on(self, document, key=None):
        header = self.headers.get(document, _At(self.path, document=document))
        return self.active.get((document, key), (0, header))[1]

    def check_net_lifecycles(self, pcb):
        for _, issue in self.net_lifecycle_issues(pcb):
            raise issue

    def net_lifecycle_issues(self, pcb):
        # Called only after authoritative framing, scope, ticket uniqueness and
        # tombstone replay succeeded. The latest-row projection alone cannot
        # prove an identity was always an independent net or pad association.
        for (document, key), kinds in sorted(self.board_kinds.items()):
            if document != pcb or len(kinds) == 1 or not kinds.keys() & {"NET", "PAD_NET"}:
                continue
            active = self.on(pcb, key)
            related = tuple(kinds[kind] for kind in sorted(kinds) if kind != active.kind)
            yield key, _Unknown("NET_LIFECYCLE", "同一 PCB 原生行键曾跨图元类别；不能作为独立网证据",
                                active, related)

    def check_copper_lifecycles(self, pcb):
        for _, issue in self.copper_lifecycle_issues(pcb):
            raise issue

    def copper_lifecycle_issues(self, pcb):
        # The admitted reader has already checked framing, scope and tickets.
        # Its latest-row projection cannot erase a LINE/VIA identity conflict.
        for (document, key), kinds in sorted(self.board_kinds.items()):
            if document != pcb or not {"LINE", "VIA"} <= kinds.keys():
                continue
            active = self.on(pcb, key)
            if active.kind in ("LINE", "VIA"):
                first, other = active, kinds["VIA" if active.kind == "LINE" else "LINE"]
            else:
                # Another latest kind cannot serve as either copper witness.
                first, other = kinds["LINE"], kinds["VIA"]
            yield key, _Unknown("COPPER_LIFECYCLE", "同一 PCB 原生行键曾跨走线与通孔类别；铜对象身份不明",
                                first, (other,))


def _check_records(records, libraries, origins, pcb):
    def checked(check, rows, items, local_sample, document, code, message):
        try:
            check(rows)
            return
        except _NATIVE_ERRORS:
            # Reuse the very same classifier on active rows to locate the
            # blocker. Keep each document's own layers, never PCB fallback.
            for key, sample in items:
                try:
                    check(local_sample(key, sample))
                except _NATIVE_ERRORS:
                    raise _Unknown(code, message, origins.on(document, key)) from None
            raise _Unknown(code, message, origins.on(document)) from None

    pcb_items = [(key, (kind, body)) for kind, group in records.items() for key, body in group.items()
                 if kind != "LAYER"]

    def main_sample(key, item):
        kind, body = item
        return {"LAYER": records["LAYER"], kind: {key: body}}

    checked(build_routing._check_pcb_records, records, pcb_items, main_sample, pcb,
            "PCB_OBJECT_UNKNOWN", "板面原生图元或指令未获现有判据支持")

    for uid, definition in libraries.items():
        layers = {key: pair for key, pair in definition.items() if pair[0] == "LAYER"}
        for key, (_, layer) in layers.items():
            try:
                build_routing._layer_evidence({key: layer})
            except _NATIVE_ERRORS:
                raise _Unknown("FOOTPRINT_LAYER", "库内层身份或启用证据不符", origins.on(uid, key)) from None
        checked(lambda subset: build_routing._check_footprint_records(subset, uid), definition, definition.items(),
                lambda key, item: {**layers, key: item}, uid, "FOOTPRINT_OBJECT_UNKNOWN",
                "嵌入封装图元未获现有判据支持；不使用主板层替代库内层证据")


def _layer_and_frame(records, outline, origins, pcb):
    for kind in ("LAYER", "LAYER_PHYS"):
        for key, body in records[kind].items():
            try:
                layer = native_poses._layer_number(key, kind, body)
                if kind == "LAYER":
                    role, enabled = native_poses._text(body["layerType"]), body["use"]
                    expected = native_poses._ROLES.get(layer)
                    if (type(enabled) is not bool
                            or (expected is not None and (not enabled or role != expected))
                            or (enabled and role in native_poses._COPPER and role != expected)
                            or (15 <= layer <= 46 and role not in ("SIGNAL", "PLANE"))):
                        raise ValueError
                elif type(body["zIndex"]) is not int or body.keys() - native_poses._LAYER_PHYS_FIELDS:
                    raise ValueError
            except _NATIVE_ERRORS:
                raise _Unknown("LAYER_EVIDENCE", "原生层身份、角色或启用证据不符",
                               origins.on(pcb, key)) from None
    try:
        native_poses._layers(records)
    except _NATIVE_ERRORS:
        related = [origins.on(pcb, k) for kind in ("LAYER_PHYS", "LAYER") for k in records[kind]]
        raise _Unknown("LAYER_STACK", "不能证明 T=1、B=2 的两层物理层号及顺序",
                       origins.on(pcb), related) from None

    edges = [(key, row) for key, row in records["POLY"].items() if row.get("polyType") == "BOARD_OUTLINE"]
    try:
        frame = native_pour._board_rect(records, outline)
        # The existing builder frame consumer also requires the native R form.
        if not edges or edges[0][1]["path"][0] != "R":
            raise ValueError
        return frame
    except _NATIVE_ERRORS:
        related = [origins.on(pcb, key) for key, _ in edges]
        at = related[0] if len(related) == 1 else origins.on(pcb)
        raise _Unknown("BOARD_OUTLINE", "不能证明唯一的原生矩形板框及独立尺寸", at, related) from None


def _simple_captured_copper_fields(kind, row, coords, sizes):
    # Only the documented straight LINE / NORMAL VIA body, including inert
    # editor metadata. Unknown payload fields cannot be treated as inert:
    # https://prodocs.easyeda.com/en/format/primitives/pcb/line/
    # https://prodocs.lceda.cn/en/format/primitives/pcb/via/
    def number(value):
        return type(value) is int or type(value) is Decimal and value.is_finite()

    fields = {*coords, *sizes, "netName", "groupId", "partitionId", "locked", "zIndex"}
    if kind == "LINE":
        fields.add("layerId")
    else:
        fields.update(("viaType", "ruleName", "unusedInnerLayers", "propagationDelay",
                       "topSolderExpansion", "bottomSolderExpansion"))
        if (row.get("ruleName") not in (None, "") or row.get("unusedInnerLayers") not in (None, [])
                or any(row.get(key) is not None and not number(row[key])
                       for key in ("topSolderExpansion", "bottomSolderExpansion"))
                or ("propagationDelay" in row and not number(row["propagationDelay"]))):
            return False
    group = row.get("groupId")
    return (not row.keys() - fields
            and (group in (None, "", "0") or type(group) is int and group == 0)
            and row.get("partitionId") in (None, "")
            and ("locked" not in row or type(row["locked"]) is bool)
            and (row.get("zIndex") is None or number(row["zIndex"])))


def _native_shapes(records, origins, pcb, frame, *, captured=None, retain_outside_for_edge=False):
    # Routed shapes in this scope are candidates, not proved clear copper.
    # Only the separate finite edge checker keeps supported outside inputs;
    # the default stage and clearance-inputs coverage still withhold them.
    if retain_outside_for_edge and captured is None:
        raise ValueError("outside geometry requires the explicit captured edge intake")
    copper = []
    for kind, coords, sizes in (
        ("LINE", ("startX", "startY", "endX", "endY"), ("width",)),
        ("VIA", ("centerX", "centerY"), ("holeDiameter", "viaDiameter")),
    ):
        for key, row in records[kind].items():
            # Check before discarding a nominal decorative LINE: an unknown
            # layer override could change whether it belongs in this input set.
            if captured is not None and not _simple_captured_copper_fields(kind, row, coords, sizes):
                raise _Unknown("COPPER_INPUT_FIELDS_UNVERIFIED",
                               "原生走线或通孔的作用域、层或载荷字段不在已核支持范围",
                               origins.on(pcb, key))
            if kind == "LINE" and row.get("layerId") not in build_routing._COPPER:
                continue  # the own-layer silk gate checked it
            try:
                location = tuple(build_routing._number(row[v]) for v in coords)
                scale = tuple(build_routing._number(row[v]) for v in sizes)
                if (min(scale) <= 0 or kind == "VIA" and scale[1] <= scale[0]
                        or kind == "LINE" and location[:2] == location[2:]):
                    raise ValueError
            except _NATIVE_ERRORS:
                raise _Unknown("COPPER_GEOMETRY", "现有走线或通孔没有受支持的原生几何",
                               origins.on(pcb, key)) from None
            try:
                name = native_poses._text(row["netName"])
            except _NATIVE_ERRORS:
                raise _Unknown("COPPER_NET", "现有走线或通孔没有明确的原生网名；不能判定网归属",
                               origins.on(pcb, key)) from None
            if not retain_outside_for_edge and any(
                    not (frame[0] <= x <= frame[2] and frame[1] <= y <= frame[3])
                    for x, y in zip(location[::2], location[1::2])):
                raise _Unknown("COPPER_BOUNDARY", "现有走线端点或通孔中心不属于该原生板框",
                               origins.on(pcb, key))
            copper.append((key, name))
            if captured is not None:
                at = origins.on(pcb, key)
                if at.line is None or (at.kind, at.object_id) != (kind, key):
                    raise _Unknown("COPPER_SOURCE_UNVERIFIED", "铜输入缺少生效的保存原行", at)
                row_out = dict(kind=kind, object_id=key, net_name=name, source=asdict(at))
                coordinates, dimensions = tuple(map(str, location)), tuple(map(str, scale))
                if kind == "LINE":
                    row_out.update(native_layer=row["layerId"], width_mil=dimensions[0],
                                   points_mil=[list(coordinates[:2]), list(coordinates[2:])])
                else:
                    # _check_records and _layer_and_frame prove an ordinary
                    # THROUGH VIA on the supported native top/bottom stack.
                    row_out.update(native_layers=[1, 2], at_mil=list(coordinates),
                                   drill_diameter_mil=dimensions[0], outer_diameter_mil=dimensions[1])
                captured.append(row_out)
    return copper


_NET_FLAGS = ("retLine", "isPositiveNet")
_NET_LABELS = ("netType", "differentialName", "equalLengthGroupName")
_NET_FIELDS = {*_NET_FLAGS, *_NET_LABELS, "specialColor"}


def _net_declaration(key, body):
    # TNet fields: https://prodocs.lceda.cn/en/format/primitives/pcb/net/
    # Retain already supported sparse declarations; still require recognized
    # payload evidence and the published value type for every supplied setting.
    # Legacy empty association slots are checked by _check_pcb_records.
    ident = board.decode(key)
    color = body.get("specialColor")
    if (type(ident) is not list or len(ident) != 2 or ident[0] != "NET"
            or not body.keys() & _NET_FIELDS
            or any(k in body and type(body[k]) is not bool for k in _NET_FLAGS)
            or any(body.get(k) is not None and type(body[k]) is not str for k in _NET_LABELS)
            or (color is not None and
                (type(color) is not str or not re.fullmatch(r"(?:#[0-9A-Fa-f]{6})?", color)))):
        raise ValueError
    return "" if ident[1] == "" else native_poses._text(ident[1])


def _copper_net_evidence(records, copper, pad_nets, origins, pcb):
    # The active PCB NET id is a declaration, not a connection. An independently
    # bound PAD_NET can witness the same name even when the NET table is partial.
    # Neither LINE nor VIA is a source for itself or other copper on that net.
    declared = {}
    for key in sorted(records["NET"]):
        try:
            name = _net_declaration(key, records["NET"][key])
        except _NATIVE_ERRORS:
            raise _Unknown("NET_EVIDENCE", "PCB NET 声明的原生网身份或设置值无效",
                           origins.on(pcb, key)) from None
        if name:  # default/no-net settings do not witness a named net
            declared[name] = origins.on(pcb, key)
    used = set()
    for key, name in copper:
        if name not in declared and name not in pad_nets:
            raise _Unknown("COPPER_NET_UNPROVEN", "现有走线或通孔网名未由本板有效 NET 或已绑定 PAD_NET 独立证实",
                           origins.on(pcb, key))
        used.add(name)
    return [{"net_name": name, "witnesses": [asdict(group[name]) for group in (declared, pad_nets) if name in group]}
            for name in sorted(used)]


def _template(library, layer, uid, origins):
    try:
        pads = build_routing._template(library, layer)
        if pads:
            return pads
    except _NATIVE_ERRORS:
        pass
    canvas = {k: v for k, v in library.items() if v[0] == "CANVAS"}
    at = origins.on(uid, next(reversed(canvas), None))
    if len(canvas) == 1:
        try:
            build_routing._template(canvas, layer)
        except _NATIVE_ERRORS:
            pass
        else:
            seen = set()
            for key, (kind, body) in library.items():
                if kind != "PAD":
                    continue
                try:
                    single = build_routing._template({**canvas, key: (kind, body)}, layer)
                    if not single or seen.intersection(single):
                        raise ValueError
                    seen.update(single)
                except _NATIVE_ERRORS:
                    at = origins.on(uid, key)
                    break
    raise _Unknown("FOOTPRINT_PAD", "封装原点、脚号或同面矩形焊盘不受支持", at)


def _placed_rectangle(body, geometry):
    with localcontext() as context:
        context.prec = 48
        context.traps[Inexact] = True
        x, y, w, h = build_routing._placed(body, geometry)
        return (x, y, w, h), (x-w/2, y-h/2, x+w/2, y+h/2)


def _inside_pad(body, geometry, frame, origins, pcb, owner, footprint, local):
    try:
        placed, bounds = _placed_rectangle(body, geometry)
        if not native_pour._inside(bounds, frame):
            raise ValueError
        return placed
    except _NATIVE_ERRORS:
        raise _Unknown("PAD_BOUNDARY", "按本板实例位姿关联的矩形焊盘不能确认为板框内",
                       origins.on(pcb, owner), (origins.on(footprint, local),)) from None


def _embedded_pad_roster(library, layer, uid, origins):
    """Only literal identity and saved face, never a claim about pad shape."""
    pins = {}
    for local, (kind, body) in library.items():
        if kind != "PAD":
            continue
        try:
            pin = native_poses._text(body["num"])
            native_poses._text(local)
            if (pin in pins or type(body["layerId"]) is not int or body["layerId"] != layer
                    or body.get("partitionId")):
                raise ValueError
            pins[pin] = local, None
        except _NATIVE_ERRORS:
            raise _Unknown("FOOTPRINT_PAD_IDENTITY", "嵌入 PAD 的原样脚号、局部对象或面不明确",
                           origins.on(uid, local)) from None
    if not pins:
        raise _Unknown("FOOTPRINT_PAD_IDENTITY", "没有活跃的嵌入 PAD 记录", origins.on(uid))
    return pins


def _associations(records, libraries, origins, pcb, frame, *, captured=None, missing=None):
    components = records["COMPONENT"]
    if not components:
        raise _Unknown("COMPONENT_SCOPE", "没有可核对关联的原生实例", origins.on(pcb))
    scoped = {"Footprint", "Device", "Unique ID", "Designator"}
    keys = {key for rows in records.values() for key in rows}
    attrs = {key: {} for key in components}
    for key, row in records["ATTR"].items():
        parent, field = row.get("parentId"), row.get("key")
        try:
            if not isinstance(field, str) or not field:
                raise ValueError
            if parent in (None, "", "$$root") and field not in scoped:
                continue
            owner = board.normalized(native_poses._text(parent))
            if owner not in keys or field in scoped and owner not in components:
                raise ValueError
            if field in ("Footprint", "Device"):
                if field in attrs[owner]:
                    raise ValueError
                attrs[owner][field] = row["value"], key
        except _NATIVE_ERRORS:
            raise _Unknown("ATTR_OWNER", "外置属性未唯一绑定到本板文档中的原生宿主",
                           origins.on(pcb, key)) from None

    owners, footprints = {}, {}
    devices = {uid for uid, loc in origins.headers.items() if loc.domain == "DEVICE"}
    for key, body in components.items():
        fields = attrs[key]
        try:
            native, layer = body["attrs"], body["layerId"]
            if (type(native) is not dict or type(layer) is not int or layer not in native_poses._ROLES
                    or body.get("pinSwap") or body.get("layerIdReplacements") or body.get("partitionId")
                    or native.get("Footprints") or native.get("Reuse Block")
                    or any(body.get(k, False) is not False for k in ("mirror", "isMirror"))):
                raise ValueError
            for axis in ("x", "y"):
                build_routing._number(body[axis])
            if captured is None:
                build_routing._quarter(body["angle"])  # Legacy stage needs placed geometry.
            else:
                build_routing._number(body["angle"])  # A literal link needs no axis alignment.
        except _NATIVE_ERRORS:
            raise _Unknown("COMPONENT_SCOPE", "实例缺少同面坐标/层证据或含未支持覆写",
                           origins.on(pcb, key)) from None
        supplied = {k: v[0] for k, v in fields.items()}
        for field, known in (("Footprint", libraries), ("Device", devices)):
            if field == "Device" and field not in native and field not in supplied:
                continue  # do not make DEVICE a new requirement for every instance
            try:
                uid = native_poses._saved_field(native, supplied, field)
                if uid not in known:
                    raise ValueError
            except _NATIVE_ERRORS:
                source_key = fields[field][1] if field in fields else key
                raise _Unknown("COMPONENT_LIBRARY", f"实例的 {field} 未唯一绑定本文件对应库域",
                               origins.on(pcb, source_key)) from None
            if field == "Footprint":
                template = _template if captured is None else _embedded_pad_roster
                pads = template(libraries[uid], layer, uid, origins)
                if frame is not None:
                    for local_id, geometry in pads.values():
                        _inside_pad(body, geometry, frame, origins, pcb, key, uid, local_id)
                owners[key], footprints[key] = pads, uid
    actual, pad_nets = set(), {}
    for key, row in records["PAD_NET"].items():
        try:
            tag, owner, pin, local = board.decode(key)
            if (tag != "PAD_NET" or any(type(v) is not str for v in (owner, pin, local))
                    or row.get("partitionId") or row.keys() - {
                        "padNet", "padLen", "propagationDelay", "partitionId", "attrsMap"}
                    or type(row.get("padNet")) is not str or (owner, pin) in actual
                    or owners[owner][pin][0] != local):
                raise ValueError
        except _NATIVE_ERRORS:
            raise _Unknown("PAD_NET_OWNER", "PAD_NET 未唯一绑定本板组件及其封装中的精确字符串脚号、局部焊盘",
                           origins.on(pcb, key)) from None
        actual.add((owner, pin))
        if captured is not None:
            captured.append((owner, pin, local, key, footprints[owner], row["padNet"]))
        if row["padNet"]:
            try:
                name = native_poses._text(row["padNet"])
            except _NATIVE_ERRORS:
                raise _Unknown("PAD_NET_EVIDENCE", "已绑定焊盘没有明确的原生网名",
                               origins.on(pcb, key)) from None
            if name not in pad_nets or key < pad_nets[name]:
                pad_nets[name] = key
    for owner, items in owners.items():
        for pin, (local, _) in items.items():
            if (owner, pin) in actual:
                continue
            if missing is None:
                raise _Unknown("PAD_NET_COVERAGE", "本板 PAD_NET 未覆盖当前封装的物理端点；不能从设计补齐",
                               origins.on(pcb, owner))
            missing.append((owner, pin, local, footprints[owner]))
    return len(owners), len(actual), {name: origins.on(pcb, key) for name, key in pad_nets.items()}


def _captured_native_records(raw, entry, board_path, entry_path):
    try:
        document = native_poses._object(entry)
        pcbs = document["profile"]["pcbs"]
        if document["format"] != "folder" or type(pcbs) not in (list, dict) or len(pcbs) != 1:
            raise ValueError
        pcb = native_poses._text(next(iter(pcbs)))
    except _NATIVE_ERRORS:
        raise _Unknown("PROJECT_ENTRY", "入口未声明唯一的原生 PCB 身份", _At(entry_path)) from None
    try:
        origins = _Origins(raw, board_path)
    except UnicodeError:
        raise _Unknown("NATIVE_RECORD", "板文件不是受支持的 UTF-8", _At(board_path)) from None
    try:
        saved = native_poses._read_saved(raw, pcb)
        records = saved.project(poses=False)
    except _NATIVE_ERRORS as exc:
        match = re.match(r"PCB 第 (\d+) 行", str(exc))
        at = origins.lines.get(int(match[1]), _At(board_path)) if match else _At(board_path)
        raise _Unknown("NATIVE_RECORD", "原生记录、文档域或版本归属不受现有保存解析器支持", at) from None
    return pcb, origins, records


def _captured_footprints(raw, pcb, origins):
    try:
        return build_routing._footprints(raw)
    except _NATIVE_ERRORS:
        raise _Unknown("FOOTPRINT_DOMAIN", "独立封装解析没有得到受支持的同版原生记录", origins.on(pcb)) from None


def _inspect(raw, entry, board_path, entry_path, outline, report):
    pcb, origins, records = _captured_native_records(raw, entry, board_path, entry_path)

    boundaries, filled = len(records["POUR"]), len(records["POURED"])
    if boundaries or filled:
        kind = "POURED" if filled else "POUR"
        report["ground"] = dict(status="EXISTING_UNVERIFIED", boundaries=boundaries, filled=filled)
        raise _Unknown("EXISTING_FILL" if filled else "EXISTING_BOUNDARY",
                       "已存在实铺记录，不能以待生成地铜代替同版保存/重开实证" if filled else
                       "已存在覆铜边界或指令，不是本次尚未生成的实铺",
                       origins.on(pcb, next(iter(records[kind]))))
    report["ground"] = dict(status="NOT_GENERATED_IN_STAGE", boundaries=0, filled=0)
    frame = _layer_and_frame(records, outline, origins, pcb)
    libraries = _captured_footprints(raw, pcb, origins)
    _check_records(records, libraries, origins, pcb)
    origins.check_net_lifecycles(pcb)
    origins.check_copper_lifecycles(pcb)
    copper = _native_shapes(records, origins, pcb, frame)
    components, pads, pad_nets = _associations(records, libraries, origins, pcb, frame)
    report["copper_net_evidence"] = _copper_net_evidence(records, copper, pad_nets, origins, pcb)
    report["coverage"] = dict(components=components, linked_pads=pads, library_footprints=len(libraries))


def _format_mil(number):
    # The existing native and placement readers use exact decimal coordinates.
    ratio = Fraction(number)
    with localcontext() as ctx:
        ctx.prec = 96
        ctx.traps[Inexact] = True
        value = Decimal(ratio.numerator) / Decimal(ratio.denominator)
    return format(value, "f")


def _frame_comparison(records, outline, origins, pcb):
    result = dict(state="UNVERIFIED", scope="independent_native_rectangle_mil", issues=[])
    if outline is None:
        return result, None
    edges = [(key, row) for key, row in records["POLY"].items() if row.get("polyType") == "BOARD_OUTLINE"]
    related = [origins.on(pcb, key) for key, _ in edges]
    at = related[0] if len(related) == 1 else origins.on(pcb)
    try:
        if len(edges) != 1 or at.line is None or edges[0][1]["path"][0] != "R":
            raise ValueError
        frame = native_pour._board_rect(records, outline)
    except _NATIVE_ERRORS as error:
        # _board_rect reaches this diagnostic only after validating the native
        # rectangle and the active outline layer. Its stage contract includes
        # origin zero, but the held outline JSON provides only width/height.
        if type(error) is ValueError and str(error) == "保存 PCB 板框与独立板框尺寸不符":
            native = native_pour._rect([edges[0][1]["path"]])
            size = native[2] - native[0], native[3] - native[1]
            expected = tuple(map(native_pour._number, (outline["width"], outline["height"])))
            result.update(observed_bounds_mil=tuple(map(_format_mil, native)),
                          observed_size_mil=tuple(map(_format_mil, size)),
                          expected_size_mil=tuple(map(_format_mil, expected)), location=asdict(at))
            if size != expected:
                result["state"] = "MISMATCH"
                issue = _Unknown("BOARD_OUTLINE_DIMENSIONS_MISMATCH", "保存矩形的宽或高确切不同于独立尺寸", at).issue
            else:
                issue = _Unknown("BOARD_OUTLINE_ORIGIN_UNVERIFIED",
                                 "保存矩形尺寸相同；没有独立来源证明平移后的板框原点", at).issue
        else:
            issue = _Unknown("BOARD_OUTLINE", "不能证明有原行支持的唯一原生矩形板框", at, related).issue
        result["issues"].append(dict(issue, state=result["state"]))
        return result, None
    size = tuple(map(_format_mil, (frame[2]-frame[0], frame[3]-frame[1])))
    result.update(state="MATCH", observed_bounds_mil=tuple(map(_format_mil, frame)),
                  observed_size_mil=size, expected_size_mil=size, location=asdict(at))
    return result, frame


def _rectangle_comparison(records, libraries, origins, pcb, outline, frame, captured, missing, rows):
    result = dict(state="UNVERIFIED", scope="saved_axis_aligned_pad_rectangles_inside_board_not_clearance",
                  issues=[], items=[], coverage=None, worst_known=None)
    if frame is None:
        issue = _Unknown("BOUND_BOARD_FRAME_REQUIRED", "需要与独立板框精确匹配；不由本地焊盘反推板框",
                         origins.on(pcb)).issue
        result["issues"].append(dict(issue, state="UNVERIFIED"))
        return result
    try:
        _layer_and_frame(records, outline, origins, pcb)
    except _Unknown as error:
        result["issues"].append(dict(error.issue, state="UNVERIFIED"))
        return result

    issues = result["issues"]
    placements = {(r["owner_id"], r["pin"]): r for r in rows}
    bounds = tuple(map(Fraction, frame))
    labels = ("left", "bottom", "right", "top")
    nearest = []
    memo = {}
    canvases = {}

    def located(code, message, state, owner, pin, local, footprint, *, is_pad=False):
        component, pad = origins.on(pcb, owner), origins.on(footprint, local)
        where = pad if is_pad else component
        related = tuple(source for source in (component, pad) if source != where)
        return dict(_Unknown(code, message, where, related).issue, state=state,
                    owner_id=owner, pin=pin, local_pad_id=local)

    for owner, pin, local, footprint in sorted(missing):
        issues.append(located("PAD_NET_COVERAGE", "本版缺该原脚的 PAD_NET；不能从封装或设计代填",
                              "UNVERIFIED", owner, pin, local, footprint))
    for owner, pin, local, _, footprint, _ in sorted(captured):
        body = records["COMPONENT"][owner]
        try:
            build_routing._quarter(body["angle"])
        except _NATIVE_ERRORS:
            issues.append(located("PAD_PLACEMENT_ROTATION_UNVERIFIED", "实例角度不支持轴对齐矩形铜形",
                                  "UNVERIFIED", owner, pin, local, footprint))
            continue
        key = footprint, body["layerId"], local
        if key not in memo:
            library = libraries[footprint]
            if footprint not in canvases:
                canvases[footprint] = {name: value for name, value in library.items() if value[0] == "CANVAS"}
            section = canvases[footprint] | {local: library[local]}
            try:
                memo[key] = _template(section, body["layerId"], footprint, origins)[pin][1], None
            except _Unknown as error:
                memo[key] = None, error
        geometry, error = memo[key]
        if error is not None:
            issue = error.issue
            # Missing/unsupported CANVAS affects this pad; retain its known
            # physical source alongside that actual blocking row.
            pad = asdict(origins.on(footprint, local))
            cause = dict(issue, state="UNVERIFIED", owner_id=owner, pin=pin, local_pad_id=local)
            if cause["location"] != pad:
                cause["related"] = [*cause.get("related", []), pad]
            issues.append(cause)
            continue
        try:
            (x, y, w, h), rectangle = _placed_rectangle(body, geometry)
            lo_x, lo_y, hi_x, hi_y = map(Fraction, rectangle)
            distances = lo_x - bounds[0], lo_y - bounds[1], bounds[2] - hi_x, bounds[3] - hi_y
            index = min(range(4), key=distances.__getitem__)
            margin = distances[index]
            ok = native_pour._inside(rectangle, frame)
            row = placements[owner, pin]
            measured = {key: row[key] for key in ("owner_id", "uid", "designator", "pin", "local_pad_id",
                                                  "native_layer", "component_source", "pad_net_source", "pad_source")}
            measured.update(state="MATCH" if ok else "MISMATCH", center_mil=tuple(map(_format_mil, (x, y))),
                            size_mil=tuple(map(_format_mil, (w, h))), bounds_mil=tuple(map(_format_mil, rectangle)),
                            minimum_margin_mil=_format_mil(margin), nearest_edge=labels[index])
        except _NATIVE_ERRORS:
            issues.append(located("PAD_RECTANGLE_UNVERIFIED", "保存焊盘无可核的精确展开矩形",
                                  "UNVERIFIED", owner, pin, local, footprint, is_pad=True))
            continue
        result["items"].append(measured)
        nearest.append((margin, measured))
        if not ok:
            issues.append(dict(located("PAD_RECTANGLE_OUTSIDE_FRAME", "保存焊盘铜矩形越出独立同版板框",
                                      "MISMATCH", owner, pin, local, footprint, is_pad=True),
                               uid=measured["uid"], minimum_margin_mil=measured["minimum_margin_mil"],
                               nearest_edge=measured["nearest_edge"]))
    checked = len(result["items"])
    total = len(captured) + len(missing)
    outside = sum(row["state"] == "MISMATCH" for row in result["items"])
    result["coverage"] = dict(total=total, checked=checked, inside=checked-outside,
                              outside=outside, unverified=total-checked)
    if nearest:
        _, result["worst_known"] = min(nearest, key=lambda item: item[0])
    result["state"] = "MISMATCH" if outside else "MATCH" if checked and checked == total else "UNVERIFIED"
    return result


def _captured_pads(raw, entry, board_path, entry_path, expected_pcb, outline, report, *, compare=(),
                   partial_assignments=False):
    """Reuse stage validators, without a directory or a mandatory outline."""
    pcb, origins, records = _captured_native_records(raw, entry, board_path, entry_path)
    if pcb != expected_pcb:
        raise _Unknown("PROJECT_ENTRY", "捕获的 PCB 身份与原入口声明不符", _At(entry_path))
    strict_frame = None
    if compare:
        frame_comparison, strict_frame = _frame_comparison(records, outline, origins, pcb)
        if "board_frame" in compare:
            report["comparisons"]["board_frame"] = frame_comparison
        if strict_frame is not None:
            report["board_frame"] = dict(state="MATCH", scope="independent_native_rectangle_mil")
    libraries = _captured_footprints(raw, pcb, origins)
    _check_records(records, libraries, origins, pcb)
    origins.check_net_lifecycles(pcb)
    origins.check_copper_lifecycles(pcb)
    captured = []
    missing = [] if partial_assignments or "rectangular_copper" in compare else None
    _associations(records, libraries, origins, pcb, None, captured=captured, missing=missing)
    if not captured and not missing:
        raise _Unknown("PAD_NET_COVERAGE", "没有可核对的非空原生焊盘关联", origins.on(pcb))
    # UID/ref are optional disclosures, never inferred from the local owner
    # key or from a view. Unproven global identities do not erase local links.
    identities = {}
    try:
        instances = native_poses._saved_components(records)
    except _NATIVE_ERRORS:
        issue = _Unknown("SAVED_COMPONENT_IDENTITY_UNVERIFIED",
                         "未能独立确认全板保存的 UID 和显示位号", origins.on(pcb)).issue
        report["gaps"].append(dict(issue, scope="assignments", blocks_scope=False))
    else:
        identities = {key: (uid, ref) for ref, (uid, key, _) in instances.items()}

    rows = []
    for owner, pin, local, key, footprint, name in sorted(captured):
        uid, ref = identities.get(owner, (None, None))
        rows.append(dict(owner_id=owner, uid=uid, designator=ref, pin=pin, local_pad_id=local,
                         footprint=footprint, pcb_pad_net=name, native_layer=records["COMPONENT"][owner]["layerId"],
                         component_source=asdict(origins.on(pcb, owner)),
                         pad_net_source=asdict(origins.on(pcb, key)),
                         footprint_source=asdict(origins.on(footprint)),
                         pad_source=asdict(origins.on(footprint, local))))
    if missing and not partial_assignments:
        # A separate geometry request must not alter the published local
        # all-or-withheld association view. Proven rows stay in this call for
        # the independent rectangle comparison below.
        owner, _, _, _ = missing[0]
        issue = _Unknown("PAD_NET_COVERAGE", "本板 PAD_NET 未覆盖当前封装的物理端点；不能从设计补齐",
                         origins.on(pcb, owner)).issue
        report["gaps"].append(dict(issue, scope="assignments"))
    else:
        report["assignments"] = dict(state="UNVERIFIED" if missing else "OBSERVED", items=rows)
        if missing:
            report["assignments"]["issues"] = [
                dict(_Unknown("PAD_NET_COVERAGE", "当前原脚缺独立保存的 PAD_NET", origins.on(pcb, owner),
                              (origins.on(footprint, local),)).issue, state="UNVERIFIED", pin=pin, owner_id=owner)
                for owner, pin, local, footprint in sorted(missing)
            ]
        report["status"] = report["assignments"]["state"]
    if compare:
        if "rectangular_copper" in compare:
            copper = _rectangle_comparison(records, libraries, origins, pcb, outline, strict_frame,
                                           captured, missing, rows)
            if strict_frame is None and frame_comparison["issues"]:
                # An actual nonmatching/unsupported outline identifies the
                # dependency but does not imply any copper verdict.
                cause = frame_comparison["issues"][0]
                copper["issues"][0].update(location=cause["location"], frame_cause=cause["code"])
            report["comparisons"]["rectangular_copper"] = copper
            if copper["state"] == "MATCH":
                report["rectangular_copper"] = dict(state="OBSERVED", items=copper["items"], scope=copper["scope"])
        return
    if outline is None or missing:
        return
    frame = _layer_and_frame(records, outline, origins, pcb)
    report["board_frame"] = dict(state="MATCH", scope="independent_native_rectangle_mil")
    rectangles, checked_templates, checked_owners = [], {}, set()
    for owner, pin, local, key, footprint, _ in sorted(captured):
        body = records["COMPONENT"][owner]
        if owner not in checked_owners:
            try:
                build_routing._quarter(body["angle"])
            except _NATIVE_ERRORS:
                raise _Unknown("PAD_PLACEMENT_ROTATION_UNVERIFIED",
                               "实例角度超出现有轴对齐矩形铜形范围；保留本地焊盘关联",
                               origins.on(pcb, owner)) from None
            checked_owners.add(owner)
        template_key = footprint, body["layerId"]
        if template_key not in checked_templates:
            checked_templates[template_key] = _template(libraries[footprint], body["layerId"], footprint, origins)
        _, geometry = checked_templates[template_key][pin]
        x, y, w, h = _inside_pad(body, geometry, frame, origins, pcb, owner, footprint, local)
        rectangles.append(dict(owner_id=owner, pin=pin, local_pad_id=local, center_mil=(str(x), str(y)),
                               size_mil=(str(w), str(h)), native_layer=body["layerId"],
                               component_source=asdict(origins.on(pcb, owner)),
                               pad_net_source=asdict(origins.on(pcb, key)),
                               pad_source=asdict(origins.on(footprint, local))))
    report["rectangular_copper"] = dict(state="OBSERVED", items=rectangles,
                                       scope="saved_template_rectangles_inside_bound_frame_not_clearance")


def preflight(stage, *, outline):
    """Inspect only the explicit stage directory and its caller-held outline.

    The outline supplies independent width/height in mil. SUPPORTED only
    recognizes this native representation and its local associations. Net
    witnesses confirm a native name, not connectivity or clearance. This
    neither grants writes nor accepts the physical board. UNKNOWN reports a
    first blocker, not exhaustive diagnostics.
    """
    report = dict(status="UNKNOWN", scope="native_pcb_stage", unverified=list(_UNVERIFIED))
    try:
        root = Path(stage)
        try:
            outline = {k: outline[k] for k in ("width", "height")}
            if min(map(native_pour._number, outline.values())) <= 0:
                raise ValueError
        except _NATIVE_ERRORS:
            raise _Unknown("OUTLINE_INPUT", "需要独立声明的正板宽与高（mil）") from None
        shape = _inputs(root)
        identity, pcb_path, entry_path = shape
        raw, entry = _read(root, pcb_path, identity), _read(root, entry_path, identity)
        report["sources"] = {key: sha256(data).hexdigest() for key, data in ((pcb_path, raw), (entry_path, entry))}
        issue = None
        try:
            _inspect(raw, entry, pcb_path, entry_path, outline, report)
        except _Unknown as exc:
            issue = exc.issue
        try:
            if (_inputs(root) != shape or _read(root, pcb_path, identity) != raw
                    or _read(root, entry_path, identity) != entry
                    or _inputs(root) != shape):
                raise ValueError
        except (OSError, ValueError):
            report.pop("coverage", None)
            report.pop("ground", None)
            report.pop("copper_net_evidence", None)
            raise _Unknown("STAGE_DRIFT", "读取前后的 stage 路径、入口或板文件原字节不一致",
                           _At(pcb_path)) from None
        if issue is None:
            report["status"] = "SUPPORTED"
        else:
            report["issue"] = issue
    except _Unknown as exc:
        report["issue"] = exc.issue
    except (OSError, ValueError, TypeError, RecursionError):
        report["issue"] = _Unknown("STAGE_READ", "stage 输入不可读或不在受支持的文件作用域内").issue
    return report
