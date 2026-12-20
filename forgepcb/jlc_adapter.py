"""嘉立创专业版静态文件夹工程，R05b-read-02 窄只读投影。

示例：entry = artifact(Path("项目.eprj3"))
reader = StaticJLC(binding, (artifact(pcb_path), artifact(page_bytes, location="页.esch2")))
obs = adapters.read(reader, entry, GEOMETRY, project_id="...", revision="...")
仅 obs.status == "READ" 的 logical 可交 identity_history.Revision；父版、代次及
Binding（编辑器版本、工程、修订、原件摘要、观测基、可信引脚清单摘要）
由调用方独立核实，文件头
client 是票据来源，不是版本。不要用待验数据给自己签发来源证明。

限单 PCB、扁平页、每个具名网一个稳定 WIRE，按显式 Unique ID 对齐，脚来自
PCB PAD_NET 并逐脚比对独立预期清单；并非独立重建原理图电气连接。
LOGICAL 中有明确同页当代 WIRE 的 LINE 只保留原行，不以线段位置推网。
默认 StaticJLC 不解释库文档、协同编辑和多板。显式 CompositeJLC（路径入口
composite=True）另支持单 PCB 与内嵌 DEVICE 的窄只读几何；DEVICE 只保留有据
META，不解析其引用或将库数据补作板上事实。逻辑及原来的单文档行为不变。
几何仅单矩形板框、铜层与装配姿态；其余图元保留并阻断。
逻辑入口：向 StaticJLC 提供原始独立清单 Artifact（read_paths 用
pin_inventory_path），并在 Binding.pin_inventory_sha256 提供事先可信的摘要。
JSON 根字段为 format="forgepcb-jlc-pin-inventory-v1"、project_id、revision、
components（条目含 native_id、package、原始字符串 pins 列表）。清单必须完整
覆盖该版组件，不接受引用回本次 native 的证据。SCH 同文档键删除再建时，
v1 不证明归属；可用 v2（format="forgepcb-jlc-pin-inventory-v2"，新增
schematic_generations）提供独立审核的当代原理图、属性和 PCB 端点绑定摘要。
v2 可选 schematic_wire_generations 则为同页同键重建的 WIRE 提供独立确证，
覆盖实际 NET 属性、PCB 网及纳入逻辑的全部 PCB 脚网。该代网使用含墓碑锚
的键，不把旧的「页/键」当持续身份。未断代的 WIRE 仍用原键和原证据格式。
这里只比对 NET 属性与导出可读的 PCB 脚网，不还原原理图上每根线的引脚拓扑。
将待验原件的自报摘要事后填入 Binding、或自动重包选中的记录，不建立信任；
本模块只校验一致性，不生产或签发可信归属。
格式：https://prodocs.lceda.cn/cn/api/guide/cli.html
层厚：https://prodocs.lceda.cn/en/format/primitives/pcb/layer_phys/
画布：https://prodocs.lceda.cn/cn/format/primitives/pcb/canvas/
原理图画布：https://prodocs.lceda.cn/en/format/primitives/sch_page/canvas/
DEVICE 元数据：https://prodocs.lceda.cn/en/format/primitives/device/meta/
"""
from collections import defaultdict
from dataclasses import dataclass, replace
from decimal import Decimal, localcontext
from hashlib import sha256
import json
from pathlib import Path
import re

from . import adapters, board, identity, sch_scope
from .adapters import (Artifact, CanvasSource, Capability, Frame, Gap, NativeOutline, NativePlacement,
                       NativeView, Opaque, Profile, Quantity, RecordSource, Scope, Thickness)
from .nets import required, unique_object


LOGICAL = Scope("logical", "project", "static-folder")
GEOMETRY = Scope("geometry", "board", "static-folder")
_PROFILE = Profile("JLCEDA Pro", "4.1.128", "R05b-read-02", (
    Capability("read", LOGICAL, "SCH_PAGE/ATTR/WIRE (bounded LINE) + PCB/NET/PAD_NET + trusted pin inventory"),
    Capability("read", GEOMETRY, "PCB/LAYER/LAYER_PHYS/POLY/COMPONENT; rectangle"),
))
_COMPOSITE_PROFILE = Profile(_PROFILE.tool, _PROFILE.tool_version, "R05b-JLC-COMPOSITE", (
    Capability("read", GEOMETRY, "single PCB with scoped embedded DEVICE/META; rectangle"),
))
_DEVICE_META_FIELDS = {"title", "source", "tags", "images", "attributes"}
_DEVICE_ATTRIBUTES = {"Symbol", "Footprint", "Name", "Value", "Manufacturer",
                      "Manufacturer Part", "Description"}
_KINDS = {
    "PCB": {"CANVAS", "LAYER", "LAYER_PHYS", "POLY", "COMPONENT", "ATTR", "NET", "PAD_NET", "META"},
    "SCH_PAGE": {"CANVAS", "COMPONENT", "ATTR", "WIRE", "META"},
}
_INVALID = (KeyError, TypeError, ValueError, ArithmeticError, RecursionError)
_SCH_IDENTITY = ("Unique ID", "Designator", "Footprint")
_PCB_IDENTITY = ("Designator", "Footprint")


def artifact(source: Path | str | bytes, *, location: str | None = None) -> Artifact:
    """显式选定一个原件；不按文件名识别类型，不跟随工程内路径读取。"""
    if type(source) is bytes:
        if location is None:
            raise ValueError("字节需要原始位置")
        raw = source
    else:
        if location is not None:
            raise ValueError("路径本身就是原始位置")
        location, raw = str(source), Path(source).read_bytes()
    encoding = ("utf-16" if raw.startswith((b"\xff\xfe", b"\xfe\xff"))
                else "utf-8-sig" if raw.startswith(b"\xef\xbb\xbf") else "utf-8")
    return Artifact(location, raw, encoding)


@dataclass(frozen=True)
class Binding:
    project_id: str
    revision: str
    editor: str
    hashes: tuple[tuple[str, str], ...]  # (原始位置, SHA-256)，包括入口
    frame: Frame
    pin_inventory_sha256: str | None = None   # 独立获信的原始引脚清单文件摘要，不从待验记录生成

    def __post_init__(self):
        adapters._text(self.project_id, self.revision, self.editor)
        if type(self.frame) is not Frame or type(self.hashes) is not tuple or not self.hashes:
            raise ValueError("缺少来源或坐标系")
        for pair in self.hashes:
            adapters._pair(pair, str)
            adapters._text(*pair)
            if not re.fullmatch("[0-9a-f]{64}", pair[1]):
                raise ValueError("摘要格式错误")
        if self.pin_inventory_sha256 is not None:
            if type(self.pin_inventory_sha256) is not str or not re.fullmatch(
                    "[0-9a-f]{64}", self.pin_inventory_sha256):
                raise ValueError("引脚清单需要独立原始文件摘要")
        if len(dict(self.hashes)) != len(self.hashes):
            raise ValueError("同一原件有多份声明")


def _reject(token):
    raise ValueError(token)


def _json(text):
    return json.loads(text, parse_float=Decimal, parse_constant=_reject,
                      object_pairs_hook=unique_object)


def _object(text):
    value = _json(text)
    if type(value) is not dict:
        raise ValueError("需要 JSON 对象")
    return value


@dataclass(frozen=True)
class _Row:
    source: RecordSource
    body: dict | None
    raw: str
    header: dict


@dataclass(frozen=True)
class _WirePage:
    uuid: str
    locations: tuple[str, ...]
    devices = frozenset()

    def where(self, phase, i):
        return self.locations[i]


class _Evidence:
    def __init__(self):
        self.gaps = []
        self.opaque = []
        self.records = []
        self.canvases = []
        self.document_conflicts = []

    def document_conflict(self, reason, first, second):
        # Preserve the adapter's two legacy source gaps. The native file
        # report can present the actual pair without matching flattened rows.
        self.document_conflicts.append((reason, first, second))
        for domain, uid, where in (first, second):
            _unsupported(self, domain + "/DOCHEAD", where, uid, reason)

    def gap(self, reason, locator, uid=""):
        self.gaps.append(Gap(reason, locator, uid))

    def block(self, row, reason):
        s = row.source
        self.gap(reason, s.locator, s.native_id)
        self.opaque.append(Opaque(s.native_id, s.kind, s.locator, reason))


def _unsupported(evidence, kind, locator, uid, reason):
    evidence.gap(reason, locator, uid)
    evidence.opaque.append(Opaque(uid, kind, locator, reason))


def _device_row(row, versions, evidence):
    src, body = row.source, row.body
    # 只认可官方文档的单例 META 和显式列出的字符串属性。
    if (src.kind != "META" or src.native_id != "META"
            or (body is not None and not _plain_device_meta(body))):
        _unsupported(evidence, "DEVICE/" + src.kind, src.locator,
                     src.native_id, "unsupported_device_record")
        return
    versions[src.ticket, src.client].append(row)


def _retain_device(versions, evidence):
    # 只在本库文档内结算。历史与墓碑仍可按原行打开，不进入 PCB 生效记录表。
    latest = max(versions)
    for version, rows in sorted(versions.items()):
        for row in rows:
            src = row.source
            if len(rows) != 1:
                _unsupported(evidence, "DEVICE/META", src.locator, src.native_id,
                             "conflicting_device_ticket")
                continue
            reason = ("device_metadata_tombstone" if row.body is None else
                      "opaque_device_metadata" if version == latest else "historical_device_metadata")
            evidence.opaque.append(Opaque(src.native_id, "DEVICE/META", src.locator,
                                          reason, ("device-library",)))


def _plain_device_meta(body):
    attrs = body.get("attributes")
    return (body.keys() <= _DEVICE_META_FIELDS and type(attrs) is dict
            and attrs.keys() <= _DEVICE_ATTRIBUTES and all(type(v) is str for v in attrs.values())
            and all(type(body[field]) is str for field in ("title", "source") if field in body)
            and all(type(body[field]) is list and all(type(v) is str for v in body[field])
                    for field in ("tags", "images") if field in body))


def _check_logical_lines(uuid, dochead, selected, versions, duplicates, evidence):
    # Use the existing page checker on exact current source rows only. This
    # is a read-only ownership proof, not a plan or whole-page write admission.
    # Missing LINE has historically been legal in the logical projection.
    line_keys = {uid for uid, rows in versions.items()
                 if any(row.source.kind == "LINE" for row in rows.values())}
    if not line_keys:
        return
    header, header_body, header_locator = dochead
    wires = {row.header["id"]: row for row in selected["WIRE"]}
    invalid = set()
    for uid in sorted(line_keys | {wire.source.native_id for wire in wires.values()}):
        history = versions[uid]
        rows = history.values()
        latest = history[max(history)]
        if (uid in duplicates or len({r.source.ticket for r in rows}) != len(rows)
                or len({r.header["id"] for r in rows}) != 1
                or len({r.source.kind for r in rows}) != 1):
            evidence.block(latest, "ambiguous_schematic_line_or_wire")
            invalid.add(uid)
        elif latest.body is not None and any(row.body is None for row in rows):
            # The WIRE v2 generation proof binds NET/PCB endpoints, not LINE
            # ownership. Cross-key tickets/order cannot prove a new association.
            evidence.block(latest, "unproven_schematic_line_or_wire_generation")
            invalid.add(uid)
    used = set()
    for line in selected["LINE"]:
        owner = line.body.get("lineGroup")
        wire = wires.get(owner) if type(owner) is str else None
        if line.source.native_id in invalid:
            continue
        if wire is None or wire.source.native_id in invalid:
            evidence.block(line, "unproven_schematic_line_owner")
            continue
        try:
            # Re-read this same raw native row in the page checker's numeric
            # representation. The original exact Decimal/row remain untouched.
            projection = [(header, json.loads(header_body, parse_constant=_reject))]
            projection.extend((row.header, json.loads(row.raw.removesuffix("|"), parse_constant=_reject))
                              for row in (wire, line))
            page = _WirePage(uuid, (header_locator, wire.source.locator, line.source.locator))
            sch_scope._check_page(projection, page, "逻辑读取")
        except _INVALID:
            evidence.block(line, "invalid_schematic_line_scope")
        else:
            used.add(owner)
    for key in sorted(wires.keys() - used):
        if wires[key].source.native_id not in invalid:
            evidence.block(wires[key], "unproven_schematic_wire_members")


def _records(file, evidence, *, read_pad_nets, composite=False, observed_headers=None):
    """同一 DOCHEAD 身份内，所有种类、墓碑共用键。先查所有等票冲突再取最新。

    An optional fresh map retains the exact composite headers reached before
    the existing stop, for diagnostics only; it does not admit a document.
    """
    try:
        text = file.text().replace("\r\n", "\n").replace("\r", "\n")
    except ValueError as error:
        evidence.gap("invalid_encoding", f"{file.location}:byte:{getattr(error, 'start', 0)}")
        return None
    doc = client = primary_where = None
    logical_header = None
    section = None
    headers = {} if observed_headers is None else observed_headers
    devices = {}
    versions = defaultdict(dict)
    conflicts, duplicates = set(), set()
    lines = text.split("\n")
    for line, raw in enumerate(lines, 1):
        if not raw.strip():
            continue
        where = f"{file.location}:{line}"
        kind, uid = "RAW", "unparsed"
        try:
            head, sep, value = raw.partition("||")
            if not sep or (not value.endswith("|") and (line != len(lines) or not value.endswith("}"))):
                raise ValueError
            head = _object(head)
            kind = required(head, "type")
            payload = value.removesuffix("|")
            data = _object(payload) if payload else None
            if "pend" in head or "revoke" in head or kind == "DELETE_DOC":
                if composite:
                    _unsupported(evidence, kind, where, head.get("id") if type(head.get("id")) is str
                                 and head["id"].strip() else "unparsed", "unsupported_edit_state")
                else:
                    evidence.gap("unsupported_edit_state", where)
                return None
            if kind == "DOCHEAD":
                key = required(data, "docType"), required(data, "uuid")
                if composite:
                    # 严格复合必须有唯一主文档；每个 DOCHEAD 都启动新作用域。
                    domain, ident = key
                    uid = ident
                    client = required(data, "client")
                    section = key
                    if ident in headers:
                        first_kind, first_location = headers[ident]
                        evidence.document_conflict("duplicate_document_uuid",
                                                   (first_kind, ident, first_location),
                                                   (domain, ident, where))
                        section = domain, None
                    else:
                        headers[ident] = domain, where
                        if domain == "DEVICE":
                            devices[ident] = defaultdict(list)
                        elif domain not in _KINDS or doc is not None:
                            reason = "multiple_primary_documents" if domain in _KINDS else "unsupported_document"
                            if reason == "multiple_primary_documents":
                                evidence.document_conflict(reason, (*doc, primary_where), (domain, ident, where))
                            else:
                                _unsupported(evidence, domain + "/DOCHEAD", where, ident, reason)
                            section = domain, None
                        else:
                            doc, primary_where = key, where
                    continue
                if key[0] not in _KINDS or (doc is not None and key != doc):
                    evidence.gap("unsupported_document", where, key[1])
                    return None
                doc, client = key, required(data, "client")
                if read_pad_nets and doc[0] == "SCH_PAGE" and logical_header is None:
                    logical_header = head, payload, where
                continue
            if composite and section is None:
                uid = required(head, "id")
                _unsupported(evidence, kind, where, uid, "unscoped_native_record")
                continue
            if not composite and doc is None:
                raise ValueError
            uid = board.normalized(required(head, "id"))
            ticket = head["ticket"]
            if type(ticket) is not int or ticket < 0:
                raise ValueError
        except _INVALID:
            if composite:
                _unsupported(evidence, kind, where, uid, "invalid_record")
            else:
                evidence.gap("invalid_record", where)
            return None
        row = _Row(RecordSource(kind, uid, where, ticket, client), data, value, head)
        if composite and section[1] is None:
            _unsupported(evidence, section[0] + "/" + kind, where, uid,
                         "unscoped_native_record")
            continue
        if composite and section[0] == "DEVICE":
            _device_row(row, devices[section[1]], evidence)
            continue
        version = ticket, client
        old = versions[uid].get(version)
        if old and logical_header is not None:
            duplicates.add(uid)
        identity_scope = doc[0] == "PCB" or read_pad_nets
        if old and ((old.source.kind, old.raw) != (kind, value)
                    or (doc[0] == "PCB" and kind in {"COMPONENT", "ATTR", "PAD_NET"})):
            if identity_scope or not {old.source.kind, kind} <= {"COMPONENT", "ATTR", "WIRE"}:
                evidence.block(old, "conflicting_ticket")
                evidence.block(row, "conflicting_ticket")
            # SCH 的逻辑身份票据不作 PCB 几何证据，歧义行仍不输出为已解析记录。
            conflicts.add(uid)
        else:
            versions[uid][version] = row
    for ident, history in devices.items():
        if not history or doc is None or doc[0] != "PCB":
            _, where = headers[ident]
            reason = "missing_device_metadata" if not history else "unsupported_device_container"
            _unsupported(evidence, "DEVICE/DOCHEAD", where, ident, reason)
        if history:
            _retain_device(history, evidence)
    if doc is None:
        evidence.gap("missing_dochead", file.location)
        return None
    deletions = {}
    is_pcb = doc[0] == "PCB"
    if is_pcb or read_pad_nets:
        tracked = {"COMPONENT"} if is_pcb else {"COMPONENT", "WIRE"}
        for uid, rows in versions.items():
            kinds = {row.source.kind for row in rows.values()}
            tombstones = [k for k, row in rows.items()
                          if row.source.kind in tracked and row.body is None]
            if tombstones:
                deletions[uid] = rows[max(tombstones)]
            if len(kinds) != 1 and (tombstones or is_pcb and "COMPONENT" in kinds):
                conflicts.add(uid)
                reason = ("wire_record_kind_collision" if not is_pcb and "WIRE" in kinds
                          else "component_record_kind_collision")
                evidence.block(rows[max(rows)], reason)
            if (is_pcb and kinds & {"COMPONENT", "ATTR", "PAD_NET"}
                    and len({r.source.ticket for r in rows.values()}) != len(rows)):
                conflicts.add(uid)
                evidence.block(rows[max(rows)], "conflicting_ticket")
    if not is_pcb and deletions:
        for uid, rows in versions.items():
            # 已有普通 SCH 不变。代次及本案涉入的外置键才需拒绝跨 client 等票顺序。
            claim = uid in deletions or any(r.body is not None and
                        _belongs_to_deleted_identity(r, deletions, False) for r in rows.values())
            if claim and len({r.source.ticket for r in rows.values()}) != len(rows):
                conflicts.add(uid)
                evidence.block(rows[max(rows)], "conflicting_ticket")
    selected = defaultdict(list)
    for uid, rows in sorted(versions.items()):
        if uid in conflicts:
            continue
        row = rows[max(rows)]
        evidence.records.append(row.source)
        if row.body is not None:
            if row.source.kind not in _KINDS[doc[0]] and not (
                    logical_header is not None and row.source.kind == "LINE"):
                evidence.block(row, "unsupported_primitive")
            elif doc[0] == "PCB" and deletions and _belongs_to_deleted_identity(
                    row, deletions, read_pad_nets):
                evidence.block(row, "unproven_component_generation")
            else:
                selected[row.source.kind].append(row)
    if logical_header is not None:
        _check_logical_lines(doc[1], logical_header, selected, versions, duplicates, evidence)
    return doc, selected, deletions, headers


def _belongs_to_deleted_identity(row, deletions, read_pad_nets):
    # 父关联只给出原始行键，不给出器件或 WIRE 代次；跨键票据及行序均非证据。
    try:
        if row.source.kind == "ATTR":
            parent = row.body.get("parentId")
        elif read_pad_nets and row.source.kind == "PAD_NET":
            parent, _, _ = _tuple_id(row, 3)
        else:
            return False
        return type(parent) is str and bool(parent) and board.normalized(parent) in deletions
    except _INVALID:
        return False  # 无法解析的行仍交给原动作的格式检查，不当作已核实。



_SIZE_KEYS = ("gridXSize", "gridYSize", "snapXSize", "snapYSize")
_ALT_KEYS = ("altSnapXSize", "altSnapYSize")
_PCB_CANVAS_FIELDS = {*_SIZE_KEYS, *_ALT_KEYS, "unit", "gridType", "multiGridType",
                      "multiGridRatio", "highlightValue", "layerBrightness"}
_GRID = ("NONE", "GRID", "OUTLETS")


def _canvas(doc, rows, evidence):
    origins = {"originX", "originY"}
    for row in rows:
        try:
            if row.source.native_id != "CANVAS" or len(rows) != 1:
                raise ValueError
            body = row.body
            kind, document_id = doc
            display, sizes = None, ()
            if kind == "PCB":
                if body.keys() - origins - _PCB_CANVAS_FIELDS or body["unit"] not in ("mm", "mil"):
                    raise ValueError
                display = body["unit"]
                quantities = []
                for key in (*_SIZE_KEYS, *_ALT_KEYS):
                    if key in body:
                        q = _quantity(body[key], display if key in _ALT_KEYS else "mil")
                        if q.exact("length") < 0:
                            raise ValueError
                        quantities.append((key, q))
                sizes = tuple(quantities)
                for key in ("gridType", "multiGridType"):
                    if key in body:
                        v = body[key]
                        if not (v in _GRID or (type(v) is int and v in (0, 1, 2))):
                            raise ValueError
                for key, lower, upper in (("multiGridRatio", 1, None), ("highlightValue", 0, Decimal("0.99"))):
                    if key in body:
                        v = body[key]
                        if type(v) not in (int, Decimal) or v < lower or (upper is not None and v > upper):
                            raise ValueError
                if body.get("layerBrightness", "NORMAL") not in (
                        "NORMAL", "INACTIVE_GRAY", "INACTIVE_HIDDEN"):
                    raise ValueError
                y_direction, unit = "up", "mil"
            else:
                y_direction = body.get("yAxisDirection", "down")
                if body.keys() - origins - {"yAxisDirection"} or y_direction not in ("up", "down"):
                    raise ValueError
                unit = "10mil"
            origin = (_quantity(body["originX"], unit), _quantity(body["originY"], unit))
            evidence.canvases.append(CanvasSource(kind, document_id, row.source, origin,
                                                 y_direction, display, sizes))
        except _INVALID:
            evidence.block(row, "invalid_or_unsupported_canvas")


def _index(entry, documents, evidence, *, read_pad_nets, composite=False):
    try:
        root = _object(entry.text())
        profile = root["profile"]
        boards, sheets = profile["pcbs"], profile["sheets"]
        if (root["format"] != "folder" or profile.get("panels")
                or type(boards) is not dict or len(boards) != 1
                or type(sheets) is not dict or not sheets):
            raise ValueError
        adapters._text(*boards, *sheets)
    except _INVALID:
        evidence.gap("invalid_folder_profile", entry.location)
        return None
    expected = {("PCB", next(iter(boards))), *(("SCH_PAGE", uid) for uid in sheets)}
    found, all_headers = {}, {}
    for file in documents:
        result = _records(file, evidence, read_pad_nets=read_pad_nets, composite=composite)
        if result is None:
            continue
        key, rows, deletions, headers = result
        for ident, (domain, location) in headers.items():
            if ident in all_headers:
                first_domain, first_location = all_headers[ident]
                for kind, where in ((first_domain, first_location), (domain, location)):
                    _unsupported(evidence, kind + "/DOCHEAD", where, ident, "duplicate_document_uuid")
            else:
                all_headers[ident] = domain, location
        _canvas(key, rows["CANVAS"], evidence)
        if key not in expected or key in found:
            evidence.gap("unexpected_or_duplicate_document", file.location, key[1])
        else:
            found[key] = rows, deletions
    for kind, uid in sorted(expected - found.keys()):
        section = "pcbs" if kind == "PCB" else "sheets"
        evidence.gap("missing_document", f"{entry.location}#/profile/{section}", uid)
    if expected - found.keys():
        return None
    board_id = next(iter(boards))
    return board_id, found["PCB", board_id][0], {uid: found["SCH_PAGE", uid] for uid in sheets}


def _attrs(rows, evidence, *, origins=None):
    parents = {r.source.native_id for kind in ("COMPONENT", "WIRE") for r in rows[kind]}
    attrs = defaultdict(dict)
    for row in rows["ATTR"]:
        try:
            parent, key = required(row.body, "parentId"), required(row.body, "key")
            if parent not in parents or key in attrs[parent]:
                raise ValueError
            attrs[parent][key] = row.body["value"]
            if origins is not None:
                origins[parent][key] = row
        except _INVALID:
            evidence.block(row, "orphan_or_duplicate_attribute")
    return attrs


def _uid(row, attrs):
    embedded = row.body.get("attrs", {})
    if type(embedded) is not dict or embedded.get("Reuse Block") or row.body.get("partitionId"):
        raise ValueError
    shared = embedded.keys() & attrs.keys() & set(_SCH_IDENTITY)
    if any(embedded[k] != attrs[k] for k in shared):
        raise ValueError
    return required(embedded, "Unique ID")


def _tuple_id(row, count):
    key = _json(row.source.native_id)
    if type(key) is not list or len(key) != count + 1 or key[0] != row.source.kind:
        raise ValueError
    return key[1:]


@dataclass(frozen=True)
class _Inventory:
    pins: dict
    generations: dict
    wire_generations: dict


def _generations(rows, source, evidence, *, wire=False):
    if type(rows) is not list:
        raise ValueError("需要独立审核的原理图代次列表")
    field = "schematic_wire_generations" if wire else "schematic_generations"
    key_field = "wire_id" if wire else "component_id"
    reason = "invalid_schematic_wire_generation_evidence" if wire else "invalid_schematic_generation_evidence"
    result = {}
    for i, row in enumerate(rows):
        locator = f"{source.location}#/{field}/{i}"
        try:
            if type(row) is not dict or row.keys() != {"page_id", key_field, "ownership_sha256"}:
                raise ValueError
            page, native, checksum = row["page_id"], row[key_field], row["ownership_sha256"]
            adapters._text(page, native, checksum)
            key = page, native
            if board.normalized(native) != native or key in result or not re.fullmatch("[0-9a-f]{64}", checksum):
                raise ValueError
            result[key] = checksum, locator
        except _INVALID:
            evidence.gap(reason, locator)
    return result


def _record_stamp(row):
    r = row.source
    return [r.kind, r.native_id, r.ticket, r.client, sha256(row.raw.encode("utf-8")).hexdigest()]


def _stamped_digest(data):
    raw = json.dumps(data, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")
    return sha256(raw).hexdigest()


def _generation_digest(project, revision, page, tomb, sch, attributes, board_id, pcb, pcb_attrs, pins, pads):
    """v2 独立声明的比对格式，不是签发。

    UTF-8 紧凑 JSON 数组：域、工程/修订、原理图页、同键最近墓碑与当前行、
    UID/位号/封装属性（此顺序）、PCB 文档及当前器件、PCB 位号/封装属性、
    按字面脚号排序的 [脚号, 所属页/原生 WIRE 的稳定网络键, PAD_NET 行]。
    若脚网使用重建 WIRE，网键含当代墓碑锚；原器件确证不得用旧网键续认。
    行为 [种类, 规范行键, 票据, client, 原始载荷（原有尾部竖线保留、无换行）的 SHA-256]；
    只在同键内判断寿命，不在父与 ATTR 或 PAD_NET 之间比较票据。不绑定文件名或行号。
    """
    data = ["forgepcb-jlc-schematic-generation/1", project, revision, page,
            _record_stamp(tomb), _record_stamp(sch),
            [_record_stamp(attributes[key]) for key in _SCH_IDENTITY],
            board_id, _record_stamp(pcb), [_record_stamp(pcb_attrs[key]) for key in _PCB_IDENTITY],
            [[pin, value.net_id, _record_stamp(pads[pin])] for pin, value in sorted(pins.items())]]
    return _stamped_digest(data)


def _wire_key(page, row, tomb):
    key = [page, row.source.native_id]
    if tomb is not None:
        key.append(_stamped_digest(["forgepcb-jlc-wire-epoch/1", *key, _record_stamp(tomb)]))
    return json.dumps(key, separators=(",", ":"))


def _verify_wires(project, revision, board_id, rebuilt, net_rows, endpoints, approvals, evidence):
    for net, (page, tomb, wire, attr) in sorted(rebuilt.items()):
        key = wire.source.native_id
        expected, locator = approvals.pop((page, key))
        pcb_net, actual_pads = net_rows.get(net), endpoints[net]
        if pcb_net is None or not actual_pads:
            evidence.block(wire, "wire_generation_endpoints_unknown")
            evidence.gap("wire_generation_endpoints_unknown", attr.source.locator, key)
            continue
        # 绑定的是本适配器已消费的 PCB 脚网与相应当前器件，并非按 WIRE
        # 坐标补画原理图引脚图。所有实际 PAD_NET 精确行都需纳入独立确证。
        actual = _stamped_digest([
            "forgepcb-jlc-wire-generation/1", project, revision, page,
            _record_stamp(tomb), _record_stamp(wire), _record_stamp(attr),
            board_id, _record_stamp(pcb_net),
            [[uid, pin, sch_page, _record_stamp(sch), _record_stamp(pcb), _record_stamp(pad)]
             for (uid, pin), (sch_page, sch, pcb, pad) in sorted(actual_pads.items())],
        ])
        if expected != actual:
            evidence.block(wire, "unproven_wire_generation")
            evidence.gap("schematic_wire_generation_binding_mismatch", locator, key)
    for (_, key), (_, locator) in sorted(approvals.items()):
        evidence.gap("unused_schematic_wire_generation_evidence", locator, key)


def _pin_inventory(source, native, binding, evidence, location):
    """读取独立可信的脚表；封装及脚号均按字面匹配，不以数量结论替代。"""
    if source is None or binding.pin_inventory_sha256 is None:
        evidence.gap("missing_pin_inventory_evidence", source.location if source else location)
        return None
    digest = source.sha256
    if any(source.location == f.location or digest == f.sha256 for f in native):
        evidence.gap("pin_inventory_not_independent", source.location)
        return None
    if digest != binding.pin_inventory_sha256:
        evidence.gap("untrusted_pin_inventory_bytes", source.location)
        return None
    try:
        data = _object(source.text())
        version = data.get("format")
        expected_fields = {"format", "project_id", "revision", "components"}
        if version == "forgepcb-jlc-pin-inventory-v2":
            expected_fields.add("schematic_generations")
            if "schematic_wire_generations" in data:
                expected_fields.add("schematic_wire_generations")
        elif version != "forgepcb-jlc-pin-inventory-v1":
            raise ValueError
        if data.keys() != expected_fields or type(data["components"]) is not list or not data["components"]:
            raise ValueError
        generations = _generations(data.get("schematic_generations", []), source, evidence)
        wire_generations = _generations(data.get("schematic_wire_generations", []), source, evidence, wire=True)
        for key in ("project_id", "revision"):
            adapters._text(data[key])
            if data[key] != getattr(binding, key):
                evidence.gap("pin_inventory_binding_mismatch", f"{source.location}#/{key}")
        inventory = {}
        for i, row in enumerate(data["components"]):
            locator = f"{source.location}#/components/{i}"
            try:
                if type(row) is not dict or row.keys() != {"native_id", "package", "pins"}:
                    raise ValueError
                uid, package, pins = row["native_id"], row["package"], row["pins"]
                adapters._text(uid, package)
                if type(pins) is not list or not pins:
                    raise ValueError
                adapters._text(*pins)
                if len(set(pins)) != len(pins) or uid in inventory:
                    raise ValueError
                inventory[uid] = package, frozenset(pins), locator
            except _INVALID:
                evidence.gap("invalid_pin_inventory_entry", locator)
        return _Inventory(inventory, generations, wire_generations) if not evidence.gaps else None
    except _INVALID:
        evidence.gap("invalid_pin_inventory", source.location)
        return None


def _compare_pin_inventory(inventory, components, positions, pad_rows, evidence):
    if inventory is None:
        return
    missing_components = set(inventory)
    for component in components:
        uid = component.native_id
        row = positions[uid]
        if uid not in inventory:
            evidence.gap("missing_component_pin_inventory", row.source.locator, uid)
            continue
        missing_components.remove(uid)
        package, expected, locator = inventory[uid]
        if package != component.package:
            evidence.gap("pin_inventory_package_mismatch", row.source.locator, uid)
            evidence.gap("pin_inventory_package_mismatch", f"{locator}/package", uid)
            continue
        actual = component.pins.keys()
        for number in sorted(expected - actual):
            # 缺失行无法定位到行号，指向预期清单和应拥有它的原生元件。
            evidence.gap("missing_native_pin", row.source.locator, number)
            evidence.gap("missing_native_pin", f"{locator}/pins", number)
        for number in sorted(actual - expected):
            pad = pad_rows[row.source.native_id][number]
            evidence.gap("unexpected_native_pin", pad.source.locator, number)
    for uid in sorted(missing_components):
        evidence.gap("missing_native_component", inventory[uid][2], uid)


def _logical(project, revision, board_id, pcb, pages, evidence, inventory):
    labels, parts, wires = {}, {}, {}
    approvals = dict(inventory.generations) if inventory else {}
    generations, rebuilt_wires = {}, {}
    wire_approvals = dict(inventory.wire_generations) if inventory else {}
    for page, (rows, deletions) in pages.items():
        origins = defaultdict(dict)
        attrs = _attrs(rows, evidence, origins=origins)
        labels[page] = ""
        for meta in rows["META"]:
            if len(rows["META"]) != 1 or type(meta.body.get("title")) is not str:
                evidence.block(meta, "ambiguous_page_title")
            else:
                labels[page] = meta.body["title"]
        for row in rows["COMPONENT"]:
            key = row.source.native_id
            tomb = deletions.get(key)
            if tomb is not None and (page, key) not in approvals:
                evidence.block(row, "unproven_component_generation")
                for name, origin in sorted(origins[key].items()):
                    if name in _SCH_IDENTITY:
                        evidence.block(origin, "unproven_component_generation")
                continue
            try:
                fields = attrs[key]
                uid = required(fields, "Unique ID")
                embedded = row.body.get("attrs", {})
                if (type(embedded) is not dict or uid in parts or embedded.get("Reuse Block")
                        or embedded.get("Unique ID", uid) != uid
                        or (tomb is not None and any(embedded[k] != fields[k]
                              for k in embedded.keys() & set(_PCB_IDENTITY)))):
                    raise ValueError
                parts[uid] = (page, required(fields, "Designator"), required(fields, "Footprint"), row)
                if tomb is not None:
                    generations[uid] = tomb, origins[key]
            except _INVALID:
                evidence.block(row, "invalid_schematic_identity")
        for row in rows["WIRE"]:
            # 显示网名和 PCB 脚数不能为断代重建证明当前 NET 属性的归属。
            key = row.source.native_id
            tomb = deletions.get(key)
            if tomb is not None and (page, key) not in wire_approvals:
                evidence.block(row, "unproven_wire_generation")
                if "NET" in origins[key]:
                    evidence.block(origins[key]["NET"], "unproven_wire_generation")
                continue
            try:
                name = required(attrs[key], "NET")
                if name in wires:
                    raise ValueError
                net = _wire_key(page, row, tomb)
                wires[name] = net
                if tomb is not None:
                    rebuilt_wires[net] = page, tomb, row, origins[key]["NET"]
            except _INVALID:
                evidence.block(row, "ambiguous_wire")

    names, pins = {}, defaultdict(dict)
    net_rows, pad_rows, endpoints = {}, defaultdict(dict), defaultdict(dict)
    for row in pcb["NET"]:
        try:
            name, = _tuple_id(row, 1)
            adapters._text(name)
            net = wires[name]
            names[net] = name
            net_rows[net] = row
        except _INVALID:
            evidence.block(row, "unbound_net")
    for row in pcb["PAD_NET"]:
        try:
            parent, number, local = _tuple_id(row, 3)
            adapters._text(parent, number, local)
            net = wires[required(row.body, "padNet")]
            if net not in names or number in pins[parent]:
                raise ValueError
            pins[parent][number] = identity.Pin(net)
            pad_rows[parent][number] = row
        except _INVALID:
            evidence.block(row, "unresolved_pad_net")

    pcb_origins = defaultdict(dict)
    attrs = _attrs(pcb, evidence, origins=pcb_origins)
    components, positions = [], {}
    for row in pcb["COMPONENT"]:
        key = row.source.native_id
        try:
            fields = attrs[key]
            uid = _uid(row, fields)
            page, ref, package, schematic = parts[uid]
            if (not pins.get(key) or required(fields, "Footprint") != package
                    or required(fields, "Designator") != ref or row.body.get("pinSwap")):
                raise ValueError
            for number, pin in pins[key].items():
                if pin.net_id in rebuilt_wires:
                    endpoints[pin.net_id][uid, number] = page, schematic, row, pad_rows[key][number]
            if uid in generations:
                tomb, origins = generations[uid]
                expected, proof = approvals.pop((page, schematic.source.native_id))
                actual = _generation_digest(project, revision, page, tomb, schematic, origins,
                                            board_id, row, pcb_origins[key], pins[key], pad_rows[key])
                if expected != actual:
                    evidence.block(schematic, "unproven_component_generation")
                    evidence.gap("schematic_generation_binding_mismatch", proof, schematic.source.native_id)
                    continue
            components.append(identity.Component((), uid, page, ref, package, pins.pop(key)))
            positions[uid] = row
            del parts[uid]
        except _INVALID:
            evidence.block(row, "unverified_component_or_pins")
    for *_, row in parts.values():
        evidence.block(row, "missing_pcb_component")
    for parent in pins:
        for row in pad_rows[parent].values():
            evidence.block(row, "orphan_pad")
    if not components or len(names) != len(wires):
        evidence.gap("incomplete_logical_inventory", pcb["COMPONENT"][0].source.locator
                     if pcb["COMPONENT"] else "profile/pcbs")
    _verify_wires(project, revision, board_id, rebuilt_wires, net_rows, endpoints, wire_approvals, evidence)
    for (_, component), (_, locator) in sorted(approvals.items()):
        evidence.gap("unused_schematic_generation_evidence", locator, component)
    if inventory is not None:
        _compare_pin_inventory(inventory.pins, components, positions, pad_rows, evidence)
    if inventory is not None and not evidence.gaps:
        return identity.Snapshot(project, labels, names, tuple(components))


def _quantity(value, unit="mil"):
    if type(value) not in (int, Decimal):
        raise ValueError
    return Quantity(str(value), unit)


def _stack(pcb, evidence):
    roles, order, thicknesses = {}, {}, []
    for kind in ("LAYER", "LAYER_PHYS"):
        for row in pcb[kind]:
            try:
                layer, = _tuple_id(row, 1)
                body = row.body
                if (type(layer) is not int or type(body.get("layerId", layer)) is not int
                        or layer != body.get("layerId", layer)):
                    raise ValueError
                if kind == "LAYER":
                    if body["use"] is not True:
                        raise ValueError
                    role = required(body, "layerType")
                    if role not in {"TOP", "BOTTOM", "SIGNAL", "PLANE", "OUTLINE", "BOARD_OUTLINE"}:
                        raise ValueError
                    roles[layer] = role
                else:
                    z = body["zIndex"]
                    if type(z) is not int or z in order.values() or layer not in roles:
                        raise ValueError
                    order[layer] = z
                    if "thickness" in body:
                        thickness = Thickness(str(layer), _quantity(body["thickness"], "0.1mm"),
                                              row.source.locator)
                        if thickness.nm <= 0:
                            raise ValueError
                        thicknesses.append(thickness)
            except _INVALID:
                evidence.block(row, "invalid_layer")
    copper = {layer for layer, role in roles.items() if role in ("TOP", "BOTTOM", "SIGNAL", "PLANE")}
    if copper != order.keys() or len(copper) < 2:
        raise ValueError
    layers = sorted(copper, key=order.get)
    if (roles[layers[0]] != "TOP" or roles[layers[-1]] != "BOTTOM"
            or any(roles[i] not in ("SIGNAL", "PLANE") for i in layers[1:-1])):
        raise ValueError
    return roles, tuple((str(layer), i) for i, layer in enumerate(layers)), tuple(thicknesses)


def _outline(row, roles, frame, evidence):
    body = row.body
    layer, path = body["layerId"], body["path"]
    if (type(layer) is not int or roles.get(layer) not in ("OUTLINE", "BOARD_OUTLINE")
            or body["polyType"] not in ("NORMAL", "BOARD_OUTLINE") or body.get("netName")
            or type(path) is not list):
        raise ValueError
    if len(path) == 7 and path[0] == "R":
        x, y, w, h, rotation, radius = path[1:]
        if (any(type(v) not in (int, Decimal) for v in path[1:])
                or rotation or radius or w <= 0 or h <= 0):
            raise ValueError
        for value in (x, y, w, h):
            adapters._integer(_quantity(value).exact("length"))
        # 已限于整数 nm，保留 mil 及原数值，不受调用者的 Decimal 精度影响。
        with localcontext() as ctx:
            ctx.prec = 48
            points = tuple((_quantity(a), _quantity(b)) for a, b in
                           ((x, y), (x+w, y), (x+w, y-h), (x, y-h)))
    elif len(path) >= 9 and path[2] == "L" and len(path) % 2:
        points = tuple((_quantity(x), _quantity(y)) for x, y in
                       [(path[0], path[1]), *zip(path[3::2], path[4::2])])
        if frame.point(points[0]) != frame.point(points[-1]):
            raise ValueError
    else:
        raise ValueError
    source = NativeOutline(points, (), row.source.locator)
    if not adapters._outline(frame, source).rectangular:
        evidence.block(row, "non_rectangular_outline")
    return source


def _geometry(pcb, frame, evidence, location):
    try:
        roles, layers, thicknesses = _stack(pcb, evidence)
    except _INVALID:
        evidence.gap("incomplete_stack", location)
        roles, layers, thicknesses = {}, (), ()
    outline = None
    if not pcb["POLY"]:
        evidence.gap("missing_outline", location)
    for row in pcb["POLY"]:
        try:
            if len(pcb["POLY"]) != 1:
                raise ValueError
            outline = _outline(row, roles, frame, evidence)
        except _INVALID:
            evidence.block(row, "unsupported_outline")
    attrs, placements = _attrs(pcb, evidence), []
    if not pcb["COMPONENT"]:
        evidence.gap("missing_placements", location)
    for row in pcb["COMPONENT"]:
        try:
            body = row.body
            uid = _uid(row, attrs[row.source.native_id])
            layer = body["layerId"]
            if (type(layer) is not int or body.get("isMirror", False) is not False
                    or body.get("mirror", False) is not False):
                raise ValueError
            face = {"TOP": "front", "BOTTOM": "back"}[roles[layer]]
            placements.append(NativePlacement((), uid, (_quantity(body["x"]), _quantity(body["y"])),
                                              _quantity(body["angle"], "deg"), face,
                                              str(layer), row.source.locator))
        except _INVALID:
            evidence.block(row, "unsupported_placement")
    return dict(frame=frame, layers=layers, thicknesses=thicknesses,
                outline=outline, placements=tuple(placements))


@dataclass(frozen=True)
class StaticJLC:
    binding: Binding
    documents: tuple[Artifact, ...]
    # 独立 JSON；其可信摘要只来自 Binding。绝不可从待验 PAD_NET 建立。
    pin_inventory: Artifact | None = None
    profile = _PROFILE
    _composite = False

    def __post_init__(self):
        if (type(self.binding) is not Binding or type(self.documents) is not tuple
                or any(type(d) is not Artifact for d in self.documents)
                or (self.pin_inventory is not None and type(self.pin_inventory) is not Artifact)):
            raise ValueError("需要独立来源及原生文件")

    def extract(self, artifact, scope, *, action):
        if self.profile.evidence_for(action, scope) is None:
            raise ValueError("只读静态子集，不支持该动作或作用域")
        source = self.binding
        evidence = _Evidence()
        expected = dict(source.hashes)
        stale = source.editor != self.profile.tool_version
        if stale:
            evidence.gap("editor_version", artifact.location)
        for item in (artifact, *self.documents):
            if expected.pop(item.location, None) != item.sha256:
                evidence.gap("unbound_or_changed_bytes", item.location)
                stale = True
        for missing in sorted(expected):
            evidence.gap("missing_artifact", missing)
        data = {}
        related = self.documents
        inventory = None
        if scope == LOGICAL:
            if self.pin_inventory is not None:
                related = (*related, self.pin_inventory)
            if not stale:
                inventory = _pin_inventory(self.pin_inventory, (artifact, *self.documents),
                                           source, evidence, artifact.location)
        if not stale:
            index = _index(artifact, self.documents, evidence, read_pad_nets=scope == LOGICAL,
                           composite=self._composite)
            if index:
                board_id, pcb, pages = index
                if scope == LOGICAL:
                    data["logical"] = _logical(source.project_id, source.revision, board_id,
                                               pcb, pages, evidence, inventory)
                else:
                    data = _geometry(pcb, source.frame, evidence, artifact.location)
        return NativeView(self.profile.tool, source.editor, source.project_id, source.revision,
                          artifact.sha256, scope, not evidence.gaps, related=related,
                          opaque=tuple(evidence.opaque), gaps=tuple(evidence.gaps),
                          records=tuple(evidence.records), canvases=tuple(evidence.canvases), stale=stale, **data)


@dataclass(frozen=True)
class CompositeJLC(StaticJLC):
    """显式选择窄复合几何入口；不承诺复合逻辑、写入或客户端读回。"""

    profile = _COMPOSITE_PROFILE
    _composite = True


def read_paths(entry: Path, documents: tuple[Path, ...], scope: Scope, *, binding: Binding,
               project_id: str, revision: str, action: str = "read",
               pin_inventory_path: Path | None = None, composite: bool = False) -> adapters.Observation:
    """只读调用方显式枚举的文件。缺页交清单定位，不扫描目录。

    独立脚清单只用于 LOGICAL，未知作用域和读回不打开相关文件。
    """
    if type(composite) is not bool:
        raise ValueError("复合静态读取须显式选择")
    adapter = CompositeJLC if composite else StaticJLC
    primary = artifact(entry)
    related = []
    supported = action == "read" and adapter.profile.evidence_for(action, scope)
    if supported:
        for path in documents:
            try:
                related.append(artifact(path))
            except FileNotFoundError:
                if str(path) not in dict(binding.hashes):
                    raise
                # 已绑定但找不到的原件由 extract 输出 missing_artifact 和位置。
    inventory = None
    if pin_inventory_path is not None and supported and scope == LOGICAL:
        try:
            inventory = artifact(pin_inventory_path)
        except FileNotFoundError:
            result = adapters.read(adapter(binding, tuple(related)), primary, scope,
                                   project_id=project_id, revision=revision, action=action)
            return replace(result, gaps=tuple(sorted((*result.gaps,
                                  Gap("missing_pin_inventory_artifact", str(pin_inventory_path))))))
    return adapters.read(adapter(binding, tuple(related), inventory), primary, scope,
                         project_id=project_id, revision=revision, action=action)
