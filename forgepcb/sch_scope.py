"""Bounded native SCH_PAGE rewrite scope; not an electrical or library validator."""

from collections import Counter
from dataclasses import dataclass, replace
from itertools import islice
import json
from math import isfinite
import re

from . import emit


# EasyEDA's SCH_PAGE document index and native wire/attribute references:
# https://prodocs.lceda.cn/en/format/documents/sch_page/
# https://prodocs.lceda.cn/en/format/primitives/sch_page/line/
# https://prodocs.lceda.cn/en/format/primitives/sch_page/attr/
#
# Preserve ordinary independent vector graphics, not objects requiring a
# separate asset, GROUP, bus, simulation, or symbol/library interpretation.
_GRAPHICS = frozenset(("TEXT", "RECT", "CIRCLE", "ELLIPSE", "ARC", "POLY", "BEZIER"))
_PAGE_ROWS = _GRAPHICS | {"META", "CANVAS", "COMPONENT", "ATTR", "WIRE", "LINE"}
_ATTR_HOSTS = frozenset(("COMPONENT", "WIRE", "RECT", "CIRCLE", "ELLIPSE"))
_GRAPHIC_COORDS = {
    "TEXT": ("x", "y"),
    "RECT": ("dotX1", "dotY1", "dotX2", "dotY2"),
    "CIRCLE": ("centerX", "centerY", "radius"),
    "ELLIPSE": ("centerX", "centerY", "radiusX", "radiusY"),
    "ARC": ("startX", "startY", "referX", "referY", "endX", "endY"),
}
_COMPANIONS = frozenset(("SYMBOL", "FOOTPRINT", "DEVICE", "BLOB"))
_HEADER = frozenset(("type", "id", "ticket"))
_PIN_ATTRIBUTES = frozenset(("Pin Name", "Pin Number", "NO_CONNECT"))
_NET_ATTRIBUTES = frozenset(("NET", "Global Net Name"))
_PLAIN_ROOTS = ("", "$$root")
_CORE_IDENTITY = frozenset(("Designator", "Unique ID", "Channel ID", "Device", "Footprint", "Symbol"))


@dataclass(frozen=True)
class _Page:
    sheet: int | str
    path: str
    uuid: str | None
    first_line: int
    devices: frozenset[str]

    def where(self, phase, i):
        loc = f"第 {self.first_line + i} 行" if phase == "生成原件" else f"页内第 {i + 1} 条"
        return f"{phase} {self.path}（逻辑页 {self.sheet}）{loc}"


def _fail(where, detail):
    return ValueError(f"SCH_PAGE 改写范围 UNKNOWN：{where}：{detail}")


def _text(value):
    return type(value) is str and bool(value) and value == value.strip()


def _number(value):
    # Coordinates must also be finite for the native JSON number reader,
    # not just finite in Python's unbounded integer representation.
    if type(value) not in (int, float):
        return False
    try:
        return isfinite(value)
    except OverflowError:
        return False


def _framing(outer, inner, where):
    try:
        outer.encode("utf-8")
        inner.encode("utf-8")
    except UnicodeError:
        raise _fail(where, "原生记录重写后无法以 UTF-8 无损写出") from None
    # sections splits on the first separator then on Unicode line boundaries.
    # A separator in the JSON body is safe; one in its header is not.
    if "||" in outer or outer.splitlines() != [outer] or inner and inner.splitlines() != [inner]:
        raise _fail(where, "原生记录重写后无法保全单行分隔")


def _serializable(header, body, where):
    if type(body) is not dict:
        raise _fail(where, "主体不是有限 JSON 对象，或包含删除记录")
    try:
        outer, inner = emit.encode(header), emit.encode(body)
    except (ValueError, TypeError, RecursionError):
        raise _fail(where, "主体不是有限 JSON 对象，或包含删除记录") from None
    _framing(outer, inner, where)


def _companion_framing(doc, name, first):
    # Companions share the physical file being rewritten. Check the actual
    # serialization only, without imposing SCH_PAGE roles on library data.
    # Some emitter versions expose a dedicated document writer (e.g. for
    # DEVICE escapes). Use it if present, but support the stand-alone writer.
    writer = getattr(emit, "_encode_document", None)
    try:
        if writer is not None:
            text = writer(doc)
        else:
            text = "".join(emit.encode(h) + "||" + (emit.encode(b) if b is not None else "") + "|\n"
                           for h, b in doc)
    except (ValueError, TypeError, RecursionError):
        raise _fail(f"{name} 伴随段第 {first} 行", "伴随段不能原样通过本次 JSON 写出") from None
    lines = text.split("\n")
    if lines[-1] or len(lines) != len(doc) + 1:
        raise _fail(f"{name} 伴随段第 {first} 行", "原生记录重写后无法保全单行分隔")
    for i, line in enumerate(lines[:-1], first):
        where = f"{name} 伴随段第 {i} 行"
        outer, sep, inner = line[:-1].partition("||")
        if not sep or not line.endswith("|"):
            raise _fail(where, "原生记录重写后无法保全单行分隔")
        _framing(outer, inner, where)
        try:
            if type(json.loads(outer)) is not dict:
                raise ValueError("not a record header")
            if inner:
                json.loads(inner)
        except (ValueError, RecursionError):
            raise _fail(where, "原生记录重写后无法保全单行分隔") from None


def _display_row(kind, body, where):
    # Core geometry for each documented ordinary vector form. Leave visual
    # details to the existing native-format validator.
    if not all(_number(body.get(k)) for k in _GRAPHIC_COORDS.get(kind, ())):
        raise _fail(where, f"{kind} 缺少已知的有限绘图坐标")
    if kind == "TEXT" and type(body.get("value")) is not str:
        raise _fail(where, "TEXT 缺少文本值")
    if kind in ("POLY", "BEZIER"):
        field = "points" if kind == "POLY" else "controls"
        vector = body.get(field)
        minimum = 4 if kind == "POLY" else 8
        if (type(vector) is not list or len(vector) < minimum or len(vector) % 2
                or not all(_number(n) for n in vector)):
            raise _fail(where, f"{kind} 缺少已知的有限坐标序列")


def _local_device(value, devices, where):
    if not _text(value) or value not in devices:
        raise _fail(where, "Device 引用没有唯一的同文件 DEVICE 定义")


def _ordinary_attr(body, rows, devices, where):
    owner, key = body.get("parentId", ""), body.get("key")
    if not _text(key) or type(owner) is not str:
        raise _fail(where, "ATTR 的属性名或宿主形态不明")
    host = rows.get(owner)
    if key in _CORE_IDENTITY and host != "COMPONENT":
        raise _fail(where, "器件身份 ATTR 未绑定本页 COMPONENT")
    if key in _NET_ATTRIBUTES and host not in ("WIRE", "COMPONENT"):
        raise _fail(where, "网络 ATTR 未绑定本页 WIRE 或端口 COMPONENT")
    if key == "Device":
        _local_device(body.get("value"), devices, where)
    if host in _ATTR_HOSTS or owner in _PLAIN_ROOTS:
        return
    # A documented schematic pin owner uses <component-row-id>-<pin-row-id>.
    # Verify the only possible local component, not the pin's library truth.
    if key in _PIN_ATTRIBUTES:
        candidates = [o for o, kind in rows.items() if kind == "COMPONENT"
                      and owner.startswith(o + "-") and _text(owner[len(o) + 1:])]
        if len(candidates) == 1:
            return
    raise _fail(where, "ATTR 宿主未在本页已支持图元内唯一定位")


def _check_page(doc, page, phase):
    def origin(i):
        return page.where(phase, i)

    if (not doc or type(doc[0]) not in (list, tuple) or len(doc[0]) != 2
            or type(doc[0][0]) is not dict or doc[0][0].get("type") != "DOCHEAD"
            or type(doc[0][1]) is not dict or doc[0][1].get("docType") != "SCH_PAGE"):
        raise _fail(origin(0), "缺少页域 DOCHEAD")
    try:
        uuid = emit._page_uuid(doc)
    except ValueError as exc:
        raise _fail(origin(0), str(exc)) from None
    if uuid != page.uuid:
        raise _fail(origin(0), "标注后原理图页原生 UUID 与生成时不符")
    rows, singletons, lines, attrs = {}, set(), [], []
    wire_rows = {}
    for i, row in enumerate(doc):
        where = origin(i)
        if type(row) not in (list, tuple) or len(row) != 2 or type(row[0]) is not dict:
            raise _fail(where, "原生记录框架无效")
        header, body = row
        kind = header.get("type")
        if i and (not _text(kind) or kind not in _PAGE_ROWS):
            label = f" {kind}" if type(kind) is str and re.fullmatch("[A-Z0-9_]{1,48}", kind) else ""
            raise _fail(where, f"未证实可改写的页图元{label}")
        ticket, uid = header.get("ticket"), header.get("id")
        if header.keys() - _HEADER or type(ticket) is not int or ticket < 0:
            raise _fail(where, "记录框架、修订票据或协同操作未获支持")
        if "id" in header or kind not in ("DOCHEAD", "CANVAS", "META"):
            if not _text(uid) or uid in rows or uid in _PLAIN_ROOTS:
                raise _fail(where, "页内原生行身份无效或重复")
            rows[uid] = kind
        _serializable(header, body, where)
        if not i:
            continue
        if "docType" in body and body["docType"] != "SCH_PAGE":
            raise _fail(where, "图元主体声明了不同的文档域")
        if ((kind != "ATTR" and body.get("parentId") not in (None, ""))
                or (kind != "LINE" and body.get("lineGroup") not in (None, ""))):
            raise _fail(where, f"{kind} 声明了未获支持的父图元或线组归属")
        group = body.get("groupId")
        if not (group is None or group == "" or type(group) is int and group == 0):
            raise _fail(where, "不支持未独立核明的 GROUP 归属")
        if kind in ("META", "CANVAS"):
            if kind in singletons:
                raise _fail(where, f"页内重复 {kind} 单例")
            singletons.add(kind)
        elif kind == "COMPONENT":
            if type(body.get("attrs")) is not dict:
                raise _fail(where, "COMPONENT 缺少明确的属性对象")
            if not all(_number(body.get(k)) for k in ("x", "y")):
                raise _fail(where, "COMPONENT 缺少有限的本页 x/y")
            if "Device" in body["attrs"]:
                _local_device(body["attrs"]["Device"], page.devices, where)
        elif kind == "WIRE":
            wire_rows[uid] = where
        elif kind == "LINE":
            if (not _text(body.get("lineGroup"))
                    or not all(_number(body.get(k)) for k in ("startX", "startY", "endX", "endY"))):
                raise _fail(where, "LINE 缺少本页线组声明或有限端点")
            lines.append((where, body["lineGroup"]))
        elif kind == "ATTR":
            attrs.append((where, body))
        elif kind in _GRAPHICS:
            _display_row(kind, body, where)
    used = set()
    for where, group in lines:
        if group not in wire_rows:
            raise _fail(where, "LINE 未归属本页 WIRE")
        used.add(group)
    for group, where in wire_rows.items():
        if group not in used:
            raise _fail(where, "WIRE 在本页没有 LINE 成员")
    for where, body in attrs:
        _ordinary_attr(body, rows, page.devices, where)


def admitted_plan(stage, circuit, plan):
    """Read original generator pages using the emitter's own Plan resolver.

    The render wrapper also checks the exact in-memory page the emitter is
    about to serialize, before it copies anything to the output project.
    """
    pages, ids = {}, set()
    try:
        source = emit._documents(stage, plan.pages, plan.index(circuit))
        for path, _, docs, _, sheet in islice(source, len(plan.pages)):
            # _documents resolves exact page membership. The final PCB step
            # of its iterator is not part of schematic admission.
            native = emit._sch_page(docs)
            name, first = path.as_posix(), 1
            counts = Counter(d[0][1].get("uuid") for d in docs if d[0][1]["docType"] == "DEVICE"
                             and _text(d[0][1].get("uuid")))
            # This concerns scope/ownership only: library payload / cross-side
            # equivalence and managed DEVICE identity remain the existing cards.
            devices = frozenset(uuid for uuid, count in counts.items() if count == 1)
            for doc in docs:
                domain = doc[0][1]["docType"]
                if doc is not native:
                    if not _text(domain) or domain not in _COMPANIONS:
                        raise _fail(f"{name} 第 {first} 行", "不是已知的原理图内嵌库域")
                    _companion_framing(doc, name, first)
                else:
                    stamp = emit._page_uuid(native)
                    if stamp is not None and stamp in ids:
                        raise _fail(f"{name} 第 {first} 行", "生成器原理图页原生 UUID 重复")
                    if stamp is not None:
                        ids.add(stamp)
                    page = _Page(sheet, name, stamp, first, devices)
                    _check_page(native, page, "生成原件")
                    pages[sheet] = page
                first += len(doc)
    except (KeyError, TypeError, AttributeError, OSError, RecursionError):
        raise _fail("生成原件", "页域或原生结构无法读取") from None
    render = plan.render_page

    def checked_render(doc, props, sheet):
        page = pages[sheet]
        _check_page(doc, page, "标注前")
        if render is not None:
            render(doc, props, sheet)
        _check_page(doc, page, "标注后")

    return replace(plan, render_page=checked_render)
