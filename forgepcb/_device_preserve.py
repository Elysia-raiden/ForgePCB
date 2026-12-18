"""Write-time equivalence for the DEVICE projection that emit actually replaces."""
from dataclasses import dataclass
from decimal import Decimal, DecimalException
from hashlib import sha256
import json
import math

from .nets import unique_object


# Keep decimal tokens separate from integers and strings. A normal json.loads
# float could make two distinct source values compare equal before the guard.
@dataclass(frozen=True)
class _Real:
    token: str


@dataclass(frozen=True)
class _NegativeZero:
    pass


def _integer(token):
    return _NegativeZero() if token == "-0" else int(token)


def _not_finite(_):
    raise ValueError("non-finite JSON")


def decode(text):
    try:
        return json.loads(text, object_pairs_hook=unique_object, parse_float=_Real,
                          parse_int=_integer, parse_constant=_not_finite)
    except (ValueError, RecursionError):
        raise ValueError("DEVICE 保全 UNKNOWN：原始记录不是唯一有效的 JSON") from None


def encode(value, ordinary, *, canonical=False):
    """Preserve numeric tokens on output or canonicalize them exactly for equality."""
    if type(value) is _Real:
        if not canonical:
            return value.token
        sign, digits, exponent = Decimal(value.token).as_tuple()
        full = "".join(map(str, digits))
        significant = full.rstrip("0")
        exponent = exponent + len(full) - len(significant) if significant else 0
        # Even an integral decimal stays distinct from a JSON integer.
        return f"{'-' if sign else ''}{significant or '0'}e{exponent}"
    if type(value) is _NegativeZero:
        return "-0"
    if type(value) is dict:
        keys = sorted(value) if canonical else value
        return "{" + ",".join(ordinary(k) + ":" + encode(value[k], ordinary, canonical=canonical)
                              for k in keys) + "}"
    if type(value) is list:
        return "[" + ",".join(encode(v, ordinary, canonical=canonical) for v in value) + "]"
    return ordinary(value)


def _equal(a, b):
    if type(a) is not type(b):
        return False
    if type(a) is dict:
        return a.keys() == b.keys() and all(_equal(a[k], b[k]) for k in a)
    if type(a) is list:
        return len(a) == len(b) and all(_equal(x, y) for x, y in zip(a, b))
    if type(a) is _Real:
        x, y = Decimal(a.token), Decimal(b.token)
        return x == y and (not x.is_zero() or x.is_signed() == y.is_signed())
    return a == b


def _roundtrippable(value):
    # Downstream software also decodes with ordinary JSON numbers (including
    # binary64 in Node). Don't approve opaque numbers it may silently change.
    if type(value) is _Real:
        number = float(value.token)
        # JS may serialize an integral decimal as an integer (incl. -0).
        return (math.isfinite(number) and not number.is_integer()
                and Decimal(value.token) == Decimal(str(number)))
    if type(value) is _NegativeZero:
        return False
    if type(value) is int:
        return abs(value) <= (1 << 53) - 1
    if type(value) in (dict, list):
        return all(_roundtrippable(v) for v in (value.values() if type(value) is dict else value))
    return True


def _unknown(zone, side, ref):
    return ValueError(f"DEVICE 保全 UNKNOWN（{side}，位号 {ref}）：{zone}")


def _text(value):
    return type(value) is str and bool(value) and value.strip() == value


def _local_header(h, side, ref):
    # DOCHEAD may omit id/ticket; an embedded META is a singleton. The
    # legacy emitter also writes local string ids for those two rows.
    if ("id" in h and not _text(h["id"])) or ("ticket" in h and not _clock(h["ticket"])):
        raise _unknown("原生行 ID 或票据无效", side, ref)
    if "pend" in h or "revoke" in h:
        raise _unknown("不支持协同或撤回记录", side, ref)
    return {k: v for k, v in h.items() if k not in ("id", "ticket")}


def _clock(value):
    return type(value) is int and 0 <= value <= (1 << 53) - 1


def _document_head(head, side, ref):
    # Writer-local save metadata is kept on its own side, never transplanted.
    # An explicit provenance/version is not a save timestamp and must match.
    clocks = ("updateTime", "ticket", "firstTicket")
    if (any(k in head and not _clock(head[k]) for k in clocks)
            or any(k in head and not _text(head[k]) for k in ("client", "editVersion"))
            or ("version" in head and type(head["version"]) is not str)):
        raise _unknown("DOCHEAD 写入端元数据无效", side, ref)
    local = {"uuid", "client", "editVersion", *clocks}
    if "updateTime" in head and head.get("version") == str(head["updateTime"]):
        local.add("version")
    return {k: v for k, v in head.items() if k not in local}


def metadata(doc, side, ref):
    # The DEVICE document format has exactly one singleton META and no other
    # primitive. Unknown rows, tombstones and even repeated META are not a
    # safe equivalence proof, irrespective of ticket or ordering.
    if len(doc) != 2 or doc[1][0].get("type") != "META":
        raise _unknown("只支持 DOCHEAD 后唯一的 META，不支持其他或重复记录", side, ref)
    (header, head), (row, meta) = doc
    if (header.get("type") != "DOCHEAD" or type(head) is not dict or head.get("docType") != "DEVICE"
            or not _text(head.get("uuid")) or type(meta) is not dict
            or type(meta.get("attributes")) is not dict):
        raise _unknown("DOCHEAD 或 META.attributes 形态无效", side, ref)
    _local_header(header, side, ref)
    _local_header(row, side, ref)
    if (("id" in header and header["id"] == row.get("id"))
            or ("ticket" in header and "ticket" in row and header["ticket"] >= row["ticket"])):
        raise _unknown("DOCHEAD 与 META 原生行身份或顺序不明", side, ref)
    _document_head(head, side, ref)
    attrs = meta["attributes"]
    if ("title" in meta and type(meta["title"]) is not str
            or any(k in attrs and type(attrs[k]) is not str for k in ("Name", "Value"))):
        raise _unknown("受管名称/值不是文本", side, ref)
    return meta


def _projections(doc, meta, side, ref):
    (header, head), (row, _) = doc
    return (
        ("DOCHEAD 行头", _local_header(header, side, ref)),
        ("DOCHEAD 主体", _document_head(head, side, ref)),
        ("META 行头", _local_header(row, side, ref)),
        ("META 主体", {k: v for k, v in meta.items() if k not in ("title", "attributes")}),
        ("META.attributes", {k: v for k, v in meta["attributes"].items() if k not in ("Name", "Value")}),
    )


@dataclass(frozen=True)
class _Pairs:
    # A read-only projection: repeated keys cannot conceal an earlier reference.
    items: list


def _mentions(value, identities):
    """Exact leaves, with one explicit embedded JSON object/array per branch."""
    pending = [(value, True)]
    while pending:
        item, embedded = pending.pop()
        if type(item) is str:
            if item in identities:
                return True
            entry, sep, library = item.partition("|")
            # The documented project-library source form is entry|library.
            if (sep and entry in identities and library and "|" not in library
                    and not any(c.isspace() for c in library)):
                return True
            if not embedded or not item.lstrip().startswith(("{", "[")):
                continue
            try:
                decoded = json.loads(item, object_pairs_hook=_Pairs, parse_constant=_not_finite,
                                     parse_int=lambda _: None, parse_float=lambda _: None)
            except ValueError:
                continue  # No explicit JSON structure, e.g. a display note.
            except RecursionError:
                raise ValueError("DEVICE 保全 UNKNOWN：编码扩展嵌套过深，旧身份归属不明") from None
            pending.append((decoded, False))
        elif type(item) is list:
            pending.extend((child, embedded) for child in item)
        elif type(item) in (dict, _Pairs):
            entries = item.items() if type(item) is dict else item.items
            for key, child in entries:
                pending.extend(((key, embedded), (child, embedded)))
    return False


def verify(sch, pcb, pcb_meta, ref):
    sch_meta = metadata(sch, "SCH_PAGE", ref)
    for field in ("Symbol", "Footprint"):
        if not _text(sch_meta["attributes"].get(field)) or not _text(pcb_meta["attributes"].get(field)):
            raise _unknown(f"META.attributes.{field} 引用无效", "SCH_PAGE/PCB", ref)
        if sch_meta["attributes"][field] != pcb_meta["attributes"][field]:
            raise ValueError(f"两侧 {field} 不一致：{ref}")
    left = _projections(sch, sch_meta, "SCH_PAGE", ref)
    right = _projections(pcb, pcb_meta, "PCB", ref)
    for (zone, a), (_, b) in zip(left, right, strict=True):
        try:
            if not _equal(a, b):
                raise _unknown(zone + " 含两侧不一致的字段、类型、值或顺序", "SCH_PAGE/PCB", ref)
            safe = _roundtrippable(a) and _roundtrippable(b)
        except (DecimalException, OverflowError, RecursionError):
            safe = False
        if not safe:
            raise _unknown(zone + " 数值不能无损通过普通 JSON 读写", "SCH_PAGE/PCB", ref)


def library_digest(doc, meta, side, ref):
    # Local equality receipt, not vendor authentication. Do not round any
    # actual value or collapse an integer, decimal or Boolean into another.
    projected = dict(_projections(doc, meta, side, ref))
    try:
        raw = encode(projected, lambda v: json.dumps(v, ensure_ascii=True, allow_nan=False), canonical=True)
        return sha256(raw.encode("ascii")).hexdigest()
    except (DecimalException, ValueError, OverflowError, RecursionError):
        raise _unknown("DEVICE 投影无法精确核对", side, ref) from None


def verify_library(doc, expected, renamed, side, ref):
    meta = metadata(doc, side, ref)
    if library_digest(doc, meta, side, ref) != expected.library_sha256:
        raise _unknown("交付同 UUID 的 DEVICE 内容与已核原件不符", side, ref)
    if (meta.get("title") != expected.name
            or any(meta["attributes"].get(k) != expected.name for k in ("Name", "Value"))):
        raise _unknown("交付 DEVICE 受管名称/值与已核输入不符", side, ref)
    if renamed:
        for zone, item in _projections(doc, meta, side, ref):
            if _mentions(item, renamed):
                raise _unknown(zone + " 可能仍引用即将替换的 UUID，归属不明", side, ref)


def sync(meta, value):
    meta["attributes"].update(Value=value, Name=value)
    meta["title"] = value


@dataclass(frozen=True)
class InstanceDevice:
    """Expected output, frozen from a particular instance's original library."""
    original: str
    uuid: str
    inline: bool
    name: str
    source: str
    library_sha256: str


def _device_name(value, side, ref):
    if value is None:
        # The producer can omit the field (or emit an unbound null).
        return None
    if type(value) is not str:
        raise _unknown("COMPONENT.attrs.DeviceName 形态无效", side, ref)
    hint = value.lstrip()
    if not hint.startswith(("{", "[")):
        return None  # A plain display name does not name a library document.
    try:
        fields = json.loads(hint, object_pairs_hook=unique_object, parse_constant=_not_finite)
    except json.JSONDecodeError:
        if hint.startswith("["):
            return None  # E.g. "[0603] Resistor", not a JSON identity.
        raise _unknown("COMPONENT.attrs.DeviceName 结构无效", side, ref) from None
    except (ValueError, RecursionError):
        raise _unknown("COMPONENT.attrs.DeviceName 结构无效或键重复", side, ref) from None
    if (type(fields) is not dict or "uuid" not in fields or fields.keys() - {"uuid", "name", "source"}
            or any(k in fields and type(fields[k]) is not str for k in ("name", "source"))
            or (fields["uuid"] not in (None, "") and not _text(fields["uuid"]))):
        raise _unknown("COMPONENT.attrs.DeviceName 含未知字段、类型或身份", side, ref)
    return fields


def admit_instance(native, original, uuid, name, side, ref, *, library):
    if type(native) is not dict:
        raise _unknown("COMPONENT.attrs 不是对象", side, ref)
    inline = "Device" in native
    if inline and (not _text(native["Device"]) or native["Device"] != original):
        raise _unknown("COMPONENT.attrs.Device 与本侧外置 Device 原生归属不符", side, ref)
    described = _device_name(native.get("DeviceName"), side, ref)
    if described is not None and described["uuid"] not in (None, "", original):
        raise _unknown("COMPONENT.attrs.DeviceName.uuid 与本侧外置 Device 原生归属不符", side, ref)
    return InstanceDevice(original, uuid, inline, name, described.get("source", "") if described else "", library)


def other_instance_claims(native):
    """Only recognize known UUID-bearing fields on an otherwise unbound instance."""
    if type(native) is not dict:
        return ()
    try:
        bound = _device_name(native.get("DeviceName"), "PCB", "")
    except ValueError:
        bound = None
    return native.get("Device"), bound.get("uuid") if bound else None


def write_instance(native, expected):
    if expected.inline:
        native["Device"] = expected.uuid
    native["DeviceName"] = json.dumps(
        dict(uuid=expected.uuid, name=expected.name, source=expected.source), separators=(",", ":"),
        ensure_ascii=True)


def verify_instance(native, outer, expected, side, ref, *, renamed):
    if outer != expected.uuid:
        raise _unknown("交付外置 ATTR.Device 未指向该器件的 DEVICE", side, ref)
    if type(native) is not dict or (expected.inline and "Device" not in native):
        raise _unknown("交付缺少原有 COMPONENT.attrs.Device 声明", side, ref)
    if "Device" in native and native["Device"] != expected.uuid:
        raise _unknown("交付 COMPONENT.attrs.Device 未指向该器件的 DEVICE", side, ref)
    described = _device_name(native.get("DeviceName"), side, ref)
    if (described is None or described.get("uuid") != expected.uuid
            or described.get("name") != expected.name or described.get("source") != expected.source):
        raise _unknown("交付 COMPONENT.attrs.DeviceName 的身份、名称或来源不符", side, ref)
    if renamed and _mentions(expected.source, renamed):
        raise _unknown("COMPONENT.attrs.DeviceName.source 仍可能引用旧 UUID，归属不明", side, ref)


def verify_unpaired(doc, renamed):
    """Do not change or reinterpret unrelated DEVICEs; only detect known old aliases in opaque data."""
    if not renamed:
        return
    for i, (header, body) in enumerate(doc):
        extra_header = {k: v for k, v in header.items() if k not in ("type", "id", "ticket")}
        payload = body
        if i == 0 and type(body) is dict:
            payload = {k: v for k, v in body.items() if k not in ("docType", "uuid")}
        elif header["type"] == "META" and type(body) is dict:
            # These explicit display fields are not an identity declaration.
            payload = {k: v for k, v in body.items() if k not in ("title", "attributes")}
            attrs = body.get("attributes")
            payload["attributes"] = ({k: v for k, v in attrs.items() if k not in ("Name", "Value")}
                                     if type(attrs) is dict else attrs)
        if _mentions(extra_header, renamed) or _mentions(payload, renamed):
            area = "DOCHEAD" if i == 0 else "内部记录"
            raise _unknown(f"未配对 DEVICE 的{area}可能仍引用旧 UUID，归属不明", "PCB", "未绑定")
