"""Write-time equivalence for the DEVICE projection that emit actually replaces."""
from dataclasses import dataclass
from decimal import Decimal, DecimalException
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


def encode(value, ordinary):
    """Write the original number tokens; preserve unreferenced DEVICE data too."""
    if type(value) is _Real:
        return value.token
    if type(value) is _NegativeZero:
        return "-0"
    if type(value) is dict:
        return "{" + ",".join(ordinary(k) + ":" + encode(v, ordinary) for k, v in value.items()) + "}"
    if type(value) is list:
        return "[" + ",".join(encode(v, ordinary) for v in value) + "]"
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


def _mentions(value, identities):
    if type(value) is str:
        return not identities.isdisjoint(value.split("|"))
    if type(value) is list:
        return any(_mentions(item, identities) for item in value)
    if type(value) is dict:
        return any(_mentions(k, identities) or _mentions(item, identities) for k, item in value.items())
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


def verify_ownership(doc, renamed, ref):
    # Recheck the final local envelope after a known header ID was rebound.
    meta = metadata(doc, "PCB", ref)
    if renamed:
        for zone, item in _projections(doc, meta, "PCB", ref):
            if _mentions(item, renamed):
                raise _unknown(zone + " 可能仍引用即将替换的 UUID，归属不明", "PCB", ref)


def sync(meta, value):
    meta["attributes"].update(Value=value, Name=value)
    meta["title"] = value
