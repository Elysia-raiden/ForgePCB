"""读取文件夹工程中单份 .epcb2 的静态 PCB 文档，不解释协同编辑状态。"""
from dataclasses import dataclass
from decimal import Decimal
import json
from pathlib import Path

from .nets import required, unique_object


def decode(data):
    return json.loads(data, parse_float=Decimal, object_pairs_hook=unique_object)


def _identifier_decimal(value):
    # Preserve the numeric type used by consumers (e.g. integral layer IDs
    # are not fractional tokens) while resolving exact Decimal ticket keys.
    # Strip coefficient zeroes without rounding or expanding huge exponents.
    sign, digits, exp = value.as_tuple()
    end = len(digits)
    while end and digits[end - 1] == 0:
        end -= 1
    if not end:
        return "0.0"
    token = format(Decimal((sign, digits[:end], exp + len(digits) - end)), "G")
    return token if "." in token or "E" in token else token + ".0"


def _identifier_json(value):
    if type(value) is Decimal:
        return _identifier_decimal(value)
    if type(value) is list:
        return "[" + ",".join(map(_identifier_json, value)) + "]"
    if type(value) is dict:
        return "{" + ",".join(_identifier_json(k) + ":" + _identifier_json(v)
                              for k, v in value.items()) + "}"
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def normalized(key):
    if not isinstance(key, str) or not key:
        raise ValueError("非法对象标识")
    if key.startswith("["):
        return _identifier_json(decode(key))
    return key


def _partition_record(line):
    quoted = escaped = False
    for i, char in enumerate(line):
        if quoted:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quoted = False
        elif char == '"':
            quoted = True
        elif char == "|" and line[i:i + 2] == "||":
            return line[:i], "||", line[i + 2:]
    return line, "", ""


def records(path: Path):
    """只在 PCB 文档内合并票据。类型变化、删除也参与同一 ID 的竞争。"""
    rows = {}
    seen = {}
    board_id = client = None
    with path.open(encoding="utf-8-sig") as stream:
        for i, line in enumerate(stream, 1):
            if not line.strip():
                continue
            header, sep, body = _partition_record(line.rstrip("\n"))
            # 有的保存版本省略最后一个终止符。仅在 EOF 且 JSON 完整时接受。
            if sep and not line.endswith("\n") and not body.endswith("|"):
                try:
                    final = decode(body)
                except json.JSONDecodeError as error:
                    raise json.JSONDecodeError(f"第 {i} 行末尾 JSON 解码失败：{error.msg}",
                                               error.doc, error.pos) from None
                if not isinstance(final, dict):
                    raise ValueError(f"第 {i} 行末尾缺少完整对象")
                body += "|"
            if not sep or not body.endswith("|"):
                raise ValueError(f"第 {i} 行记录不完整")
            head = decode(header)
            kind = required(head, "type")
            if kind == "DOCHEAD":
                meta = decode(body[:-1])
                client = None
                if required(meta, "docType") == "PCB":
                    uid = required(meta, "uuid")
                    if board_id and board_id != uid:
                        raise ValueError("不支持多个 PCB 文档")
                    board_id, client = uid, required(meta, "client")
                    if "pend" in head or "revoke" in head:
                        raise ValueError(f"第 {i} 行涉及不支持的协同或文档删除状态")
                continue
            if client is None:
                continue
            if "pend" in head or "revoke" in head or kind == "DELETE_DOC":
                raise ValueError(f"第 {i} 行涉及不支持的协同或文档删除状态")
            key = normalized(head["id"])
            if type(head["ticket"]) is not int or head["ticket"] < 0:
                raise ValueError(f"第 {i} 行票据无效")
            version = head["ticket"], client
            identity = key, version
            declaration = kind, body
            if identity in seen and seen[identity] != declaration:
                raise ValueError(f"第 {i} 行相同版本内容冲突")
            seen[identity] = declaration
            old = rows.get(key)
            if not old or version > old[0]:
                rows[key] = version, kind, body, i
    if not board_id:
        raise ValueError("没有 PCB 文档")
    for key, (_, kind, body, i) in rows.items():
        if body != "|" and kind in {"LAYER", "LAYER_PHYS", "LINE", "ARC", "POLY", "VIA"}:
            yield kind, key, decode(body[:-1]), i


@dataclass(frozen=True)
class Trace:
    key: str
    line: int
    net: str
    layer: int
    width_nm: Decimal


@dataclass
class Board:
    copper: list[int]
    traces: list[Trace]
    vias: int
    unsupported: list[int]


def _trace_width_nm(width: Decimal) -> Decimal:
    # Multiply the coefficient, retaining its scale without using the caller's
    # Decimal context or expanding the exponent into an integer power of ten.
    sign, digits, exponent = width.as_tuple()
    product = []
    carry = 0
    for digit in reversed(digits):
        carry, digit = divmod(digit * 25400 + carry, 10)
        product.append(digit)
    while carry:
        carry, digit = divmod(carry, 10)
        product.append(digit)
    return Decimal((sign, tuple(reversed(product)), exponent))


def load(path):
    copper = {}
    layers = {}
    order = {}
    geometry = []
    vias = 0
    for kind, key, data, line in records(path):
        if kind in ("LAYER", "LAYER_PHYS"):
            tag, layer = decode(key)
            if (tag != kind or type(layer) is not int or
                    type(data.get("layerId", layer)) is bool or data.get("layerId", layer) != layer):
                raise ValueError(f"第 {line} 行层标识不一致")
            if kind == "LAYER_PHYS":
                order[layer] = data["zIndex"]
            else:
                role = required(data, "layerType")
                layers[layer] = role
                if role in ("TOP", "BOTTOM", "SIGNAL", "PLANE") and data["use"] is True:
                    copper[layer] = role
        elif kind == "VIA":
            vias += 1
        else:
            geometry.append((kind, key, data, line))
    if (len(copper) < 2 or any(type(order.get(i)) is not int for i in copper) or
            len({order[i] for i in copper}) != len(copper)):
        raise ValueError("物理铜层缺失或层序不唯一")
    stack = sorted(copper, key=order.get)
    if (copper[stack[0]] != "TOP" or copper[stack[-1]] != "BOTTOM"
            or any(copper[layer] not in ("SIGNAL", "PLANE") for layer in stack[1:-1])):
        raise ValueError("叠层上下表面无法确认")
    traces, unknown = [], []
    for kind, key, data, line in geometry:
        layer = data["layerId"]
        if type(layer) is not int or layer not in layers:
            raise ValueError(f"第 {line} 行图元层未知")
        if layer not in copper:
            if data.get("netName") or layers[layer] in ("TOP", "BOTTOM", "SIGNAL", "PLANE"):
                unknown.append(line)
            continue
        if kind != "LINE" or not data.get("netName"):
            unknown.append(line)
            continue
        width = data["width"]
        if type(width) not in (int, Decimal) or not 0 < width < 1_000_000:
            raise ValueError(f"第 {line} 行线宽无效")
        traces.append(Trace(key, line, required(data, "netName"), layer, _trace_width_nm(Decimal(width))))
    return Board(stack, traces, vias, unknown)
