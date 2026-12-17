"""从单块 PCB 的保存字节独立读取板上位姿；只读，不解释编辑器显示坐标。"""
from collections import defaultdict
from decimal import Decimal, Inexact, localcontext
from hashlib import sha256
import json
from pathlib import Path
import re

from . import board, nets, project
from .constraints import scaled_integer


_ROLES = {1: "TOP", 2: "BOTTOM"}
_COPPER = {"TOP", "BOTTOM", "SIGNAL", "PLANE"}
_FIELDS = {"ref", "layer", "locked", "x", "y", "angle"}


# .epcb2 的嵌入库是独立文档，通常先于 PCB，不与板上对象共享记录 ID。
# https://prodocs.lceda.cn/en/api/guide/cli.html#vi-writing-pcb-files
_LIBRARY_DOCS = {"SYMBOL", "FOOTPRINT", "DEVICE"}
_SYMBOL_KINDS = {"META", "CANVAS", "PART", "PIN", "LINE", "POLY", "ATTR", "ARC",
                 "CIRCLE", "ELLIPSE", "RECT", "BEZIER", "STRING", "TEXT", "OBJ"}
_BOARD_ONLY = {"COMPONENT", "PAD_NET", "LAYER_PHYS", "NET"}


def _text(value):
    if type(value) is not str or not value or value.strip() != value or not value.isprintable():
        raise ValueError("原生位号或身份缺失或无效")
    return value


def _object(raw):
    value = board.decode(raw)
    if type(value) is not dict:
        raise ValueError("原生记录必须为 JSON 对象")
    return value


def _saved_bytes(root, files, key):
    raw = (root / key).read_bytes()
    if sha256(raw).hexdigest() != files[key]:
        raise ValueError("读取位姿时原生工程发生变化")
    return raw


def _check_library(domain, live):
    if domain not in _LIBRARY_DOCS:
        return
    count = sum(body is not None for _, _, body in live.values())
    if not count or (domain == "DEVICE" and count != 1):
        raise ValueError(f"{domain} 嵌入库文档不完整")


def _records(raw, pcb_id):
    """原位解析库前置/后置顺序，仅投影唯一 PCB 的当前记录。

    库记录核对容器、边界、票据与局部 ID；不投影库几何或替代封装独立读回。
    """
    pcb, domain, live = None, None, {}
    doc_ids, seen = set(), set()
    lines = raw.decode("utf-8-sig").split("\n")
    for number, line in enumerate(lines, 1):
        line = line.removesuffix("\r")
        if not line.strip():
            continue
        header, sep, payload = line.partition("||")
        try:
            if not sep or (not payload.endswith("|")
                           and not (number == len(lines) and payload.endswith("}"))):
                raise ValueError("原生记录缺少结束符或已截断")
            head = _object(header)
            kind = _text(head["type"])
            if "pend" in head or "revoke" in head or kind == "DELETE_DOC":
                raise ValueError("不支持协同编辑或删除文档")
            if kind == "DOCHEAD":
                _check_library(domain, live)
                body = _object(payload.removesuffix("|"))
                domain, uid = _text(body["docType"]), _text(body["uuid"])
                if domain == "PCB":
                    if uid != pcb_id:
                        raise ValueError("PCB 文档身份与工程入口不符")
                    if pcb is not None:
                        raise ValueError("原生文件包含重复 PCB 文档头")
                    _text(body["client"])
                elif domain not in _LIBRARY_DOCS:
                    raise ValueError(f"不支持其他嵌入文档：{domain}")
                if uid in doc_ids:
                    raise ValueError(f"原生文档 UUID 重复：{uid}")
                doc_ids.add(uid)
                live, seen = {}, set()
                if domain == "PCB":
                    pcb = live
                continue
            if domain is None:
                raise ValueError("原生记录缺少所属文档头")
            key, ticket = board.normalized(_text(head["id"])), head["ticket"]
            if type(ticket) is not int or ticket < 0:
                raise ValueError("票据无效")
            version = key, ticket
            if version in seen:
                raise ValueError("同一原生对象和票据重复或冲突")
            seen.add(version)
            body = _object(payload.removesuffix("|")) if payload != "|" else None
            if domain in _LIBRARY_DOCS:
                if (kind in _BOARD_ONLY or (domain == "DEVICE" and kind != "META")
                        or (domain == "SYMBOL" and kind not in _SYMBOL_KINDS)):
                    raise ValueError(f"{domain} 嵌入库文档含不支持的记录：{kind}")
                if key in live and live[key][1] != kind:
                    raise ValueError(f"{domain} 嵌入库文档记录 ID 冲突：{key}")
            if key not in live or ticket > live[key][0]:
                live[key] = ticket, kind, body
        except (KeyError, ValueError, TypeError) as exc:
            raise ValueError(f"PCB 第 {number} 行：{exc}") from exc
    _check_library(domain, live)
    if pcb is None:
        raise ValueError("未找到唯一支持的 PCB 文档")
    result = defaultdict(dict)
    for key, (_, kind, body) in pcb.items():
        if body is not None:
            result[kind][key] = body
    return result


def _layers(records):
    roles, order = {}, {}
    for kind in ("LAYER", "LAYER_PHYS"):
        for key, body in records[kind].items():
            tag, layer = board.decode(key)
            linked = body.get("layerId", layer)
            if tag != kind or type(layer) is not int or type(linked) is not int or linked != layer:
                raise ValueError("原生层标识冲突")
            if kind == "LAYER":
                role = _text(body["layerType"])
                if role in _COPPER:
                    if type(body["use"]) is not bool:
                        raise ValueError("铜层启用状态未明确")
                    if body["use"]:
                        roles[layer] = role
            else:
                z = body["zIndex"]
                if type(z) is not int:
                    raise ValueError("原生铜层缺少有效物理顺序")
                order[layer] = z
    if roles != _ROLES or order.keys() != _ROLES.keys() or order[1] >= order[2]:
        raise ValueError("仅支持已证明的双层映射 T=1、B=2")


def _saved_field(embedded, attrs, field):
    copies = [_text(source[field]) for source in (embedded, attrs) if field in source]
    if not copies or len(set(copies)) != 1:
        raise ValueError(f"保存的 {field} 缺失或冲突")
    return copies[0]


def _number(value):
    if type(value) not in (int, float, Decimal):
        raise ValueError("位姿需要明确的有限数值")
    number = Decimal(str(value))
    if not number.is_finite() or not -10**12 <= number <= 10**12:
        raise ValueError("位姿数值非有限或超出读回范围")
    return number


def _pose(body, layer_key, angle_key):
    layer, locked = body[layer_key], body["locked"]
    if type(layer) is not int or layer not in _ROLES or type(locked) is not bool:
        raise ValueError("原生层或锁状态无效")
    x, y = (_number(body[k]) for k in ("x", "y"))
    angle = scaled_integer(str(_number(body[angle_key])), "deg") % 360_000
    return x, y, angle, layer, locked


def _saved(records):
    components = records["COMPONENT"]
    if not components:
        raise ValueError("没有保存的器件位姿，不能证明覆盖")
    attrs = defaultdict(dict)
    for row in records["ATTR"].values():
        name = row.get("key")
        if name not in ("Designator", "Unique ID"):
            continue
        parent = board.normalized(_text(row["parentId"]))
        if parent not in components or name in attrs[parent]:
            raise ValueError(f"{parent} 器件属性重复或无父对象：{name}")
        attrs[parent][name] = row["value"]
    saved, seen_uids = {}, set()
    for key, body in components.items():
        embedded = body.get("attrs", {})
        if (type(embedded) is not dict or embedded.get("Reuse Block") or body.get("partitionId")
                or any(body.get(k, False) is not False for k in ("mirror", "isMirror"))):
            raise ValueError(f"{key} 不支持镜像或非扁平实例")
        ref = _saved_field(embedded, attrs[key], "Designator")
        uid = _saved_field(embedded, attrs[key], "Unique ID")
        if ref in saved or uid in seen_uids:
            raise ValueError(f"{ref} 保存的位号或 Unique ID 重复")
        saved[ref] = uid, _pose(body, "layerId", "angle")
        seen_uids.add(uid)
    return saved


def _checked_poses(saved, export_rows, pcb):
    if type(export_rows) is not list:
        raise ValueError("缺少原生导出位姿行")
    if {part.ref: uid for uid, part in pcb.items()} != {r: v[0] for r, v in saved.items()}:
        raise ValueError("导出 PCB 网表与保存器件的稳定身份或覆盖不符")
    seen = set()
    for row in export_rows:
        if type(row) is not dict or set(row) not in (_FIELDS, _FIELDS | {"object_id"}):
            raise ValueError("导出位姿行字段不符")
        ref = _text(row["ref"])
        if ref in seen or ref not in saved:
            raise ValueError(f"{ref} 导出位号重复或无保存证据")
        seen.add(ref)
        uid, (x, y, angle, layer, locked) = saved[ref]
        if "object_id" in row and _text(row["object_id"]) != uid:
            raise ValueError(f"{ref} 导出位姿身份与保存的 Unique ID 不符")
        rx, ry, ra, rl, rlock = _pose(row, "layer", "angle")
        with localcontext() as ctx:
            ctx.prec = 48
            ctx.traps[Inexact] = True  # 超出可比较精度时不让差值舍入进容差。
            if (max(abs(x-rx), abs(y-ry)) > Decimal(".001")
                    or (angle, layer, locked) != (ra, rl, rlock)):
                raise ValueError(f"{ref} 导出位姿、原生层或锁状态与保存记录不符")
    if seen != saved.keys():
        raise ValueError("导出位姿未完整覆盖保存器件")
    # 只有保存值进入返回行；导出仅用于交叉验证，不覆盖保存事实。
    return [dict(ref=ref, object_id=uid, x=float(x), y=float(y),
                 angle=angle / 1000, layer=layer, locked=locked)
            for ref, (uid, (x, y, angle, layer, locked)) in sorted(saved.items())]


def read_poses(root, *, fingerprint, observations) -> list[dict]:
    """核实保存工程的位姿，返回可传给 mechanical.readback 的原生实读行。

    fingerprint 须由调用方独立持有；observations 为现有封存 nets.json 原字节，
    包含导出端 forgepcb 证据和 value.poses。核验原导出摘要和工程指纹，不签名、
    重封旧导出或以本次目录计算预期。调用方须信任导出生产者并保持其原始封套；
    摘要既不认证来源，也无法识别被重新封存且全部本卡观察事实不变的旧行。
    legacy 行无 object_id 时，须完整交叉核对
    保存 COMPONENT/ATTR 与同版导出 PCB 网表的唯一 ref ↔ Unique ID；不猜 ID。

    仅支持 UTF-8 文件夹单 PCB；可含前置或后置的 SYMBOL、FOOTPRINT、DEVICE。
    T/1、B/2 共用原生顶视坐标，单位 mil 和度。
    不应用画布显示原点、单位或镜像；不验证设计、DRC 或编辑器现场。
    """
    if type(fingerprint) is not str or not re.fullmatch(r"[0-9a-f]{64}", fingerprint):
        raise ValueError("需要独立预期的工程 SHA-256 指纹")
    if type(observations) is not bytes:
        raise ValueError("需要已封存的 nets.json 原字节，不能使用裸位姿行")
    try:
        root = Path(root)
        if not root.is_dir() or root.is_symlink():
            raise ValueError("需提供实际的保存工程目录")
        before = project.snapshot(root)
        if project.digest(before) != fingerprint:
            raise ValueError("保存工程指纹与独立预期不符")
        project.validate(root, before)
        board_path, = (key for key in before if key.lower().endswith(".epcb2"))
        entry_path, = (key for key in before if key.lower().endswith(".eprj3"))
        entry = _object(_saved_bytes(root, before, entry_path))
        pcbs = entry["profile"]["pcbs"]
        if type(pcbs) not in (dict, list):
            raise ValueError("工程入口缺少明确的 PCB 文档身份")
        pcb_id, = pcbs
        records = _records(_saved_bytes(root, before, board_path), _text(pcb_id))
        _layers(records)
        saved = _saved(records)
        _, pcb, evidence = nets.decode(observations)
        if not evidence or type(evidence["schema"]) is not int or evidence["fingerprint"] != fingerprint:
            raise ValueError("导出未封存或非同版：请提供对应工程的原始导出")
        # 保留原导出十进制字面值比较位姿；既有封套摘要的计算规则不变。
        raw = json.loads(observations, parse_float=Decimal, object_pairs_hook=nets.unique_object)
        rows = _checked_poses(saved, raw["value"]["poses"], pcb)
        if project.snapshot(root) != before:
            raise ValueError("读取位姿期间原生工程发生变化")
        return rows
    except (KeyError, TypeError, OSError, AttributeError, ArithmeticError) as exc:
        raise ValueError(f"位姿读回缺少完整的原生证据：{exc}") from exc
