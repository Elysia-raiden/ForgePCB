"""从单块 PCB 的保存字节独立读取板上位姿；只读，不解释编辑器显示坐标。"""
from collections import defaultdict
from dataclasses import dataclass
from decimal import Decimal, Inexact, localcontext
from hashlib import sha256
import json
from pathlib import Path
import re

from . import board, nets, project
from .constraints import scaled_integer


_ROLES = {1: "TOP", 2: "BOTTOM"}
_COPPER = {"TOP", "BOTTOM", "SIGNAL", "PLANE"}
# 官方层代码与本文件 LAYER 的角色两者一致，才可排除在安装铜面之外。
# https://prodocs.lceda.cn/en/format/primitives/reference/e-layer-code/
_OUTER_STACK = {
    3: ("TOP_SILK", -1), 5: ("TOP_SOLDER_MASK", -1), 7: ("TOP_PASTE_MASK", -1),
    4: ("BOT_SILK", 1), 6: ("BOT_SOLDER_MASK", 1), 8: ("BOT_PASTE_MASK", 1),
    361: ("SUBSTRATE", 0),
}
_LAYER_PHYS_FIELDS = {"layerId", "material", "thickness", "permittivity", "lossTangent",
                      "isKeepIsland", "zIndex"}

_FIELDS = {"ref", "layer", "locked", "x", "y", "angle"}


# .epcb2 的嵌入库是独立文档，通常先于 PCB，不与板上对象共享记录 ID。
# https://prodocs.lceda.cn/en/api/guide/cli.html#vi-writing-pcb-files
_LIBRARY_DOCS = {"SYMBOL", "FOOTPRINT", "DEVICE"}
# 符号定义与板上记录是不同文档域。图形保留来源，不具备板上的位姿或铜语义。
_SYMBOL_DEFINITION = {"META", "CANVAS", "PART", "PIN", "ATTR"}
_SYMBOL_DISPLAY = {"LINE", "POLY", "ARC", "CIRCLE", "ELLIPSE", "RECT",
                   "BEZIER", "STRING", "TEXT", "OBJ", "TABLE"}
_BOARD_ONLY = {"COMPONENT", "PAD_NET", "FOOTPRINT_NET", "LAYER_PHYS", "NET"}
_FOOTPRINT_NET_OPTIONALS = {"netType", "specialColor", "differentialName", "equalLengthGroupName"}
_FOOTPRINT_NET_FLAGS = {"retLine", "isPositiveNet"}
_FOOTPRINT_NET_LEGACY = {"componentId", "primitiveId", "net"}

_POSE_KINDS = {"COMPONENT", "ATTR", "LAYER", "LAYER_PHYS"}
# 这些类型是其他动作的证据。本卡不把它们判成有效铜、连接或制造数据。
# 库中的转换占位只在 SYMBOL 容器有实测；不把它当作板或封装的通用授权。
_PCB_NON_POSE = {
    "META", "CANVAS", "D3_ATTRIBUTE", "LAYER_3D", "ACTIVE_LAYER", "NET", "PRIMITIVE",
    "GROUP", "SILK_OPTS", "PREFERENCE", "VIA", "PAD", "LINE", "ARC", "OBJ", "EQLEN_GRP",
    "POLY", "FILL", "LAYER_FILL", "REGION", "POUR", "POURED", "IMAGE", "TEARDROP",
    "FPC_FILL", "SHELL", "CREASE", "SHELLCUT", "SHELL_ENTITY", "BOSS", "STRING",
    "DIMENSION", "PAD_NET", "FOOTPRINT_NET", "RULE_TEMPLATE", "RULE", "RULE_SELECTOR",
    "PANELIZE", "BOARD", "X_NET_GROUP", "X_NET",
}


@dataclass(frozen=True)
class _SourceRow:
    document: str
    key: str
    kind: str
    ticket: int
    line: int
    body: dict | None


@dataclass(frozen=True)
class _Saved:
    board: dict[str, _SourceRow]
    symbol_display: tuple[_SourceRow, ...]
    footprint_nets: tuple[_SourceRow, ...]
    component_deletions: frozenset[str]

    def project(self, *, poses):
        """板上事实独立投影。联合消费者仍得到所有板记录，以核对铜和 PAD_NET。"""
        result = defaultdict(dict)
        for row in self.board.values():
            if row.body is None:
                continue
            if poses and row.kind not in _POSE_KINDS:
                if row.kind not in _PCB_NON_POSE:
                    raise ValueError(f"保存的 PCB 含未核验图元或指令：{row.kind}（第 {row.line} 行）")
                continue
            try:
                _check_component_child(row.kind, row.key, row.body, self.component_deletions)
            except ValueError as exc:
                raise ValueError(f"PCB 第 {row.line} 行：{exc}") from exc
            result[row.kind][row.key] = row.body
        return result


def _check_component_child(kind, key, body, deletions):
    """外置子记录的父键只是行键；断代后，相同父键不证明归属。"""
    if not deletions:
        return
    if kind == "ATTR":
        parent = body.get("parentId")
        if type(parent) is not str or not parent:
            return  # 自由属性不是组件证据；字段本身仍由其消费者检查。
    elif kind == "PAD_NET":
        parts = board.decode(key)
        if type(parts) is not list or len(parts) != 4 or parts[0] != kind or type(parts[1]) is not str:
            raise ValueError("原生 PAD_NET 父对象标识无效")
        parent = parts[1]
    else:
        return
    if board.normalized(parent) in deletions:
        raise ValueError(f"器件断代，{parent} 的外置 {kind} 没有当前代归属证据")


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


def _symbol_role(row):
    if row.kind in _SYMBOL_DEFINITION:
        return "definition"
    if row.kind in _SYMBOL_DISPLAY:
        # 符号图元不应承载板层、铜网或跨容器端点。不是按名字猜测板图元无影响。
        if row.body is not None and row.body.keys() & {
                "layerId", "layerIdReplacements", "netName", "padNet",
                "partitionId", "componentId", "lineGroup"}:
            raise ValueError("SYMBOL 显示图元含板层或电气绑定字段")
        return "display"
    if row.kind == "ELE_PLACEHOLDER":
        # ESchDataType 的迁移记数；实际保存使用 placeholderN 与 {dataType,max}。
        # https://prodocs.lceda.cn/en/format/primitives/reference/e-sch-data-type/
        body = row.body
        if (not re.fullmatch(r"placeholder[0-9]+", row.key)
                or body is None or body.keys() != {"dataType", "max"}
                or type(body["dataType"]) is not str
                or body["dataType"] not in _SYMBOL_DEFINITION | _SYMBOL_DISPLAY
                or type(body["max"]) is not int or body["max"] < 0):
            raise ValueError("SYMBOL 转换占位的身份或负载无效")
        return "display"
    raise ValueError(f"SYMBOL 嵌入库文档含不支持的记录：{row.kind}")


def _local_net(row):
    # TNet 是本容器网络设置；不等于 PCB PAD_NET 或 FOOTPRINT_NET 的连接事实。
    # https://prodocs.lceda.cn/en/format/primitives/footprint/net/
    key, body = board.decode(row.key), row.body
    if (type(key) is not list or len(key) != 2 or key[0] != "NET"
            or body is None or not _FOOTPRINT_NET_FLAGS <= body.keys()
            or body.keys() - (_FOOTPRINT_NET_OPTIONALS | _FOOTPRINT_NET_FLAGS | _FOOTPRINT_NET_LEGACY)
            or any(body.get(k) is not None for k in _FOOTPRINT_NET_OPTIONALS - {"specialColor"})
            or any(body.get(k) not in ("", None) for k in _FOOTPRINT_NET_LEGACY)
            or any(type(body[k]) is not bool for k in _FOOTPRINT_NET_FLAGS)
            or body["isPositiveNet"] is not False):
        raise ValueError("封装 NET 不是独立的局部显示设置")
    if key[1] != "":  # 空名称是局部默认网络设置，不是已连接的网络。
        _text(key[1])
    color = body.get("specialColor")
    if color is not None and (type(color) is not str or not re.fullmatch(r"(?:#[0-9A-Fa-f]{6})?", color)):
        raise ValueError("封装 NET 显示颜色无效")


def _local_physical_layer(row):
    """Validate a footprint-local record, never a PCB stackup input."""
    body = row.body
    if (body is None or body.keys() - _LAYER_PHYS_FIELDS
            or _LAYER_PHYS_FIELDS - {"layerId"} - body.keys()
            or type(body["isKeepIsland"]) is not bool or type(body["zIndex"]) is not int):
        raise ValueError("封装局部物理层字段不完整或不明确")
    if type(board.decode(row.key)) is not list or _layer_number(row.key, "LAYER_PHYS", body) <= 0:
        raise ValueError("封装局部物理层标识无效")
    if body["material"] not in (None, ""):
        _text(body["material"])
    for key in ("thickness", "permittivity", "lossTangent"):
        if body[key] is not None and _number(body[key]) < 0:
            raise ValueError("封装局部物理层数值无效")


def _check_library(domain, live, display, footprint_nets):
    if domain not in _LIBRARY_DOCS:
        return
    rows = [row for row in live.values() if row.body is not None]
    if not rows or (domain == "DEVICE" and len(rows) != 1):
        raise ValueError(f"{domain} 嵌入库文档不完整")
    if domain == "SYMBOL":
        display.extend(row for row in rows if row.kind not in _SYMBOL_DEFINITION)
    if domain == "FOOTPRINT":
        footprint_nets.extend(row for row in rows if row.kind == "NET")


def _read_saved(raw, pcb_id, *, strict_layer_keys=False):
    """读原字节、按文档重放，保存活跃符号显示证据的本域位置；不解释绘制细节。"""
    pcb, domain, uid, live = None, None, None, {}
    doc_ids, seen, display, footprint_nets = set(), set(), [], []
    pcb_kinds, component_deletions = {}, set()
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
                _check_library(domain, live, display, footprint_nets)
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
            row = _SourceRow(uid, key, kind, ticket, number, body)
            if domain == "PCB":
                if strict_layer_keys:
                    # 层键自带类型，须在折叠票据前检查，不能让异类高票藏掉一整行。
                    if kind in ("LAYER", "LAYER_PHYS"):
                        _layer_number(key, kind, {})
                    elif key.startswith(('["LAYER",', '["LAYER_PHYS",')):
                        raise ValueError("原生层行键由其他类型占用")
                prior = pcb_kinds.setdefault(key, kind)
                if kind != prior and "COMPONENT" in (kind, prior):
                    raise ValueError("原生器件行键跨图元类型复用")
                if kind == "COMPONENT" and body is None:
                    # 每个原生行键只在自身票据下求活跃版本。即使后来复用同一
                    # COMPONENT 键，也不能把另一行的票据或文件位置当作归属证据。
                    component_deletions.add(key)
            if domain in _LIBRARY_DOCS:
                # 保留键不依赖同键物理层是否在场；删除行也必须在票据折叠前校验。
                if domain == "FOOTPRINT" and kind != "LAYER_PHYS" and key.startswith('["LAYER_PHYS",'):
                    raise ValueError("封装局部物理层键由其他类型占用")
                if domain == "FOOTPRINT" and kind == "NET":
                    _local_net(row)
                elif domain == "FOOTPRINT" and kind == "LAYER_PHYS":
                    _local_physical_layer(row)
                elif kind in _BOARD_ONLY or (domain == "DEVICE" and kind != "META"):
                    raise ValueError(f"{domain} 嵌入库文档含不支持的记录：{kind}")
                if domain == "SYMBOL":
                    _symbol_role(row)
                if key in live and live[key].kind != kind:
                    raise ValueError(f"{domain} 嵌入库文档记录 ID 冲突：{key}")
            if key not in live or ticket > live[key].ticket:
                live[key] = row
        except (KeyError, ValueError, TypeError) as exc:
            raise ValueError(f"PCB 第 {number} 行：{exc}") from exc
    _check_library(domain, live, display, footprint_nets)
    if pcb is None:
        raise ValueError("未找到唯一支持的 PCB 文档")
    return _Saved(pcb, tuple(display), tuple(footprint_nets), frozenset(component_deletions))


def _records(raw, pcb_id):
    return _read_saved(raw, pcb_id).project(poses=False)


def _layer_number(key, kind, body):
    tag, layer = board.decode(key)
    linked = body.get("layerId", layer)
    if tag != kind or type(layer) is not int or type(linked) is not int or linked != layer:
        raise ValueError("原生层标识冲突")
    return layer


def _layers(records):
    roles, copper, order = {}, {}, {}
    for key, body in records["LAYER"].items():
        layer = _layer_number(key, "LAYER", body)
        role, use = _text(body["layerType"]), body["use"]
        if type(use) is not bool:
            raise ValueError("原生层启用状态未明确")
        if 15 <= layer <= 46 and role not in ("SIGNAL", "PLANE"):
            raise ValueError("原生内铜层角色不符")
        roles[layer] = role
        if role in _COPPER and use:
            copper[layer] = role
    for key, body in records["LAYER_PHYS"].items():
        layer = _layer_number(key, "LAYER_PHYS", body)
        z = body["zIndex"]
        if type(z) is not int or body.keys() - _LAYER_PHYS_FIELDS:
            raise ValueError("原生物理层顺序或字段未明确")
        order[layer] = z
    if (copper != _ROLES or _ROLES.keys() - order.keys() or order[1] >= order[2]
            or len(set(order.values())) != len(order)):
        raise ValueError("仅支持已证明的双层映射 T=1、B=2")
    for layer in order.keys() - _ROLES.keys():
        expected = _OUTER_STACK.get(layer)
        if expected is None or roles.get(layer) != expected[0]:
            raise ValueError("原生物理层的非铜角色未获独立确认")
        side, z = expected[1], order[layer]
        if ((side == -1 and z >= order[1]) or (side == 1 and z <= order[2])
                or (side == 0 and not order[1] < z < order[2])):
            raise ValueError("原生非铜物理层顺序与声明角色冲突")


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


def _saved_components(records):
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
        saved[ref] = uid, key, body
        seen_uids.add(uid)
    return saved


def _saved_poses(components):
    return {ref: (uid, _pose(body, "layerId", "angle"))
            for ref, (uid, _, body) in components.items()}


def _saved(records):
    return _saved_poses(_saved_components(records))


def _saved_values(records, components):
    """取同一活跃板级实例的原样声明；无声明、空字符串及类型错误不能互换。"""
    keys = {key for _, key, _ in components.values()}
    external = defaultdict(list)
    for row in records["ATTR"].values():
        if row.get("key") == "Value":
            parent = board.normalized(_text(row.get("parentId")))
            if parent not in keys:
                raise ValueError("保存 PCB 的外置 Value 无当前器件归属")
            external[parent].append(row.get("value"))
    result = {}
    for ref, (_, key, body) in components.items():
        attrs = body.get("attrs", {})
        copies = ((attrs["Value"],) if "Value" in attrs else ()) + tuple(external[key])
        result[ref] = copies
    return result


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
    同一原生组件行键出现删除时，未证明归属的外置 ATTR 不能继承；
    当前 COMPONENT 内置字段仍可独立证明完整位姿身份。不断代的合法外置属性不变。
    legacy 行无 object_id 时，须完整交叉核对
    保存 COMPONENT/ATTR 与同版导出 PCB 网表的唯一 ref ↔ Unique ID；不猜 ID。

    仅支持 UTF-8 文件夹单 PCB；可含前置或后置的 SYMBOL、FOOTPRINT、DEVICE。
    T/1、B/2 共用原生顶视坐标，单位 mil 和度。
    不应用画布显示原点、单位或镜像；符号显示形状和迁移占位不充当板上事实。
    不验证设计、DRC、导体几何或编辑器现场。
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
        records = _read_saved(_saved_bytes(root, before, board_path), _text(pcb_id)).project(poses=True)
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
