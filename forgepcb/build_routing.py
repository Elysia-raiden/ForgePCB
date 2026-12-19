"""双面构建入口的独立身份、面别和逐脚几何联结。"""
from decimal import Decimal, Inexact, localcontext

from . import board, clearance, grid, native_poses, project


# 原生层编号和角色必须共证；不能根据文字、netName 为空或显示用途猜测非导体。
# https://prodocs.lceda.cn/en/format/primitives/reference/e-layer-code/
_SILK = {3: "TOP_SILK", 4: "BOT_SILK"}
_COPPER = {1: "TOP", 2: "BOTTOM"}
_OUTLINE = {"OUTLINE", "BOARD_OUTLINE"}
_PCB_KINDS = {"CANVAS", "LAYER", "LAYER_PHYS", "COMPONENT", "PAD_NET"}
_NET_SETTINGS = {"netType", "specialColor", "retLine", "differentialName", "isPositiveNet", "equalLengthGroupName"}
_FOOTPRINT_KINDS = {"CANVAS", "LAYER", "PAD"}


def declare(design, intent, indexed, locks):
    """面别来源是独立的逐 UID 装配声明，不是几何、位号或原生导出。"""
    by_uid = {}
    for item in intent["items"]:
        uid = item.get("object_id")
        if not isinstance(uid, str) or uid in by_uid:
            raise ValueError("双面声明缺少稳定身份或身份重复")
        by_uid[uid] = item["layer"]
    if by_uid.keys() != {item.uid for item in indexed.values()}:
        raise ValueError("双面声明未精确覆盖生成清单")
    native_layers = {"T": 1, "B": 2}
    sides = dict(coordinates=intent["coordinates"], native_layers=native_layers, items=[
        dict(ref=ref, object_id=item.uid, layer=by_uid[item.uid], locked=ref in locks)
        for ref, item in indexed.items()])
    # 生成请求显式带面别；后续不从这个请求回填“观察到的”原生字段。
    pcb = design["pcb"]
    if "sides" in pcb:
        raise ValueError("双面生成的 pcb.sides 从独立装配声明下发，不接受重复声明")
    pcb["sides"] = {item["ref"]: dict(object_id=item["object_id"], layer=native_layers[item["layer"]])
                    for item in sides["items"]}
    return sides


def expected_geometry(design):
    """在调用外部生成器前固定已声明的矩形板框及逐脚世界几何。"""
    frame = design.get("board")
    if (type(frame) is not dict or type(frame.get("layers")) is not int or frame["layers"] != 2
            or not all(clearance.finite(frame.get(k)) and 0 < frame[k] <= 10**12
                       for k in ("width", "height"))):
        raise ValueError("双面构建缺少独立双层矩形板框")
    if "outline_counterclockwise" in frame:
        w, h = frame["width"], frame["height"]
        ring = frame["outline_counterclockwise"]
        if (type(ring) is not list or len(ring) != 4
                or any(type(p) is not list or len(p) != 2 or not all(map(clearance.finite, p)) for p in ring)
                or ring != [[0, 0], [w, 0], [w, h], [0, h]]):
            raise ValueError("双面构建不支持所声明的板框轮廓")
    expected = {}
    with localcontext() as context:
        context.prec = 48
        context.traps[Inexact] = True
        for part in design["parts"]:
            ref = part["id"]
            side = design["pcb"]["sides"][ref]
            x, y, angle = design["pcb"]["place"][ref]
            pose = dict(x=x, y=y, angle=angle)
            expected[side["object_id"]] = (ref, {
                pin: (part["pins"][pin], side["layer"], *_placed(pose, local))
                for pin, local in _local_pads(part).items()
            })
    return expected


def check_geometry(expected, geometry, escape):
    """按稳定 UID 与精确脚号核对独立设计及实际生成的世界铜几何。"""
    if escape is not None and (not isinstance(escape, (list, tuple)) or
                              not escape or not all(isinstance(e, grid.EscapePlan) for e in escape)):
        raise ValueError("双面构建只支持按稳定身份声明的逐脚 EscapePlan")
    by_uid = dict(expected)
    footprints = geometry.get("footprints") if isinstance(geometry, dict) else None
    if not isinstance(footprints, list):
        raise ValueError("双面构建缺少原生封装几何")
    routed = {}
    for part in footprints:
        if not isinstance(part, dict) or type(part.get("native_id")) is not str:
            raise ValueError("几何缺少实际稳定身份")
        uid = part["native_id"]
        wanted = by_uid.pop(uid, None)
        if wanted is None:
            raise ValueError("几何稳定身份未知或重复")
        ref, pins = wanted
        if (("ref" in part and part["ref"] != ref)
                or any(part.get(k, False) is not False for k in ("mirror", "isMirror"))):
            raise ValueError(f"{uid} 几何位号或镜像状态不符")
        observed = set()
        if not isinstance(part.get("pads"), list) or not part["pads"]:
            raise ValueError(f"{uid} 缺少逐脚焊盘")
        for pad in part["pads"]:
            if (not isinstance(pad, dict) or type(pad.get("num")) is not str
                    or type(pad.get("net")) is not str or pad["num"] in observed
                    or type(pad.get("layer")) is not int
                    or not isinstance(pad.get("boardAt"), list) or len(pad["boardAt"]) != 2
                    or "width" not in pad or "height" not in pad):
                raise ValueError(f"{uid} 焊盘脚号、网络或实际铜层不符")
            pin = pad["num"]
            if pin not in pins:
                raise ValueError(f"{uid} 几何报告含独立声明之外的焊盘脚号")
            actual = (pad["net"], pad["layer"], *map(_number, pad["boardAt"]),
                      _number(pad["width"]), _number(pad["height"]))
            wanted_pad = pins[pin]
            if wanted_pad != actual:
                field = next(name for name, a, b in zip(
                    ("网络", "实际层", "中心 X", "中心 Y", "宽度", "高度"), wanted_pad, actual) if a != b)
                raise ValueError(f"{uid}.{pin} 生成焊盘的{field}与独立封装和位姿不符")
            observed.add(pin)
            routed[uid, pin] = actual
        if observed != pins.keys():
            raise ValueError(f"{uid} 生成铜没有覆盖独立设计的全部物理脚")
    if by_uid:
        raise ValueError("双面焊盘几何未齐套")
    return routed


def _number(value):
    if type(value) not in (int, float, Decimal):
        raise ValueError("焊盘几何需要原生数值")
    value = Decimal(str(value))
    if not value.is_finite() or not -10**12 <= value <= 10**12:
        raise ValueError("焊盘几何数值越界")
    return value


def _quarter(value):
    value = _number(value)
    if value % 90:
        raise ValueError("只支持轴对齐的封装与原生焊盘")
    return int(value // 90) % 4


def _local_pads(part):
    """独立设计给出原生顶视、同面的局部矩形；不能从引脚表补焊盘。"""
    found = {}
    rows = part["footprint"].get("pads")
    if not isinstance(rows, list):
        raise ValueError(f"{part['id']} 缺少独立设计封装焊盘")
    for row in rows:
        if not isinstance(row, list) or len(row) != 5 or type(row[0]) is not str or row[0] in found:
            raise ValueError(f"{part['id']} 封装设计焊盘字段或字符串脚号不符")
        pin, *xywh = row
        local = tuple(map(_number, xywh))
        if min(local[2:]) <= 0:
            raise ValueError(f"{part['id']}.{pin} 独立设计焊盘尺寸不是正数")
        found[pin] = local
    if not found or found.keys() != part["pins"].keys():
        raise ValueError(f"{part['id']} 独立设计封装焊盘与引脚未齐套")
    return found


def _footprints(raw):
    """只读嵌入 FOOTPRINT 的当前记录，不接受跨文档继承或协同状态。"""
    docs, current = {}, None
    for line in raw.decode("utf-8-sig").splitlines():
        if not line.strip():
            continue
        head, _, body = line.partition("||")
        hdr = native_poses._object(head)
        if hdr["type"] == "DOCHEAD":
            doc = native_poses._object(body.removesuffix("|"))
            current = None
            if doc["docType"] not in ("PCB", "FOOTPRINT", "DEVICE", "SYMBOL"):
                raise ValueError(f"不支持其他嵌入文档：{doc['docType']}")
            if doc["docType"] == "FOOTPRINT":
                uid = native_poses._text(doc["uuid"])
                if uid in docs:
                    raise ValueError(f"{uid} 保存的封装文档重复")
                current = docs[uid] = ({}, set())
        elif current is not None:
            records, seen = current
            if "pend" in hdr or "revoke" in hdr or hdr["type"] == "DELETE_DOC":
                raise ValueError("不支持协同或删除封装文档")
            key, ticket = board.normalized(hdr["id"]), hdr["ticket"]
            if type(ticket) is not int or ticket < 0 or (key, ticket) in seen:
                raise ValueError("封装记录票据无效、重复或冲突")
            seen.add((key, ticket))
            if key not in records or ticket > records[key][0]:
                payload = body.removesuffix("|")
                records[key] = ticket, hdr["type"], native_poses._object(payload) if payload else None
    return {uid: {key: (kind, body) for key, (_, kind, body) in live.items() if body is not None}
            for uid, (live, _) in docs.items()}


def _layer_evidence(rows):
    result = {}
    for key, row in rows.items():
        tag, layer = board.decode(key)
        if (tag != "LAYER" or type(layer) is not int or layer in result
                or type(row.get("layerId", layer)) is not int or row.get("layerId", layer) != layer
                or type(row.get("use")) is not bool):
            raise ValueError("原生层身份或标记不符")
        result[layer] = (row["layerType"], row["use"])
    return result


def _silk_layer(body, layers):
    layer = body.get("layerId")
    return type(layer) is int and layer in _SILK and layers.get(layer) == (_SILK[layer], True)


def _decorative(kind, body, layers):
    """仅确认无网、无分区且位于权威丝印层的普通图元。"""
    if (kind not in ("LINE", "STRING") or not _silk_layer(body, layers)
            or body.get("netName") not in (None, "") or body.get("partitionId")
            or body.get("groupId") not in (None, "", 0)):
        return False
    if kind == "STRING":
        return type(body.get("text")) is str
    return _number(body["width"]) > 0 and all(
        _number(body[k]).is_finite() for k in ("startX", "startY", "endX", "endY"))


def _check_footprint_records(records, ident):
    layers = _layer_evidence({key: body for key, (kind, body) in records.items() if kind == "LAYER"})
    for kind, body in records.values():
        if kind == "META" and not (body.keys() - {"title", "description", "tags", "source"}):
            continue
        if kind in _FOOTPRINT_KINDS or _decorative(kind, body, layers):
            continue
        raise ValueError(f"{ident} 保存的封装含未核验图元：{kind}")


def _check_pcb_records(records, *, checked_pour=False):
    """仅让已配对的 LINE/VIA 和板框进入既有 verify_board，其他铜或指令显式阻断。"""
    layers = _layer_evidence(records["LAYER"])
    for kind, rows in records.items():
        for body in rows.values():
            layer = body.get("layerId")
            if kind == "META":
                # 不允许通过文档属性接入父 PCB / 分区。
                if not body.get("parent") and not body.keys() - {
                        "title", "source", "board", "parent", "zIndex", "folder"}:
                    continue
            elif kind == "NET":
                # 只接受普通网络显示/规则元数据。已知旧字段空值不建立关联。
                empty = {"componentId", "primitiveId", "net"}
                if (not body.keys() - _NET_SETTINGS - empty
                        and all(body.get(key) in (None, "") for key in empty)):
                    continue
            elif kind == "ATTR":
                # 无层的纯属性不渲染；带位置的文本仅允许权威丝印层。
                if (body.get("netName") in (None, "") and not body.get("partitionId")
                        and (_silk_layer(body, layers) or (
                            layer is None and not body.keys() & {"x", "y", "startX", "startY", "path", "text"}))):
                    continue
            elif checked_pour and kind in ("POUR", "POURED"):
                continue  # 仅准交由独立覆铜审计验证；这一轮不把它当作走线或连通证据。
            elif kind in _PCB_KINDS:
                continue
            elif kind == "LINE" and type(layer) is int and layer in _COPPER:
                if layers.get(layer) == (_COPPER[layer], True) and not body.get("partitionId"):
                    continue
            elif kind == "VIA":
                if (body.get("viaType") == "NORMAL" and not body.get("ruleName")
                        and not body.get("unusedInnerLayers") and not body.get("partitionId")
                        and not body.keys() & {"layerId", "startLayer", "endLayer", "layerIdReplacements"}):
                    continue
            elif kind == "POLY":
                if (type(layer) is int and layer == 11 and layers.get(layer) in {(role, True) for role in _OUTLINE}
                        and body.get("polyType") == "BOARD_OUTLINE" and body.get("netName") in (None, "")
                        and not body.get("partitionId")):
                    continue
            # 丝印 LINE 也属于 LINE，所以在默认拒绝前统一判断。
            if _decorative(kind, body, layers):
                continue
            raise ValueError(f"保存的 PCB 含未核验图元或指令：{kind}")


def _template(records, layer):
    """EasyEDA FOOTPRINT/CANVAS/PAD 的受限子集：零原点、同面、无孔、无覆写矩形。"""
    canvases = [body for kind, body in records.values() if kind == "CANVAS"]
    if len(canvases) != 1 or any(_number(canvases[0][axis]) != 0 for axis in ("originX", "originY")):
        raise ValueError("缺少可核验的零原点封装焊盘证据")
    pads = {}
    for local, (kind, body) in records.items():
        if kind != "PAD":
            continue
        pin = native_poses._text(body["num"])
        rect = body["defaultPad"]
        if (type(body["layerId"]) is not int or body["layerId"] != layer
                or body["hole"] is not None or body["specialPad"] != [] or body.get("partitionId")
                or body.get("netName") not in (None, "") or body.get("unusedInnerLayers")
                or body.get("groupId") not in (None, "", 0)
                or any(body.get(k, False) is not False for k in ("mirror", "isMirror"))
                or set(rect) != {"padType", "width", "height", "radius"}
                or rect["padType"] != "RECT" or _number(rect["radius"]) != 0):
            raise ValueError(f"{pin} 不是受支持的同面矩形贴片焊盘")
        x, y = map(_number, (body["centerX"], body["centerY"]))
        dims = (_number(rect["width"]), _number(rect["height"]))
        if min(dims) <= 0 or pin in pads:
            raise ValueError(f"{pin} 原生封装焊盘尺寸无效或脚号重复")
        if _quarter(body["padAngle"]) % 2:
            dims = dims[::-1]
        pads[pin] = local, (x, y, *dims)
    return pads


def _placed(body, local):
    x, y, w, h = local
    turn = _quarter(body["angle"])
    dx, dy = ((x, y), (-y, x), (-x, -y), (y, -x))[turn]
    if turn % 2:
        w, h = h, w
    return _number(body["x"]) + dx, _number(body["y"]) + dy, w, h


def _saved_clearance(records, outline, pads, rules):
    """Re-run continuous clearance/connectivity on the candidate's own saved copper."""
    from . import native_pour

    def mil(value):
        exact = _number(value)
        result = float(exact)
        if _number(result) != exact:
            raise ValueError("保存铜几何不能无损进入连续净距模型")
        return result

    native_poses._layers(records)
    # The exact saved edge must match before the rectangle dimensions can be
    # used by the numerical checker. CANVAS view settings are not board edges.
    native_pour._board_rect(records, outline)
    footprints = [dict(ref=uid, pads=[dict(num=pin, net=net, layer=layer, hole=None,
                                          boardAt=[mil(x), mil(y)], width=mil(w), height=mil(h))])
                  for (uid, pin), (net, layer, x, y, w, h) in pads.items()]
    tracks = [dict(net=row["netName"], layer=row["layerId"], width=mil(row["width"]),
                   points=[[mil(row["startX"]), mil(row["startY"])], [mil(row["endX"]), mil(row["endY"])]])
              for row in records["LINE"].values() if row["layerId"] in _COPPER]
    vias = [dict(net=row["netName"], at=[mil(row["centerX"]), mil(row["centerY"])],
                 diameter=mil(row["viaDiameter"]), drill=mil(row["holeDiameter"]))
            for row in records["VIA"].values()]
    result = clearance.verify(outline, dict(units=dict(pcb="mil"), footprints=footprints),
                              tracks, vias, rules, two_sided_smd=True)
    return dict(result, scope="saved_rectangular_pads_lines_through_vias",
                lines=len(tracks), vias=len(vias))


def verify_saved(root, fingerprint, design, routed, netlists, footprint_plan, *,
                 observations=None, rules=None, ground_evidence=None, ground_metrology=None, ground_target=None):
    """封存版本的 PCB PAD_NET → COMPONENT UID → 嵌入 FOOTPRINT PAD 实读联结。

    原生字段约定见 https://prodocs.lceda.cn/en/api/guide/cli.html 和
    https://prodocs.lceda.cn/en/format/primitives/pcb/pad/ 。
    保存与实例同面的零原点封装；底面局部几何已声明为 native_top。
    有观测时必须由独立封存凭证在严格入口取得物理 PASS；不走历史矩形回退。
    有观测时返回 (逐脚计数, 保存铜终检, 完整地铜审计)，无观测时保持逐脚计数接口。
    """
    files = project.snapshot(root)
    if project.digest(files) != fingerprint:
        raise ValueError("保存焊盘的工程指纹与独立预期不符")
    try:
        board_key, = (p for p in files if p.lower().endswith(".epcb2"))
        entry_key, = (p for p in files if p.lower().endswith(".eprj3"))
        entry = native_poses._object(native_poses._saved_bytes(root, files, entry_key))
        pcb_id, = entry["profile"]["pcbs"]
        raw = native_poses._saved_bytes(root, files, board_key)
        records = native_poses._records(raw, pcb_id)
        libraries = _footprints(raw)
        for ident, footprint in libraries.items():
            _check_footprint_records(footprint, ident)
        by_owner = {}
        refs = {row["object_id"]: ref for ref, row in design["pcb"]["sides"].items()}
        attrs = {key: {} for key in records["COMPONENT"]}
        for row in records["ATTR"].values():
            field = row.get("key")
            if field not in ("Unique ID", "Footprint"):
                continue
            owner = board.normalized(row["parentId"])
            if field in attrs[owner]:
                raise ValueError("组件原生封装或 UID 属性重复")
            attrs[owner][field] = row["value"]
        parts = {part["id"]: part for part in design["parts"]}
        seen = set()
        with localcontext() as context:
            context.prec = 48
            context.traps[Inexact] = True
            for owner, body in records["COMPONENT"].items():
                native = body["attrs"]
                uid = native_poses._saved_field(native, attrs[owner], "Unique ID")
                ref, layer = refs[uid], body["layerId"]
                if (uid in seen or type(layer) is not int or layer != design["pcb"]["sides"][ref]["layer"]
                        or body.get("pinSwap") or body.get("layerIdReplacements")
                        or native.get("Footprints") or any(body.get(k, False) is not False
                                                          for k in ("mirror", "isMirror"))):
                    raise ValueError(f"{uid} 原生焊盘组件身份、层或覆写状态不符")
                footprint = native_poses._saved_field(native, attrs[owner], "Footprint")
                if footprint != footprint_plan.items[uid].document:
                    raise ValueError(f"{uid} 交付原生封装与独立设计不符")
                pads = _template(libraries[footprint], layer)
                part = parts[ref]
                expected = _local_pads(part)
                if {pin: value[1] for pin, value in pads.items()} != expected:
                    raise ValueError(f"{uid} 保存的封装物理焊盘与独立设计不符")
                if any(side[uid].pins != part["pins"] for side in netlists):
                    raise ValueError(f"{uid} 双网表逐脚组与独立设计不符")
                by_owner[owner] = (uid, part, layer, body, pads)
                seen.add(uid)
            if seen != refs.keys():
                raise ValueError("保存的焊盘组件身份未齐套")
            actual = {}
            for key, row in records["PAD_NET"].items():
                tag, owner, pin, local = board.decode(key)
                if (tag != "PAD_NET" or any(type(v) is not str for v in (owner, pin, local))
                        or row.get("partitionId")
                        or row.keys() - {"padNet", "padLen", "propagationDelay", "partitionId", "attrsMap"}):
                    raise ValueError("原生 PAD_NET 身份格式不符")
                uid, part, layer, body, pads = by_owner[owner]
                pad_key = uid, pin
                if (pad_key in actual or pin not in pads or pads[pin][0] != local
                        or row["padNet"] != part["pins"][pin]):
                    raise ValueError(f"{uid}.{pin} 原生 PAD_NET 所属组件、脚号、局部焊盘或网不符")
                geometry = (row["padNet"], layer, *_placed(body, pads[pin][1]))
                if routed.get(pad_key) != geometry:
                    raise ValueError(f"{uid}.{pin} 路由几何与保存的焊盘位置、尺寸或层不符")
                actual[pad_key] = geometry
            if actual.keys() != routed.keys():
                raise ValueError("原生 PAD_NET 未精确覆盖全部物理端点")
        ground = None
        _check_pcb_records(records, checked_pour=observations is not None)
        if observations is not None:
            if rules is None:
                raise ValueError("覆铜证据缺少同版构建规则")
            geometric = _saved_clearance(records, design["board"], actual, rules)
            # Local import: the audit independently reads the native pad coverage,
            # using the same supported footprint/copper primitives as this module.
            from . import pour_evidence
            proof = ground_evidence if ground_evidence is not None else pour_evidence.GroundEvidence()
            if type(proof) is not pour_evidence.GroundEvidence:
                raise ValueError("底面地铜 UNKNOWN：需要独立覆铜凭证")
            ground = pour_evidence.audit(
                root, fingerprint=fingerprint, observations=observations,
                observations_sha256=proof.observations_sha256, metrology=ground_metrology,
                checkpoint=proof.checkpoint, outline=design["board"], rules=rules, ground_target=ground_target)
            if ground["physical"]["status"] != "PASS":
                raise pour_evidence.UnprovenGround(ground)
    except (KeyError, TypeError, AttributeError, ArithmeticError) as exc:
        raise ValueError(f"缺少可核验的原生 PAD_NET 或封装焊盘证据：{exc}") from exc
    if project.snapshot(root) != files:
        raise ValueError("读取保存焊盘期间工程发生变化")
    return len(actual) if ground is None else (len(actual), geometric, ground)
