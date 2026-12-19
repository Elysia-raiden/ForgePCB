"""新建工程的装配意向与最终候选版本之间的边界。

assembly_intent 是未绑定的 {variant, coordinates, items}，各字段沿用
assembly_plan 的约定。设计独立给出 parts[].object_id 和 pcb.place；
即使同值、同封装，两件的身份也不能随 emit 清单互换。当前生成器只支持
顶面轴对齐器件，显式双面入口仍仅支持轴对齐矩形贴片。旧合同不作为意向输入，也不替换旧合同的版本。
"""
from dataclasses import asdict, dataclass
from decimal import Decimal
import json

from . import assembly_plan, build_routing, emit, export_coverage, mechanical, native_poses, nets, project
from .source_checks import Source


def _text(value):
    if type(value) is not str or not value or value != value.strip() or not value.isprintable():
        raise ValueError("封装标识、映射版本和作用域必须为明确字符串")
    return value


def footprint_scope(design, variant):
    """独立设计的封装映射作用域；重编号、重排不改变其摘要。

    使用原始设计（含 parts[].object_id），按 UID 绑定完整设计封装与变体，
    而不是按待测候选的网表、文件或已生成指纹确定期望值。
    """
    parts = sorted((part["object_id"], part["footprint"]) for part in design["parts"])
    return project.digest(["build_footprints:1", design.get("name"), variant, parts])


@dataclass(frozen=True)
class Footprint:
    design: str
    netlist: str
    document: str


@dataclass(frozen=True)
class FootprintPlan:
    items: dict[str, Footprint]
    editor: str | None
    provenance: dict


def footprints(design, variant, mapping, reviewed):
    """同域精确比对，跨域只接受独立预审映射与事先固定的完整摘要。

    mapping: {schema: 1, source: {reference, revision, sha256}, scope, editor,
    items: [{object_id, design, netlist, document}, ...]}。source 是映射的
    独立原件，不是待测工程/网表；reviewed 是调用方从独立复核拿到的摘要，
    不允许拿生成或读回结果现场计算期望值。本层不鉴别签名或取得原件。
    """
    expected = {}
    for part in design["parts"]:
        uid = _text(part["object_id"])
        if uid in expected:
            raise ValueError(f"{uid} 封装设计身份重复")
        _text(part["footprint"]["name"])
        expected[uid] = part["footprint"]
    scope = footprint_scope(design, variant)
    if mapping is None and reviewed is None:
        items = {uid: Footprint(spec["name"], spec["name"], spec["name"])
                 for uid, spec in expected.items()}
        result = FootprintPlan(items, None, dict(mode="exact", scope=scope))
    else:
        if (not isinstance(mapping, dict)
                or set(mapping) != {"schema", "source", "scope", "editor", "items"}
                or type(mapping["schema"]) is not int or mapping["schema"] != 1
                or mapping["scope"] != scope or not isinstance(mapping["items"], list)
                or reviewed != project.digest(mapping)):
            raise ValueError("缺少独立复核的封装映射，或版本、摘要或作用域不符")
        source = mapping["source"]
        if not isinstance(source, dict) or set(source) != {"reference", "revision", "sha256"}:
            raise ValueError("缺少独立封装映射来源")
        source = asdict(Source(**source))
        for value in source.values():
            _text(value)
        editor = _text(mapping["editor"])
        items = {}
        for row in mapping["items"]:
            if not isinstance(row, dict) or set(row) != {"object_id", "design", "netlist", "document"}:
                raise ValueError("逐件封装映射字段不符")
            uid = _text(row["object_id"])
            part = expected.get(uid)
            names = Footprint(*(_text(row[k]) for k in ("design", "netlist", "document")))
            if uid in items or part is None or names.design != part["name"]:
                raise ValueError(f"{uid} 封装映射重复或与独立设计不符")
            items[uid] = names
        if items.keys() != expected.keys():
            raise ValueError("封装映射未完整覆盖设计身份")
        result = FootprintPlan(items, editor, dict(mode="reviewed", schema=1, scope=scope, editor=editor,
                                                   source=source, sha256=reviewed))
    # 一个原生标识不能同时声称代表不同的设计封装定义，即使脚、网、值相同。
    for field in ("netlist", "document"):
        names = {}
        for uid, item in result.items.items():
            native, spec = getattr(item, field), project.canonical(expected[uid])
            if names.setdefault(native, spec) != spec:
                raise ValueError(f"{uid} {field} 原生封装映射有歧义")
    return result


def _reject_supplied_sides(design):
    # pcb.sides is a wire request produced only from the bound mixed-face
    # intent. A legacy generator may silently ignore a caller-supplied value.
    pcb = design.get("pcb")
    if isinstance(pcb, dict) and "sides" in pcb:
        raise ValueError("pcb.sides 是内部生成请求；面别须由显式装配意向声明")


def prepare(design, circuit, indexed, intent, mapping, reviewed, *, two_sided_smd=False, locks=None):
    """仅在私有副本上剥离生成器不使用的身份；保留独立的设计约束快照。"""
    if "assembly" in design:
        raise ValueError("生成输入不能携带已绑定的装配声明")
    _reject_supplied_sides(design)
    if intent is None:
        if mapping is not None or reviewed is not None:
            raise ValueError("封装映射只能用于显式装配意向")
        if two_sided_smd:
            raise ValueError("双面构建需显式装配意向")
        return None, None, None
    if (not isinstance(intent, dict) or set(intent) != {"variant", "coordinates", "items"}
            or {"revision", "fingerprint"} & design.keys()
            or design.get("variant", intent["variant"]) != intent["variant"]):
        raise ValueError("需要新建工程的未绑定装配意向和一致的变体")
    if design.get("board", {}).get("layers", 2) != 2:
        raise ValueError("当前生成器仅支持双层板")
    design.pop("variant", None)
    parts = design.get("parts")
    places = design.get("pcb", {}).get("place")
    if (not isinstance(parts, list) or len(parts) != len(indexed)
            or not isinstance(places, dict) or places.keys() != indexed.keys()):
        raise ValueError("设计器件、位姿与生成清单不齐套")
    remaining = dict(indexed)
    for part in parts:
        if not isinstance(part, dict) or not isinstance(part.get("id"), str):
            raise ValueError("缺少设计器件位号")
        ref = part["id"]
        binding = remaining.pop(ref, None)
        if binding is None or part.get("object_id") != binding.uid:
            raise ValueError(f"{ref} 设计稳定身份与生成清单不符或位号重复")
        spec = circuit["parts"][ref]
        if (spec.get("object_id", binding.uid) != binding.uid
                or not isinstance(part.get("pins"), dict) or part["pins"] != spec.get("pins")
                or part.get("value") != spec["value"] or not isinstance(part.get("footprint"), dict)
                or not part["footprint"].get("name")):
            raise ValueError(f"{ref} 设计器件、引脚或值与电路不符")
        pose = places[ref]
        if (not isinstance(pose, (list, tuple)) or len(pose) != 3
                or not mechanical.finite(pose) or pose[2] % 90):
            raise ValueError(f"{ref} 需要独立的轴对齐设计位姿")
    layers = ("T", "B") if two_sided_smd else ("T",)
    if not isinstance(intent["items"], list) or any(
            not isinstance(item, dict) or item.get("layer") not in layers for item in intent["items"]):
        raise ValueError("缺少明确的支持面别，默认仅允许顶面 T 装配")
    sides = build_routing.declare(design, intent, indexed, locks) if two_sided_smd else None
    footprint_plan = footprints(design, intent["variant"], mapping, reviewed)
    for part in parts:
        del part["object_id"]
    return _constraints(design), footprint_plan, sides


def _constraints(design):
    return project.canonical([design.get("name"), design.get("board"), design["parts"],
                              design["pcb"]["place"], design["pcb"].get("sides")])


def check_inputs(design, constraints):
    """布线回调不能另附合同，也不能移动独立声明的器件。"""
    if constraints is None:
        _reject_supplied_sides(design)
    if "assembly" in design or (constraints is not None and (
            {"revision", "variant", "fingerprint"} & design.keys()
            or _constraints(design) != constraints)):
        raise ValueError("生成中设计声明、器件或位姿发生变化")


def verify_delivery(root, indexed, footprint_plan):
    """独立重读实际交付两侧，不能仅靠网表报告中的封装字段。"""
    expected = {item.uid: item.ref for item in indexed.values()}
    seen = {"SCH_PAGE": {}, "PCB": {}}
    paths = list(project.native_files(root))
    if sum(p.suffix.lower() == ".epcb2" for p in paths) != 1:
        raise ValueError("封装交付核验仅支持单 PCB")
    for path in paths:
        domain = {".esch2": "SCH_PAGE", ".epcb2": "PCB"}.get(path.suffix.lower())
        if domain is None:
            continue
        try:
            docs = emit.sections(path, domain, saved=True)
            doc = next(d for d in docs if d[0][1]["docType"] == domain)
            properties = emit.properties(doc)
            instances, devices = {}, {}
            for header, body in doc:
                if header["type"] == "COMPONENT":
                    key = header["id"]
                    if key in instances:
                        raise ValueError("原生器件实例重复")
                    instances[key] = body["attrs"]
            for device in docs:
                head = device[0][1]
                if head["docType"] == "DEVICE":
                    key = _text(head["uuid"])
                    if key in devices:
                        raise ValueError("原生设备定义重复")
                    devices[key] = [body for header, body in device if header["type"] == "META"]
            for key, attrs in properties.items():
                if "Designator" not in attrs:
                    continue
                native = instances[key]
                ref = _text(attrs["Designator"]["value"])
                uid = _text(attrs["Unique ID"]["value"] if domain == "SCH_PAGE" else native["Unique ID"])
                if (uid in seen[domain] or expected.get(uid) != ref
                        or ("Unique ID" in attrs and attrs["Unique ID"]["value"] != uid)
                        or ("Unique ID" in native and native["Unique ID"] != uid)):
                    raise ValueError(f"{ref} 原生器件稳定身份与生成清单不符")
                footprint = footprint_plan.items[uid].document
                device = _text(attrs["Device"]["value"])
                meta = devices[device]
                name = json.loads(native["DeviceName"], object_pairs_hook=nets.unique_object)
                if (len(meta) != 1 or name["uuid"] != device or attrs["Footprint"]["value"] != footprint
                        or meta[0]["attributes"]["Footprint"] != footprint
                        or ("Footprint" in native and native["Footprint"] != footprint)):
                    raise ValueError(f"{ref}（{uid}）交付原生封装与独立设计不符")
                seen[domain][uid] = ref
        except (KeyError, TypeError, AttributeError) as exc:
            raise ValueError(f"{path.name} 缺少封装与稳定身份的原生证据") from exc
    if any(found != expected for found in seen.values()):
        raise ValueError("两侧交付原生封装证据不齐套")


def verify_receipt(value, evidence, native, sides, source):
    """普通及装配构建共同核验本次实际工程和原始重开证据。"""
    if (not evidence or type(evidence["schema"]) is not int or evidence["schema"] != 1
            or type(native) is not dict or evidence["fingerprint"] != source
            or any(native.get(k) != evidence[k] for k in ("fingerprint", "editor", "sha256"))
            or ("schema" in native and (type(native["schema"]) is not int or native["schema"] != 1))):
        raise ValueError("原生网表版本或验收证据不符")
    try:
        review = nets.review(value["drc"])
    except (KeyError, TypeError, AttributeError) as exc:
        raise ValueError("构建证据 UNKNOWN：缺少原始 DRC、飞线证据") from exc
    if review["status"] != "PASS":
        raise ValueError("原始 DRC 或飞线核验未通过，请查阅 nets.json")
    check = nets.check(*sides)
    if check["connectivity"] != "PASS":
        raise ValueError("原始双网表连接不符，请查阅 nets.json")
    reported_review = native.get("native")
    if (native.get("status") != "PASS" or type(reported_review) is not dict
            or set(reported_review) != set(review)
            or any(type(reported_review[k]) is not type(v) or reported_review[k] != v for k, v in review.items())
            or any(k in native and native[k] != check[k] for k in ("connectivity", "properties"))):
        raise ValueError("构建报告与原始 DRC、飞线或双网表验收证据不符")

    # 摘要绑定原始值，并不证明类型或覆盖；报告也须有自己的严格正整数。
    raw_count = export_coverage.ground_count(value)
    try:
        reported_count = export_coverage.ground_count({"groundFills": native.get("ground_fills")})
    except ValueError:
        raise ValueError("构建证据 UNKNOWN：报告 ground_fills 必须是正整数") from None
    if raw_count != reported_count:
        raise ValueError("原始 groundFills 与报告 ground_fills 计数不一致")
    return check, review, raw_count


def verify_export(value, evidence, indexed, sides, parts, footprint_plan, *, check, two_sided_smd=False):
    """显式装配额外核验封装、属性和原生位姿，共同回执已由调用方验证。"""
    if footprint_plan.editor is not None and footprint_plan.editor != evidence["editor"]:
        raise ValueError("封装映射不适用于当前客户端版本")
    for name, side in zip(("sch", "pcb"), sides, strict=True):
        for uid, observed in side.items():
            if observed.attrs["Footprint"] != footprint_plan.items[uid].netlist:
                raise ValueError(f"{name} {observed.ref}（{uid}）原生封装与独立设计不符")
    if check["properties"] != "MATCH":
        raise ValueError("原生网表两侧属性不符")
    for part in parts:
        ref = part["id"]
        observed = sides[1][indexed[ref].uid]
        if observed.pins != part["pins"] or observed.attrs["Value"] != part["value"]:
            raise ValueError(f"{ref} 原生引脚或值与生成设计不符")
    for name in ("sch", "pcb"):
        for component in value[name]["components"].values():
            props = component["props"]
            binding = indexed[props["Designator"]]
            if props.get("Channel ID", binding.channel) != binding.channel:
                raise ValueError(f"{name} {binding.ref} 原生通道与生成清单不符")
    if not two_sided_smd and any(type(row["layer"]) is not int or row["layer"] != 1 for row in value["poses"]):
        raise ValueError("当前生成器仅支持原生顶面位姿")


def verify_poses(root, *, fingerprint, observations, pcb, expected, locks, sides, pose_reader):
    """以独立保存证据读回，并对未改写的导出逐行独立核对设计，避免容差串接。"""
    saved = native_poses.read_poses(root, fingerprint=fingerprint, observations=observations)
    report = mechanical.readback(saved, expected, locks, sides=sides)
    if pose_reader is not None and pose_reader is not native_poses.read_poses:
        extra = pose_reader(root, fingerprint=fingerprint, observations=observations)
        mechanical.readback(extra, expected, locks, sides=sides)
        if {row["object_id"]: row for row in extra} != {row["object_id"]: row for row in saved}:
            raise ValueError("补充位姿读回与原生保存事实不符")
    native_ids = {part.ref: uid for uid, part in pcb.items()}
    # 保存读回已经逐条校核原始行的字段、覆盖、原生 UID、角度、面和锁。
    # 再独立核对原始导出与设计，保留原始十进制词法，避免中间舍入或容差串接。
    original = json.loads(observations, parse_float=Decimal, object_pairs_hook=nets.unique_object)
    export_rows = []
    tol = Decimal(".001")
    for row in original["value"]["poses"]:
        uid = native_ids[row["ref"]]
        for axis, coord in zip(("x", "y"), expected[row["ref"]][:2], strict=True):
            center, observed = Decimal(str(coord)), Decimal(row[axis])
            if not center - tol <= observed <= center + tol:
                raise ValueError(f"{row['ref']} 原始导出位姿不符")
        # 旧导出行没有 UID 时只取同版 PCB 网表的实读身份，绝不回填设计 UID。
        exact = dict(row, x=float(row["x"]), y=float(row["y"]), angle=float(row["angle"]))
        exact.setdefault("object_id", uid)
        export_rows.append(exact)
    mechanical.readback(export_rows, expected, locks, sides=sides)
    return report


def finalize(design, intent, expected, fingerprint):
    """调用前已核对实际交付副本指纹、双侧身份及独立位姿。"""
    result = dict(design, parts=[dict(p) for p in design["parts"]])
    for part in result["parts"]:
        part["object_id"] = expected[part["id"]]
    result.update(revision=fingerprint, variant=intent["variant"],
                  assembly=dict(intent, revision=fingerprint))
    assembly_plan.resolve(result, native=expected, fingerprint=fingerprint)
    return result
