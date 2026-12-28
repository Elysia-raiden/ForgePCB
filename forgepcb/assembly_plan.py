"""机器装配副表的实例选择；不修改原始 BOM、贴装表或钢网。

design.json 的 parts[].id 是显示位号，object_id 为本工程原生 Unique ID。
顶层 revision 为候选工程 fingerprint，variant 为目标变体；assembly 重申两者，
items 按 object_id 逐件声明 state 和 installation，沿用 manufacturing_review.Bom
的语义。仅 FIT/machine 入副表，FIT/hand、DNP 和 PAD 分别记录；HOLD 阻断。
旧设计也需显式补录这些字段：以同版通过检查的双网表核对原生 Unique ID，
以候选工程 fingerprint 绑定版本，以已核实的装配方案声明实际角色。
assembly.coordinates 声明 pcb.place 的原生顶视约定：native_top、长度 mil、
角度 deg。X 向右、Y 向上；顶底面共用坐标原点和轴，不对 B 面做第二次镜像。
items[].layer 按稳定身份声明 T/B，位姿取自独立的 pcb.place 设计声明。
位号、封装、板名和原生 BOM/坐标行均不能代替装配声明。
"""
from .constraints import scaled_integer
from .manufacturing_review import Bom
from .plots import mm6


_COORDINATES = {"frame": "native_top", "length_unit": "mil", "angle_unit": "deg"}


def _pose(place, layer, ref):
    if layer not in ("T", "B"):
        raise ValueError(f"{ref} 缺少明确的装配面 T/B")
    # pcb.place 是原生布局值；长度和角度的标准化方法与原生读回一致。
    if not isinstance(place, (list, tuple)) or len(place) != 3 or any(
            type(v) not in (int, float) or not -10**12 <= v <= 10**12 for v in place):
        raise ValueError(f"{ref} 设计位姿不是有效的 mil/mil/deg 三元组")
    x, y, angle = place
    return dict(layer=layer, x_nm=mm6(x), y_nm=mm6(y),
                rotation_mdeg=scaled_integer(str(angle), "deg") % 360_000)


def _text(value):
    if not isinstance(value, str) or not value or value != value.strip() or not value.isprintable():
        raise ValueError("装配身份、版本和变体必须是规范化非空字符串")
    return value


def resolve(design, *, native=None, fingerprint=None):
    """独立调用核对设计及声明；原生导出时还须与同版双网表的身份逐件一致。"""
    parts = {}
    if (type(design) in (list, bool, int, float, type(None), str)
            or not isinstance(design.get("parts"), list) or not design["parts"]):
        raise ValueError("缺少非空的装配设计器件清单，无法证明齐套")
    for part in design["parts"]:
        if not isinstance(part, dict) or part.keys() & {"state", "installation", "assembly", "dnp"}:
            raise ValueError("逐件装配声明必须统一放在 assembly.items 中")
        ref = _text(part.get("id"))
        if ref in parts:
            raise ValueError("装配设计位号重复")
        parts[ref] = part
    if type(design) is dict and "pcb" not in design:
        raise ValueError("装配设计与坐标位号不符")
    pcb = design["pcb"]
    if (type(pcb) in (type(None), list, str, int, float, bool)
            or type(pcb) is dict and "place" not in pcb):
        raise ValueError("装配设计与坐标位号不符")
    places = pcb["place"]
    if not isinstance(places, dict) or parts.keys() != places.keys():
        raise ValueError("装配设计与坐标位号不符")
    if native is not None and native.keys() != parts.keys():
        raise ValueError("装配设计与原生网表位号不符")

    if "assembly" not in design:
        raise ValueError("缺少显式装配声明")
    declaration = design["assembly"]
    revision, variant = _text(design.get("revision")), _text(design.get("variant"))
    if (not isinstance(declaration, dict) or set(declaration) != {"revision", "variant", "coordinates", "items"}
            or declaration["revision"] != revision or declaration["variant"] != variant
            or (fingerprint is not None and fingerprint != revision)):
        raise ValueError("装配声明格式、候选版本或变体不符")
    if declaration["coordinates"] != _COORDINATES:
        raise ValueError("装配坐标系、长度单位或角度单位不符：需要 native_top / mil / deg")
    ids = {ref: _text(part.get("object_id")) for ref, part in parts.items()}
    if native is not None and ids != native:
        raise ValueError("装配身份与原生网表不符")
    items = declaration["items"]

    refs = {uid: ref for ref, uid in ids.items()}
    if len(refs) != len(parts) or not isinstance(items, list):
        raise ValueError("装配身份重复或声明列表无效")
    rows = {}
    for item in items:
        if not isinstance(item, dict) or set(item) != {"object_id", "state", "installation", "layer"}:
            raise ValueError("逐件装配声明格式不符")
        uid = _text(item["object_id"])
        if uid not in refs or uid in rows:
            raise ValueError("装配声明身份未知或重复")
        ref = refs[uid]
        footprint = parts[ref].get("footprint")
        if not isinstance(footprint, dict) or "name" not in footprint:
            raise ValueError(f"{ref} 封装名称缺失或结构不合法")
        bom = Bom(uid, item["state"], None, footprint["name"], item["installation"])
        if bom.state == "HOLD" or (bom.state == "FIT" and bom.installation is None):
            raise ValueError(f"{ref} 装配状态或安装方式未定")
        rows[uid] = dict(object_id=uid, designator=ref, state=bom.state, installation=bom.installation,
                         included=bom.installation == "machine", pose=_pose(places[ref], item["layer"], ref))
    if rows.keys() != refs.keys():
        raise ValueError("装配声明未完整覆盖设计")
    return dict(source="explicit", revision=revision, variant=variant,
                coordinates=dict(_COORDINATES), items=[rows[k] for k in sorted(rows)])
