"""只整理本次生成的单板中间件，不接受用户已有工程作为修改目标。"""
from collections import defaultdict
from collections.abc import Callable
from copy import deepcopy
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
import shutil

from . import _device_preserve
from ._part_preserve import SinglePart, require_snapshot, verify_part, verify_symbol
from .mechanical import finite
from .nets import unique_object
from .project import native_files


@dataclass(frozen=True)
class Binding:
    """位号只定位本版源记录。重编号时随器件保留 uid 和 channel。"""
    ref: str
    uid: str
    channel: str
    single_part: SinglePart | None = None


@dataclass(frozen=True)
class Page:
    """sheet 是逻辑页标识，不是列表下标。path 是可选的工程内 POSIX 相对路径。"""
    sheet: int | str
    bindings: tuple[Binding, ...]
    path: str | None = None


@dataclass(frozen=True)
class Plan:
    """页面按清单顺序交付。标注回调可为空，不根据电路参数选择版式。"""
    pages: tuple[Page, ...]
    locked_mm: dict[str, list[float]]
    render_page: Callable[[list, dict, int | str], None] | None
    render_silk: Callable[[list, dict, dict], None] | None

    def index(self, circuit):
        parts = circuit["parts"]
        sheets, ids, channels, indexed = set(), set(), set(), {}
        for page in self.pages:
            sheet = page.sheet
            if not ((type(sheet) is int and sheet > 0) or (isinstance(sheet, str) and sheet.strip())):
                raise ValueError("无效页标识")
            if sheet in sheets or (not page.bindings and not page.path):
                raise ValueError("页标识重复或空页未指定路径")
            sheets.add(sheet)
            for item in page.bindings:
                ref = item.ref
                if not all(isinstance(v, str) and v.strip() for v in (ref, item.uid, item.channel)):
                    raise ValueError("位号、稳定身份和通道必须是非空字符串")
                if ref in indexed or item.uid in ids or item.channel in channels:
                    raise ValueError(f"清单位号、稳定身份或通道重复：{ref}")
                if ref not in parts or parts[ref].get("sheet", sheet) != sheet:
                    raise ValueError(f"清单含未知器件或页归属不符：{ref}")
                indexed[ref] = item
                ids.add(item.uid)
                channels.add(item.channel)
        if not indexed or indexed.keys() != parts.keys():
            raise ValueError(f"清单缺件：{sorted(parts.keys()-indexed.keys())}")
        for ref, pose in self.locked_mm.items():
            if ref not in indexed or not isinstance(pose, (tuple, list)) or len(pose) != 3 or not finite(pose):
                raise ValueError(f"锁定清单含未知器件或无效位姿：{ref}")
        if circuit.get("layout", {}).get("locked_mm", self.locked_mm) != self.locked_mm:
            raise ValueError("生成锁定清单与布局约束不一致")
        return indexed


def freeze_plan(plan):
    """Keep the caller's page and lock declarations independent of later callbacks."""
    if not isinstance(plan, Plan):
        raise ValueError("缺少显式生成清单")
    pages = tuple(Page(page.sheet, tuple(Binding(b.ref, b.uid, b.channel, deepcopy(b.single_part))
                                         for b in page.bindings), page.path)
                  for page in plan.pages)
    return Plan(pages, deepcopy(plan.locked_mm), plan.render_page, plan.render_silk)


@dataclass(frozen=True)
class PageLanding:
    """Logical page, resolved generator path and native page identity are different facts."""

    sheet: int | str
    path: str
    uuid: str | None
    bindings: tuple[Binding, ...]
    devices: tuple[tuple[Binding, _device_preserve.InstanceDevice, _device_preserve.InstanceDevice], ...] = ()


def encode(obj):
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def sections(path, domain, *, saved=False, _exact_devices=False):
    docs = []
    device = False
    content = path.read_text(encoding="utf-8-sig")
    if saved and not content.endswith(("|","\n")):
        # 客户端另存时允许 EOF 直接跟在完整 JSON 对象后，不能截掉右括号。
        if not content.endswith("}"):
            raise ValueError("客户端保存的末条记录不完整")
        content += "|"
    for line in content.splitlines():
        if not line.endswith("|"):
            raise ValueError("生成器记录缺少终止符")
        raw, value = line[:-1].split("||", 1)
        header = json.loads(raw, object_pairs_hook=unique_object)
        if header["type"] == "DOCHEAD":
            data = json.loads(value, object_pairs_hook=unique_object)
            device = _exact_devices and data["docType"] == "DEVICE"
            docs.append([])
            if device:
                header, data = _device_preserve.decode(raw), _device_preserve.decode(value)
        elif device:
            header = _device_preserve.decode(raw)
            data = _device_preserve.decode(value) if value else None
        else:
            data = json.loads(value, object_pairs_hook=unique_object) if value else None
        if not docs:
            raise ValueError("生成器缺少文档头")
        docs[-1].append((header, data))
    if sum(d[0][1]["docType"] == domain for d in docs) != 1:
        raise ValueError(f"当前仅支持一份 {domain} 文档")
    return docs


def properties(doc):
    result = defaultdict(dict)
    for h, b in doc:
        if h["type"] == "ATTR" and b and b.get("parentId"):
            bucket = result[b["parentId"]]
            if b["key"] in bucket:
                raise ValueError("生成器重复写入同一属性")
            bucket[b["key"]] = b
    return result


def bind(docs, domain, parts, shared, plan, bindings, *, sheet=None, _device_landings=None):
    strict_parts = any(b.single_part is not None for page in plan.pages for b in page.bindings)
    if strict_parts:
        require_snapshot(docs, domain)
    doc = next(d for d in docs if d[0][1]["docType"] == domain)
    symbols = {d[0][1]["uuid"]: d for d in docs if d[0][1]["docType"] == "DEVICE"}
    instances = {h["id"]: b for h, b in doc if h["type"] == "COMPONENT"}
    if (len(instances) != sum(h["type"] == "COMPONENT" for h, _ in doc)
            or len(symbols) != sum(d[0][1]["docType"] == "DEVICE" for d in docs)):
        raise ValueError("生成器重复器件实例或设备记录")
    ticket = max(h["ticket"] for h, _ in doc)
    used = set()
    props = properties(doc)
    original_uuids = [d[0][1].get("uuid") for d in docs]
    original_refs = [(parent, attrs.get("Device", {}).get("value")) for parent, attrs in props.items()]
    if domain == "PCB":
        for parent, body in instances.items():
            if "Designator" not in props.get(parent, {}) and type(body) is dict:
                original_refs.extend((parent, uuid) for uuid in
                                     _device_preserve.other_instance_claims(body.get("attrs")))
    device_landings = {}
    for parent, attrs in props.items():
        # 图框和网络标志不作为器件。带位号的记录必须完整落入当前清单。
        if "Designator" not in attrs:
            continue
        ref = attrs["Designator"].get("value")
        if not isinstance(ref, str) or ref not in bindings or parent not in instances:
            raise ValueError(f"生成器未知位号、页归属或实例不符：{ref}")
        binding = bindings[ref]
        if ref in used:
            raise ValueError(f"生成器位号冲突：{ref}")
        used.add(ref)
        value = parts[ref]["value"]
        reference = attrs.get("Device", {}).get("value")
        device = symbols.pop(reference, None) if type(reference) is str else None
        if device is None:
            raise ValueError(f"生成器设备引用缺失或重复：{ref}")
        meta = _device_preserve.metadata(device, domain, ref)
        original = device[0][1]["uuid"]
        uuid = original if domain == "SCH_PAGE" else shared[ref][0][1]["uuid"]
        if original_uuids.count(original) != 1:
            raise ValueError(f"DEVICE 保全 UNKNOWN（{domain}，位号 {ref}）：原生文档 UUID 冲突")
        if meta["attributes"].get("Footprint") != attrs["Footprint"]["value"]:
            raise ValueError(f"封装引用不一致：{ref}")
        native = instances[parent].get("attrs")
        if domain == "PCB":
            _device_preserve.verify(shared[ref], device, meta, ref)
        if binding.single_part is not None:
            verify_part(binding, domain, instances[parent], attrs, meta, docs)
        expected = _device_preserve.admit_instance(
            native, original, uuid, value, domain, ref,
            library=_device_preserve.library_digest(device, meta, domain, ref))
        device_landings[ref] = (binding, expected)
        if domain == "SCH_PAGE":
            attrs["Name"]["value"] = value
            shared[ref] = device
        else:
            if original != uuid:
                if any(obj != parent and identifier == original for obj, identifier in original_refs):
                    raise ValueError(f"DEVICE 保全 UNKNOWN（PCB，位号 {ref}）：旧 UUID 另有引用")
            instances[parent]["locked"] = ref in plan.locked_mm
            # Only rebind the known UUID fields; retain PCB-owned row envelope,
            # save metadata and equivalent content rather than swapping documents.
            device[0][1]["uuid"] = uuid
            if device[0][0].get("id") == original:
                device[0][0]["id"] = uuid
        _device_preserve.sync(meta, value)
        # 原理图用独立 ATTR，PCB 用实例属性；若两种形式并存则同步更新。
        for key, ident in (("Channel ID", binding.channel), ("Unique ID", binding.uid)):
            if domain == "SCH_PAGE" and key not in attrs:
                raise ValueError(f"生成器缺少 {key} 属性：{ref}")
            if key in attrs:
                attrs[key]["value"] = ident
            if domain == "PCB" or key in native:
                native[key] = ident
        attrs["Device"]["value"] = uuid
        _device_preserve.write_instance(native, expected)
        if "Value" in attrs:
            attrs["Value"]["value"] = value
        else:
            ticket += 1
            key = sha256(f"{parent}:Value".encode()).hexdigest()[:16]
            if domain == "PCB":
                key = parent + key
            body = dict(attrs["Device"], key="Value", value=value, valueVisible=False, keyVisible=False)
            doc.append((dict(type="ATTR", id=key, ticket=ticket), body))
    if used != bindings.keys():
        raise ValueError(f"生成器缺件：{sorted(bindings.keys()-used)}")
    for h, b in doc:
        if not b:
            continue
        if domain == "PCB" and b.get("groupId") == 0:
            b["groupId"] = ""
        if h["type"] == "ATTR":
            if domain == "SCH_PAGE":
                defaults = dict(keyVisible=False, valueVisible=False, rotation=0,
                                align="LEFT_BOTTOM", value="")
            else:
                defaults = dict(specialColor="")
                for field in ("bold", "italic"):
                    if b.get(field) in (0, 1):
                        b[field] = bool(b[field])
            for field, default in defaults.items():
                if b.get(field) is None:
                    b[field] = default
    if domain == "SCH_PAGE":
        if not any(h["type"] == "CANVAS" for h, _ in doc):
            doc.append((dict(type="CANVAS", id="CANVAS", ticket=ticket+1),
                        dict(originX=0, originY=0, yAxisDirection="up")))
        # 生成器的默认 A4 图框可能引用未嵌入的装饰图片；仅省略该模板的缺失资源。
        for d in docs:
            if d[0][1]["docType"] == "SYMBOL" and any(
                    h["type"] == "META" and b.get("title") == "Drawing-Symbol_A4" for h, b in d):
                d[:] = [(h, b) for h, b in d if not (
                    h["type"] == "OBJ" and b.get("content", "").startswith("blob:")
                    and not any(s[0][1]["docType"] == "BLOB" for s in docs))]
        if plan.render_page is not None:
            plan.render_page(doc, properties(doc), sheet)
            _check_render(doc, domain, bindings, plan.locked_mm)
    else:
        if plan.render_silk is not None:
            plan.render_silk(doc, instances, properties(doc))
            _check_render(doc, domain, bindings, plan.locked_mm)
        for h, b in doc:
            if h["type"] == "PRIMITIVE":
                b.setdefault("display", True)
                if b.get("color") is None:
                    b["color"] = ""
            elif h["type"] == "PREFERENCE":
                b.setdefault("preferenceConfig", "")
            elif h["type"] == "META":
                b.setdefault("folder", "")

    if strict_parts:
        require_snapshot(docs, domain)
    _verify_devices(docs, domain, device_landings)
    if _device_landings is not None:
        _device_landings.update(device_landings)


def _verify_devices(docs, domain, expected):
    """Check final ownership, not just UUID presence (an old UUID can be reused)."""
    definition = next(d for d in docs if d[0][1]["docType"] == domain)
    uuids = defaultdict(list)
    for device in docs:
        uuid = device[0][1].get("uuid")
        if type(uuid) is str:
            uuids[uuid].append(device)
    renamed = {want.original for _, want in expected.values() if want.original != want.uuid}
    owned = {want.uuid for _, want in expected.values()}
    instances = {}
    for h, b in definition:
        if h["type"] == "COMPONENT":
            if h["id"] in instances:
                raise ValueError(f"DEVICE 保全 UNKNOWN（{domain}）：交付原生器件实例重复")
            instances[h["id"]] = b
    remaining = dict(expected)
    attrs_by_parent = properties(definition)
    for parent, attrs in attrs_by_parent.items():
        if "Designator" not in attrs:
            outer = attrs.get("Device", {}).get("value")
            if type(outer) is str and outer in renamed:
                raise ValueError(f"DEVICE 保全 UNKNOWN（{domain}）：无归属的外置 Device 仍引用旧 UUID")
            continue
        ref = attrs["Designator"].get("value")
        pair = remaining.pop(ref, None) if type(ref) is str else None
        if pair is None or parent not in instances or type(instances[parent]) is not dict:
            raise ValueError(f"DEVICE 保全 UNKNOWN（{domain}）：交付器件归属不齐或重复")
        binding, want = pair
        native = instances[parent].get("attrs")
        identity = native.get("Unique ID") if type(native) is dict and domain == "PCB" else (
            attrs.get("Unique ID", {}).get("value"))
        if identity != binding.uid:
            raise ValueError(f"DEVICE 保全 UNKNOWN（{domain}，位号 {binding.ref}）：交付稳定身份不符")
        candidates = uuids[want.uuid]
        if not candidates:
            raise ValueError(f"DEVICE 保全 UNKNOWN（{domain}，位号 {binding.ref}）：交付原生文档 UUID 缺失")
        if len(candidates) != 1 or candidates[0][0][1]["docType"] != "DEVICE":
            raise ValueError(f"DEVICE 保全 UNKNOWN（{domain}，位号 {binding.ref}）：原生文档 UUID 冲突")
        _device_preserve.verify_instance(native, attrs.get("Device", {}).get("value"), want, domain, ref,
                                         renamed=renamed)
        _device_preserve.verify_library(candidates[0], want, renamed, domain, ref)
        if binding.single_part is not None:
            verify_part(binding, domain, instances[parent], attrs, candidates[0][1][1], docs)
    if remaining:
        raise ValueError(f"DEVICE 保全 UNKNOWN（{domain}）：交付缺少绑定器件")
    if renamed:
        for parent, body in instances.items():
            if "Designator" not in attrs_by_parent.get(parent, {}) and type(body) is dict:
                claims = _device_preserve.other_instance_claims(body.get("attrs"))
                if any(type(value) is str and value in renamed for value in claims):
                    raise ValueError(f"DEVICE 保全 UNKNOWN（{domain}）：无归属的内置 Device 仍引用旧 UUID")
        for doc in docs:
            uuid = doc[0][1].get("uuid")
            if doc[0][1]["docType"] == "DEVICE" and (type(uuid) is not str or uuid not in owned):
                _device_preserve.verify_unpaired(doc, renamed)


def _check_render(doc, domain, bindings, locks):
    """标注函数可增删文字和网络标记，不能替换器件身份、漏件或改变锁定。"""
    props = properties(doc)
    remaining = dict(bindings)
    for h, b in doc:
        if h["type"] != "COMPONENT" or "Designator" not in props[h["id"]]:
            continue
        attrs = props[h["id"]]
        ref = attrs["Designator"]["value"]
        item = remaining.pop(ref, None)
        if item is None:
            raise ValueError(f"标注后位号重复或未知：{ref}")
        if domain == "PCB" and b.get("locked") is not (ref in locks):
            raise ValueError(f"标注后锁定状态不符：{ref}")
        for key, value in (("Unique ID", item.uid), ("Channel ID", item.channel)):
            if (domain == "SCH_PAGE" or key in attrs) and attrs.get(key, {}).get("value") != value:
                raise ValueError(f"标注后属性 {key} 不符：{ref}")
            if (domain == "PCB" or key in b["attrs"]) and b["attrs"].get(key) != value:
                raise ValueError(f"标注后实例 {key} 不符：{ref}")
    if remaining:
        raise ValueError(f"标注后缺件：{sorted(remaining)}")


def _documents(stage, pages, indexed):
    """文件名由生成器决定时，按完整成员集合一一匹配，不能靠文件名排序分配页码。"""
    paths = list(native_files(stage))
    boards = [p for p in paths if p.suffix.lower() == ".epcb2"]
    sheets = [p for p in paths if p.suffix.lower() == ".esch2"]
    if len(boards) != 1 or len(sheets) != len(pages):
        raise ValueError("需要一份 PCB，且原理图页数须与清单一致")
    sources = {}
    strict_parts = any(b.single_part is not None for b in indexed.values())
    for path in sheets:
        docs = sections(path, "SCH_PAGE", _exact_devices=True)
        if strict_parts:
            require_snapshot(docs, path.name)
        doc = next(d for d in docs if d[0][1]["docType"] == "SCH_PAGE")
        refs = [a["Designator"].get("value") for a in properties(doc).values() if "Designator" in a]
        if not all(isinstance(ref, str) and ref.strip() for ref in refs):
            raise ValueError("生成器缺少有效位号")
        if len(refs) != len(set(refs)):
            raise ValueError("生成器页内位号重复")
        sources[path.relative_to(stage).as_posix()] = (set(refs), docs)
    for page in pages:
        bindings = {item.ref: item for item in page.bindings}
        matches = [name for name, (refs, _) in sources.items()
                   if (page.path is None or name == page.path) and refs == bindings.keys()]
        if len(matches) != 1:
            raise ValueError(f"第 {page.sheet} 页路径或器件清单不匹配，检查缺件、额外件和重复页")
        name, = matches
        _, docs = sources.pop(name)
        yield Path(name), "SCH_PAGE", docs, bindings, page.sheet
    pcb, = boards
    docs = sections(pcb, "PCB", _exact_devices=True)
    if strict_parts:
        require_snapshot(docs, pcb.name)
    yield pcb.relative_to(stage), "PCB", docs, indexed, None


def _sch_page(docs):
    pages = [doc for doc in docs if doc and doc[0][1]["docType"] == "SCH_PAGE"]
    if len(pages) != 1:
        raise ValueError("需要唯一的 SCH_PAGE 页头")
    return pages[0]


def _page_uuid(doc):
    head = doc[0][1]
    if "uuid" not in head:
        return None  # Explicit legacy boundary: presence may not change on reopen.
    uuid = head["uuid"]
    if not isinstance(uuid, str) or not uuid or uuid.strip() != uuid:
        raise ValueError("原理图页原生 UUID 无效")
    return uuid


def _page_members(landings):
    return ({b.uid for page in landings for b in page.bindings},
            {b.channel for page in landings for b in page.bindings})


def _verify_page(doc, landing, declared):
    if _page_uuid(doc) != landing.uuid:
        raise ValueError("原生页 UUID 与生成时不符")
    attrs_by_parent = properties(doc)
    instances = {}
    for header, body in doc[1:]:
        if header["type"] == "DOCHEAD":
            raise ValueError("页内重复文档头")
        if header["type"] == "COMPONENT":
            key = header["id"]
            if key in instances:
                raise ValueError("页内器件实例重复")
            instances[key] = body["attrs"]

    expected = {b.ref: b for b in landing.bindings}
    for parent in instances.keys() | attrs_by_parent.keys():
        attrs = attrs_by_parent.get(parent, {})
        native = instances.get(parent, {})
        if "Designator" not in attrs:
            # Non-product graphics may exist; they cannot carry a reserved identity
            # without a matching designator in the page's independent manifest.
            for key, owned in zip(("Unique ID", "Channel ID"), declared, strict=True):
                if any(isinstance(value, str) and value in owned
                       for value in (attrs.get(key, {}).get("value"), native.get(key))):
                    raise ValueError("已声明器件身份缺少所属页的原生位号")
            if native.get("Designator") in (None, ""):
                continue
            raise ValueError("原生位号缺少页内外置属性")
        ref = attrs["Designator"]["value"]
        item = expected.pop(ref, None) if isinstance(ref, str) else None
        if item is None or parent not in instances:
            raise ValueError(f"页归属不符或位号重复：{ref}")
        for key, want in (("Designator", item.ref), ("Unique ID", item.uid), ("Channel ID", item.channel)):
            if attrs.get(key, {}).get("value") != want or (key in native and native[key] != want):
                raise ValueError(f"原生 {key} 与该页的独立清单不符：{ref}")
    if expected:
        raise ValueError(f"页内缺少清单器件：{sorted(expected)}")


def _verify_device_hosts(documents, landings):
    """Check only effective managed DEVICE identities after local ownership proof."""
    managed = {}
    for landing in landings:
        for binding, sch, pcb in landing.devices:
            uuid = sch.uuid
            if uuid != pcb.uuid or uuid in managed:
                raise ValueError(f"DEVICE 保全 UNKNOWN：受管 UUID {uuid} 的生成落点不唯一（{landing.path}）")
            managed[uuid] = landing.path, binding
    if not managed:
        return

    documents = tuple(sorted(documents, key=lambda row: row[0]))
    pcb_path, = (path for path, domain, _ in documents if domain == "PCB")
    by_symbol = {b.single_part.symbol: b for _, b in managed.values() if b.single_part is not None}

    def rejected(uuid, host, cause):
        page, _ = managed[uuid]
        raise ValueError(f"DEVICE 保全 UNKNOWN：受管 UUID {uuid} 应属页 {page} 和 PCB {pcb_path}；"
                         f"实际冲突宿主 {host}（{cause}）")

    for path, domain, docs in documents:
        # Other pages can carry extra copies of a declared symbol. They cannot
        # contradict the two required copies or redefine that UUID.
        checked_here = {b.single_part.symbol for page, b in managed.values()
                        if b.single_part is not None and (domain == "PCB" or page == path)}
        for symbol, binding in by_symbol.items():
            if symbol not in checked_here and any(d[0][1].get("uuid") == symbol for d in docs):
                verify_symbol(binding, path, docs)
        for doc in docs:
            head = doc[0][1]
            uuid = head.get("uuid")
            if (head["docType"] == "DEVICE" and type(uuid) is str and uuid in managed
                    and path not in (managed[uuid][0], pcb_path)):
                rejected(uuid, path, "额外 DEVICE 文档")

        # A no-Designator instance can still make an explicit DEVICE claim.
        # Do not treat arbitrary fields, plain display text, or old local
        # library UUIDs as final claims. The intended instances were checked
        # against their own references and library contents before this scan.
        primary = next(doc for doc in docs if doc[0][1]["docType"] == domain)
        properties_by_parent = properties(primary)
        for header, body in primary:
            if header["type"] != "COMPONENT" or type(body) is not dict:
                continue
            local = header["id"]
            attrs = properties_by_parent.get(local, {})
            native = body.get("attrs")
            claims = (attrs.get("Device", {}).get("value"), *_device_preserve.other_instance_claims(native))
            if domain == "PCB":
                identity = tuple(native.get(key) if type(native) is dict else None
                                 for key in ("Unique ID", "Channel ID"))
            else:
                identity = tuple(attrs.get(key, {}).get("value") for key in ("Unique ID", "Channel ID"))
            for uuid in claims:
                if type(uuid) is not str or uuid not in managed:
                    continue
                page, binding = managed[uuid]
                if (path not in (page, pcb_path) or attrs.get("Designator", {}).get("value") != binding.ref
                        or identity != (binding.uid, binding.channel)):
                    rejected(uuid, path, f"实例 {local} 不属于该受管落点")
                if domain == "PCB":
                    # A PCB's actual inner identity is mandatory. An optional
                    # outer cue may repeat it, but must never contradict it.
                    for key, want in (("Unique ID", binding.uid), ("Channel ID", binding.channel)):
                        if key in attrs and attrs[key].get("value") != want:
                            rejected(uuid, path, f"实例 {local} 外置 {key} 与该受管落点不符")


def verify_pages(root, landings):
    """Read actual saved pages against the pre-save placement, never rematching their members."""
    paths = {path.relative_to(root).as_posix(): path for path in native_files(root)
             if path.suffix.lower() == ".esch2"}
    if paths.keys() != {page.path for page in landings}:
        raise ValueError("原理图交付页路径覆盖与生成落点不符")
    declared = _page_members(landings)
    strict_parts = any(b.single_part is not None for page in landings for b in page.bindings)
    pcb, documents = {}, []
    for landing in landings:
        try:
            if (any(b.single_part is not None for b in landing.bindings)
                    and tuple(b for b, _, _ in landing.devices) != landing.bindings):
                raise ValueError("单 PART UNKNOWN：保存核对缺少对应的器件落点")
            docs = sections(paths[landing.path], "SCH_PAGE", saved=True, _exact_devices=bool(landing.devices))
            if strict_parts:
                require_snapshot(docs, landing.path)
            documents.append((landing.path, "SCH_PAGE", docs))
            _verify_page(_sch_page(docs), landing, declared)
            if landing.devices:
                _verify_devices(docs, "SCH_PAGE", {b.ref: (b, sch) for b, sch, _ in landing.devices})
                pcb.update((b.ref, (b, board)) for b, _, board in landing.devices)
        except (ValueError, KeyError, TypeError, AttributeError, OSError) as exc:
            raise ValueError(f"原理图交付页 {landing.sheet}（{landing.path}）：{exc}") from exc
    if pcb:
        boards = [path for path in native_files(root) if path.suffix.lower() == ".epcb2"]
        if len(boards) != 1:
            raise ValueError("DEVICE 保全 UNKNOWN（PCB）：交付缺少唯一 PCB 文档")
        board, = boards
        docs = sections(board, "PCB", saved=True, _exact_devices=True)
        if strict_parts:
            require_snapshot(docs, board.name)
        _verify_devices(docs, "PCB", pcb)
        documents.append((board.relative_to(root).as_posix(), "PCB", docs))
        _verify_device_hosts(documents, landings)


_DEVICE_ESCAPES = str.maketrans({"|": r"\u007c", "\u0085": r"\u0085",
                                 "\u2028": r"\u2028", "\u2029": r"\u2029"})


def _encode_document(doc):
    def serialize(value):
        if doc[0][1]["docType"] != "DEVICE":
            return encode(value)
        # These characters are valid data, not record framing delimiters.
        escaped = _device_preserve.encode(value, encode)
        return escaped.translate(_DEVICE_ESCAPES)

    return "".join(serialize(h) + "||" + (serialize(b) if b is not None else "") + "|\n"
                   for h, b in doc)


def materialize(stage: Path, dest: Path, circuit, *, plan=None):
    """Retain the original paths-only return interface."""
    files, _ = materialize_with_pages(stage, dest, circuit, plan=plan)
    return files


def materialize_with_pages(stage: Path, dest: Path, circuit, *, plan=None):
    if dest.exists() or dest.is_symlink():
        raise FileExistsError("拒绝覆盖输出工程")
    if stage.is_symlink() or dest.resolve().is_relative_to(stage.resolve()):
        raise ValueError("生成源不能是链接或包含输出工程")
    plan = freeze_plan(plan)
    indexed = plan.index(circuit)
    documents = tuple(_documents(stage, plan.pages, indexed))
    # Resolve all native landings before any render callback. The SCH_PAGE UUID
    # namespace never includes an inline DEVICE, SYMBOL or other library UUID.
    landings = tuple(PageLanding(sheet, relative.as_posix(), _page_uuid(_sch_page(docs)),
                                 tuple(bindings.values()))
                     for relative, domain, docs, bindings, sheet in documents if domain == "SCH_PAGE")
    ids = [page.uuid for page in landings if page.uuid is not None]
    if len(ids) != len(set(ids)):
        raise ValueError("生成器原理图页原生 UUID 重复")
    expected = {page.path: page for page in landings}
    declared = _page_members(landings)
    shared, outputs, sch_devices, pcb_devices = {}, {}, {}, {}
    for relative, domain, docs, bindings, sheet in documents:
        bind(docs, domain, circuit["parts"], shared, plan, bindings, sheet=sheet,
             _device_landings=sch_devices if domain == "SCH_PAGE" else pcb_devices)
        if domain == "SCH_PAGE":
            landing = expected[relative.as_posix()]
            try:
                _verify_page(_sch_page(docs), landing, declared)
            except (ValueError, KeyError, TypeError, AttributeError) as exc:
                raise ValueError(f"标注后原理图页 {sheet} 不符：{exc}") from exc
        try:
            outputs[relative] = "".join(_encode_document(d) for d in docs).encode("utf-8")
        except UnicodeError:
            raise ValueError("生成器文档包含无法写入的 Unicode 字符") from None
    landings = tuple(PageLanding(p.sheet, p.path, p.uuid, p.bindings, tuple(
        (b, sch_devices[b.ref][1], pcb_devices[b.ref][1]) for b in p.bindings)) for p in landings)
    _verify_device_hosts(((relative.as_posix(), domain, docs)
                          for relative, domain, docs, _, _ in documents), landings)
    shutil.copytree(stage, dest)
    for relative, content in outputs.items():
        (dest / relative).write_bytes(content)
    return [dest / p for p in outputs], landings
