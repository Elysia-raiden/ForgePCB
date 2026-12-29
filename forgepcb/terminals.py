"""控制板引出线检查。只接受一脚一线一端口的两页模板。"""
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass
from hashlib import sha256
import os
from pathlib import Path, PurePosixPath
import re
import stat
from types import MappingProxyType

from . import emit, sch_scope


def expected(circuit, geometry):
    endpoints = {}
    for item in geometry["parts"]:
        ref = item["ref"]
        binding = circuit["parts"][ref]
        sheet = binding["sheet"]
        if sheet != item["sheet"]:
            raise ValueError(f"{ref} 页码与指定分区不符")
        for p in item["pins"]:
            net = binding["pins"][p["num"]]
            x,y = p["sheetAt"]
            if not (40<x<1250 and 40<y<850):
                raise ValueError(f"{ref}.{p['num']} 引脚超出图纸")
            point = sheet,x,y
            if point in endpoints:
                raise ValueError(f"{point} 引脚重叠")
            endpoints[point] = net,f"{ref}.{p['num']}"
    target = {f"{r}.{k}" for r,p in circuit["parts"].items() for k in p["pins"]}
    if {key for _,key in endpoints.values()} != target or len(target)!=len(endpoints):
        raise ValueError("几何引脚与元件清单不符")
    return endpoints


def verify(endpoints, wires, markers):
    return _verify(endpoints, wires, markers)


def _verify(endpoints, wires, markers, *, origins=None, pages=None):
    def failure(message, index):
        return ValueError(message if origins is None else f"{message}；{origins[index]}")

    remaining = dict(endpoints)
    marks = Counter(markers)
    by_net = {}
    for i, (sheet,net,a,b) in enumerate(wires):
        source, target = (sheet,*a),(sheet,*b)
        if source not in endpoints:
            source,target = target,source
        if source not in remaining or source==target or target in endpoints:
            raise failure(f"第 {sheet} 页 {net} 引出线起点异常或重复", i)
        name, pin = remaining.pop(source)
        if name!=net:
            raise failure(f"第 {sheet} 页 {pin} 应为 {name}，实际 {net}", i)
        key = (*target,net)
        if marks[key] != 1:
            raise failure(f"第 {sheet} 页 {pin} 缺失、重复或错位的端口 {net}：{target[1:]}", i)
        marks[key] -= 1
        by_net.setdefault(net,set()).add(sheet)
    if remaining or +marks:
        if pages:
            if remaining:
                (sheet, x, y), (net, pin) = next(iter(remaining.items()))
                raise ValueError(f"第 {sheet} 页 {pin} 缺少保存的 {net} 引出线：{(x, y)}；{pages[sheet]}")
            sheet, x, y, name = next(iter(+marks))
            raise ValueError(f"第 {sheet} 页 孤立端口 {name}：{(x, y)}；{pages[sheet]}")
        raise ValueError(f"存在未连接端点：{list(remaining.values())[:3]} 或孤立端口 {list(+marks)[:3]}")
    if any(sheets!={1,2} for sheets in by_net.values()):
        raise ValueError("两页网络覆盖不一致")
    return dict(status="PASS",ends=len(endpoints),nets=len(by_net),sheets=2)


def saved(paths, endpoints):
    wires,markers = [],[]
    for sheet,path in enumerate(paths,1):
        docs = emit.sections(path,"SCH_PAGE",saved=True)
        doc = next(d for d in docs if d[0][1]["docType"]=="SCH_PAGE")
        props = emit.properties(doc)
        for h,b in doc:
            if h["type"]=="LINE":
                name = props[b["lineGroup"]]["NET"]["value"]
                wires.append((sheet,name,(b["startX"],b["startY"]),(b["endX"],b["endY"])))
            if h["type"]=="COMPONENT":
                attr = props[h["id"]].get("Global Net Name")
                if attr:
                    markers.append((sheet,b["x"],b["y"],attr["value"]))
    return verify(endpoints,wires,markers)


@dataclass(frozen=True)
class PageBinding:
    """Independently declared path and exact members; optional known native UUID.

    This lane does not attest saved member UID/channel. Use emit.PageLanding
    when the same builder invocation froze those independent bindings.
    """

    sheet: int
    path: str
    uuid: str | None
    members: tuple[str, ...]


@dataclass(frozen=True)
class SavedRow:
    line: int
    kind: str
    id: str | None
    body: Mapping


@dataclass(frozen=True)
class SavedPage:
    sheet: int
    path: str
    uuid: str | None
    sha256: str
    rows: tuple[SavedRow, ...]
    binding_basis: str


_MAX_PAGE_BYTES = 16 * 1024 * 1024
_SHA = re.compile(r"[0-9a-f]{64}")


def _text(value):
    return type(value) is str and bool(value) and value == value.strip() and value.isprintable()


def _relative(value):
    if not _text(value) or any(c in value for c in "\\:"):
        return False
    path = PurePosixPath(value)
    return (not path.is_absolute() and ".." not in path.parts and path.as_posix() == value
            and path.suffix.lower() == ".esch2")


def _frozen(value):
    if type(value) is dict:
        return MappingProxyType({k: _frozen(v) for k, v in value.items()})
    if type(value) is list:
        return tuple(_frozen(v) for v in value)
    return value


@dataclass(frozen=True)
class _CapturedBytes:
    raw: bytes

    def read_text(self, *, encoding):
        # emit.sections uses exactly this operation. Replay the actual
        # captured bytes through that parser without a second file-open.
        return self.raw.decode(encoding)


def _stamp(info):
    if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= _MAX_PAGE_BYTES:
        raise ValueError("原理图页原件不是支持范围内的普通文件")
    if not info.st_ino:
        raise ValueError("无法核对原理图页的文件身份")
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _bindings(values):
    if (type(values) is not tuple or len(values) != 2
            or any(type(b) not in (PageBinding, emit.PageLanding) or type(b.sheet) is not int
                   or not _relative(b.path) or (b.uuid is not None and not _text(b.uuid)) for b in values)
            or {b.sheet for b in values} != {1, 2}
            or len({b.path.casefold() for b in values}) != 2
            or len({b.uuid for b in values if b.uuid is not None}) != sum(b.uuid is not None for b in values)):
        raise ValueError("缺少唯一的已声明两页路径、逻辑页码或原生 UUID")
    used, uids, channels = set(), set(), set()
    for b in values:
        if type(b) is emit.PageLanding:
            if (type(b.bindings) is not tuple or any(type(x) is not emit.Binding or
                    not all(_text(v) for v in (x.ref, x.uid, x.channel)) for x in b.bindings)):
                raise ValueError("冻结落点缺有效实例身份")
            for member in b.bindings:
                if member.uid in uids or member.channel in channels:
                    raise ValueError("冻结落点的实例身份或通道重复")
                uids.add(member.uid)
                channels.add(member.channel)
            refs = tuple(x.ref for x in b.bindings)
        else:
            refs = b.members
        if (type(refs) is not tuple or not refs or not all(_text(ref) for ref in refs)
                or len(set(refs)) != len(refs) or used.intersection(refs)):
            raise ValueError("已声明的页内实例集合缺失、重复或歧义")
        used.update(refs)
    if len({type(b) for b in values}) != 1:
        raise ValueError("同一次核对不得混用冻结落点和路径成员声明")
    return tuple(sorted(values, key=lambda b: b.sheet))


def _page(binding, raw, landings):
    docs = emit.sections(_CapturedBytes(raw), "SCH_PAGE", saved=True)
    doc = emit._sch_page(docs)
    start = 1
    for part in docs:
        if part is doc:
            break
        start += len(part)
    try:
        uuid = emit._page_uuid(doc)
        if type(binding) is emit.PageLanding:
            emit._verify_page(doc, binding, emit._page_members(landings))
            basis = "frozen_landing"
        else:
            if binding.uuid is not None and binding.uuid != uuid:
                raise ValueError("原生页 UUID 与已声明身份不同")
            props = emit.properties(doc)
            components = {h["id"] for h, _ in doc if h["type"] == "COMPONENT"}
            owners = {key: attrs["Designator"]["value"] for key, attrs in props.items() if "Designator" in attrs}
            if (not owners.keys() <= components or any(not _text(ref) for ref in owners.values())
                    or len(set(owners.values())) != len(owners) or set(owners.values()) != set(binding.members)):
                raise ValueError("实际页内实例集合与已声明成员不同")
            if any((body.get("attrs") or {}).get("Designator") not in (None, "", owners.get(head["id"]))
                   for head, body in doc if head["type"] == "COMPONENT"):
                raise ValueError("页内外置与内置实例归属冲突")
            basis = "declared_path_and_members"
    except (ValueError, KeyError, TypeError, AttributeError) as error:
        raise ValueError(f"第 {binding.sheet} 页 {binding.path}:{start} 页归属不符：{error}") from None

    seen, singletons, rows = set(), set(), []
    for line, (head, body) in enumerate(doc, start):
        kind, key, ticket = head.get("type"), head.get("id"), head.get("ticket")
        where = f"第 {binding.sheet} 页 {binding.path}:{line}"
        if (type(body) is not dict or not _text(kind) or head.keys() - sch_scope._HEADER
                or type(ticket) is not int or ticket < 0):
            raise ValueError(f"{where} 原生记录框架或历史状态未获支持")
        if "id" in head or kind not in ("DOCHEAD", "CANVAS", "META"):
            if not _text(key) or key in seen or key in sch_scope._PLAIN_ROOTS:
                raise ValueError(f"{where} 页内对象 ID 无效或重复：{key}")
            seen.add(key)
        if kind in ("CANVAS", "META"):
            if kind in singletons:
                raise ValueError(f"{where} 页内单例重复：{kind}")
            singletons.add(kind)
        rows.append(SavedRow(line, kind, key, _frozen(body)))
    return SavedPage(binding.sheet, binding.path, uuid, sha256(raw).hexdigest(), tuple(rows), basis)


def read_bound_pages(paths, *, root, bindings, expected_sha256=None):
    """Capture only the exact declared files, once each, in logical page order.

    Optional independently held path→SHA256 rejects stale bytes. Without it
    this proves page binding at this read, not an externally retained revision
    or a true editor reopen. The caller may reuse immutable rows for geometry.
    """
    pages, _ = _capture_bound_pages(paths, root=root, bindings=bindings,
                                    expected_sha256=expected_sha256, retain=None)
    return pages


def _capture_bound_pages(paths, *, root, bindings, expected_sha256, retain):
    retained = None
    declared = _bindings(bindings)
    names = {b.path for b in declared}
    if expected_sha256 is not None:
        if (not isinstance(expected_sha256, Mapping) or expected_sha256.keys() != names
                or any(type(v) is not str or _SHA.fullmatch(v) is None for v in expected_sha256.values())):
            raise ValueError("原件摘要必须覆盖同一已声明页集合")
        expected_sha256 = dict(expected_sha256)
    try:
        root = Path(root).resolve(strict=True)
        selected = {}
        for path in paths:
            path = Path(path).absolute()
            name = path.relative_to(root).as_posix()
            if name not in names or name in selected or path.resolve(strict=True) != path:
                raise ValueError("页文件缺失、重复、为别名或不属于声明原件")
            selected[name] = path
        if selected.keys() != names:
            raise ValueError("页文件集合与已声明页不一致")
        stamps = {name: _stamp(path.stat()) for name, path in selected.items()}
        if len({stamp[:2] for stamp in stamps.values()}) != len(names):
            raise ValueError("同一页原件不得重复作为不同逻辑页")
        result = []
        for b in declared:
            path = selected[b.path]
            with path.open("rb") as fd:
                before = _stamp(os.fstat(fd.fileno()))
                # Bridge path and handle by file identity, size and mtime.
                # Windows can report a different ctime for the same stable
                # file. Keep full ctime checks within each metadata source.
                if before[:4] != stamps[b.path][:4]:
                    raise ValueError(f"{b.path} 原件在读取期间变化")
                raw = fd.read(_MAX_PAGE_BYTES + 1)
                after = _stamp(os.fstat(fd.fileno()))
            if after != before or len(raw) != before[2]:
                raise ValueError(f"{b.path} 原件在读取期间变化")
            if expected_sha256 is not None and sha256(raw).hexdigest() != expected_sha256[b.path]:
                raise ValueError(f"{b.path} 原件摘要与留存版本不符")
            try:
                result.append(_page(b, raw, declared))
                if b.path == retain:
                    retained = raw
            except (ValueError, KeyError, TypeError, AttributeError, RecursionError) as error:
                raise ValueError(f"{b.path} 无法核对已保存页面：{error}") from None
        for name, path in selected.items():
            if path.resolve(strict=True) != path or _stamp(path.stat()) != stamps[name]:
                raise ValueError(f"{name} 原件在整组读取期间变化")
    except OSError as error:
        raise ValueError("未能完成已声明原理图页读取") from error
    uuids = [p.uuid for p in result if p.uuid is not None]
    if len(set(uuids)) != len(uuids):
        raise ValueError("实际保存页原生 UUID 重复")
    return tuple(result), retained


def verify_bound_pages(pages, endpoints):
    """Check saved line/marker coordinates against supplied static pin tips.

    Page identity and even a retained file digest do not establish the
    current symbol's pin pose, electrical topology or a real editor reopen.
    A template PASS says only that the saved line/marker rows fit the supplied
    coordinate model, not that those pin tips were observed in this file.
    """
    if (type(pages) is not tuple or any(type(p) is not SavedPage for p in pages)
            or tuple(p.sheet for p in pages) != (1, 2)):
        raise ValueError("缺少已绑定的两页原件")
    wires, markers, origins, locations = [], [], [], {}
    for p in pages:
        props, by_id, groups = {}, {row.id: row for row in p.rows if row.id is not None}, Counter()
        locations[p.sheet] = f"{p.path}:{p.rows[0].line}"
        for row in p.rows[1:]:
            if row.kind not in sch_scope._PAGE_ROWS:
                raise ValueError(f"{p.path}:{row.line} 未核原理图对象 {row.id}（{row.kind}）")
            body = row.body
            group = body.get("groupId")
            if (body.get("docType") not in (None, "SCH_PAGE")
                    or row.kind != "ATTR" and body.get("parentId") not in (None, "")
                    or row.kind != "LINE" and body.get("lineGroup") not in (None, "")
                    or not (group is None or group == "" or type(group) is int and group == 0)):
                raise ValueError(f"{p.path}:{row.line} {row.id} 超出受支持的原理图页归属")
            if row.kind == "ATTR":
                parent, field = row.body.get("parentId"), row.body.get("key")
                if field not in ("NET", "Global Net Name"):
                    continue
                owner = by_id.get(parent) if type(parent) is str else None
                required = "WIRE" if field == "NET" else "COMPONENT"
                if owner is None or owner.kind != required or not _text(row.body.get("value")) or parent in props:
                    raise ValueError(f"{p.path}:{row.line} 模板 {field} 属性的本页归属或值不明确")
                props[parent] = row
        for row in p.rows[1:]:
            field = {"COMPONENT": "Global Net Name", "WIRE": "NET"}.get(row.kind)
            if field is None or "attrs" not in row.body:
                continue  # Legacy writer often only emits the external ATTR.
            inline = row.body["attrs"]
            if not isinstance(inline, Mapping):
                raise ValueError(f"{p.path}:{row.line} {row.id} 内置属性不是对象")
            if field not in inline:
                continue
            external = props.get(row.id)
            if external is None:
                raise ValueError(f"{p.path}:{row.line} {row.id} 内置 {field} 缺少模板要求的外置 ATTR")
            if not _text(inline[field]) or inline[field] != external.body["value"]:
                raise ValueError(f"第 {p.sheet} 页 {p.path}:{row.line} {row.id} 内置 {field} "
                                 f"与外置 ATTR {p.path}:{external.line} {external.id} 冲突")
        for row in p.rows[1:]:
            if row.kind == "LINE":
                group = row.body.get("lineGroup")
                coords = tuple(row.body.get(k) for k in ("startX", "startY", "endX", "endY"))
                if not _text(group) or group not in props or by_id[group].kind != "WIRE":
                    raise ValueError(f"{p.path}:{row.line} {row.id} 缺少本页线组归属或 NET 声明")
                groups[group] += 1
                if groups[group] != 1 or not all(sch_scope._number(x) for x in coords):
                    raise ValueError(f"{p.path}:{row.line} {row.id} 不是模板的一条支持线段")
                wires.append((p.sheet, props[group].body["value"], coords[:2], coords[2:]))
                origins.append(f"{p.path}:{row.line} {row.id}")
            elif row.kind == "COMPONENT" and row.id in props:
                x, y = row.body.get("x"), row.body.get("y")
                if not sch_scope._number(x) or not sch_scope._number(y):
                    raise ValueError(f"{p.path}:{row.line} {row.id} 缺少可核原生标记坐标")
                markers.append((p.sheet, x, y, props[row.id].body["value"]))
        for row in p.rows[1:]:
            if row.kind == "WIRE" and groups[row.id] != 1:
                raise ValueError(f"{p.path}:{row.line} {row.id} 缺少一脚一线模板的唯一保存线段")
    return _verify(endpoints, wires, markers, origins=origins, pages=locations)


def saved_bound(paths, endpoints, *, root, bindings, expected_sha256=None):
    return verify_bound_pages(read_bound_pages(paths, root=root, bindings=bindings,
                                               expected_sha256=expected_sha256), endpoints)
