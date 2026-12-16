"""只整理本次生成的单页单板中间件，不接受用户已有工程作为修改目标。"""
from collections import defaultdict
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import shutil

from . import labels
from .nets import unique_object


def encode(obj):
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def sections(path, domain):
    docs = []
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        if not line.endswith("|"):
            raise ValueError("生成器记录缺少终止符")
        raw, value = line[:-1].split("||", 1)
        header = json.loads(raw, object_pairs_hook=unique_object)
        data = json.loads(value, object_pairs_hook=unique_object) if value else None
        if header["type"] == "DOCHEAD":
            docs.append([])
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


def bind(docs, domain, parts, shared, frequency):
    doc = next(d for d in docs if d[0][1]["docType"] == domain)
    symbols = {d[0][1]["uuid"]: d for d in docs if d[0][1]["docType"] == "DEVICE"}
    instances = {h["id"]: b for h, b in doc if h["type"] == "COMPONENT"}
    ticket = max(h["ticket"] for h, _ in doc)
    used = set()
    for parent, attrs in properties(doc).items():
        ref = attrs.get("Designator", {}).get("value")
        if ref not in parts:
            continue
        if ref in used:
            raise ValueError(f"生成器位号冲突：{ref}")
        used.add(ref)
        value = parts[ref]["value"]
        device = symbols.pop(attrs["Device"]["value"])
        meta = next(b for h, b in device if h["type"] == "META")
        if meta["attributes"]["Footprint"] != attrs["Footprint"]["value"]:
            raise ValueError(f"封装引用不一致：{ref}")
        if domain == "SCH_PAGE":
            meta["attributes"].update(Value=value, Name=value)
            meta["title"] = value
            attrs["Name"]["value"] = value
            # 单页单板；保留图框占用的首个编号，在两端显式绑定同一通道。
            channel = f"$1I{len(shared)+2}"
            attrs["Channel ID"]["value"] = channel
            shared[ref] = device, channel
        else:
            common, channel = shared[ref]
            instances[parent]["attrs"]["Channel ID"] = channel
            source = next(b for h, b in common if h["type"] == "META")
            for field in ("Symbol", "Footprint"):
                if source["attributes"][field] != meta["attributes"][field]:
                    raise ValueError(f"两侧 {field} 不一致：{ref}")
            device[:] = deepcopy(common)
        uid = device[0][1]["uuid"]
        attrs["Device"]["value"] = uid
        instances[parent]["attrs"]["DeviceName"] = encode(dict(uuid=uid, name=value, source=""))
        if "Value" in attrs:
            attrs["Value"]["value"] = value
        else:
            ticket += 1
            key = sha256(f"{parent}:Value".encode()).hexdigest()[:16]
            if domain == "PCB":
                key = parent + key
            body = dict(attrs["Device"], key="Value", value=value, valueVisible=False, keyVisible=False)
            doc.append((dict(type="ATTR", id=key, ticket=ticket), body))
    if used != parts.keys():
        raise ValueError(f"生成器缺件：{sorted(parts.keys()-used)}")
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
        labels.schematic(doc, properties(doc), frequency)
    else:
        labels.silk(doc, instances, properties(doc))
        for h, b in doc:
            if h["type"] == "PRIMITIVE":
                b.setdefault("display", True)
                if b.get("color") is None:
                    b["color"] = ""
            elif h["type"] == "PREFERENCE":
                b.setdefault("preferenceConfig", "")
            elif h["type"] == "META":
                b.setdefault("folder", "")


def materialize(stage: Path, dest: Path, circuit):
    if dest.exists():
        raise FileExistsError("拒绝覆盖输出工程")
    shared = {}
    outputs = {}
    for domain, suffix in (("SCH_PAGE", ".esch2"), ("PCB", ".epcb2")):
        path, = stage.rglob("*" + suffix)
        docs = sections(path, domain)
        bind(docs, domain, circuit["parts"], shared, circuit["requirements"]["frequency_hz"])
        outputs[path.relative_to(stage)] = "".join(
            encode(h) + "||" + (encode(b) if b is not None else "") + "|\n"
            for d in docs for h, b in d)
    shutil.copytree(stage, dest)
    for relative, text in outputs.items():
        (dest / relative).write_bytes(text.encode("utf-8"))
    return [dest / p for p in outputs]
