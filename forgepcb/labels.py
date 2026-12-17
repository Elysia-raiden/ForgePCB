"""对本次生成的局部文档应用标注声明，不根据显示名、页序或坐标认领对象。"""
from hashlib import sha256
from math import isfinite
from string import Template

from . import label_blocks as blocks


def add(doc, kind, body):
    ticket = max(h["ticket"] for h, _ in doc) + 1
    ident = sha256(f"{kind}:{ticket}".encode()).hexdigest()[:16]
    doc.append((dict(type=kind, ticket=ticket, id=ident), body))


def _index(doc, kind):
    result = {}
    for h, body in doc:
        if h["type"] == kind:
            if h["id"] in result:
                raise ValueError(f"{kind} 原生身份重复：{h['id']}")
            result[h["id"]] = body
    return result


def _name(value):
    return type(value) is str and bool(value.strip())


def _point(value):
    return (type(value) is tuple and len(value) == 2
            and all(type(i) in (int, float) and isfinite(i) for i in value))


def _sheet(value):
    return value is None or type(value) is int and value > 0 or _name(value)


def _bind(block, owners, properties):
    if not isinstance(block, blocks.Block) or not _name(block.id):
        raise ValueError("需要明确的标注块声明")
    claims, labels, names = set(), [], {}
    for key, role in block.targets:
        if not _name(key) or not _name(role) or key in names or role not in block.roles:
            raise ValueError(f"标注身份重复或角色未声明：{key}/{role}")
        style, binding = block.roles[role], owners.get(key)
        if isinstance(style, blocks.Wire):
            if not isinstance(binding, blocks.Trunk):
                raise ValueError(f"缺少主干声明：{key}")
            uid, branches, field = binding.owner, binding.branches, "NET"
        elif isinstance(style, (blocks.Port, blocks.Silk, blocks.Symbol)):
            uid = binding.native if isinstance(style, blocks.Port) and isinstance(
                binding, blocks.Terminal) else binding
            branches = ()
            field = style.field if isinstance(style, blocks.Port) else "Designator"
        else:
            raise ValueError(f"未知标注角色：{role}")
        for parent in (uid, *branches):
            if not _name(parent) or parent in claims:
                raise ValueError(f"原生绑定缺失或有歧义：{key}")
            claims.add(parent)
            attr = properties.get(parent, {}).get(field)
            if not attr or attr.get("parentId", parent) != parent:
                raise ValueError(f"缺少目标属性：{parent}/{field}")
            if parent != uid and attr["value"] != properties[uid][field]["value"]:
                raise ValueError("主干与分支网名冲突")
        names[key] = properties[uid][field]["value"]
        labels.append((key, style, uid, binding))
    if owners.keys() != names.keys():
        raise ValueError("存在未声明的目标绑定")
    return labels, names


def _text(item, names, instance=None):
    try:
        value = Template(item.text).substitute(names)
    except KeyError as exc:
        raise ValueError(f"文字引用未声明身份：{exc}") from exc
    if instance is not None:
        return "STRING", dict(partitionId="", groupId="", layerId=3,
                              x=instance["x"] + item.x, y=instance["y"] + item.y,
                              text=value, fontFamily="default", fontSize=item.size, strokeWidth=6,
                              bold=item.bold, italic=False, origin="CENTER_MIDDLE", angle=0,
                              reverse=False, expansion=0, mirror=False, locked=False, zIndex=20)
    return "TEXT", dict(zIndex=30, x=item.x, y=item.y, yAxisDirection="up", rotation=0,
                        value=value, color=None, fillColor=None, fontFamily=None,
                        fontSize=item.size, strikeout=False, underline=False, italic=False,
                        fontWeight=item.bold, align="LEFT_BOTTOM", locked=False)


def _same_sheet(left, right):
    return type(left) is type(right) and left == right


class _Proof:
    """只读取独立证据与真实原生记录，不把声明当证据。"""

    def __init__(self, evidence, page, doc, instances, properties):
        heads = [(h, b) for h, b in doc if h["type"] == "DOCHEAD"]
        if (not isinstance(evidence, blocks.Evidence) or not _sheet(page)
                or not _same_sheet(evidence.page, page) or not _name(evidence.native_page)
                or len(heads) != 1 or heads[0][0].get("id", heads[0][1].get("uuid")) != evidence.native_page
                or heads[0][1].get("docType") != ("PCB" if page is None else "SCH_PAGE")):
            raise ValueError("缺少独立页证据，或原生文档、逻辑页不符")
        self.evidence, self.page, self.instances = evidence, page, instances
        self.properties, self.attrs = properties, {}
        self.stable = {}
        for h, body in doc:
            if h["type"] == "ATTR" and body and body.get("parentId"):
                key = body["parentId"], body["key"]
                if key in self.attrs:
                    raise ValueError(f"原生属性歧义：{key}")
                self.attrs[key] = body
        for uid, body in instances.items():
            values = [body["attrs"]["Unique ID"]] if "Unique ID" in body.get("attrs", {}) else []
            item = self.attrs.get((uid, "Unique ID"))
            if item is not None:
                values.append(item["value"])
            if not values:
                continue
            stable = values[0]
            if not _name(stable) or any(v != stable for v in values) or stable in self.stable:
                raise ValueError(f"原生器件身份不唯一：{uid}")
            self.stable[stable] = uid
        self.lines, self.wires = _index(doc, "LINE"), _index(doc, "WIRE")
        self.groups = {}
        for uid, body in self.lines.items():
            self.groups.setdefault(body["lineGroup"], set()).add(uid)

    def attr(self, uid, key):
        body = self.properties.get(uid, {}).get(key)
        if body is None or body is not self.attrs.get((uid, key)):
            raise ValueError(f"原生属性绑定不符：{uid}/{key}")

    def part(self, stable, native=None):
        fact = self.evidence.instances.get(stable)
        if (not isinstance(fact, blocks.InstanceFact) or not _same_sheet(fact.page, self.page)
                or not _name(fact.native) or self.stable.get(stable) != fact.native
                or native is not None and fact.native != native):
            raise ValueError(f"器件实例或所在页不符：{stable}")
        pins = {}
        for number, net in fact.pins:
            if not _name(number) or not _name(net) or number in pins:
                raise ValueError(f"独立脚号/网证无效或歧义：{stable}/{number}")
            pins[number] = net
        return pins

    def pin(self, pin, net):
        if (not isinstance(pin, blocks.Pin) or not _name(pin.instance) or not _name(pin.number)
                or not _name(net) or self.part(pin.instance).get(pin.number) != net):
            raise ValueError(f"精确字符串脚号或稳定网不符：{pin}")

    def port(self, uid, binding, field):
        fact = self.evidence.ports.get(uid)
        body = self.instances.get(uid, {})
        at = body.get("x"), body.get("y")
        if (self.page is None or not isinstance(binding, blocks.Terminal)
                or not isinstance(fact, blocks.PortFact) or not _same_sheet(fact.page, self.page)
                or fact.net != binding.net or fact.pin != binding.pin or not _point(fact.at)
                or not _point(at) or at != fact.at
                or (uid, "Designator") in self.attrs):
            raise ValueError(f"端口声明、所在页或原生锚点不符：{uid}")
        self.attr(uid, "Global Net Name")
        self.attr(uid, field)
        self.pin(binding.pin, binding.net)

    def trunk(self, binding):
        if self.page is None or not _name(binding.net):
            raise ValueError("导线标注缺少页或稳定网声明")
        pins, segments = set(), []
        for uid in (binding.owner, *binding.branches):
            fact = self.evidence.wires.get(uid)
            if (not isinstance(fact, blocks.WireFact) or not _same_sheet(fact.page, self.page)
                    or fact.net != binding.net or uid not in self.wires or not fact.lines
                    or any(not isinstance(line, blocks.SegmentFact) or not _name(line.native)
                           for line in fact.lines)):
                raise ValueError(f"导线页、稳定网或原生锚点不符：{uid}")
            line_ids = {line.native for line in fact.lines}
            if (len(line_ids) != len(fact.lines) or line_ids != self.groups.get(uid)
                    or uid == binding.owner and (
                        fact.anchor != binding.line or binding.line not in line_ids)):
                raise ValueError(f"导线原生锚点或线段清单不符：{uid}")
            self.attr(uid, "NET")
            if uid != binding.owner and any(parent == uid and key != "NET" for parent, key in self.attrs):
                raise ValueError(f"支线有不能安全迁移的额外属性：{uid}")
            for pin in fact.endpoints:
                self.pin(pin, binding.net)
                if pin in pins:
                    raise ValueError(f"导线端点证据有歧义：{pin}")
                pins.add(pin)
            for line in fact.lines:
                body = self.lines[line.native]
                a = body.get("startX"), body.get("startY")
                b = body.get("endX"), body.get("endY")
                if (not all(_point(p) for p in (a, b, line.start, line.end))
                        or sum(x == y for x, y in zip(a, b)) != 1
                        or (a, b) not in ((line.start, line.end), (line.end, line.start))):
                    raise ValueError(f"导线原生线段或坐标证据不符：{line.native}")
                segments.append((a, b))
        for pin in binding.endpoints:
            self.pin(pin, binding.net)
        if not pins or len(set(binding.endpoints)) != len(binding.endpoints) or set(binding.endpoints) != pins:
            raise ValueError("导线声明的端点与独立证据不符")
        if binding.branches:
            _connected(segments)


def _connected(segments):
    # 原有端点或 T 接相触即可；不凭纯交叉或同名把不相接的导线组一起重写。
    def on(point, segment):
        return all(min(a, b) <= x <= max(a, b) for x, a, b in zip(point, *segment))

    seen, left = [segments[0]], segments[1:]
    for segment in seen:
        rest = []
        for other in left:
            if any(on(p, other) for p in segment) or any(on(p, segment) for p in other):
                seen.append(other)
            else:
                rest.append(other)
        left = rest
        if not left:
            return
    raise ValueError("归并的导线未通过端点或 T 接相连")


def render(block, owners, doc, properties, instances=None, *, page=None, evidence=None):
    """按独立证据绑定块；缺证据拒绝，且验证失败时不写入原生文档。

    部件目标的键为稳定实例 ID。端口用 Terminal、导线用 Trunk，逐字声明器件脚号
    和稳定网。page 是 emit.Plan 回调提供的逻辑页，PCB 则为 None。调用者应把
    当前片段独立采集的 Evidence 传入，不能从待渲染声明构造证据。
    """
    if not isinstance(evidence, blocks.Evidence) or doc is None:
        raise ValueError("缺少独立标注证据")
    _render(block, owners, doc, properties, instances, page=page, evidence=evidence)


def _render(block, owners, doc, properties, instances=None, *, page=None, evidence=None):
    labels, names = _bind(block, owners, properties)
    native = _index(doc or (), "COMPONENT")
    if instances is None:
        instances = native
    elif doc is not None and any(k not in native or native[k] is not v for k, v in instances.items()):
        raise ValueError("器件索引与原生文档不符")
    proof = _Proof(evidence, page, doc, native, properties) if evidence is not None else None
    edits, additions, redirects = [], [], {}
    lines = wires = None
    for key, style, uid, binding in labels:
        fields = properties[uid]
        if not isinstance(style, blocks.Wire) and uid not in instances:
            raise ValueError(f"缺少标注器件：{uid}")
        if proof:
            if isinstance(style, blocks.Wire):
                proof.trunk(binding)
            elif isinstance(style, blocks.Port):
                proof.port(uid, binding, style.field)
            else:
                proof.part(key, uid)
                proof.attr(uid, "Designator")
                if isinstance(style, blocks.Symbol):
                    proof.attr(uid, "Name")
        elif isinstance(style, blocks.Wire) and (binding.branches or binding.net or binding.endpoints):
            raise ValueError("旧样例无独立网证，拒绝重写导线")
        if isinstance(style, blocks.Wire):
            if lines is None:
                lines, wires = _index(doc, "LINE"), _index(doc, "WIRE")
            line = lines.get(binding.line)
            if (not line or line["lineGroup"] != uid or uid not in wires
                    or any(b not in wires for b in binding.branches)):
                raise ValueError(f"导线或标注锚点不符：{uid}")
            x = (line["startX"] + line["endX"]) / 2 + style.dx
            y = (line["startY"] + line["endY"]) / 2 + style.dy
            edits.append((fields["NET"], dict(x=x, y=y, align=style.align,
                                               fontSize=style.size, valueVisible=True)))
            redirects.update(dict.fromkeys(binding.branches, uid))
        elif isinstance(style, blocks.Symbol):
            for key in ("Name", "Designator"):
                if key not in fields:
                    raise ValueError(f"器件缺少属性：{uid}/{key}")
                edits.append((fields[key], dict(fontSize=style.size)))
        elif isinstance(style, blocks.Silk):
            instance = instances[uid]
            edits.append((fields["Designator"], dict(x=instance["x"] + style.dx,
                                                     y=instance["y"] + style.dy,
                                                     fontSize=style.size, strokeWidth=6,
                                                     angle=0, origin="CENTER_MIDDLE")))
            additions.extend(_text(t, names, instance) for t in style.marks)
        elif isinstance(style, blocks.Port):
            if style.field not in ("Name", "Global Net Name") or "Global Net Name" not in fields:
                raise ValueError(f"端口属性不符：{uid}")
            changes = dict(fontSize=style.size)
            if style.visible is not None:
                changes["valueVisible"] = style.visible
            if style.align is not None:
                changes["align"] = style.align
            if style.rotation is not None:
                edits.append((instances[uid], dict(rotation=style.rotation)))
            anchor = fields[style.field] if style.relative_to_field else instances[uid]
            for axis, delta in (("x", style.dx), ("y", style.dy)):
                if delta is not None:
                    changes[axis] = anchor[axis] + delta
            edits.append((fields[style.field], changes))
    additions.extend(_text(t, names) for t in block.notes)
    if additions and not doc:
        raise ValueError("新增文字需要目标文档")
    rows = list(doc) if additions else None
    for kind, body in additions:
        add(rows, kind, body)
    updated = None
    if redirects:
        updated = [(h, b) for h, b in doc
                   if not (h["type"] == "WIRE" and h["id"] in redirects
                           or h["type"] == "ATTR" and b and b.get("parentId") in redirects)]
    for attr, changes in edits:
        attr.update(changes)
    if redirects:
        # 客户端按 WIRE 继承网名。只归并已逐条声明的分支，不搜索同名网。
        for line in lines.values():
            if line["lineGroup"] in redirects:
                line["lineGroup"] = redirects[line["lineGroup"]]
        doc[:] = updated
    if rows is not None:
        doc.extend(rows[-len(additions):])


def silk(doc, instances, properties):
    _render(*blocks.board(properties, instances=instances), doc, properties, instances)


def schematic(doc, properties, frequency):
    _render(*blocks.timer(doc, properties, frequency), doc, properties)


def control_page(doc, properties, page):
    # page= 兼容旧调用；样例标题通过实例角色选择，不由页码定位器件或端口。
    _render(*blocks.controller(properties, _index(doc, "COMPONENT")), doc, properties)


def control_silk(instances, properties):
    _render(*blocks.board(properties, control=True, instances=instances), None, properties, instances)
