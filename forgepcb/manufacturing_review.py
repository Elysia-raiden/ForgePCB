"""R09d：规范化候选工艺事实的只读对照。不解析或生成 CAM，也不承担投板放行。"""
from dataclasses import asdict, dataclass
import re

from . import boundary
from .interface_locks import Pose
from .project import digest
from .source_checks import Source


VERSION = "r09d:1"


def _text(*values):
    if any(type(v) is not str or not v.strip() for v in values):
        raise ValueError("标识和版本必须明确")


def _source(value):
    if type(value) is not Source:
        raise ValueError("需要版本化原件来源")


def _names(values, *, nonempty=False, ordered=False):
    if type(values) is not tuple or nonempty and not values:
        raise ValueError("需要明确的标识元组")
    _text(*values)
    if len(set(values)) != len(values):
        raise ValueError("标识重复")
    return values if ordered else tuple(sorted(values))


def _hash(value):
    if type(value) is not str or not re.fullmatch("[0-9a-f]{64}", value):
        raise ValueError("需要规范摘要")


def _int(*values, positive=False):
    if any(type(v) is not int or positive and v <= 0 for v in values):
        raise ValueError("需要明确的整数规范单位")


def _polarity(value):
    if value not in ("positive", "negative", None):
        raise ValueError("极性仅允许正、负或未知")


def _face(value):
    if value not in ("front", "back"):
        raise ValueError("贴装面必须明确")


@dataclass(frozen=True)
class Scope:
    project_id: str
    revision: str
    variant: str
    mode: str

    def __post_init__(self):
        _text(self.project_id, self.revision, self.variant, self.mode)


@dataclass(frozen=True)
class Process:
    process_id: str
    profile: Source
    copper_layers: tuple[str, ...]
    extra_features: tuple[str, ...] = ()

    def __post_init__(self):
        _text(self.process_id)
        _source(self.profile)
        object.__setattr__(self, "copper_layers", _names(self.copper_layers, nonempty=True, ordered=True))
        object.__setattr__(self, "extra_features", _names(self.extra_features))


@dataclass(frozen=True)
class CamLayer:
    object_id: str
    kind: str
    geometry_hash: str
    polarity: str | None

    def __post_init__(self):
        _text(self.object_id)
        _hash(self.geometry_hash)
        _polarity(self.polarity)
        if self.kind not in ("outline", "copper"):
            raise ValueError("本范围 CAM 几何只承接板框、铜层")


@dataclass(frozen=True)
class Drill:
    object_id: str
    shape: str
    start_nm: tuple[int, int]
    end_nm: tuple[int, int] | None
    diameter_nm: int
    plating: str | None
    layers: tuple[str, str]
    in_pad: bool | None

    def __post_init__(self):
        _text(self.object_id)
        _int(self.diameter_nm, positive=True)
        if self.plating not in ("plated", "unplated", None) or (
                self.in_pad is not None and type(self.in_pad) is not bool):
            raise ValueError("需明确镀层和盘中孔属性；None 表示待确认")
        if type(self.layers) is not tuple or len(self.layers) != 2:
            raise ValueError("需明确钻孔起止物理层")
        _text(*self.layers)
        if self.shape not in ("round", "slot") or (self.shape == "round") != (self.end_nm is None):
            raise ValueError("圆孔没有终点，直线槽须有不同的端点")
        for point in (self.start_nm,) if self.end_nm is None else (self.start_nm, self.end_nm):
            if type(point) is not tuple or len(point) != 2:
                raise ValueError("钻孔点位需 XY")
            _int(*point)
        if self.end_nm is not None:
            if self.start_nm == self.end_nm:
                raise ValueError("不能把圆孔表示为零长度槽")
            a, b = sorted((self.start_nm, self.end_nm))
            object.__setattr__(self, "start_nm", a)
            object.__setattr__(self, "end_nm", b)

    @property
    def occurrence(self):
        return self.shape, self.start_nm, self.end_nm, self.diameter_nm, self.plating, self.layers


@dataclass(frozen=True)
class MaskOpening:
    object_id: str
    face: str
    geometry_hash: str
    polarity: str | None

    def __post_init__(self):
        _text(self.object_id)
        _face(self.face)
        _hash(self.geometry_hash)
        _polarity(self.polarity)


@dataclass(frozen=True)
class Stencil:
    """对于确认不用钢网的贴装面须显式声明 absent，不用空数据代替。"""
    object_id: str
    face: str
    state: str
    thickness_nm: int | None
    aperture_hash: str | None

    def __post_init__(self):
        _text(self.object_id)
        _face(self.face)
        if self.state not in ("present", "absent"):
            raise ValueError("钢网需要明确的存在声明")
        if self.state == "absent" and (self.thickness_nm is not None or self.aperture_hash is not None):
            raise ValueError("无钢网时不能有钢厚/开孔")
        if self.thickness_nm is not None:
            _int(self.thickness_nm, positive=True)
        if self.aperture_hash is not None:
            _hash(self.aperture_hash)


@dataclass(frozen=True)
class Bom:
    """以稳定器件实例列状态，不从总件数或显示位号推断变体。"""
    object_id: str
    state: str
    manufacturer_part: str | None
    package: str
    installation: str | None

    def __post_init__(self):
        _text(self.object_id, self.package)
        if self.state not in ("FIT", "DNP", "HOLD", "PAD"):
            raise ValueError("未知装配状态")
        if self.manufacturer_part is not None:
            _text(self.manufacturer_part)
        if self.installation not in ("hand", "machine", None) or (
                self.state != "FIT" and self.installation is not None):
            raise ValueError("仅 FIT 声明手工或机器装配")


@dataclass(frozen=True)
class Cpl:
    object_id: str
    manufacturer_part: str
    pose: Pose

    def __post_init__(self):
        _text(self.object_id, self.manufacturer_part)
        if type(self.pose) is not Pose:
            raise ValueError("CPL 需规范化位姿")
        _int(self.pose.x_nm, self.pose.y_nm, self.pose.angle_mdeg)
        _face(self.pose.face)
        if not 0 <= self.pose.angle_mdeg < 360000:
            raise ValueError("角度未规范化")


@dataclass(frozen=True)
class Silk:
    object_id: str
    face: str
    kind: str
    artwork_hash: str
    visible: bool | None

    def __post_init__(self):
        _text(self.object_id, self.kind)
        _face(self.face)
        _hash(self.artwork_hash)
        if self.visible is not None and type(self.visible) is not bool:
            raise ValueError("可见性须明确或标未知")


@dataclass(frozen=True)
class Access:
    """承接 R06 或其他独立核对，不由丝印/贴装位置推断可达性。"""
    object_id: str
    operation: str
    verdict: str

    def __post_init__(self):
        _text(self.object_id, self.operation)
        if self.verdict not in ("PASS", "FAIL", "UNKNOWN"):
            raise ValueError("未知可达性结论")


@dataclass(frozen=True)
class AssemblyLink:
    """承接独立装配导电观察。只比对稳定端点及闭合声明，不重建导电或通道图。"""
    object_id: str
    endpoints: tuple[str, str]
    closed: bool | None

    def __post_init__(self):
        _text(self.object_id)
        endpoints = _names(self.endpoints)
        if len(endpoints) != 2 or self.closed is not None and type(self.closed) is not bool:
            raise ValueError("需要成对端点与明确闭合状态")
        object.__setattr__(self, "endpoints", endpoints)


_DOMAINS = dict(cam=CamLayer, drill=Drill, mask=MaskOpening, stencil=Stencil, bom=Bom, cpl=Cpl,
                silkscreen=Silk, access=Access, assembly_connectivity=AssemblyLink)
REQUIRED_DOMAINS = tuple(sorted(_DOMAINS))


def _record_key(row):
    if type(row) is Access:
        return row.object_id, row.operation
    if type(row) in (Stencil, MaskOpening, Silk):
        return row.object_id, row.face
    return (row.object_id,)


def fact_digest(row):
    """批准与差分的规范事实摘要；None 表示明确无该对象。"""
    return None if row is None else digest([type(row).__name__, asdict(row)])


@dataclass(frozen=True)
class Document:
    domain: str
    scope: Scope
    source: Source
    lineage: tuple[str, ...]
    complete: bool
    supported_dialect: bool
    rows: tuple

    def __post_init__(self):
        _source(self.source)
        object.__setattr__(self, "lineage", _names(self.lineage, nonempty=True))
        if (self.domain not in _DOMAINS or type(self.scope) is not Scope or type(self.complete) is not bool
                or type(self.supported_dialect) is not bool or type(self.rows) is not tuple
                or any(type(row) is not _DOMAINS[self.domain] for row in self.rows)):
            raise ValueError("规范域/记录不符，原生未知方言由适配器显式标记")
        object.__setattr__(self, "rows", tuple(sorted(self.rows, key=lambda r: (_record_key(r), fact_digest(r)))))


@dataclass(frozen=True)
class Intent:
    scope: Scope
    parent_revision: str | None
    source: Source
    process: Process
    documents: tuple[Document, ...]

    def __post_init__(self):
        _source(self.source)
        if type(self.scope) is not Scope or type(self.process) is not Process:
            raise ValueError("制造意图需限定范围与工艺")
        if self.parent_revision is not None:
            _text(self.parent_revision)
        object.__setattr__(self, "documents", tuple(_docs(self.documents).values()))


@dataclass(frozen=True)
class Grant:
    before_scope: Scope
    after_scope: Scope
    domain: str
    key: tuple[str, ...]
    before_hash: str | None
    after_hash: str | None
    source: Source

    def __post_init__(self):
        _source(self.source)
        if type(self.key) is not tuple or not self.key:
            raise ValueError("需要精确对象键")
        _text(*self.key)
        if (type(self.before_scope) is not Scope or type(self.after_scope) is not Scope
                or self.domain not in (*REQUIRED_DOMAINS, "process")
                or self.before_hash == self.after_hash):
            raise ValueError("许可需精确指向有差异的受控事实")
        for h in (self.before_hash, self.after_hash):
            if h is not None:
                _hash(h)


def _docs(documents):
    if type(documents) is not tuple or any(type(d) is not Document for d in documents):
        raise ValueError("需要域事实元组")
    index = {d.domain: d for d in documents}
    if len(index) != len(documents):
        raise ValueError("同一域仅接受一个完整文档")
    return {k: index[k] for k in sorted(index)}


def _index(document, scope, role, domain, add):
    if document is None:
        add(domain, "missing_domain", "UNKNOWN", role=role)
        return None
    if document.scope != scope:
        only_revision = all(getattr(document.scope, k) == getattr(scope, k)
                            for k in ("project_id", "variant", "mode"))
        add(domain, "mixed_scope_or_revision", "STALE" if only_revision else "FAIL",
            role=role, source=document.source, expected_scope=asdict(scope), document_scope=asdict(document.scope))
        return None
    if not document.supported_dialect or not document.complete:
        add(domain, "unsupported_dialect" if not document.supported_dialect else "incomplete_domain",
            "UNKNOWN", role=role, source=document.source)
        return None
    rows = {}
    occurrences = {}
    duplicate = False
    for row in document.rows:
        key = _record_key(row)
        if key in rows:
            add(domain, "duplicate_object", "FAIL", key, role=role, source=document.source)
            duplicate = True
        rows[key] = row
        if type(row) is Drill:
            previous = occurrences.get(row.occurrence)
            if previous is not None and previous != key:
                add(domain, "duplicate_drill_occurrence", "FAIL", key, role=role, source=document.source,
                    first_key=previous, drill_shape=row.shape, plating=row.plating, layers=row.layers)
                duplicate = True
            occurrences[row.occurrence] = key
    return None if duplicate else rows


def _unknown_fields(row):
    if type(row) in (CamLayer, MaskOpening) and row.polarity is None:
        return ("polarity",)
    if type(row) is Drill:
        return tuple(k for k in ("plating", "in_pad") if getattr(row, k) is None)
    if type(row) is Stencil and row.state == "present":
        return tuple(k for k in ("thickness_nm", "aperture_hash") if getattr(row, k) is None)
    if type(row) is Bom and row.state == "FIT":
        return tuple(k for k in ("manufacturer_part", "installation") if getattr(row, k) is None)
    if type(row) is Silk and row.visible is None:
        return ("visible",)
    if type(row) is Access and row.verdict == "UNKNOWN":
        return ("access_verdict",)
    if type(row) is AssemblyLink and row.closed is None:
        return ("closed",)
    return ()


def _check_contents(all_rows, documents, role, process, add):
    def problem(domain, reason, state, key=(), **details):
        add(domain, reason, state, key, role=role, source=documents[domain].source, **details)

    observed = {}
    for domain, rows in all_rows.items():
        if rows is None:
            continue
        known = observed[domain] = {}
        for key, row in rows.items():
            gaps = _unknown_fields(row)
            if gaps:
                problem(domain, "unknown_record_fields", "UNKNOWN", key, fields=gaps)
            else:
                known[key] = row
            if type(row) is Silk and row.visible is False and row.kind == "polarity":
                problem(domain, "polarity_mark_obscured", "FAIL", key)
            if type(row) is Access and row.verdict == "FAIL":
                problem(domain, "assembly_access_blocked", "FAIL", key, operation=row.operation)

    cam = observed.get("cam")
    if cam is not None:
        # 未知极性的行依然存在，不将资料缺口误称为缺物理铜层。
        raw = all_rows["cam"].values()
        copper = {r.object_id for r in raw if r.kind == "copper"}
        if set(process.copper_layers) != copper or sum(r.kind == "outline" for r in raw) != 1:
            problem("cam", "cam_layer_inventory_mismatch", "FAIL",
                    missing=sorted(set(process.copper_layers) - copper),
                    extra=sorted(copper - set(process.copper_layers)))

    stencil = observed.get("stencil")
    if stencil is not None and sorted(r.face for r in all_rows["stencil"].values()) != ["back", "front"]:
        problem("stencil", "stencil_side_unaccounted", "FAIL")
    bom, cpl = observed.get("bom"), observed.get("cpl")
    if bom is not None and cpl is not None:
        machine = {k for k, r in bom.items() if r.state == "FIT" and r.installation == "machine"}
        for key in sorted(machine - cpl.keys()):
            problem("cpl", "machine_part_omitted", "FAIL", key)
        for key, observed_part in cpl.items():
            if key not in all_rows["bom"] or key in bom and key not in machine:
                problem("cpl", "non_machine_part_in_cpl", "FAIL", key)
            if key in machine and bom[key].manufacturer_part != observed_part.manufacturer_part:
                problem("cpl", "bom_cpl_part_conflict", "FAIL", key,
                        expected=bom[key].manufacturer_part, observed=observed_part.manufacturer_part)
    return observed


def _features(process, drills, add, document, *, role="expected"):
    result = set(process.extra_features)
    layers = process.copper_layers
    for row in drills.values():
        try:
            a, b = (layers.index(layer) for layer in row.layers)
        except ValueError:
            add("drill", "unknown_physical_span", "UNKNOWN", _record_key(row), source=document.source, role=role)
            continue
        if a == b and len(layers) != 1:
            add("drill", "invalid_drill_span", "FAIL", _record_key(row), source=document.source, role=role)
        outer_count = sum(i in (0, len(layers) - 1) for i in (a, b))
        if outer_count < 2:
            result.add("blind" if outer_count == 1 else "buried")
        if row.plating == "plated" and row.shape == "slot":
            result.add("plated_slot")
        if row.plating == "plated" and row.in_pad:
            result.add("via_in_pad")
    return result


def assess(parent: Intent, candidate: Intent, observations: tuple[Document, ...], *,
           limits: boundary.Boundary, grants: tuple[Grant, ...] = ()):
    """按独立规范事实核对新候选；即使全域一致，也只给 COMPARED 并保留复验要求。"""
    if type(parent) is not Intent or type(candidate) is not Intent or type(limits) is not boundary.Boundary:
        raise ValueError("需要父版、候选与工程工艺边界")
    if len({parent.scope.project_id, candidate.scope.project_id, limits.project_id}) != 1:
        raise ValueError("不允许跨工程复用制造资料")
    if type(grants) is not tuple or any(type(g) is not Grant for g in grants):
        raise ValueError("需要明确的事实变更许可元组")
    permit = {(g.domain, g.key): g for g in grants}
    if len(permit) != len(grants):
        raise ValueError("同一对象存在重复变更许可")
    obs = _docs(observations)
    prior, expected = _docs(parent.documents), _docs(candidate.documents)
    issues, deltas, domains = [], [], {}
    scopes = (parent.scope, candidate.scope)
    report = dict(version=VERSION, source=asdict(candidate.source), parent_source=asdict(parent.source),
                  scope=asdict(candidate.scope), parent_revision=parent.scope.revision,
                  input_hash=digest([VERSION, asdict(parent), asdict(candidate), [asdict(d) for d in obs.values()],
                                     [limits.project_id, limits.revision,
                                      sorted(digest(asdict(f)) for f in limits.facts)],
                                     [asdict(permit[k]) for k in sorted(permit)]]),
                  blockers=issues, changes=deltas, domains=domains, status="UNKNOWN", candidate="UNDETERMINED",
                  rechecks=[], stale_evidence=[], manufacturing_release="NOT_AUTHORIZED",
                  physical_verification="NOT_REQUESTED")

    def add(domain, code, state, key=(), *, source=None, **details):
        issues.append(dict(domain=domain, code=code, status=state, key=key,
                           source=asdict(source) if source is not None else None, **details))

    if candidate.parent_revision != parent.scope.revision or limits.revision != parent.scope.revision:
        add("scope", "parent_revision_stale", "STALE", source=parent.source)
        report["status"] = "STALE"
        return report
    if (candidate.scope.mode, candidate.scope.variant) != (parent.scope.mode, parent.scope.variant):
        add("scope", "cross_variant_or_mode_outside_scope", "UNKNOWN", source=candidate.source)
        return report

    read = {}
    for role, docs, scope in (("parent", prior, parent.scope), ("expected", expected, candidate.scope),
                              ("observed", obs, candidate.scope)):
        read[role] = {d: _index(docs.get(d), scope, role, d, add) for d in REQUIRED_DOMAINS}

    for domain in REQUIRED_DOMAINS:
        if read["expected"][domain] is not None and read["observed"][domain] is not None:
            a, b = expected[domain], obs[domain]
            if a.source.sha256 == b.source.sha256 or set(a.lineage) & set(b.lineage):
                add(domain, "nonindependent_evidence", "UNKNOWN", source=b.source, expected_source=asdict(a.source))
                read["observed"][domain] = None

    def changed(domain, key, a, b):
        if a == b:
            return
        before_hash, after_hash = fact_digest(a), fact_digest(b)
        grant = permit.get((domain, key))
        accepted = grant is not None and (grant.before_scope, grant.after_scope) == scopes and (
            grant.before_hash, grant.after_hash) == (before_hash, after_hash)
        deltas.append(dict(domain=domain, key=key, before_hash=before_hash, after_hash=after_hash,
                           before=asdict(a) if a is not None else None,
                           after=asdict(b) if b is not None else None, whitelisted=accepted,
                           grant_source=asdict(grant.source) if grant else None))
        if a is not None and _unknown_fields(a):
            add(domain, "unknown_parent_optimization_fields", "UNKNOWN", key,
                source=prior[domain].source, fields=_unknown_fields(a))
        if not accepted:
            add(domain, "unapproved_optimization", "FAIL", key,
                source=grant.source if grant else candidate.source)

    changed("process", ("profile",), parent.process, candidate.process)
    for d in REQUIRED_DOMAINS:
        a, b = read["parent"][d], read["expected"][d]
        if a is not None and b is not None:
            for key in sorted(a.keys() | b.keys()):
                changed(d, key, a.get(key), b.get(key))
    if deltas:
        report["candidate"] = "NEW_CANDIDATE"
        report["stale_evidence"] = sorted((*REQUIRED_DOMAINS, "electrical"))
        report["rechecks"] = ["cam", "manufacturing", "assembly", "assembled_conductive_graph",
                              "interface", "electrical_original_modes"]
        if parent.scope.revision == candidate.scope.revision:
            add("scope", "optimization_requires_new_revision", "FAIL", source=candidate.source)
    elif all(read[role][d] is not None for role in ("parent", "expected") for d in REQUIRED_DOMAINS):
        report["candidate"] = "NO_CHANGE"

    features = set(candidate.process.extra_features)
    for role, docs in (("expected", expected), ("observed", obs)):
        if read[role]["drill"] is not None:
            features.update(_features(candidate.process, read[role]["drill"], add, docs["drill"], role=role))
    report["features"] = sorted(features)
    if features:
        decision = boundary.evaluate(limits, candidate.scope.mode, [("manufacturing", "process:" + f)
                                                                    for f in sorted(features)])
        for kind, key in decision["denied"]:
            add("process", "process_feature_forbidden", "FAIL", (key,),
                boundary_fact=decision["dimensions"][kind][key])
        for kind, key in decision["pending"]:
            add("process", "process_feature_unconfirmed", "UNKNOWN", (key,),
                boundary_fact=decision["dimensions"][kind].get(key))

    specs = _check_contents(read["expected"], expected, "expected", candidate.process, add)
    results = _check_contents(read["observed"], obs, "observed", candidate.process, add)
    for domain in REQUIRED_DOMAINS:
        if domain in specs and domain in results:
            a, b = expected[domain], obs[domain]
            left, right = read["expected"][domain], read["observed"][domain]
            for key in sorted(left.keys() | right.keys()):
                x, y = left.get(key), right.get(key)
                if x is None or y is None:
                    add(domain, "unexpected_record" if x is None else "missing_record", "FAIL", key,
                        source=b.source, expected_source=asdict(a.source), expected=asdict(x) if x else None,
                        observed=asdict(y) if y else None)
                elif key in specs[domain] and key in results[domain] and x != y:
                    add(domain, "record_mismatch", "FAIL", key, source=b.source,
                        expected_source=asdict(a.source), expected=asdict(x), observed=asdict(y))
        states = {r["status"] for r in issues if r["domain"] == domain}
        domains[domain] = dict(status=next((s for s in ("FAIL", "STALE", "UNKNOWN") if s in states), "MATCH"),
                               expected_source=asdict(expected[domain].source) if domain in expected else None,
                               observed_source=asdict(obs[domain].source) if domain in obs else None)
    statuses = {r["status"] for r in issues}
    report["status"] = next((s for s in ("FAIL", "STALE", "UNKNOWN") if s in statuses), "COMPARED")
    return report
