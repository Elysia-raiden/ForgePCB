"""Private save observation: same-file symbol identity, exact pose, explicit NC.

No file access, library selection, connectivity, edit, holder, or public wire.
An admitted holder must supply the exact cut and any external frame contract.
"""
from collections import defaultdict
from dataclasses import dataclass, field
from decimal import Decimal
from fractions import Fraction
from hashlib import sha256

from . import native_files as nf, saved_symbol_pins as saved


class _Missing(ValueError):
    pass


def _require(ok, code):
    if not ok:
        raise _Missing(code)


@dataclass(frozen=True)
class Cut:
    file: str
    sha256: str
    page: str


@dataclass(frozen=True)
class Target:
    cut: Cut
    local_id: str
    uid: str
    designator: str


@dataclass(frozen=True)
class RotationBasis:
    """Independent declaration of positive rotation in a saved y-up frame.

    source labels externally admitted evidence. A correct digest is binding,
    not authentication. This reader does not discover or sign such evidence.
    """
    cut: Cut
    source: str
    positive: str  # CCW or CW


@dataclass(frozen=True)
class Source:
    cut: Cut
    section_kind: str
    section_id: str
    line: int
    kind: str
    record_id: str | None


@dataclass(frozen=True)
class Gap:
    code: str
    sources: tuple[Source, ...] = ()


Point = tuple[Fraction, Fraction]


@dataclass(frozen=True)
class NC:
    state: str
    sources: tuple[Source, ...] = ()
    saved_point: Point | None = None


@dataclass(frozen=True)
class Pin:
    section_local_id: str
    instance_pin_id: str
    number: str
    name: str | None
    local_point: Point
    saved_point: Point | None
    pin_source: Source
    number_source: Source
    name_source: Source | None
    nc: NC


@dataclass(frozen=True)
class Symbol:
    uuid: str
    version: str
    part: str
    header: Source
    part_source: Source
    instance_reference: Source


@dataclass(frozen=True)
class Instance:
    source: Source
    uid_source: Source
    designator_source: Source
    position: Point
    rotation: int | None
    mirror: bool | None
    y_axis: str | None


@dataclass(frozen=True)
class Observation:
    status: str = "UNVERIFIED"
    target: Target | None = None
    instance: Instance | None = None
    symbol: Symbol | None = None
    pins: tuple[Pin, ...] = ()
    gaps: tuple[Gap, ...] = ()
    roster_complete: bool = False
    points_complete: bool = False
    nc_complete: bool = False
    rotation_basis: str | None = None
    library_selection: str = field(default="UNVERIFIED", init=False)
    connectivity: str = field(default="UNVERIFIED", init=False)
    engineering_approval: bool = field(default=False, init=False)
    authorizes_write: bool = field(default=False, init=False)
    authorizes_dispatch: bool = field(default=False, init=False)


def _scalar(v):
    if type(v) is int and v.bit_length() <= 50:
        return Fraction(v)
    if type(v) is Decimal and v.is_finite():
        digits = v.as_tuple()
        if len(digits.digits) <= 28 and -20 <= digits.exponent <= 12 and v.copy_abs() <= Decimal("1e15"):
            return Fraction(v)
    raise _Missing("coordinate_unverified")


def _point(body):
    return (_scalar(body.get("x")), _scalar(body.get("y")))


def _attrs(rows):
    result = defaultdict(list)
    for row in rows:
        _, h, b = row
        if h["type"] == "ATTR" and b and type(b.get("parentId")) is str and type(b.get("key")) is str:
            result[b["parentId"], b["key"]].append(row)
    return result


def _single(rows, reason):
    _require(len(rows) == 1, reason)
    return rows[0]


def _source(cut, section, row):
    line, head, _ = row
    rid = head.get("id")
    return Source(cut, section[0], section[1], line, head["type"], rid if type(rid) is str else None)


def _identity(rows, target, owned, key, expected):
    row = _single(owned[target.local_id,key], "instance_identity_missing_or_duplicate")
    _require(nf._local_page_row(row[2]) and row[2].get("value") == expected, "instance_identity_mismatch")
    aliases = [b for _,h,b in rows if h["type"]=="ATTR" and b and b.get("key")==key
               and b.get("value")==expected]
    _require(len(aliases)==1, "instance_identity_alias")
    return row


def _instance(page, target, section, attrs):
    row = _single([r for r in page if r[1]["type"]=="COMPONENT" and r[1].get("id")==target.local_id],
                  "instance_missing_or_ambiguous")
    _, _, body = row
    _require(type(body) is dict and nf._local_page_row(body) and not body.get("parentId"),
             "instance_saved_scope_unverified")
    inline = body.get("attrs", {})
    _require(type(inline) is dict and not inline.get("Reuse Block") and
             not ({"Symbol","Designator","Unique ID"} & inline.keys()) and inline.get("Symbols") in (None,"[]"),
             "instance_indirect_or_competing_identity")
    uid = _identity(page,target,attrs,"Unique ID",target.uid)
    ref = _identity(page,target,attrs,"Designator",target.designator)
    symbol = _single(attrs[target.local_id,"Symbol"], "direct_symbol_reference_missing_or_ambiguous")
    _require(nf._local_page_row(symbol[2]) and nf._reference_key(symbol[2].get("value")),
             "direct_symbol_reference_unverified")
    cut=target.cut
    return (Instance(_source(cut,section,row),_source(cut,section,uid),_source(cut,section,ref),_point(body),
                     body.get("rotation") if type(body.get("rotation")) is int else None,
                     body.get("isMirror") if type(body.get("isMirror")) is bool
                     and (body.get("mirror") is None or body.get("mirror") is False) else None,
                     body.get("yAxisDirection") if type(body.get("yAxisDirection")) is str else None),
            body, symbol)


def _validated_symbol(sections,wanted,part_id,cut,ref_source):
    section = _single([s for s in sections if s[1]==wanted], "symbol_section_missing_or_ambiguous")
    _require(section[0]=="SYMBOL","symbol_section_wrong_role")
    rows=tuple(saved._rows(section))
    try:
        profile, loc=saved.project_pin_rows(iter(rows),section[2],section[3])
    except (ValueError,KeyError,TypeError,StopIteration):
        raise _Missing("symbol_pin_roster_unverified") from None
    version, member, mapping=profile
    _require(member==part_id,"symbol_part_mismatch")
    attrs=_attrs(rows)
    by_pin={h["id"]:r for r in rows for _,h,b in (r,) if h["type"]=="PIN"}
    part=_single([r for r in rows if r[1]["type"]=="PART"],"symbol_part_missing")
    profile_row=Symbol(wanted,version,member,_source(cut,section,rows[0]),
                       _source(cut,section,part),ref_source)
    pins=[]
    for pin_id, number in mapping:
        row=by_pin[pin_id]
        body=row[2]
        group=body.get("groupId")
        _require(body.get("yAxisDirection")=="up" and body.get("parentId") in (None,"")
                 and (group in (None,"") or type(group) is int and group==0) and not body.get("partitionId"),
                 "symbol_pin_frame_unverified")
        num=_single(attrs[pin_id,"Pin Number"],"pin_number_source_unverified")
        names=attrs[pin_id,"Pin Name"]
        _require(len(names)<=1 and (not names or names[0][2].get("partId")==member
                 and type(names[0][2].get("value")) is str), "pin_name_source_unverified")
        name=names[0] if names else None
        pins.append((pin_id,number,name[2]["value"] if name else None,_point(body),
                     _source(cut,section,row), _source(cut,section,num),_source(cut,section,name) if name else None))
    return profile_row, tuple(pins)


def _rotation(instance, pins, basis, cut):
    if instance.y_axis!="up" or instance.mirror is not False or instance.rotation not in (0,90,180,270):
        return None,"instance_orthogonal_frame_unverified"
    angle=instance.rotation
    if angle not in (90,270):
        return angle,None
    if all(row[3]==(0,0) for row in pins):
        return angle,None   # all reported points invariant under rotation sign
    if (type(basis) is not RotationBasis or basis.cut!=cut or not nf._label(basis.source)
            or basis.source==cut.file or type(basis.positive) is not str
            or basis.positive not in {"CCW","CW"}):
        return None,"quarter_turn_basis_unverified"
    return angle if basis.positive=="CCW" else (-angle)%360,None


def _saved_point(origin, local, angle):
    if angle is None:
        return None
    x,y=local
    a,b=((x,y),(-y,x),(-x,-y),(y,-x))[angle//90]
    return origin[0]+a,origin[1]+b


def _nc(markers, section, target, key, point, component_ids):
    sources=tuple(_source(target.cut,section,r) for r in markers)
    if not markers:
        return NC("NO_DECLARATION"),None
    if len(markers)!=1:
        return NC("UNVERIFIED",sources),Gap("nc_duplicate_declaration",sources)
    if sum(key.startswith(owner+"-") for owner in component_ids)!=1:
        return NC("UNVERIFIED",sources),Gap("nc_ambiguous_compound_owner",sources)
    body=markers[0][2]
    try:
        saved_point=_point(body)
    except _Missing:
        return NC("UNVERIFIED",sources),Gap("nc_saved_coordinate_unverified",sources)
    if not nf._local_page_row(body) or body.get("value")!="yes":
        return NC("UNVERIFIED",sources,saved_point),Gap("nc_unsupported_declaration",sources)
    if point is None:
        return NC("UNVERIFIED",sources,saved_point),Gap("nc_anchor_unverified",sources)
    if point!=saved_point:
        return NC("UNVERIFIED",sources,saved_point),Gap("nc_location_mismatch",sources)
    return NC("EXPLICIT_AT_SAVED_PIN",sources,saved_point),None


def observe(raw, target, *, rotation_basis=None):
    """Project one scoped target from its exact original; no paths are opened."""
    cut=target.cut if type(target) is Target else None
    pinned=instance=ref_source=None
    try:
        _require(type(cut) is Cut and nf._relative(cut.file) and cut.file.lower().endswith(".esch2")
                 and all(nf._reference_key(k) for k in (cut.page,target.local_id,target.uid,target.designator)),
                 "observation_scope_unverified")
        _require(type(raw) is bytes and 0<len(raw)<=nf._FILE_LIMIT and type(cut.sha256) is str
                 and sha256(raw).hexdigest()==cut.sha256, "saved_original_pin_mismatch")
        pinned=target
        sections=tuple(saved._sections(((cut.file,raw),),{cut.page:"SCH_PAGE"}))
        page_section=_single([s for s in sections if s[:2]==("SCH_PAGE",cut.page)], "saved_page_unverified")
        page=tuple(saved._rows(page_section))
        attrs=_attrs(page)
        instance,body,sym=_instance(page,target,page_section,attrs)
        ref_source=_source(cut,page_section,sym)
        symbol,roster=_validated_symbol(sections,sym[2]["value"],body.get("partId"),cut,ref_source)
    except _Missing as e:
        return Observation(target=pinned,instance=instance,
                           gaps=(Gap(str(e),(ref_source,) if ref_source else ()),))
    except nf._ERRORS + (StopIteration, IndexError):
        return Observation(target=pinned,instance=instance,
                           gaps=(Gap("saved_page_or_record_scope_unverified",
                                     (ref_source,) if ref_source else ()),))
    gaps=[]
    angle,pose_gap=_rotation(instance,roster,rotation_basis,cut)
    if pose_gap:
        gaps.append(Gap(pose_gap,(instance.source,symbol.header)))
    point_sources=defaultdict(list)
    for spec in roster:
        point_sources[spec[3]].append(spec[4])
    overlapping=tuple(src for rows in point_sources.values() if len(rows)>1 for src in rows)
    if overlapping:
        gaps.append(Gap("coincident_pin_points",overlapping))
    host_ids={h.get("id") for _,h,b in page if h["type"]=="COMPONENT" and type(h.get("id")) is str}
    known={target.local_id+"-"+p[0] for p in roster}
    for (owner,key),markers in attrs.items():
        if key=="NO_CONNECT" and (owner==target.local_id or owner.startswith(target.local_id+"-")) and owner not in known:
            gaps.append(Gap("nc_unknown_pin_suffix",tuple(_source(cut,page_section,r) for r in markers)))
    pins=[]
    for pid,number,name,local,src,num,nm in roster:
        compound=target.local_id+"-"+pid
        point=_saved_point(instance.position,local,angle)
        nc,issue=_nc(attrs[compound,"NO_CONNECT"],page_section,target,compound,point,host_ids)
        if issue:
            gaps.append(issue)
        pins.append(Pin(pid,compound,number,name,local,point,src,num,nm,nc))
    nc_complete=not any(g.code.startswith("nc_") for g in gaps)
    frame_source=(rotation_basis.source if angle is not None and instance.rotation in (90,270)
                  and any(p[3]!=(0,0) for p in roster) else None)
    return Observation("REFERENCE_ONLY" if not gaps else "UNVERIFIED",target,instance,symbol,tuple(pins),
                       tuple(gaps),True,angle is not None and not overlapping,nc_complete,frame_source)
