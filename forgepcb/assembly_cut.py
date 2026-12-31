"""Offline joint review of independently bound saved, ENET and assembly bytes."""
from dataclasses import dataclass
from decimal import Decimal
from hashlib import sha256
import json
from pathlib import PurePosixPath
import re

from . import assembly_workbook as workbooks
from . import board_netlists as enets, client_netlists, native_board_selection as boards
from . import client_part
from . import native_files as nf, native_poses as poses, saved_symbol_pins as saved

SHA = re.compile(r"[0-9a-f]{64}\Z")
MIL_MM = Decimal("0.0254")
REF_TOLERANCE_MM = Decimal("0.00050")
MAX_MEMBER_BYTES = 12_000_000
MAX_SAVED_BYTES = 48_000_000


class CutMismatch(ValueError):
    """A retained archive no longer satisfies the independent expected cut."""


def _need(ok, message):
    if not ok:
        raise CutMismatch(message)


def _sha(raw):
    return sha256(raw).hexdigest()


@dataclass(frozen=True, slots=True)
class Stamp:
    """Held path/role, byte count and exact digest; no path I/O."""
    name: str
    size: int
    sha256: str


@dataclass(frozen=True, slots=True)
class Instance:
    uid: str
    ref: str
    primitive: str


@dataclass(frozen=True, slots=True)
class HeldAssemblyCut:
    """Supplied by the archive holder, never self-issued from compared bytes."""
    requested: boards.Chain
    project_id: str
    board_session: str
    workbook_session: str
    board_snapshot_sha256: str
    workbook_snapshot_sha256: str
    saved_members: tuple[Stamp, ...]
    board_roles: tuple[Stamp, ...]
    workbook_roles: tuple[Stamp, ...]
    workbook_roster: tuple[Instance, ...]


def _hex64(text):
    return type(text) is str and bool(SHA.fullmatch(text))


def _stamps(rows, *, roles=None, maximum=MAX_MEMBER_BYTES):
    _need(type(rows) is tuple and 0 < len(rows) <= 128, "retained stamp inventory required")
    out = {}
    for s in rows:
        _need(type(s) is Stamp and nf._label(s.name) and type(s.size) is int
              and 0 < s.size <= maximum and _hex64(s.sha256) and s.name not in out,
              "invalid or repeated retained stamp")
        if roles is None:
            p = PurePosixPath(s.name)
            _need(not p.is_absolute() and p.as_posix() == s.name and ".." not in p.parts
                  and "\\" not in s.name and ":" not in s.name and len(s.name) <= 600, "invalid retained relative path")
        out[s.name] = s
    if roles is not None:
        _need(set(out) == set(roles), "wrong retained export roles")
    else:
        _need(len({k.casefold() for k in out}) == len(out), "case-conflicting retained member paths")
    return out


def _check_bytes(expected, values, label):
    _need(type(values) is dict and values.keys() == expected.keys(), label + " member set mismatch")
    for k, raw in values.items():
        p = expected[k]
        _need(type(raw) is bytes and len(raw) == p.size and _sha(raw) == p.sha256, label + " digest mismatch: " + k)


def _snapshot_digest(stamps):
    rows = sorted((r.name, r.size, r.sha256) for r in stamps.values())
    return _sha(json.dumps(rows, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))


def _roster(rows):
    _need(type(rows) is tuple and 0 < len(rows) <= workbooks.LIMITS["rows"], "retained workbook board roster required")
    by_ref, uid, keys = {}, set(), set()
    for r in rows:
        _need(type(r) is Instance and all(nf._label(x) for x in (r.ref, r.uid, r.primitive))
              and r.ref not in by_ref and r.uid not in uid and r.primitive not in keys,
              "invalid or repeated retained workbook board instance")
        by_ref[r.ref] = (r.uid, r.primitive)
        uid.add(r.uid)
        keys.add(r.primitive)
    return by_ref


def _saved_positions(path, board_raw, pcb):
    # Reuse the compound-file section/record parser. Do not reuse a dual-copper-layer
    # router restriction to decide top/bottom assembly on a multilayer design.
    section, = (q for q in saved._sections(((path, board_raw),), {pcb: "PCB"}) if q[0] == "PCB" and q[1] == pcb)
    components, labels, outer, canvas, groups = {}, {}, {}, [], {}
    markers = {}
    for lineno, header, row in saved._rows(section):
        if row is None:
            continue
        kind = header["type"]
        if kind == "COMPONENT":
            components[header["id"]] = (lineno, row)
        elif kind == "ATTR" and row.get("key") == "Designator":
            p = row["parentId"]
            _need(p not in labels and nf._label(row.get("value")), "invalid saved designator assignment")
            labels[p] = (lineno, row)
        elif kind == "ATTR" and row.get("key") in ("Reuse Block", "Group ID"):
            client_part._owner_marker(markers.setdefault(row.get("parentId"), {}), row,
                                      client_part._local_board_row(row))
        elif kind == "GROUP":
            groups[header["id"]] = (lineno, row)
        elif kind == "CANVAS":
            canvas.append(row)
        elif kind == "LAYER" and (row.get("layerId") in (1, 2) or row.get("layerType") in ("TOP", "BOTTOM")):
            k = poses._layer_number(header["id"], "LAYER", row)
            _need(k not in outer and row["use"] is True, "ambiguous or disabled saved outer layer")
            outer[k] = row["layerType"]
    _need(outer == {1: "TOP", 2: "BOTTOM"}, "saved board face mapping unsupported")
    _need(len(canvas) == 1 and canvas[0].get("unit") == "mil"
          and poses._number(canvas[0].get("originX")) == poses._number(canvas[0].get("originY")) == 0,
          "saved coordinate convention outside zero-origin mil support")
    _need(components and components.keys() == labels.keys(), "saved placement designator coverage incomplete")
    out, uids = {}, set()
    for primitive, (line, body) in components.items():
        rline, label = labels[primitive]
        attrs = body.get("attrs")
        group = body.get("groupId")
        ungrouped = group in ("", None) or type(group) is int and group == 0
        group_line, group_row = (None, {}) if ungrouped else groups.get(str(group), (None, {}))
        # A bare GROUP name is an annotation, not a parent transform.
        named_group = type(group) in (str, int) and group_line is not None and set(group_row)=={"groupName"} and nf._label(group_row["groupName"])
        _need(type(attrs) is dict and attrs.get("Reuse Block") in (None, "")
              and client_part._ungrouped(attrs.get("Group ID"))
              and all(markers.get(primitive, {}).values())
              and client_part._local_board_row({k:v for k,v in body.items() if k != "groupId"}) and "Designator" not in attrs
              and body.get("partitionId") in ("", None) and body.get("parentId") in ("", None)
              and (ungrouped or named_group)
              and not any(body.get(k, False) is not False for k in ("mirror", "isMirror")),
              "saved placement is not a direct supported instance")
        _need(client_part._local_board_row(label), "designator attribution not local")
        uid = attrs.get("Unique ID"); ref = label["value"]
        _need(all(nf._label(x) for x in (uid, ref, primitive)) and uid not in uids and ref not in out,
              "nonunique or missing saved placement identity")
        x, y, angle_mdeg, layer, _ = poses._pose(body, "layerId", "angle")
        out[ref] = dict(uid=uid, primitive=primitive, line=line, designator_line=rline,group_id=None if ungrouped else str(group),group_line=group_line,
                        ref_mm=(x*MIL_MM, y*MIL_MM), face={1: "T", 2: "B"}[layer],
                        angle_deg=Decimal(angle_mdeg)/1000)
        uids.add(uid)
    return out


def _prop(props, field):
    if field not in props:
        return dict(state="ABSENT")
    v = props[field]
    if v is None:
        return dict(state="NULL")
    if type(v) is not str:
        return dict(state="UNVERIFIED_NON_TEXT")
    return dict(state="LITERAL" if v else "EMPTY", value=v)


def _cell(c):
    if c.kind == "text":
        return dict(state="LITERAL", value=c.text, cell=c.address)
    if c.kind == "empty_text":
        return dict(state="EMPTY", value="", cell=c.address)
    return dict(state="MISSING_CELL" if c.kind == "missing_cell" else "BLANK_CELL", cell=c.address)


def _serial(values):
    return [str(x) for x in values]


def _placement(by_ref, pnp):
    face, angle, xy, midpoint = [], [], [], []
    maximum = Decimal(0)
    data = {p.ref: p for p in pnp.placements}
    common = set(by_ref) & set(data)
    for ref in sorted(common):
        q = by_ref[ref]; r = data[ref]
        delta = tuple(a-b for a,b in zip(r.reference_mm, q["ref_mm"], strict=True))
        identifier = dict(ref=ref, placement_row=r.row, saved_line=q["line"])
        maximum = max(maximum, *map(abs,delta))
        if max(map(abs,delta)) > REF_TOLERANCE_MM:
            xy.append(dict(identifier, workbook_ref_mm=_serial(r.reference_mm), saved_reference_mm=_serial(q["ref_mm"]),
                           delta_mm=_serial(delta)))
        if r.layer != q["face"]:
            face.append(dict(identifier, workbook_face=r.layer, saved_face=q["face"]))
        if r.rotation_degrees != q["angle_deg"]:
            angle.append(dict(identifier, workbook_angle_deg=str(r.rotation_degrees), saved_angle_deg=str(q["angle_deg"])))
        if r.midpoint_mm != r.reference_mm:
            midpoint.append(dict(identifier, midpoint_mm=_serial(r.midpoint_mm), workbook_ref_mm=_serial(r.reference_mm)))
    return dict(compared_refs=len(common), missing_workbook_refs=sorted(set(by_ref)-set(data)),
                extra_workbook_refs=sorted(set(data)-set(by_ref)),
                ref_tolerance_mm=str(REF_TOLERANCE_MM), max_ref_residual_mm=str(maximum) if common else None, coordinate_conflicts=xy, annotated_groups=[dict(ref=k,group_id=v["group_id"],saved_group_line=v["group_line"]) for k,v in sorted(by_ref.items()) if v["group_line"] is not None],
                face_conflicts=face, angle_conflicts=angle, midpoint_not_used=midpoint)


def _part_numbers(bom, left, right):
    columns = {name: workbooks.BOM_HEAD.index(name) for name in ("Manufacturer Part","Supplier Part")}
    rows = {ref: g for g in bom.groups for ref in g.refs}
    output = {}
    for side, by_ref in (("schematic", left),("pcb", right)):
        matches = 0
        conflict, blank, neither = [], [], []
        for ref in sorted(rows.keys() & by_ref.keys()):
            uid, props = by_ref[ref]
            for field,index in columns.items():
                current = _cell(rows[ref].cells[index])
                expected = _prop(props,field)
                pair = dict(ref=ref,uid=uid,field=field,bom=current,enet=expected)
                states = current["state"],expected["state"]
                if states == ("LITERAL","LITERAL"):
                    if current["value"] == expected["value"]: matches += 1
                    else: conflict.append(pair)
                elif states.count("LITERAL")==1:
                    blank.append(pair)
                else:
                    neither.append(pair)
        output[side]=dict(literal_matches=matches,literal_conflicts=conflict,one_side_has_literal=blank,
                          neither_side_has_literal=neither)
    return output


def review_assembly_cut(held, registration, *, board_session,workbook_session,files,originals,bom_raw,pnp_raw):
    """Read archived same-snapshot declarations only; not approval, provenance issuance or a live grant."""
    _need(type(held) is HeldAssemblyCut and type(registration) is enets.BoardPair,"independently held assembly cut required")
    _need(all(nf._label(x) for x in (board_session,workbook_session,held.project_id))
          and board_session==held.board_session==registration.session and
          workbook_session==held.workbook_session and board_session!=workbook_session,
          "distinct retained producer session mismatch")
    _need(type(held.requested) is boards.Chain and type(registration.inventory) is boards.Pin and
          registration.inventory.request==held.requested and registration.project_id==held.project_id,
          "selected board archive mismatch")
    inputs=_stamps(held.saved_members)
    _need(sum(s.size for s in inputs.values())<=MAX_SAVED_BYTES,"retained saved archive exceeds byte budget")
    witness=_snapshot_digest(inputs)
    _need(held.board_snapshot_sha256==held.workbook_snapshot_sha256==witness,
          "archive snapshot pins do not establish the same version")
    _need(type(files) is dict and type(originals) is tuple and len(originals)==2,"original archive operands required")
    files=files.copy()
    _check_bytes(inputs,files,"saved archive")
    export=_stamps(held.board_roles,roles=("SCH","PCB"))
    _check_bytes(export,dict(zip(("SCH","PCB"),originals,strict=True)),"ENET archive")
    _need((registration.schematic_sha256,registration.pcb_sha256)==(export["SCH"].sha256,export["PCB"].sha256),
          "registered ENET does not match retained producer roles")
    w=_stamps(held.workbook_roles,roles=("BOM","PNP"),maximum=workbooks.LIMITS["archive_bytes"])
    _check_bytes(w,{"BOM":bom_raw,"PNP":pnp_raw},"workbook archive")
    required={registration.inventory.entry,*[d.path for d in registration.inventory.documents]}
    _need(required<=files.keys(),"full selection carriers not retained")
    members={k:files[k] for k in required}
    scope=workbooks.compare_workbook_references(registration,held.requested,members,board_session,originals,
                                               bom_raw=bom_raw,pnp_raw=pnp_raw)
    paths=[d.path for d in registration.inventory.documents if d.role=="pcb" and d.uid==held.requested.pcb]
    _need(len(paths)==1,"selected saved PCB carrier not unique")
    path=paths[0]
    placements=_saved_positions(path,members[path],held.requested.pcb)
    roster=_roster(held.workbook_roster)
    _need(roster=={r:(p["uid"],p["primitive"]) for r,p in placements.items()},
          "workbook witness roster differs from saved placements")
    sch,pcb=({p["Designator"]:(uid,p) for uid,p in client_netlists._read(raw,held.project_id)[2].items()}
             for raw in originals)
    _need(all({r:x[0] for r,x in view.items()}=={r:p["uid"] for r,p in placements.items()} for view in (sch,pcb)),
          "saved placements and original ENET identities differ")
    bom=workbooks.parse_bom(bom_raw)
    pnp=workbooks.parse_pick_place(pnp_raw)
    placement=_placement(placements,pnp)
    # A coordinate conflict already identifies one verified current board row
    # and one literal PNP row. Only add locations from these same admitted
    # records; the other report paths and shared comparison stay unchanged.
    pnp_by_ref = {row.ref: row for row in pnp.placements}
    ref_columns = tuple(workbooks.PNP_HEAD.index(name) for name in ("Ref X", "Ref Y"))
    for conflict in placement["coordinate_conflicts"]:
        ref = conflict["ref"]
        saved_row = placements.get(ref)
        workbook_row = pnp_by_ref.get(ref)
        if (saved_row is None or workbook_row is None or
                saved_row["line"] != conflict["saved_line"] or
                workbook_row.row != conflict["placement_row"] or
                type(workbook_row.cells) is not tuple or
                len(workbook_row.cells) != len(workbooks.PNP_HEAD)):
            continue
        cells = tuple(workbook_row.cells[i] for i in ref_columns)
        if any(type(cell) is not workbooks.Cell or cell.kind != "text" or
               cell.address != workbooks.colname(i + 1) + str(workbook_row.row)
               for i, cell in zip(ref_columns, cells, strict=True)):
            continue
        conflict["saved_source"] = dict(role="saved_pcb", path=path, document=held.requested.pcb,
                                        uid=saved_row["uid"], primitive=saved_row["primitive"],
                                        line=saved_row["line"])
        conflict["placement_source"] = dict(role="PNP", worksheet_member="xl/worksheets/sheet1.xml",
                                            row=workbook_row.row, ref_cells=[cell.address for cell in cells])
    return dict(status="REFERENCE_ONLY",scope="same_held_saved_cut_assembly_literals",cut_binding="MATCH_RETAINED_SAVED_BYTES",
                board_session=board_session,workbook_session=workbook_session,saved_snapshot_sha256=witness,
                retained_members=len(files),coverage=scope,placement=placement,
                part_numbers=_part_numbers(bom,sch,pcb),procurement_identity="UNVERIFIED",physical_identity="UNVERIFIED",
                engineering_approval=False,authorizes_write=False,authorizes_release=False)
