"""Read-only native assembly tables; no workbook authority or physical identity."""
from collections import Counter
from dataclasses import dataclass
from decimal import Decimal
from hashlib import sha256
from io import BytesIO
from pathlib import PurePosixPath
from zipfile import ZipFile,BadZipFile,ZIP_STORED,ZIP_DEFLATED
from xml.etree import ElementTree as ET
import re
import stat
import zlib
from struct import error as StructError

from . import board_netlists, client_netlists

BOM_HEAD=("No.","Quantity","Comment","Designator","Footprint","Value","Manufacturer Part","Manufacturer","Supplier Part","Supplier")
PNP_HEAD=("Designator","Device","Footprint","Mid X","Mid Y","Ref X","Ref Y","Pad X","Pad Y","Pins","Layer","Rotation","SMD","Comment","Value","Type","Supplier","Datasheet")
COORD=PNP_HEAD[3:9]
LIMITS=dict(archive_bytes=2_000_000,expanded_bytes=8_000_000,xml_bytes=3_000_000,
            members=64,rows=4_096,columns=18,total_cells=75_000,shared_strings=65_536,text_chars=4_096,
            terminal_blank_rows=16,quantity_and_pins=65_535,coordinate_abs_mm=10_000)
X="http://schemas.openxmlformats.org/spreadsheetml/2006/main"
R="http://schemas.openxmlformats.org/officeDocument/2006/relationships"
PR="http://schemas.openxmlformats.org/package/2006/relationships"
CT="http://schemas.openxmlformats.org/package/2006/content-types"
FILERULE={"[Content_Types].xml","_rels/.rels","xl/_rels/workbook.xml.rels","xl/workbook.xml",
 "xl/sharedStrings.xml","xl/worksheets/sheet1.xml","xl/styles.xml","xl/theme/theme1.xml","docProps/app.xml","docProps/core.xml"}
DIRRULE={"_rels","xl","xl/_rels","xl/theme","xl/worksheets","docProps"}
FUNDAMENTAL=FILERULE-{"xl/sharedStrings.xml","xl/styles.xml","xl/theme/theme1.xml","docProps/app.xml","docProps/core.xml"}
SHEET_MIME="application/vnd.openxmlformats-officedocument.spreadsheetml."
CONTENT_DEFAULT={
    "rels":"application/vnd.openxmlformats-package.relationships+xml",
    "xml":"application/xml",
    # Present in the native XLSX, but no VML members or relationships are supported.
    "vml":"application/vnd.openxmlformats-officedocument.vmlDrawing",
}
CONTENT_OVERRIDE={
    "xl/workbook.xml":SHEET_MIME+"sheet.main+xml",
    "xl/worksheets/sheet1.xml":SHEET_MIME+"worksheet+xml",
    "xl/sharedStrings.xml":SHEET_MIME+"sharedStrings+xml",
    "xl/styles.xml":SHEET_MIME+"styles+xml",
    "xl/theme/theme1.xml":"application/vnd.openxmlformats-officedocument.theme+xml",
    "docProps/core.xml":"application/vnd.openxmlformats-package.core-properties+xml",
    "docProps/app.xml":"application/vnd.openxmlformats-officedocument.extended-properties+xml",
}

ROOT_REL={R+"/officeDocument":"xl/workbook.xml",R+"/extended-properties":"docProps/app.xml",
          PR+"/metadata/core-properties":"docProps/core.xml"}
WORK_REL={R+"/worksheet":"worksheets/sheet1.xml",R+"/styles":"styles.xml",
          R+"/theme":"theme/theme1.xml",R+"/sharedStrings":"sharedStrings.xml"}
WORKBOOK_NODES={"fileVersion","workbookPr","bookViews","sheets","calcPr"}
SHEET_NODES={"sheetPr","dimension","sheetViews","sheetFormatPr","cols","sheetData","printOptions","pageMargins","pageSetup"}
BLOCKED_NODES={"f","formula","formula1","formula2","definedName","definedNames","externalReference",
 "externalReferences","externalLink","hyperlink","hyperlinks","oleObject","oleObjects","control","controls","connection","connections",
 "drawing","legacyDrawing","legacyDrawingHF","vbaProject","queryTable","pivotTable","smartTags","dataValidations","conditionalFormatting"}
LABEL=re.compile(r"[A-Za-z][A-Za-z0-9_.+\-]{0,63}\Z")
CELL_COORD=re.compile(r"([A-Z]{1,2})([1-9][0-9]{0,3})\Z")
INT=re.compile(r"(?:0|[1-9][0-9]{0,5})\Z")
NUM=re.compile(r"-?(?:0|[1-9][0-9]{0,6})(?:\.[0-9]{1,6})?\Z")
XY=re.compile(r"(-?(?:0|[1-9][0-9]{0,5})(?:\.[0-9]{1,3})?)mm\Z")

class WorkbookError(ValueError):
    """Unsupported, unsafe or inconsistent XLSX; no fallback to other formats."""

def require(ok,why):
    if not ok:raise WorkbookError(why)
def tag(ns,n):return f"{{{ns}}}{n}"
def local(t):return t.rsplit("}",1)[-1]
def colnum(s):
    c=0
    for x in s:c=c*26+ord(x)-64
    return c
def colname(i):return chr(64+i)  # explicit eighteen-column limit
def natural(s):
    require(type(s) is str and INT.fullmatch(s) is not None,"nonliteral integer")
    return int(s)
def goodtext(v):return len(v)<=LIMITS["text_chars"] and all(c.isprintable() or c in "\n\r\t" for c in v)

@dataclass(frozen=True)
class Cell:
    address: str
    kind: str
    text: str | None
    # kind is text / number / empty_text / blank_cell / missing_cell.

@dataclass(frozen=True)
class Group:
    row: int
    refs: tuple[str,...]
    quantity: int
    cells: tuple[Cell,...]

@dataclass(frozen=True)
class Placement:
    row: int
    ref: str
    layer: str
    rotation_degrees: Decimal
    reference_mm: tuple[Decimal,Decimal]
    midpoint_mm: tuple[Decimal,Decimal]
    pad_mm: tuple[Decimal,Decimal]
    pins: int
    smd: bool
    cells: tuple[Cell,...]

@dataclass(frozen=True)
class Bom:
    sha256: str
    sheet: str
    groups: tuple[Group,...]
    empty_tail: tuple[int,...]

@dataclass(frozen=True)
class PickPlace:
    sha256: str
    sheet: str
    placements: tuple[Placement,...]
    empty_tail: tuple[int,...]

def safe_xml(b):
    require(len(b)<=LIMITS["xml_bytes"],"XML member limit")
    t=b.decode("utf-8-sig","strict")
    require(re.search(r"<!\s*(?:DOCTYPE|ENTITY)\b",t,re.I) is None,"DTD/entity forbidden")
    head=re.search(r"^\s*<\?xml[^>]*\bencoding\s*=\s*['\"]([^'\"]+)",t,re.I)
    require(head is None or head[1].upper()=="UTF-8","unsupported XML encoding")
    tree=ET.fromstring(t)
    for node in tree.iter():
        require(local(node.tag) not in BLOCKED_NODES,f"formula or active/external payload forbidden: {local(node.tag)}")
    return tree

def package(b):
    require(type(b) is bytes and 0<len(b)<=LIMITS["archive_bytes"],"XLSX archive limit or wrong operand type")
    require(b[:4]==b"PK\x03\x04","not a supported XLSX package")
    with ZipFile(BytesIO(b)) as z:
        files=z.infolist()
        require(0<len(files)<=LIMITS["members"],"ZIP member count limit")
        require(sum(x.file_size for x in files)<=LIMITS["expanded_bytes"],"ZIP expanded limit")
        nodes={}; keys=set()
        for x in files:
            name=x.filename.rstrip("/") if x.is_dir() else x.filename
            require(PurePosixPath(name).as_posix()==name and name not in keys and name.casefold() not in {k.casefold() for k in keys}
                    and not name.startswith("/") and "\\" not in name and ":" not in name and ".." not in PurePosixPath(name).parts,
                    "duplicate, unsafe or redirected ZIP member")
            keys.add(name)
            require(not x.flag_bits&1 and not stat.S_ISLNK(x.external_attr>>16) and x.compress_type in (ZIP_DEFLATED,ZIP_STORED),
                    "encrypted, linked or unsupported ZIP member")
            if x.is_dir():
                require(name in DIRRULE and x.file_size==0,"unrecognized ZIP directory")
                continue
            require(name in FILERULE and 0<x.file_size<=LIMITS["xml_bytes"],"unexpected / overlimit XLSX member")
            raw=z.read(x)
            require(len(raw)==x.file_size,"XLSX member length mismatch")
            nodes[name]=safe_xml(raw)
        require(FUNDAMENTAL<=nodes.keys(),"missing literal OOXML core")
    return nodes

def _declarations(tree):
    """Both package manifests are flat lists of empty declarations."""
    require(not (tree.text or "").strip(), "unexpected package manifest text")
    for item in tree:
        require(len(item) == 0 and not (item.text or "").strip() and not (item.tail or "").strip(),
                "invalid package declaration content")
        yield item


def relations(tree,allowed,available,prefix):
    require(tree.tag==tag(PR,"Relationships"),"relationship document namespace")
    ids={}; seen=set()
    for item in _declarations(tree):
        require(item.tag==tag(PR,"Relationship"),"unsupported relationship")
        a=item.attrib
        t=a.get("Type"); target=a.get("Target"); rid=a.get("Id")
        require(a.get("TargetMode","Internal")=="Internal","external relationship forbidden")
        require(set(a)<={"Id","Type","Target","TargetMode"} and t in allowed and allowed[t]==target
                and prefix+target in available and rid and rid not in ids and t not in seen,
                "unexpected relationship target, type or duplicate")
        ids[rid]=(t,target); seen.add(t)
    return ids

def validate_content_types(nodes):
    manifest=nodes["[Content_Types].xml"]
    require(manifest.tag==tag(CT,"Types"),"invalid content-type manifest")
    defaults=set()
    overrides=set()
    for item in _declarations(manifest):
        if item.tag==tag(CT,"Default"):
            key=item.attrib.get("Extension")
            expected=CONTENT_DEFAULT.get(key)
            require(set(item.attrib)=={"Extension","ContentType"} and key not in defaults
                    and expected is not None and item.attrib["ContentType"]==expected,
                    "unexpected or conflicting MIME default")
            defaults.add(key)
        elif item.tag==tag(CT,"Override"):
            part=item.attrib.get("PartName","")
            require(part.startswith("/"),"nonabsolute MIME part path")
            key=part[1:]
            expected=CONTENT_OVERRIDE.get(key)
            require(set(item.attrib)=={"PartName","ContentType"} and key not in overrides
                    and key in nodes and expected is not None and item.attrib["ContentType"]==expected,
                    "unexpected or conflicting MIME override: "+key)
            overrides.add(key)
        else:
            raise WorkbookError("unexpected content-type declaration")
    require({"rels","xml"}<=defaults,"required MIME defaults missing")
    required=nodes.keys() & CONTENT_OVERRIDE.keys()
    require(overrides==required,"explicit MIME override missing: "+", ".join(sorted(required-overrides)))

def package_tree(nodes):
    validate_content_types(nodes)
    roots=relations(nodes["_rels/.rels"],ROOT_REL,nodes,"")
    require((R+"/officeDocument","xl/workbook.xml") in roots.values(),"workbook relationship absent")
    linked=relations(nodes["xl/_rels/workbook.xml.rels"],WORK_REL,nodes,"xl/")
    book=nodes["xl/workbook.xml"]
    require(book.tag==tag(X,"workbook") and all(local(n.tag) in WORKBOOK_NODES for n in book),"unsupported workbook structure")
    groups=book.findall(tag(X,"sheets"))
    require(len(groups)==1 and len(groups[0])==1,"single worksheet required")
    s=groups[0][0]; rid=s.attrib.get(tag(R,"id")); title=s.attrib.get("name")
    require(s.tag==tag(X,"sheet") and type(title) is str and 0<len(title)<=31 and title.isprintable() and
            s.attrib.get("state","visible")=="visible" and linked.get(rid)==(R+"/worksheet","worksheets/sheet1.xml"),
            "worksheet relationship identity mismatch")
    shell=nodes["xl/worksheets/sheet1.xml"]
    require(shell.tag==tag(X,"worksheet") and all(local(n.tag) in SHEET_NODES for n in shell),"unsupported worksheet feature")
    ss=[]
    if "xl/sharedStrings.xml" in nodes:
        st=nodes["xl/sharedStrings.xml"]
        require((R+"/sharedStrings","sharedStrings.xml") in linked.values() and st.tag==tag(X,"sst")
                and len(st)<=LIMITS["shared_strings"],"invalid shared strings")
        for si in st:
            require(si.tag==tag(X,"si"),"unexpected shared string object")
            text=literal_text(si)
            require(goodtext(text),"shared string text limit")
            ss.append(text)
    return title,shell,ss

def literal_text(node):
    parts=[]
    for child in node:
        if child.tag==tag(X,"t"):
            require(not len(child),"nested text run")
            parts.append(child.text or "")
        elif child.tag==tag(X,"r"):
            require(all(x.tag in (tag(X,"t"),tag(X,"rPr")) for x in child),"unsupported rich text run")
            ts=child.findall(tag(X,"t"))
            require(len(ts)==1 and not len(ts[0]),"malformed literal run")
            parts.append(ts[0].text or "")
        else:raise WorkbookError("unrecognized string node")
    return "".join(parts)

def cell_value(node,shared):
    address=node.attrib["r"]
    kind=node.attrib.get("t","n")
    el=[x.tag for x in node]
    if not el:
        require(kind=="n","typed cell has no value")
        return Cell(address,"blank_cell",None)
    if kind=="inlineStr":
        require(el==[tag(X,"is")],"bad inline string")
        s=literal_text(node[0])
        require(goodtext(s),"inline string limit")
        return Cell(address,"text" if s else "empty_text",s)
    require(el==[tag(X,"v")] and not len(node[0]),"formula or unsupported cell payload")
    v=node[0].text
    if kind=="s":
        j=natural(v)
        require(j<len(shared),"shared string index out of range")
        s=shared[j]
        return Cell(address,"text" if s else "empty_text",s)
    require(kind=="n" and type(v) is str and NUM.fullmatch(v),"invalid or unsupported literal cell type")
    return Cell(address,"number",v)

def row_records(b,header):
    v=package(b);sheet,tab,shared=package_tree(v)
    dim=tab.findall(tag(X,"dimension"))
    require(len(dim)<=1,"duplicate worksheet dimension")
    if dim:
        ref=dim[0].attrib.get("ref","")
        dims=ref.split(":")
        mm=CELL_COORD.fullmatch(dims[-1])
        require(len(dims)==2 and dims[0]=="A1" and mm and colnum(mm[1])==len(header) and int(mm[2])<=LIMITS["rows"],
                "unsupported worksheet dimension")
    mats=tab.findall(tag(X,"sheetData"))
    require(len(mats)==1,"single sheetData required")
    prev=0; seen_cells=0; rows={}
    for row in mats[0]:
        r=natural(row.attrib.get("r"))
        require(row.tag==tag(X,"row") and 0<r<=LIMITS["rows"] and r>prev,"bad worksheet row order or number")
        prev=r; records={}; last=0
        for node in row:
            seen_cells+=1
            address=node.attrib.get("r","")
            m=CELL_COORD.fullmatch(address)
            require(seen_cells<=LIMITS["total_cells"] and node.tag==tag(X,"c") and m and int(m[2])==r,"cell count or address")
            i=colnum(m[1])
            require(last<i<=len(header),"duplicate, unordered or extra column")
            last=i
            records[i]=cell_value(node,shared)
        rows[r]=tuple(records.get(j,Cell(f"{colname(j)}{r}","missing_cell",None)) for j in range(1,len(header)+1))
    if not (1 in rows and tuple(x.text for x in rows[1])==header and all(x.kind=="text" for x in rows[1])):
        error = WorkbookError("BOM/PNP header unsupported, reordered, duplicated or missing")
        # Private provenance only for the two exact existing parser contracts;
        # standalone type, text and args remain unchanged.
        if header is BOM_HEAD:
            error._source_header_role = "BOM"
        elif header is PNP_HEAD:
            error._source_header_role = "PNP"
        raise error
    require(not dim or int(mm[2])>=max(rows),"worksheet rows outside declared dimension")
    require(list(rows)==list(range(1,max(rows)+1)),"row gap not supported")
    effective=[]; tail=[]
    for r,cells in rows.items():
        if r==1:continue
        empty=all(x.kind in ("empty_text","blank_cell","missing_cell") for x in cells)
        if empty:tail.append(r);continue
        require(not tail,"empty row before effective data")
        effective.append((r,cells))
    require(effective and len(tail)<=LIMITS["terminal_blank_rows"],"no effective rows or excessive empty tail")
    return sheet,effective,tuple(tail)

def ref(value):
    require(type(value) is str and LABEL.fullmatch(value) is not None,"invalid designator literal")
    return value

def required_text(c,why):
    require(c.kind=="text" and c.text==c.text.strip() and bool(c.text),why)
    return c.text

def optional_text(c):
    require(c.kind in ("text","empty_text","blank_cell","missing_cell"),"expected optional literal text")

def integer(c,minimum):
    require(c.kind=="number","expected numeric cell, not text")
    p=natural(c.text)
    require(minimum<=p<=LIMITS["quantity_and_pins"],"integer outside contract")
    return p

def register_refs(refs,used):
    for r in refs:
        f=r.casefold()
        require(f not in used,"repeated or case-conflicting designator: "+r)
        used.add(f)

def _bom(b):
    sheet,rows,tail=row_records(b,BOM_HEAD)
    used=set(); groups=[]
    for i,cells in rows:
        n,qty,_,rd,foot,*fields=cells
        require(integer(n,1)==len(groups)+1,"BOM row number is not consecutive")
        try:
            q=integer(qty,1)
        except WorkbookError as error:
            # The exact supported BOM header and current worksheet row have
            # already been validated. Keep the original error and cell value private.
            error._source_row = ("BOM", i)
            raise
        rr=tuple(ref(x) for x in required_text(rd,"missing BOM Designator").split(","))
        if len(rr) != q:
            error = WorkbookError("BOM quantity does not equal explicit designators")
            error._source_row = ("BOM", i)
            raise error
        register_refs(rr,used)
        required_text(foot,"missing BOM footprint name")
        optional_text(cells[2])
        for col in fields:optional_text(col)
        groups.append(Group(i,rr,q,cells))
    return Bom(sha256(b).hexdigest(),sheet,tuple(groups),tail)

def coordinate(c):
    x=required_text(c,"missing position in mm")
    m=XY.fullmatch(x)
    require(m is not None,"coordinate is not an mm literal of at most three decimals")
    q=Decimal(m[1])
    require(abs(q)<=LIMITS["coordinate_abs_mm"],"coordinate range")
    return q

def _pnp(b):
    sheet,rows,tail=row_records(b,PNP_HEAD)
    seen=set(); placements=[]
    for i,cs in rows:
        r=ref(required_text(cs[0],"missing placement Designator"))
        try:
            register_refs((r,), seen)
        except WorkbookError as error:
            error._source_row = ("PNP", i)
            raise
        required_text(cs[1],"missing placement Device name")
        required_text(cs[2],"missing placement Footprint name")
        coordinates = []
        for column, c in zip(COORD, cs[3:9], strict=True):
            try:
                coordinates.append(coordinate(c))
            except WorkbookError as error:
                # Private provenance of an already validated worksheet and
                # fixed coordinate column. Standalone exception text/args
                # and the coordinate validator's policy remain unchanged.
                error._source_coordinate = ("PNP", i, column, c.address)
                raise
        m=tuple(coordinates)
        try:
            pins=integer(cs[9],1)
        except WorkbookError as error:
            # Same existing role/row provenance; no new parser policy.
            error._source_row = ("PNP", i)
            raise
        layer=required_text(cs[10],"missing board layer")
        require(layer in ("T","B"),"unsupported board face")
        require(cs[11].kind=="number","rotation must be a numeric cell")
        angle=Decimal(cs[11].text)
        require(0<=angle<360,"angle outside [0,360)")
        smd=required_text(cs[12],"missing SMD flag")
        require(smd in ("Yes","No"),"unsupported SMD flag")
        for c in cs[13:]:optional_text(c)
        placements.append(Placement(i,r,layer,angle,m[2:4],m[:2],m[4:],pins,smd=="Yes",cs))
    return PickPlace(sha256(b).hexdigest(),sheet,tuple(placements),tail)

def guarded(parse,raw):
    try:return parse(raw)
    except WorkbookError:raise
    except (zlib.error,EOFError,StructError) as exc:
        raise WorkbookError("malformed ZIP compression stream") from exc
    except (BadZipFile,ET.ParseError,UnicodeError,RuntimeError,OverflowError,KeyError,ValueError) as exc:
        raise WorkbookError(f"malformed or unsupported XLSX: {type(exc).__name__}") from exc

def parse_bom(raw):
    """Read one literal supported native BOM XLSX, preserving cell states."""
    return guarded(_bom,raw)

def parse_pick_place(raw):
    """Read one literal supported native PnP XLSX; no normalization of face or rotation."""
    return guarded(_pnp,raw)

def compare_workbook_references(registration,requested,members,session,originals,*,bom_raw,pnp_raw):
    """Compare literal references against an admitted netlist pair.

    Only the board pair is registered. Workbook origin, version, session and
    physical/procurement identity remain unverified even if all references match.
    """
    board=board_netlists.compare_pair(registration,requested=requested,members=members,session=session,originals=originals,limit=32)
    require(board["status"]=="REFERENCE_ONLY","board pair is not an admitted literal comparison")
    b=parse_bom(bom_raw); p=parse_pick_place(pnp_raw)
    left,right=(client_netlists._read(raw,registration.project_id)[1] for raw in originals)
    sch={x.ref for x in left.values()}; pcb={x.ref for x in right.values()}
    bom={ref:g for g in b.groups for ref in g.refs}; pnp={r.ref:r for r in p.placements}
    def differences(a,v):return dict(missing_when_compared=sorted(a-v),unexpected_when_compared=sorted(v-a))
    related=dict(bom_vs_sch=differences(sch,bom.keys()),bom_vs_pcb=differences(pcb,bom.keys()),
                 pnp_vs_sch=differences(sch,pnp.keys()),pnp_vs_pcb=differences(pcb,pnp.keys()),
                 pnp_vs_bom=differences(bom.keys(),pnp.keys()))
    all_equal=not any(d["missing_when_compared"] or d["unexpected_when_compared"] for d in related.values())
    # The two sheets declare names, not footprint UUIDs or component identities.
    cross_names=[dict(ref=k,bom_name=bom[k].cells[4].text,pnp_name=pnp[k].cells[2].text)
          for k in sorted(bom.keys()&pnp.keys()) if bom[k].cells[4].text!=pnp[k].cells[2].text]
    return dict(status="REFERENCE_ONLY",scope="literal_reference_coverage_against_registered_board_pair",board_pair=board,
                designator_coverage="MATCH" if all_equal else "DIFFERENT",
                counts=dict(schematic=len(sch),pcb=len(pcb),bom_groups=len(b.groups),bom_quantity=sum(g.quantity for g in b.groups),
                            bom_designators=len(bom),pick_place=len(pnp)),
                coverage=related,footprint_name_differences_between_workbooks=cross_names,
                bom_sha256=b.sha256,pnp_sha256=p.sha256,bom_empty_tail=b.empty_tail,pnp_empty_tail=p.empty_tail,
                face_counts=dict(Counter(x.layer for x in p.placements)),
                workbook_authority="UNVERIFIED",workbook_same_revision="UNVERIFIED",workbook_same_session="UNVERIFIED",
                physical_identity="UNVERIFIED",procurement_identity="UNVERIFIED",
                engineering_approval=False,authorizes_write=False,authorizes_release=False)
