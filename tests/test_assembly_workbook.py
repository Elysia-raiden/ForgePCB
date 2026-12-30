"""Pure synthetic assembly-workbook fixtures (no workspace or editor import)."""
from dataclasses import replace
from hashlib import sha256
from io import BytesIO
from struct import unpack_from
from unittest import TestCase
from xml.sax.saxutils import escape
from zipfile import ZipFile, ZIP_DEFLATED
import json
import xml.etree.ElementTree as ET

from forgepcb import assembly_workbook as a, board_netlists, native_board_selection as n

N="http://schemas.openxmlformats.org/spreadsheetml/2006/main"
R="http://schemas.openxmlformats.org/officeDocument/2006/relationships"
P="http://schemas.openxmlformats.org/package/2006/relationships"
CT="http://schemas.openxmlformats.org/package/2006/content-types"
WORKBOOK_ROW="xl/worksheets/sheet1.xml"
MISSING=object()
BLANK=object()

def workbook(header,rows):
    all_rows=[]
    for i,row in enumerate((header,*rows),1):
        cells=[]
        for j,x in enumerate(row):
            at=chr(65+j)+str(i)
            if x is MISSING:continue
            if x is BLANK:
                cells.append(f'<c r="{at}"/>')
                continue
            if type(x) is int or type(x) is float:
                cells.append(f'<c r="{at}"><v>{x}</v></c>')
                continue
            cells.append(f'<c r="{at}" t="inlineStr"><is><t>{escape(x)}</t></is></c>')
        all_rows.append(f'<row r="{i}">'+''.join(cells)+'</row>')
    files={
        "[Content_Types].xml":f'<Types xmlns="{CT}"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/></Types>',
        "_rels/.rels":f'<Relationships xmlns="{P}"><Relationship Id="r1" Type="{R}/officeDocument" Target="xl/workbook.xml"/></Relationships>',
        "xl/_rels/workbook.xml.rels":f'<Relationships xmlns="{P}"><Relationship Id="r1" Type="{R}/worksheet" Target="worksheets/sheet1.xml"/></Relationships>',
        "xl/workbook.xml":f'<workbook xmlns="{N}" xmlns:r="{R}"><sheets><sheet name="Synthetic" sheetId="1" r:id="r1"/></sheets></workbook>',
        WORKBOOK_ROW:f'<worksheet xmlns="{N}"><sheetData>'+''.join(all_rows)+"</sheetData></worksheet>",
    }
    out=BytesIO()
    with ZipFile(out,"w",ZIP_DEFLATED) as z:
        for f,x in files.items():z.writestr(f,x.encode("utf-8"))
    return out.getvalue()

def edit_zip(source,path,edit=None,append=None):
    out=BytesIO()
    with ZipFile(BytesIO(source)) as old,ZipFile(out,"w",ZIP_DEFLATED) as z:
        for f in old.namelist():
            b=old.read(f)
            z.writestr(f,edit(b) if f==path and edit is not None else b)
        if append:z.writestr(*append)
    return out.getvalue()

def edit_xml(src,path,fn):
    def mutate(b):
        tree=ET.fromstring(b); fn(tree)
        return ET.tostring(tree,encoding="utf-8")
    return edit_zip(src,path,mutate)

def cell(tree,addr):return tree.find(f".//{{{N}}}c[@r='{addr}']")
def bom_row(no=1,qty=1,ref="R42",supplier="",footprint="R0603"):
    return (no,qty,"6.8kΩ",ref,footprint,"6.8kΩ","MODEL-A","Example",supplier,"Supplier")
def pnp_row(ref="R42",face="T",angle=90,xy="4.250mm",footprint="R0603"):
    return (ref,"MODEL-A",footprint,xy,"-2.125mm",xy,"-2.125mm",xy,"-2.125mm",
            2,face,angle,"Yes","6.8kΩ","6.8kΩ","","Supplier","https://example.invalid/doc")
def bom(*rows):return workbook(a.BOM_HEAD, rows or (bom_row(),))
def pnp(*rows):return workbook(a.PNP_HEAD, rows or (pnp_row(),))

def fixed_pair():
    keys=tuple(f"{i:016x}" for i in range(1,9))
    b,z,s,k,d,o,p,q=keys
    req=n.Chain(d,s,b,p)
    profile={"boards":{b:{"uuid":b,"title":"V1"},z:{"uuid":z,"title":"V2"}},
             "schematics":{s:{"uuid":s,"name":"S1","board":b},k:{"uuid":k,"name":"S2","board":z}},
             "sheets":{d:{"uuid":d,"title":"output","schematic_uuid":s},o:{"uuid":o,"title":"other","schematic_uuid":k}},
             "pcbs":{p:{"uuid":p,"title":"P1","board":b},q:{"uuid":q,"title":"P2","board":z}}}
    wire=lambda row:json.dumps(row,separators=(",",":")).encode("utf-8")
    sha=lambda row:sha256(row).hexdigest()
    e="synthetic.eprj3"; files={e:wire({"format":"folder","profile":profile})}; docs=[]
    for uid,parent,role,name,path,doc_type,par in (
        (d,s,"page","output","sch/output.esch2","SCH_PAGE","schematic"),
        (o,k,"page","other","sch/other.esch2","SCH_PAGE","schematic"),
        (p,b,"pcb","P1","pcb/P1.epcb2","PCB","board"),
        (q,z,"pcb","P2","pcb/P2.epcb2","PCB","board")):
        def atom(typ,body):return wire({"type":typ})+b"||"+wire(body)+b"|\n"
        raw=atom("DOCHEAD",{"docType":doc_type,"uuid":uid})+atom("META",{"title":name,par:parent})
        files[path]=raw
        docs.append(n.Document(role,uid,name,parent,path,sha(raw)))
    pin=n.Pin(req,e,sha(files[e]),((b,"V1"),(z,"V2")),((s,"S1",b),(k,"S2",z)),tuple(docs))
    def enet(v):
        props={"Unique ID":"synthetic-uid-42","Designator":"R42","Value":v}
        pins={"1":{"number":"1","net":"A"},"2":{"number":"2","net":"GND"}}
        return wire({"version":"2.0.0","projectId":"synthetic-runtime","components":{"r":dict(props=props,pinInfoMap=pins)}})
    raw=(enet("6.8kΩ"),enet("6800"))
    sid="synthetic-archive"
    pair=board_netlists.BoardPair(pin,sid,"synthetic-runtime",sha(raw[0]),sha(raw[1]))
    return pair,req,files,sid,raw

class WorkbookSyntheticTests(TestCase):
    def test_native_contract_and_distinct_empty_kinds(self):
        b=a.parse_bom(bom(bom_row(),bom_row(2,1,"R43",MISSING),bom_row(3,1,"R44",BLANK)))
        self.assertEqual([(g.cells[8].kind,g.cells[8].text) for g in b.groups],
                         [("empty_text",""),("missing_cell",None),("blank_cell",None)])
        p=a.parse_pick_place(pnp(pnp_row(),pnp_row("U9","B",270)))
        self.assertEqual([x.layer for x in p.placements],["T","B"])
        self.assertEqual([x.rotation_degrees for x in p.placements],[90,270])
        self.assertEqual(p.placements[0].cells[-1].text,"https://example.invalid/doc")

    def test_strict_header_and_interior_blank(self):
        bad=("Qty",)+a.BOM_HEAD[1:]
        with self.assertRaisesRegex(a.WorkbookError,"header unsupported"):
            a.parse_bom(workbook(bad,(bom_row(),)))
        with self.assertRaisesRegex(a.WorkbookError,"empty row"):
            a.parse_bom(workbook(a.BOM_HEAD,(bom_row(),(),bom_row(2,1,"R43"))))
        t=a.parse_bom(workbook(a.BOM_HEAD,(bom_row(),())))
        self.assertEqual(t.empty_tail,(3,))

    def test_group_quantity_repeated_ref_and_case(self):
        with self.assertRaisesRegex(a.WorkbookError,"quantity"):
            a.parse_bom(bom(bom_row(qty=2)))
        with self.assertRaisesRegex(a.WorkbookError,"case-conflicting"):
            a.parse_bom(bom(bom_row(qty=2,ref="R42,r42")))
        with self.assertRaisesRegex(a.WorkbookError,"case-conflicting"):
            a.parse_pick_place(pnp(pnp_row(),pnp_row("r42")))

    def test_face_angle_coordinate_and_bounds(self):
        for row,msg in ((pnp_row(face="TOP"),"unsupported board face"),
                        (pnp_row(angle=360),"angle outside"),(pnp_row(angle="-90"),"numeric cell"),
                        (pnp_row(xy="1.2345mm"),"coordinate"),(pnp_row(xy="10001mm"),"range"),
                        (pnp_row(xy="1.23mil"),"coordinate")):
            with self.subTest(msg=msg),self.assertRaisesRegex(a.WorkbookError,msg):
                a.parse_pick_place(pnp(row))

    def test_formula_nodes_do_not_read_even_when_cached(self):
        def add(t):ET.SubElement(cell(t,"B2"),f"{{{N}}}f").text="1+2"
        with self.assertRaisesRegex(a.WorkbookError,"formula"):
            a.parse_bom(edit_xml(bom(),WORKBOOK_ROW,add))

    def test_external_and_unknown_package_parts_refuse(self):
        def add(t):ET.SubElement(t,f"{{{P}}}Relationship",
             dict(Id="r2",Type=R+"/worksheet",TargetMode="External",Target="https://example.invalid/x"))
        with self.assertRaisesRegex(a.WorkbookError,"external relationship"):
            a.parse_bom(edit_xml(bom(),"xl/_rels/workbook.xml.rels",add))
        for name in ("../other.xml","xl/vbaProject.bin","xl/drawings/text.vml"):
            with self.subTest(name=name),self.assertRaises(a.WorkbookError):
                a.parse_bom(edit_zip(bom(),WORKBOOK_ROW,append=(name,b"unsupported")))

    def test_archive_limits_and_dtd(self):
        with self.assertRaisesRegex(a.WorkbookError,"archive limit"):
            a.parse_bom(bom()+b" "*a.LIMITS["archive_bytes"])
        b=edit_zip(bom(),WORKBOOK_ROW,lambda x:x+b" "*a.LIMITS["expanded_bytes"])
        with self.assertRaisesRegex(a.WorkbookError,"expanded limit"):
            a.parse_bom(b)
        x=edit_zip(bom(),WORKBOOK_ROW,lambda text:b"<!DOCTYPE worksheet>"+text)
        with self.assertRaisesRegex(a.WorkbookError,"DTD/entity"):
            a.parse_bom(x)

    def test_integration_board_pair_literal_coverage_and_no_authority(self):
        args=fixed_pair()
        ans=a.compare_workbook_references(*args,bom_raw=bom(),pnp_raw=pnp())
        self.assertEqual(ans["designator_coverage"],"MATCH")
        self.assertEqual(ans["board_pair"]["comparison"]["counts"],{"property":1})
        self.assertEqual(ans["physical_identity"],"UNVERIFIED")
        self.assertTrue(all(ans[k] is False for k in ("engineering_approval","authorizes_write","authorizes_release")))
        diff=a.compare_workbook_references(*args,bom_raw=bom(),pnp_raw=pnp(pnp_row("R99")))
        self.assertEqual(diff["designator_coverage"],"DIFFERENT")
        self.assertEqual(diff["coverage"]["pnp_vs_pcb"],{"missing_when_compared":["R42"],"unexpected_when_compared":["R99"]})
        reg,req,files,sid,pair=args
        with self.assertRaisesRegex(ValueError,"invalid board pair"):
            a.compare_workbook_references(reg,req,files,sid+"wrong",pair,bom_raw=bom(),pnp_raw=pnp())

    def test_missing_wrong_or_rebound_mime_overrides_reject(self):
        ns="{http://schemas.openxmlformats.org/package/2006/content-types}"
        ct="[Content_Types].xml"
        paths=("/xl/workbook.xml","/xl/worksheets/sheet1.xml")
        for path in paths:
            for case in ("wrong","missing","rebound"):
                def mutate(root):
                    q,=[q for q in root if q.get("PartName")==path]
                    if case=="missing":
                        root.remove(q)
                    elif case=="rebound":
                        q.set("PartName","/xl/_rels/workbook.xml.rels")
                    else:
                        q.set("ContentType","application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml")
                message="override missing" if case=="missing" else "conflicting MIME override"
                with self.subTest(path=path,case=case),self.assertRaisesRegex(a.WorkbookError,message):
                    a.parse_bom(edit_xml(bom(),ct,mutate))

        def extension(root):
            ET.SubElement(root,ns+"Default",{"Extension":"vml","ContentType":a.CONTENT_DEFAULT["vml"]})
        self.assertEqual(len(a.parse_bom(edit_xml(bom(),ct,extension)).groups),1)
        for kind in ("rels","xml"):
            def wrong_default(root):
                d,=[v for v in root if v.get("Extension")==kind]
                d.set("ContentType","text/plain")
            with self.subTest(default=kind),self.assertRaisesRegex(a.WorkbookError,"conflicting MIME default"):
                a.parse_bom(edit_xml(bom(),ct,wrong_default))

    def test_damaged_deflate_is_a_workbook_error(self):
        raw=bom()
        with ZipFile(BytesIO(raw)) as f:
            member=f.getinfo(WORKBOOK_ROW)
            offset=member.header_offset
            self.assertEqual(member.compress_type,ZIP_DEFLATED)
        self.assertEqual(raw[offset:offset+4],b"PK\x03\x04")
        suffix,extra=unpack_from("<HH",raw,offset+26)
        payload=offset+30+suffix+extra
        broken=bytearray(raw)
        broken[payload]=(broken[payload]&0xf8)|0x07
        with self.assertRaisesRegex(a.WorkbookError,"malformed ZIP compression stream"):
            a.parse_bom(bytes(broken))

    def test_reference_match_does_not_certify_workbook_same_revision_or_session(self):
        args=fixed_pair()
        ans=a.compare_workbook_references(*args,bom_raw=bom(bom_row(footprint="arbitrary_name")),
                                        pnp_raw=pnp(pnp_row(footprint="arbitrary_name")))
        self.assertEqual(ans["scope"],"literal_reference_coverage_against_registered_board_pair")
        self.assertEqual(ans["designator_coverage"],"MATCH")
        self.assertEqual(ans["footprint_name_differences_between_workbooks"],[])
        for field in ("workbook_authority","workbook_same_revision","workbook_same_session","physical_identity","procurement_identity"):
            self.assertEqual(ans[field],"UNVERIFIED")
        self.assertFalse(hasattr(a,"review_registered_workbooks"))
