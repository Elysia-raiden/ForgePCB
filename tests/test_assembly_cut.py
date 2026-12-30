"""Synthetic joint archive fixtures with independently specified producer roles."""
from dataclasses import replace
from hashlib import sha256
import json
from unittest import TestCase

from forgepcb import assembly_cut as cut
from test_assembly_workbook import bom,bom_row,pnp,pnp_row,fixed_pair

def wire(data):return json.dumps(data,ensure_ascii=False,separators=(",",":")).encode("utf-8")
def digest(raw):return sha256(raw).hexdigest()
def stamp(name,raw):return cut.Stamp(name,len(raw),digest(raw))

def fixture(*,bom_file=None,pnp_file=None,group=None):
    reg,req,members,board_session,orig=fixed_pair()
    board_doc,=[d for d in reg.inventory.documents if d.uid==req.pcb]
    def row(kind,key,body,n):return wire(dict(type=kind,id=key,ticket=n))+b"||"+wire(body)+b"|\n"
    board=(row("DOCHEAD","HEAD",dict(docType="PCB",uuid=req.pcb,client="synthetic-client"),0)+
           row("META","META",dict(title=board_doc.title,board=req.board),1)+
           row("CANVAS","CANVAS",dict(originX=0,originY=0,unit="mil"),2)+
           row("LAYER",'["LAYER",1]',dict(layerId=1,layerType="TOP",use=True),3)+
           row("LAYER",'["LAYER",2]',dict(layerId=2,layerType="BOTTOM",use=True),4)+
           row("COMPONENT","r42-local",dict(x=50,y=-100,angle=-90,layerId=2,locked=False,groupId="1" if group else None,attrs={"Unique ID":"synthetic-uid-42"}),5)+
           row("ATTR","ref-text",dict(key="Designator",parentId="r42-local",value="R42"),6)
           +(row("GROUP","1",group,7) if group else b""))
    members[board_doc.path]=board
    members["support.md"]=b"independently archived additional member"
    reg=replace(reg,inventory=replace(reg.inventory,documents=tuple(
        replace(doc,sha256=digest(board)) if doc.uid==req.pcb else doc for doc in reg.inventory.documents)))
    docs=[json.loads(b) for b in orig]
    for doc,part,supplier in zip(docs,("MPN-SCH","MPN-PCB"),("SCH-SUPPLIER",""),strict=True):
        p,=[c["props"] for c in doc["components"].values()]
        p.update({"Manufacturer Part":part,"Supplier Part":supplier})
    orig=tuple(map(wire,docs))
    reg=replace(reg,schematic_sha256=digest(orig[0]),pcb_sha256=digest(orig[1]))
    b=bom_file if bom_file is not None else bom(bom_row())
    if pnp_file is None:
        r=list(pnp_row(face="B",angle=270))
        r[3:7]=["4.250mm","-2.125mm","1.270mm","-2.540mm"]
        pnp_file=pnp(tuple(r))
    pins=tuple(stamp(k,raw) for k,raw in sorted(members.items()))
    fixed=digest(wire([(s.name,s.size,s.sha256) for s in pins]))
    ws="synthetic-separate-workbook-export"
    held=cut.HeldAssemblyCut(req,reg.project_id,board_session,ws,fixed,fixed,pins,
      tuple(stamp(k,raw) for k,raw in zip(("SCH","PCB"),orig,strict=True)),(stamp("BOM",b),stamp("PNP",pnp_file)),
      (cut.Instance(uid="synthetic-uid-42",ref="R42",primitive="r42-local"),))
    return held,reg,dict(board_session=board_session,workbook_session=ws,files=members,originals=orig,bom_raw=b,pnp_raw=pnp_file)

class AssemblyCutTests(TestCase):
    def test_exact_archive_reports_reference_without_physical_or_procurement_authority(self):
        h,r,kw=fixture()
        v=cut.review_assembly_cut(h,r,**kw)
        self.assertEqual((v["status"],v["cut_binding"]),("REFERENCE_ONLY","MATCH_RETAINED_SAVED_BYTES"))
        self.assertEqual(v["coverage"]["designator_coverage"],"MATCH")
        self.assertEqual(v["placement"]["coordinate_conflicts"],[])
        self.assertEqual(v["placement"]["face_conflicts"],[])
        self.assertEqual(v["placement"]["angle_conflicts"],[])
        self.assertEqual(v["placement"]["midpoint_not_used"][0]["ref"],"R42")
        self.assertEqual(v["physical_identity"],"UNVERIFIED")
        self.assertEqual(v["procurement_identity"],"UNVERIFIED")
        self.assertNotEqual(v["board_session"],v["workbook_session"])

    def test_bom_literal_compares_separately_against_each_original(self):
        h,r,kw=fixture()
        v=cut.review_assembly_cut(h,r,**kw)["part_numbers"]
        self.assertEqual(v["schematic"]["literal_conflicts"][0]["enet"]["value"],"MPN-SCH")
        self.assertEqual(v["pcb"]["literal_conflicts"][0]["enet"]["value"],"MPN-PCB")
        self.assertEqual(v["schematic"]["one_side_has_literal"][0]["bom"]["state"],"EMPTY")
        self.assertEqual(v["pcb"]["one_side_has_literal"],[])

    def test_coordinate_face_and_angle_have_separate_channels(self):
        for field,index,value in (("coordinate_conflicts",5,"1.271mm"),("face_conflicts",10,"T"),("angle_conflicts",11,90)):
            r=list(pnp_row(face="B",angle=270))
            r[5:7]=["1.270mm","-2.540mm"]
            r[index]=value
            p=pnp(tuple(r))
            h,reg,kw=fixture(pnp_file=p)
            out=cut.review_assembly_cut(h,reg,**kw)["placement"]
            for f in ("coordinate_conflicts","face_conflicts","angle_conflicts"):
                self.assertEqual(len(out[f]),int(f==field))

    def test_stale_member_even_auxiliary_rejected(self):
        h,r,kw=fixture()
        for files in ({**kw["files"],"support.md":b"alternate"}, {k:v for k,v in kw["files"].items() if k!="support.md"}):
            with self.assertRaisesRegex(cut.CutMismatch,"saved archive"):
                cut.review_assembly_cut(h,r,**(kw|{"files":files}))

    def test_workbook_swapped_or_modified_rejected_before_join(self):
        h,r,kw=fixture()
        for x in ({"bom_raw":kw["pnp_raw"],"pnp_raw":kw["bom_raw"]},{"bom_raw":kw["bom_raw"]+b" "}):
            with self.assertRaisesRegex(cut.CutMismatch,"workbook archive"):
                cut.review_assembly_cut(h,r,**(kw|x))

    def test_same_session_or_unequal_pinned_version_rejected(self):
        h,r,kw=fixture()
        with self.assertRaisesRegex(cut.CutMismatch,"producer session"):
            cut.review_assembly_cut(replace(h,workbook_session=h.board_session),r,**(kw|{"workbook_session":h.board_session}))
        with self.assertRaisesRegex(cut.CutMismatch,"same version"):
            cut.review_assembly_cut(replace(h,workbook_snapshot_sha256="0"*64),r,**kw)

    def test_same_uid_ref_wrong_local_board_primitive(self):
        h,r,kw=fixture()
        with self.assertRaisesRegex(cut.CutMismatch,"witness roster"):
            cut.review_assembly_cut(replace(h,workbook_roster=(cut.Instance("synthetic-uid-42","R42","r42-other"),)),r,**kw)


    def test_label_only_group_is_retained_but_group_transform_not_assumed(self):
        h,r,kw=fixture(group={"groupName":"annotation-only"})
        out=cut.review_assembly_cut(h,r,**kw)["placement"]
        self.assertEqual(out["annotated_groups"],[dict(ref="R42",group_id="1",saved_group_line=8)])
        h,r,kw=fixture(group={"groupName":"undocumented", "offsetX":5})
        with self.assertRaisesRegex(cut.CutMismatch,"direct supported"):
            cut.review_assembly_cut(h,r,**kw)
