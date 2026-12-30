"""Synthetic single-window tests independent of any editor or archive."""
from dataclasses import replace
import json
from unittest import TestCase

from forgepcb import assembly_cut as cut, assembly_window_contract as w,native_board_selection as ns
from test_assembly_cut import fixture as two_window,wire,digest

ROLE_ENUM={"COMPONENT":"part","NET_FLAG":"netflag","NET_PORT":"netport","DRAWING":"sheet",
           "NON_ELECTRICAL_FLAG":"nonElectrical_symbol","SHORT_CIRCUIT_FLAG":"short_symbol",
           "OFF_PAGE_CONNECTOR":"offPageConnector","DIFFERENTIAL_PAIRS_FLAG":"diffPairsFlag","CBB_SYMBOL":"block_symbol"}

def f(h,doc):
    q=h.requested
    return dict(doc=doc,project=h.project_id,tab=doc+"@"+h.project_id,board=q.board,pcb=q.pcb,schematic=q.sch)

def atom(kind,ident,b,n):
    return wire(dict(type=kind,id=ident,ticket=n))+b"||"+wire(b)+b"|\n"

def fixture_page(uid,sch,title,k,part):
    r=atom("DOCHEAD","H",dict(docType="SCH_PAGE",uuid=uid,client="synthetic"),0)
    r+=atom("META","META",dict(title=title,schematic=sch),1)
    r+=atom("COMPONENT",k,dict(attrs={}),2)
    if part:
        r+=atom("ATTR","designator",dict(key="Designator",parentId=k,value="R42"),3)
        r+=atom("ATTR","uid",dict(key="Unique ID",parentId=k,value="synthetic-uid-42"),4)
    return r

def frame(h,u,sch,k,part):
    name="COMPONENT" if part else "NET_FLAG"
    uid="synthetic-uid-42" if part else None
    ref="R42" if part else None
    src={"Add into BOM":"yes","Convert to PCB":"yes"} if part else {}
    role=dict(filteredTypes=[name],getterMap={
       "getState_ComponentType":{"kind":"string","value":ROLE_ENUM[name]},
       "getState_AddIntoBom":{"kind":"boolean","value":True},
       "getState_AddIntoPcb":{"kind":"boolean","value":True}},
       source={"ok":True,"primitiveId":k,"uid":uid,"designator":ref or "","propertyFields":src})
    value=dict(before=f(h,u),after=f(h,u),project=h.project_id,tab=f(h,u)["tab"],barrier=True,
               text=sch.decode(),rosterCount=1,rows=[dict(id=k,uid=uid,ref=ref,roleEvidence=role)],
               roleCatalog={"groupQueries":{a:{"enumValue":x,"ids":[k] if a==name else []}
                                          for a,x in ROLE_ENUM.items()}})
    return wire(dict(ok=True,value=value))

def event_fixture(h,art):
    names=("BEFORE","OPEN","PRIMED","PRE_SAVED_BEFORE","PRE_SCH","PRE_PCB","PRE_SAVED_AFTER",
           *("PAGE:"+u for u in h.page_order),"AFTER_PAGES","PCB_MIDDLE","ROSTER","BEFORE_ASSEMBLY","BOM",
           "AFTER_BOM","PNP","AFTER_PNP","POST_SAVED_BEFORE","POST_SCH","POST_PCB","POST_SAVED_AFTER",
           "BEFORE_CLOSE","CLOSED","AFTER")
    snap={"BEFORE","PRE_SAVED_BEFORE","PRE_SAVED_AFTER","AFTER_PAGES","BEFORE_ASSEMBLY","AFTER_BOM","AFTER_PNP",
          "POST_SAVED_BEFORE","POST_SAVED_AFTER","BEFORE_CLOSE","AFTER"}
    def desc(b):return dict(bytes=len(b),sha256=digest(b))
    rows=[]
    for n,name in enumerate(names,1):
        j=dict(event=name,seq=n,session=h.session,copy_entry_path=h.copy_entry_path)
        if name in snap:
            j.update(members=[[x.name,x.size,x.sha256] for x in h.saved_members],snapshot_sha256=h.saved_snapshot_sha256)
        elif name=="OPEN":j.update(mode="OFFLINE",status="opened")
        elif name=="CLOSED":j["status"]="closed"
        elif name=="PRIMED":j.update(barrier=True,ordered_tabs=[f(h,u)["tab"] for u in h.page_order])
        elif name=="ROSTER":
            j.update(before=f(h,h.requested.pcb),after=f(h,h.requested.pcb),roster=[
                     [r.uid,r.ref,r.primitive] for r in h.workbook_roster])
        else:
            if name.startswith("PAGE:"):
                u=name[5:]
                m="page_and_schematic_export"
                j["schematic_artifact"]=desc(art["PAGE_SCH:"+u])
            elif name in ("PRE_SCH","POST_SCH"):u=h.requested.page;m="SCH_ManufactureData.getNetlistFile"
            elif name in ("PRE_PCB","POST_PCB","PCB_MIDDLE"):u=h.requested.pcb;m="PCB_ManufactureData.getNetlistFile"
            elif name=="BOM":u=h.requested.pcb;m="PCB_ManufactureData.getBomFile"
            else:u=h.requested.pcb;m="PCB_ManufactureData.getPickAndPlaceFile"
            j.update(before=f(h,u),after=f(h,u),method=m,artifact=desc(art[name]))
        rows.append(j)
    return rows

def inputs():
    old,r,kw=two_window()
    docs=r.inventory.documents; q=r.inventory.request
    new="0000000000000009"
    newpage="sch/netflag-page.esch2"
    e=r.inventory.entry
    files=kw["files"].copy()
    entry=json.loads(files[e])
    entry["profile"]["sheets"][new]=dict(uuid=new,title="flags",schematic_uuid=q.sch)
    files[e]=wire(entry)
    active=next(d for d in docs if d.uid==q.page)
    files[active.path]=fixture_page(q.page,q.sch,active.title,"schematic-r42",True)
    files[newpage]=fixture_page(new,q.sch,"flags","schematic-netflag",False)
    adjusted=tuple(replace(x,sha256=digest(files[x.path])) for x in (
                   *docs,ns.Document("page",new,"flags",q.sch,newpage,"")))
    r=replace(r,inventory=replace(r.inventory,entry_sha256=digest(files[e]),documents=adjusted))
    stamps=tuple(cut.Stamp(k,len(v),digest(v)) for k,v in sorted(files.items()))
    common=digest(wire([[s.name,s.size,s.sha256] for s in stamps]))
    h=w.HeldAssemblyWindow(q,r.project_id,r.session,"/tmp/test-window/"+e,common,stamps,
                           (q.page,new),(),old.workbook_roster,"")
    a,b=kw["originals"]
    art=dict(PRE_SCH=a,PRE_PCB=b,POST_SCH=a,POST_PCB=b,PCB_MIDDLE=b,BOM=kw["bom_raw"],PNP=kw["pnp_raw"])
    for u,k,part in ((q.page,"schematic-r42",True),(new,"schematic-netflag",False)):
        art["PAGE:"+u]=frame(h,u,a,k,part)
        art["PAGE_SCH:"+u]=a
    return h,r,files,art

def bind(h,art,rows=None):
    raw=wire(dict(format="forgepcb.assembly-window-observation/1",
                  events=event_fixture(h,art) if rows is None else rows))
    stamps=tuple(cut.Stamp(k,len(b),digest(b)) for k,b in sorted(art.items()))
    return replace(h,journal_sha256=digest(raw),artifact_roles=stamps),raw

class SingleWindowTests(TestCase):
    def case(self,h,r,files,art,rows=None):
        pin,raw=bind(h,art,rows)
        return w.review_single_window(pin,r,files=files,artifacts=art,journal=raw)

    def test_synthetic_positive_preserves_two_page_rows_and_no_authority(self):
        h,r,files,art=inputs()
        out=self.case(h,r,files,art)
        self.assertEqual(out["cut_binding"],"MATCH_INDEPENDENT_WINDOW_ARTIFACTS")
        self.assertEqual(out["board_census"]["covered"],1)
        self.assertEqual(sum(s["rows"] for s in out["board_census"]["pages"].values()),2)
        self.assertTrue(out["bracketed_raw_enets_match"])
        self.assertEqual(out["placement"]["coordinate_conflicts"],[])
        self.assertEqual(out["placement"]["midpoint_not_used"][0]["ref"],"R42")
        self.assertFalse(out["live_grant"])
        self.assertFalse(out["authorizes_write"])

    def test_existing_distinct_session_fixture_works_only_in_old_api(self):
        old,r,kw=two_window()
        assert cut.review_assembly_cut(old,r,**kw)["cut_binding"]=="MATCH_RETAINED_SAVED_BYTES"
        with self.assertRaisesRegex(w.WindowMismatch,"two-session binding is not eligible"):
            w.review_single_window(old,r,files=kw["files"],artifacts={},journal=b"")

    def test_missing_independent_bookends_and_tail_event(self):
        h,r,files,art=inputs()
        hh,j=bind(h,art)
        with self.assertRaisesRegex(w.WindowMismatch,"missing independently retained artifacts: POST_PCB, PRE_SCH"):
            w.review_single_window(hh,r,files=files,artifacts={k:x for k,x in art.items() if k not in {"PRE_SCH","POST_PCB"}},journal=j)
        ev=[e for e in event_fixture(h,art) if e["event"]!="POST_SCH"]
        with self.assertRaisesRegex(w.WindowMismatch,"missing ordered live evidence: POST_SCH"):
            self.case(h,r,files,art,ev)

    def test_opaque_enet_drift_is_not_normalized_away(self):
        h,r,files,art=inputs()
        for role,msg in (("POST_PCB","bracketing ENET byte drift"),
                         ("PCB_MIDDLE","mid-window ENET drift"),
                         ("PAGE_SCH:"+h.page_order[-1],"mid-window ENET drift")):
            with self.subTest(role=role),self.assertRaisesRegex(w.WindowMismatch,msg):
                self.case(h,r,files,{**art,role:art[role]+b" "})

    def test_source_and_journal_pins_checked(self):
        h,r,files,art=inputs()
        hh,j=bind(h,art)
        with self.assertRaisesRegex(w.WindowMismatch,"journal digest mismatch"):
            w.review_single_window(hh,r,files=files,artifacts=art,journal=j+b" ")
        for name,key,value in (("BOM","session","different"),("PNP","copy_entry_path","/tmp/different/synthetic.eprj3"),
                               ("POST_PCB","method","getRetainedFile")):
            ev=event_fixture(h,art)
            next(q for q in ev if q["event"]==name)[key]=value
            with self.subTest(name=name),self.assertRaisesRegex(w.WindowMismatch,"expected event: "+name):
                self.case(h,r,files,art,ev)
        with self.assertRaisesRegex(cut.CutMismatch,"single-window role digest mismatch: BOM"):
            w.review_single_window(hh,r,files=files,artifacts={**art,"BOM":art["PNP"],"PNP":art["BOM"]},journal=j)

    def test_verified_page_set_cannot_excuse_wrong_order(self):
        h,r,files,art=inputs()
        rows=event_fixture(h,art)
        i,j=[k for k,e in enumerate(rows) if e["event"].startswith("PAGE:")]
        rows[i],rows[j]=rows[j],rows[i]
        with self.assertRaisesRegex(w.WindowMismatch,"reordered"):
            self.case(h,r,files,art,rows)

    def test_all_saved_members_and_checkpoints_are_required(self):
        h,r,files,art=inputs()
        with self.assertRaisesRegex(cut.CutMismatch,"saved copy digest mismatch: support.md"):
            self.case(h,r,{**files,"support.md":b"other"},art)
        rows=event_fixture(h,art)
        next(x for x in rows if x["event"]=="POST_SAVED_AFTER")["members"].pop()
        with self.assertRaisesRegex(w.WindowMismatch,"expected event: POST_SAVED_AFTER"):
            self.case(h,r,files,art,rows)
