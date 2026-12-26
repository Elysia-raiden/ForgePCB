"""Real adjacent-cut review on the preregistered KM04 synthetic byte recipe."""

from contextlib import closing
from dataclasses import replace
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from forgepcb import (client_netlists, client_values, identity, identity_history, native_files, nets,
                      native_value_readback as v2, project, project_host, protected_declarations as s2,
                      saved_page_value_readback as page, saved_readback_alignment as alignment,
                      saved_readback_diff as diff, transaction_inputs)
from forgepcb.value_change import PageExternalSource
import test_protected_declarations as native


PROJECT="kv04-inlet-731"
SCHEMATIC,BOARD="kv04-page-731","kv04-board-731"
SYMBOL,DEVICE,FP="kv04-symbol-731","kv04-device-731","kv04-footprint-731"
FILES=(("entry","inlet-731.eprj3"),("page","inlet-control.esch2"),("board","inlet-carrier.epcb2"))
PINS=(("1","kv04-net-11"),("2","kv04-net-22"))
MEMBERS=(("kv04-u731","R731","p-kv04-731","b-kv04-731","uid-kv04-731","val-kv04-731",31,-14,90,1,False),
         ("kv04-u742","R742","p-kv04-742","b-kv04-742","uid-kv04-742","val-kv04-742",-17,26,180,2,True),
         ("kv04-u853","R853","p-kv04-853","b-kv04-853","uid-kv04-853","val-kv04-853",48,19,270,1,True))
P=("4.99k","11.3k","27.4k")
D=("7.15k","11.3k","27.4k")
VALUES={"P":P,"D":D,"R":P,"drift":("7.15k","13.7k","27.4k"),"move":P,"metadata":P}
POSES={p: f for p,f in (
    ("P","37eb718b831197dfb37f054911ab8c7e977d9330d2fbd1d9165a36a417bc061e"),
    ("R","37eb718b831197dfb37f054911ab8c7e977d9330d2fbd1d9165a36a417bc061e"),
    ("D","cda997f99ebc4dff24193a5131a23928c85635aa7ec885882eaae64ca6ed37d5"),
    ("drift","1746a87944f418fb4e03bd317c524bd3371e2e579bbf7f1acda8ec776c829577"),
    ("move","d0ca7eb7affdf384c541749826c25dbb1eb01e3c77663e17ae1290d0d8b71590"))}


def documents(stage):
    row,head,attr=native.row,native.head,native.attr
    defs=(head("SYMBOL",SYMBOL)+row("PART","A",title="A")
           +row("PIN","first-pin",partId="A",x=1,y=-10)
           +row("ATTR","first-pin-number",partId="A",parentId="first-pin",key="Pin Number",value="1")
           +row("PIN","second-pin",partId="A",x=1,y=10)
           +row("ATTR","second-pin-number",partId="A",parentId="second-pin",key="Pin Number",value="2")
           +head("DEVICE",DEVICE)+row("META","META",source="kv04-spec-fixed",
                                  attributes=dict(Symbol=SYMBOL,Footprint=FP,Value="3.32k")))
    page_bytes=head("SCH_PAGE",SCHEMATIC)
    pcb_bytes=head("PCB",BOARD)
    for layer,role,z in ((1,"TOP",10),(2,"BOTTOM",30)):
        pcb_bytes+=row("LAYER",json.dumps(["LAYER",layer]),layerId=layer,layerType=role,use=True)
        pcb_bytes+=row("LAYER_PHYS",json.dumps(["LAYER_PHYS",layer]),zIndex=z)
    for i,(member,val) in enumerate(zip(MEMBERS,VALUES[stage],strict=True)):
        uid,ref,local,board,uid_id,val_id,x,y,angle,layer,locked=member
        declaration=(row("ATTR",val_id,parentId=local,key="Value",value=val,color="blue")
                     if stage=="metadata" and i==2 else attr(local,val_id,"Value",val))
        moved=stage=="move" and i==2
        page_bytes+=row("COMPONENT",local,attrs={},partId="A")+attr(local,uid_id,"Unique ID",uid)
        if moved:
            page_bytes+=declaration
        for key,name,value in (("Designator","ref",ref),("Symbol","symbol",SYMBOL),("Device","device",DEVICE),
                               ("Footprint","fp",FP)):
            page_bytes+=attr(local,local+"-"+name,key,value)
        if not moved:
            page_bytes+=declaration
        pcb_bytes+=row("COMPONENT",board,x=x,y=y,angle=angle,layerId=layer,locked=locked,attrs={"Unique ID":uid})
        for key,val in (("Designator",ref),("Device",DEVICE),("Footprint",FP)):
            pcb_bytes+=attr(board,board+"-"+key.lower(),key,val)
    e=native.encoded(dict(format="folder",name=PROJECT,profile=dict(sheets={SCHEMATIC:{}},pcbs={BOARD:{}})))
    return ((FILES[0][1],e),(FILES[1][1],defs+page_bytes),(FILES[2][1],pcb_bytes+defs))


def declared_history():
    snap=identity.Snapshot(PROJECT,{SCHEMATIC:"KM04 direct page"},
          {"n-one":PINS[0][1],"n-two":PINS[1][1]},
          tuple(identity.Component((),uid,SCHEMATIC,ref,FP,{"1":identity.Pin("n-one"),"2":identity.Pin("n-two")})
                for uid,ref,*_ in MEMBERS))
    h0=identity_history.History.bootstrap(identity_history.Revision("kv04-born-101",1,None,snap))
    h1,a=h0.advance(identity_history.Revision("kv04-edit-102",2,h0.head,snap))
    h2,b=h1.advance(identity_history.Revision("kv04-restore-103",3,h1.head,snap))
    assert a["recorded"] and b["recorded"]
    return h0,h1,h2


def exports():
    stamp=dict(project=PROJECT,doc=SCHEMATIC,tab=SCHEMATIC+"@"+PROJECT,type=1)
    def table(role):
        return native.encoded(dict(projectId=PROJECT,version="2.0.0",
            components={role+"-"+uid:dict(props={"Unique ID":uid,"Designator":ref,
                "Device":DEVICE,"Symbol":SYMBOL,"Footprint":FP,"Value":"3.32k"},
                pinInfoMap={k:dict(number=k,net=n) for k,n in PINS}) for uid,ref,*_ in MEMBERS}))
    l,r=table("schematic"),table("board")
    reply=native.encoded(dict(ok=True,value=dict(project=PROJECT,tab=stamp["tab"],text=l.decode(),
        before=stamp,after=stamp,rows=[dict(uid=uid,ref=ref,id=local,sub="A",device=dict(uuid=DEVICE),
        symbol=dict(uuid=SYMBOL),footprint=dict(uuid=FP)) for uid,ref,local,*_ in MEMBERS])))
    return l,r,reply


def unit_pose(stage):
    sides=dict(projectId=PROJECT,version="2.0.0",components={
        ref:dict(props={"Unique ID":uid,"Designator":ref},pinInfoMap={k:dict(number=k,net=n) for k,n in PINS})
        for uid,ref,*_ in MEMBERS})
    poses=[dict(ref=ref,object_id=uid,x=x,y=y,angle=angle,layer=layer,locked=locked)
           for uid,ref,_,_,_,_,x,y,angle,layer,locked in MEMBERS]
    value=dict(ok=True,value=dict(sch=sides,pcb=sides,poses=poses))
    value["forgepcb"]=nets.seal(value,POSES[stage],"km04-unit-"+stage)
    return native.encoded(value)


class Chain:
    def __init__(self, root, *, envelopes=unit_pose):
        self.root=root
        self.db=root/"state.synthetic.forgepcb"
        self.histories=declared_history()
        self.ids={r["native_id"]:r["persistent_id"] for r in self.histories[0].bindings(self.histories[0].head)}
        self.roots={}
        self.records={}
        self.sessions=[]
        self.envelopes=envelopes
        self._root("P")
        with patch.object(project,"datetime",native.FixedTime):
            built=project.init(self.roots["P"],self.db,"KM04 first declared saved cut")
        with closing(project.open_state(self.db)) as db:
            self.records["P"]=project.revision(db,built["revision"])
        self.phase=(None,None)

    def _root(self,stage):
        path=self.root/stage
        native.create_root(path,documents(stage))
        self.roots[stage]=path
        return path

    def _witness(self,previous,host,start,finish):
        physical=[]
        for ledger in self.histories:
            arms=tuple(native.Arm(uid,ref,local,board,val,native.Pose(x*25400,y*25400,angle*1000,
                        "front" if layer==1 else "back"))
                        for uid,ref,local,board,_,val,x,y,angle,layer,_ in MEMBERS)
            physical.append(native.physical(ledger,self.ids,arms,physical[-1] if physical else None))
        def side(session,stage,g):
            cp=self.records[stage]
            h=self.histories[g]
            prior=None if g==0 else self.histories[g-1].head
            raw=exports()
            cut=session.cut or project_host._Cut.capture(session.root)
            scope=client_netlists.Scope(session.key or "km04-pre-observe",cut.fingerprint,BOARD,SCHEMATIC,PROJECT,
                                       tuple(map(native.digest,raw[:2])),native.digest(raw[2]))
            held=v2.Originals(native.encoded(cp),h.dumps().encode(),native.encoded(transaction_inputs.encode(physical[g])),
                             raw,"km04-retained-synthetic-originals")
            members=tuple(s2.Member(client_values.Target(scope,h.head,prior,uid,self.ids[uid],local,board,DEVICE,SYMBOL),
                           PageExternalSource(FILES[1][1],val),PINS) for uid,_,local,board,_,val,*_ in MEMBERS)
            m=members[0]
            pins=tuple(map(native.digest,(held.checkpoint,held.identity,held.physical,*held.replies)))
            anchor=v2.Anchor(session.root,native_files._ident(session.root.lstat()),"km04-"+stage,
                cp["revision"],cp["parent"],m.target,m.source,FILES,("board","entry"),True,physical[g].fingerprint(),
                physical[g].parent_sha256,physical[g].source,pins,"km04-independent-plan",held.holder,
                "km04-current-"+start+"-"+finish,(),PINS)
            return s2.Side(anchor,held,members)
        i=0 if start=="P" else 1
        return side(previous,start,i),side(host,finish,i+1)

    def open_pair(self,start,finish,*,reorder=False):
        assert start=="P" and finish!="R" or (start,finish)==("D","R")
        for old in self.sessions:
            old.request({"op":"close"})
        previous=project_host.ProjectHost(self.roots[start])
        current=project_host.ProjectHost(self.root/finish,parent_root=previous.root)
        previous.request({"op":"observe"})
        self.sessions.extend((previous,current))
        first,last=(P[0],D[0]) if start=="P" else (D[0],P[0])
        planned=s2.Plan(PROJECT,self.records[start]["revision"],(self.ids[MEMBERS[0][0]],"page.external","Value"),
                        ("LITERAL",first),("LITERAL",last),
                        tuple((self.ids[m[0]],"page.external","Value") for m in MEMBERS[1:]))
        assert not current.root.exists()
        operation=current.prepare_checkpoint_value_set(previous,plan=planned)
        self._root(finish)
        with patch.object(project,"datetime",native.FixedTime),closing(project.open_state(self.db,write=True)) as db:
            saved=project.save(db,current.root,"KM04 "+start+" to "+finish,self.records[start]["revision"])
            self.records[finish]=project.revision(db,saved["revision"])
        a,b=self._witness(previous,current,start,finish)
        token=operation.link(a.anchor,b.anchor)
        current.request({"op":"observe"})
        a,b=self._witness(previous,current,start,finish)
        if reorder:
            a,b=replace(a,members=a.members[::-1]),replace(b,members=b.members[::-1])
        def independent(side):
            held=replace(side.originals,holder="km04-page-original-holder")
            anchors=tuple(replace(side.anchor,target=m.target,source=m.source,pins=m.pins,
                authority_holder="km04-page-owner",original_holder=held.holder) for m in side.members)
            return page.Side(held,anchors)
        def pose(side,stage):
            if stage not in POSES:
                return None
            held=self.envelopes(stage)
            a=side.anchor
            assert a.target.scope.fingerprint==POSES[stage]
            return alignment.PoseSource(a.root,a.root_entity,a.tail,a.target.scope.fingerprint,BOARD,
                                        native.digest(held),held)
        sample=alignment.Sample(page.Pair(independent(a),independent(b)),True,(pose(a,start),pose(b,finish)),
                                s2.Sample(a,b,token))
        self.phase=start,finish
        return previous,current,operation,sample

    def close(self):
        for h in self.sessions:
            h.request({"op":"close"})


class AdjacentReadbackDiffTests(TestCase):
    def fixture(self):
        tmp=TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        chain=Chain(Path(tmp.name))
        self.addCleanup(chain.close)
        return chain

    def views(self,stage,*,reorder=False):
        chain=self.fixture()
        a,b,op,sample=chain.open_pair("P",stage,reorder=reorder)
        reader=diff.bind(a,b,current=lambda:sample,operation=op)
        return chain,reader()

    def members(self,body):
        self.assertEqual(body["status"],"REFERENCE_ONLY",body)
        self.assertIs(body["engineering_approval"],False)
        self.assertIs(body["authorizes_write"],False)
        self.assertIs(body["authorizes_dispatch"],False)
        self.assertEqual(body["effective_value"],"UNVERIFIED")
        return {r["after"]["uid"]:r for r in body["objects"]}

    def test_same_object_value_change_and_full_protection_coverage(self):
        _,got=self.views("D",reorder=True)
        rows=self.members(got)
        self.assertEqual(len(rows),3)
        target=rows[MEMBERS[0][0]]
        self.assertEqual(target["declared_role"],"target")
        self.assertEqual(target["change"],dict(kind="VALUE_CHANGED",value_changed=True,
                                               record_changed=False,location_changed=False))
        self.assertEqual((target["before"]["literal"],target["after"]["literal"]),("4.99k","7.15k"))
        self.assertEqual(target["after"]["source"]["line"],16)
        self.assertEqual(got["protected"],dict(coverage="COMPLETE",declared_members=2,reviewed_members=2,
                                             value_changed=False,record_changed=False,location_changed=False))
        self.assertEqual(got["plan"]["status"],"REFERENCE_ONLY")

    def test_exact_row_relocation_does_not_change_declaration(self):
        _,got=self.views("move")
        row=self.members(got)[MEMBERS[2][0]]
        self.assertEqual(row["declared_role"],"protected")
        self.assertEqual(row["change"],dict(kind="LOCATION_ONLY",value_changed=False,
                                            record_changed=False,location_changed=True))
        self.assertEqual((row["before"]["source"]["line"],row["after"]["source"]["line"]),(30,26))
        self.assertEqual(row["before"]["source"]["record_sha256"],row["after"]["source"]["record_sha256"])
        self.assertEqual(got["protected"]["coverage"],"COMPLETE")
        self.assertEqual(got["plan"],dict(status="UNVERIFIED",reason="source_review"))

    def test_protect_value_change_and_record_change_are_not_approval(self):
        _,drift=self.views("drift")
        row=self.members(drift)[MEMBERS[1][0]]
        self.assertEqual(row["after"]["literal"],"13.7k")
        self.assertEqual(row["change"]["kind"],"VALUE_CHANGED")
        self.assertEqual(drift["plan"],dict(status="BLOCKED",reason="protected_conflict"))
        self.assertTrue(drift["protected"]["value_changed"])
        _,meta=self.views("metadata")
        row=self.members(meta)[MEMBERS[2][0]]
        self.assertEqual(row["change"]["kind"],"RECORD_CHANGED")
        self.assertFalse(row["change"]["value_changed"])
        self.assertTrue(meta["protected"]["record_changed"])

    def test_missing_page_or_protection_never_asserts_unchanged_protection(self):
        for axis in ("page","protect"):
            with self.subTest(axis=axis):
                w=self.fixture()
                a,b,op,sample=w.open_pair("P","D")
                if axis=="page":
                    sample=replace(sample,page_allowed=False)
                else:
                    sample=replace(sample,plan_inputs=replace(sample.plan_inputs,
                        after=replace(sample.plan_inputs.after,members=sample.plan_inputs.after.members[:2])))
                got=diff.bind(a,b,current=lambda:sample,operation=op)()
                self.assertEqual(got["protected"]["coverage"],"UNVERIFIED")
                self.assertIsNone(got["protected"]["value_changed"])
                if axis=="page":
                    self.assertTrue(all(r["change"]["kind"]=="UNVERIFIED" and r["before"] is None
                                        and r["after"] is None for r in got["objects"]))

    def test_new_adjacent_restore_requires_new_holder_even_for_same_native_bytes(self):
        w=self.fixture()
        a,b,op,pair=w.open_pair("P","D")
        old=diff.bind(a,b,current=lambda:pair,operation=op)
        self.assertEqual(old()["status"],"REFERENCE_ONLY")
        d,r,new_op,restored=w.open_pair("D","R")
        self.assertEqual(old(),{"status":"STALE"})
        self.assertEqual(w.records["P"]["fingerprint"],w.records["R"]["fingerprint"])
        self.assertNotEqual(w.records["P"]["revision"],w.records["R"]["revision"])
        self.assertEqual(w.records["R"]["parent"],w.records["D"]["revision"])
        self.assertEqual(diff.bind(d,r,current=lambda:pair)()["status"],"UNVERIFIED")
        got=diff.bind(d,r,current=lambda:restored,operation=new_op)()
        row=self.members(got)[MEMBERS[0][0]]
        self.assertEqual((row["before"]["literal"],row["after"]["literal"]),("7.15k","4.99k"))
        self.assertEqual(row["change"]["kind"],"VALUE_CHANGED")
        self.assertEqual((row["before"]["checkpoint"],row["after"]["checkpoint"]),
                         (w.records["D"]["revision"],w.records["R"]["revision"]))

    def test_terminal_retake_after_building_change_rows_still_can_deny(self):
        w=self.fixture()
        a,b,op,sample=w.open_pair("P","D")
        count=[]
        def current():
            count.append(1)
            return sample if len(count)<3 else None
        read=diff.bind(a,b,current=current,operation=op)
        self.assertEqual(read(),{"status":"STALE"})
        self.assertEqual(read(),{"status":"STALE"})
        self.assertEqual(len(count),3)
