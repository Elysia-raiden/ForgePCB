"""Fresh, independently specified managed declarations for KM02."""
from contextlib import closing
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from forgepcb import (client_netlists, client_values, identity, identity_history, native_files,
                      native_value_readback as v2, project, project_host, saved_page_value_readback as readback,
                      transaction_inputs)
from forgepcb.event_native import PhysicalReadback, PhysicalStack, Placed
from forgepcb.interface_locks import Pose
from forgepcb.rules import Interval
from forgepcb.source_checks import Source
from forgepcb.stackup import Layer, Mask
from forgepcb.value_change import PageExternalSource
import test_protected_declarations as native


PROJECT = "km02-harbor-synth"
PAGE, PCB = "km02-control-page", "km02-carrier-board"
SYMBOL, DEVICE, FOOTPRINT = "km02-res-symbol", "km02-res-device", "km02-res-footprint"
FILES = (("entry", "harbor.eprj3"), ("page", "harbor-control.esch2"), ("board", "harbor-carrier.epcb2"))
TARGET, GUARD = "harbor-a714", "harbor-b826"
PINS = (("1", "km02-signal"), ("2", "km02-return"))
MEMBERS = ((TARGET, "R714", "page-inline-a", "board-inline-a", "uid-inline-a", "value-inline-a",
            (24, 7, 0, 1, False)),
           (GUARD, "R826", "page-external-b", "board-external-b", "uid-external-b", "value-external-b",
            (-19, 31, 180, 2, True)))
ABSENT, MISSING = object(), object()
BEFORE = {TARGET: ("6.81k", ABSENT), GUARD: (ABSENT, "12.4k")}
AFTER = {TARGET: ("9.53k", ABSENT), GUARD: (ABSENT, "12.4k")}


def raw_files(fields, *, owner_swap=False, duplicate=False):
    row, attr, head = native.row, native.attr, native.head
    lib = (head("SYMBOL", SYMBOL) + row("PART","A",title="A")
           + row("PIN","pin-east",partId="A",x=5,y=-4)
           + row("ATTR","east-number",partId="A",parentId="pin-east",key="Pin Number",value="1")
           + row("PIN","pin-west",partId="A",x=-5,y=4)
           + row("ATTR","west-number",partId="A",parentId="pin-west",key="Pin Number",value="2")
           + head("DEVICE",DEVICE) + row("META","META",source="km02-frozen-definition",
                   attributes=dict(Symbol=SYMBOL,Footprint=FOOTPRINT,Value="3.01k")))
    page = head("SCH_PAGE",PAGE)
    board = head("PCB",PCB)
    for layer, side, z in ((1,"TOP",10),(2,"BOTTOM",30)):
        board += row("LAYER",json.dumps(["LAYER",layer]),layerId=layer,layerType=side,use=True)
        board += row("LAYER_PHYS",json.dumps(["LAYER_PHYS",layer]),zIndex=z)
    for uid, ref, local, blocal, uid_attr, val_attr, pose in MEMBERS:
        inline, external = fields[uid]
        page += row("COMPONENT",local,attrs={} if inline is ABSENT else {"Value":inline},partId="A")
        for key, value, name in (("Unique ID",uid,uid_attr),("Designator",ref,local+"-ref"),
                                 ("Symbol",SYMBOL,local+"-sym"),("Device",DEVICE,local+"-dev"),
                                 ("Footprint",FOOTPRINT,local+"-foot")):
            page += attr(local,name,key,value)
        if external is not ABSENT:
            parent = MEMBERS[0][2] if owner_swap and uid==GUARD else local
            if external is MISSING:
                page += row("ATTR",val_attr,parentId=parent,key="Value")
            else:
                page += attr(parent,val_attr,"Value",external)
            if duplicate and uid==GUARD:
                page += attr(parent,val_attr+"-other","Value",external)
        x,y,angle,layer,locked=pose
        board += row("COMPONENT",blocal,x=x,y=y,angle=angle,layerId=layer,locked=locked,attrs={"Unique ID":uid})
        for key,val in (("Designator",ref),("Device",DEVICE),("Footprint",FOOTPRINT)):
            board += attr(blocal,blocal+"-"+key.lower(),key,val)
    entry=native.encoded(dict(format="folder",name=PROJECT,profile=dict(sheets={PAGE:{}},pcbs={PCB:{}})))
    return ((FILES[0][1],entry),(FILES[1][1],lib+page),(FILES[2][1],board+lib))


def history():
    snap=identity.Snapshot(PROJECT,{PAGE:"KM02 direct page"},{"n-one":PINS[0][1],"n-two":PINS[1][1]},
        tuple(identity.Component((),uid,PAGE,ref,FOOTPRINT,{"1":identity.Pin("n-one"),"2":identity.Pin("n-two")})
              for uid,ref,*_ in MEMBERS))
    h1=identity_history.History.bootstrap(identity_history.Revision("km02-harbor-origin",1,None,snap))
    h2,step=h1.advance(identity_history.Revision("km02-harbor-next",2,h1.head,snap))
    assert step["recorded"]
    return h1,h2


def held_replies():
    def table(side):
        return native.encoded(dict(projectId=PROJECT,version="2.0.0",components={
            f"{side}-{uid}":dict(props={"Unique ID":uid,"Designator":ref,"Device":DEVICE,
                   "Footprint":FOOTPRINT,"Symbol":SYMBOL,"Value":"3.01k"},
                   pinInfoMap={p:dict(number=p,net=n) for p,n in PINS}) for uid,ref,*_ in MEMBERS}))
    sch,pcb=table("sch"),table("pcb")
    stamp=dict(project=PROJECT,doc=PAGE,tab=PAGE+"@"+PROJECT,type=1)
    reply=native.encoded(dict(ok=True,value=dict(project=PROJECT,tab=stamp["tab"],text=sch.decode(),
                      before=stamp,after=stamp,rows=[dict(uid=uid,ref=ref,id=local,sub="A",
                        device=dict(uuid=DEVICE),symbol=dict(uuid=SYMBOL),footprint=dict(uuid=FOOTPRINT))
                        for uid,ref,local,*_ in MEMBERS])))
    return sch,pcb,reply


class Witness:
    def __init__(self, root, *, before=None, after=None, owner_swap=False, duplicate=False):
        self.fields=(BEFORE if before is None else before,AFTER if after is None else after)
        self.root=root
        roots=root/"before",root/"after"
        dbpath=root/"local-synthetic.forgepcb"
        native.create_root(roots[0],raw_files(self.fields[0]))
        self.previous=project_host.ProjectHost(roots[0])
        self.previous.request({"op":"observe"})
        with patch.object(project,"datetime",native.FixedTime):
            opened=project.init(roots[0],dbpath,"KM02 prior raw cut")
        with closing(project.open_state(dbpath)) as db:
            cp1=project.revision(db,opened["revision"])
        native.create_root(roots[1],raw_files(self.fields[1],owner_swap=owner_swap,duplicate=duplicate))
        with patch.object(project,"datetime",native.FixedTime),closing(project.open_state(dbpath,write=True)) as db:
            closed=project.save(db,roots[1],"KM02 current raw cut",cp1["revision"])
            cp2=project.revision(db,closed["revision"])
        self.host=project_host.ProjectHost(roots[1],parent_root=roots[0])
        self.host.request({"op":"observe"})
        self.h1,self.h2=history()
        self.stable={r["native_id"]:r["persistent_id"] for r in self.h1.bindings(self.h1.head)}
        placed=tuple(native.Arm(uid,ref,loc,blocal,val,
            native.Pose(x*25400,y*25400,angle*1000,"front" if layer==1 else "back"))
            for uid,ref,loc,blocal,_,val,(x,y,angle,layer,_) in MEMBERS)
        p1=native.physical(self.h1,self.stable,placed,None)
        p2=native.physical(self.h2,self.stable,placed,p1)
        self.originals,self.anchors=[],[]
        for idx,(host,cp,ledger,phy) in enumerate(zip((self.previous,self.host),(cp1,cp2),(self.h1,self.h2),(p1,p2))):
            raw=held_replies()
            scope=client_netlists.Scope(host.key,host.cut.fingerprint,PCB,PAGE,PROJECT,tuple(map(native.digest,raw[:2])),
                                       native.digest(raw[2]))
            held=v2.Originals(native.encoded(cp),ledger.dumps().encode(),native.encoded(transaction_inputs.encode(phy)),
                             raw,"km02-original-holder")
            pins=tuple(map(native.digest,(held.checkpoint,held.identity,held.physical,*held.replies)))
            self.originals.append(held)
            self.anchors.append(tuple(v2.Anchor(host.root,native_files._ident(host.root.lstat()),
                ("km02-prior" if idx==0 else "km02-current"),cp["revision"],cp["parent"],
                client_values.Target(scope,ledger.head,None if idx==0 else self.h1.head,uid,self.stable[uid],
                                     local,blocal,DEVICE,SYMBOL),
                PageExternalSource(FILES[1][1],None if self.fields[idx][uid][1] is ABSENT else val),
                FILES,("board","entry"),True,phy.fingerprint(),phy.parent_sha256,phy.source,pins,
                "km02-current-issuer",held.holder,"km02-authority-0",(),PINS)
                for uid,_,local,blocal,_,val,_ in MEMBERS))

    def close(self):
        self.host.request({"op":"close"})
        self.previous.request({"op":"close"})

    def hold(self, modes=("INLINE", "EXTERNAL"), *, after_modes=None):
        def side(i, choices):
            return readback.Side(self.originals[i], self.anchors[i],
                tuple((self.stable[m[0]], kind) for m,kind in zip(MEMBERS, choices, strict=True)))
        return readback.Pair(side(0,modes), side(1,modes if after_modes is None else after_modes))

    def fresh(self, pair):
        # The fixture explicitly issues new synthetic grants for an observation,
        # not through the reader, after a revoked observation has retired.
        sides=[]
        for side,host in ((pair.before,self.previous),(pair.after,self.host)):
            anchors=tuple(replace(a,target=replace(a.target,scope=replace(a.target.scope,observation_id=host.key)),
                                  authority_epoch="km02-fresh-grant") for a in side.anchors)
            sides.append(replace(side,anchors=anchors))
        return readback.Pair(*sides)


class AcceptedParserTests(TestCase):
    def test_inline_lower_contract_reachable_without_external_or_s2(self):
        with TemporaryDirectory() as t:
            case=Witness(Path(t))
            try:
                anchor=case.anchors[1][0]
                held=case.originals[1]
                scope=anchor.target.scope
                roster=client_values._roster(case.h2,anchor.target)
                out=client_values._capture(case.host.cut,anchor.target,held.replies,roster,
                                           page_external=(anchor.source.file,None))
                self.assertEqual((out.page.inline.state,out.page.inline.line,out.page.external.state),
                                 ("LITERAL",10,"NO_ROW"))
                self.assertEqual(out.target.uid,TARGET)
                with self.assertRaisesRegex(v2.Gap,"representation_ambiguous"):
                    v2.rebuild(anchor,held,cut=case.host.cut)
                self.assertEqual(scope.fingerprint,case.host.cut.fingerprint)
            finally:
                case.close()


class MixedPageRepresentationsTests(TestCase):
    def make(self, **config):
        temp=TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        case=Witness(Path(temp.name), **config)
        self.addCleanup(case.close)
        return case

    def assert_no_contents(self, reply, status="UNVERIFIED"):
        self.assertEqual(reply["status"],status,reply)
        self.assertLessEqual(set(reply),{"reason","status"})

    def expect_decl(self, reply, tag, kind, state, literal, source_record):
        self.assertEqual(reply["status"],"REFERENCE_ONLY",reply)
        value=reply[tag]
        self.assertEqual((value["representation"],value["state"],value["literal"]),(kind,state,literal))
        self.assertEqual(value["source"]["record_id"],source_record)
        self.assertEqual(value["source"]["line"] is None,source_record is None)
        self.assertEqual(reply["effective_value"],"UNVERIFIED")
        self.assertIs(reply["engineering_approval"],False)
        self.assertIs(reply["authorizes_write"],False)
        self.assertIs(reply["authorizes_dispatch"],False)

    def test_one_real_mixed_pair_retains_independent_sources(self):
        w=self.make()
        self.assertEqual(w.stable[TARGET],"09c566c4c080d5df8829665a5719ac4968e4b936444e13f420b455e2f5ec1dfe")
        self.assertEqual(w.stable[GUARD],"46a4ce5c564d6ef1b671f3c293432c46074575060eb08e0a8e97a871056ff548")
        pair=w.hold()
        read=readback.bind(w.previous,w.host,current=lambda:pair)
        for (uid, _, local, _, _, ext, _),kind,values in zip(MEMBERS,("INLINE","EXTERNAL"),
                                                         (("6.81k","9.53k"),("12.4k","12.4k")),strict=True):
            got=read(w.stable[uid])
            record=local if kind=="INLINE" else ext
            for side,host,value in zip(("before","after"),(w.previous,w.host),values,strict=True):
                self.expect_decl(got,side,kind,"LITERAL",value,record)
                got_side=got[side]
                src=got_side["source"]
                self.assertEqual((got_side["uid"],got_side["local_id"],got_side["fingerprint"]),
                                 (uid,local,host.cut.fingerprint))
                self.assertEqual(src["sha256"],host.cut.hashes[src["file"]])
                raw=(host.root/src["file"]).read_bytes().splitlines()[src["line"]-1]
                h,_,b=raw.partition(b"||")
                self.assertEqual(json.loads(h)["id"],record)
                obj=json.loads(b[:-1])
                specimen=obj["attrs"]["Value"] if kind=="INLINE" else obj["value"]
                self.assertEqual(specimen,value)
            self.assertNotEqual(got["before"]["root_entity"],got["after"]["root_entity"])

    def test_supported_absence_and_literal_states_keep_distinct_loci(self):
        for inline,ext,istate,estate,iliteral,eliteral in (
                (ABSENT,ABSENT,"MISSING","NO_ROW",None,None),
                (None,MISSING,"NULL","MISSING",None,None),
                ("",None,"EMPTY","NULL",None,None),
                ("0","","LITERAL","EMPTY","0",None),
                ("0","0","LITERAL","LITERAL","0","0")):
            with self.subTest(inline=istate,external=estate):
                w=self.make(after={TARGET:(inline,ABSENT),GUARD:(ABSENT,ext)})
                pair=w.hold()
                read=readback.bind(w.previous,w.host,current=lambda:pair)
                self.expect_decl(read(w.stable[TARGET]),"after","INLINE",istate,iliteral,"page-inline-a")
                self.expect_decl(read(w.stable[GUARD]),"after","EXTERNAL",estate,eliteral,
                                 None if ext is ABSENT else "value-external-b")

    def test_both_sources_same_or_different_literal_never_choose_a_source(self):
        for kind in ("INLINE","EXTERNAL"):
            for ext in ("9.53k","6.81k",MISSING):
                with self.subTest(requested=kind,external=ext):
                    left=BEFORE if kind=="INLINE" else BEFORE|{TARGET:(ABSENT,"6.81k")}
                    w=self.make(before=left,after=AFTER|{TARGET:("9.53k",ext)})
                    choice=w.hold((kind,"EXTERNAL"))
                    read=readback.bind(w.previous,w.host,current=lambda:choice)
                    self.assert_no_contents(read(w.stable[TARGET]))
                    self.assert_no_contents(read(w.stable[GUARD]))  # no partial set output

    def test_malformed_representation_and_physical_cut_never_return_rows(self):
        w=self.make()
        normal=w.hold()
        before,after=normal.before,normal.after
        uid_shift=replace(after.anchors[0],target=replace(after.anchors[0].target,uid=GUARD))
        for pair in (w.hold(("EXTERNAL","EXTERNAL")),
                     readback.Pair(before,replace(after,representations=after.representations[:1])),
                     readback.Pair(before,replace(after,anchors=(uid_shift,after.anchors[1]))),
                     readback.Pair(before,replace(after,originals=before.originals)),
                     w.hold(after_modes=("EXTERNAL","EXTERNAL"))):
            with self.subTest(config=pair.after.representations):
                self.assert_no_contents(readback.bind(w.previous,w.host,current=lambda:pair)(w.stable[TARGET]))

    def test_duplicate_or_wrong_owner_is_not_an_absent_external(self):
        for case in ({"duplicate":True},{"owner_swap":True}):
            with self.subTest(case=case):
                w=self.make(**case)
                pair=w.hold()
                self.assert_no_contents(readback.bind(w.previous,w.host,current=lambda:pair)(w.stable[TARGET]))

    def test_invalid_raw_inline_values_are_unknown_not_literals(self):
        for raw in (False, 0, [], {"text":"literal"}):
            with self.subTest(raw=raw):
                w=self.make(after=AFTER|{TARGET:(raw,ABSENT)})
                pair=w.hold()
                self.assert_no_contents(readback.bind(w.previous,w.host,current=lambda:pair)(w.stable[TARGET]))

    def test_protected_external_change_is_a_fact_not_permission(self):
        w=self.make(after=AFTER|{GUARD:(ABSENT,"18.7k")})
        pair=w.hold()
        read=readback.bind(w.previous,w.host,current=lambda:pair)
        out=read(w.stable[GUARD])
        self.expect_decl(out,"after","EXTERNAL","LITERAL","18.7k","value-external-b")
        self.assertNotIn("plan_match",out)

    def test_revocation_after_ingress_and_new_independent_holder(self):
        w=self.make()
        pair=w.hold()
        pulls=iter((pair,pair,None,pair))
        read=readback.bind(w.previous,w.host,current=lambda:next(pulls))
        self.assert_no_contents(read(w.stable[TARGET]),"STALE")
        self.assert_no_contents(read(w.stable[GUARD]),"STALE")
        w.host.request({"op":"observe"})
        self.assert_no_contents(read(w.stable[TARGET]),"STALE")
        self.assert_no_contents(readback.bind(w.previous,w.host,current=lambda:pair)(w.stable[TARGET]))
        fresh=w.fresh(pair)
        current=readback.bind(w.previous,w.host,current=lambda:fresh)(w.stable[TARGET])
        self.expect_decl(current,"after","INLINE","LITERAL","9.53k","page-inline-a")
