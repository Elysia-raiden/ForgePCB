"""Public grammar only; new native two-page software-source diagnostic."""
from hashlib import sha256
from io import StringIO
from pathlib import Path
import json
from tempfile import TemporaryDirectory
from unittest import TestCase,mock
from contextlib import redirect_stdout,redirect_stderr
from forgepcb import __main__ as cli,native_files as nf,native_multipage_pins as multi,project
from test_jlc_adapter import doc,row,attr
SLOT=multi.SLOT
CASES=("full","missing_pin","one_netlist","one_page","labels","text_only")
PAGES=("p169-left","p169-right")
UIDS=("p169-owner-left","p169-owner-right")
CHANNELS=("$P169L","$P169R")
LABEL="P169-SAME-TEXT-NOT-PORT"
def wire(o):return json.dumps(o,separators=(",",":"),ensure_ascii=False).encode()
def sha(b):return sha256(b).hexdigest()
def pins(root):
    return {p.relative_to(root).as_posix():dict(sha256=sha(p.read_bytes()),bytes=p.stat().st_size,
         mtime_ns=p.stat().st_mtime_ns,inode=p.stat().st_ino) for p in sorted(root.rglob("*")) if p.is_file()}

def fixture(root,tag,case):
    root.mkdir(); project_id="P169-"+tag+"-"+case
    boardid="p169-board";revision="current-"+tag
    names=("entry.eprj3","board.epcb2","left.esch2","right.esch2")
    bodies={"entry.eprj3":wire(dict(format="folder",name=project_id,profile=dict(pcbs={boardid:{}},sheets={p:{} for p in PAGES})))}
    pcb=doc("PCB",boardid)+row("CANVAS","CANVAS",dict(originX=0,originY=0,unit="mil"),20)
    pcb+=row("LAYER",["LAYER",1],dict(layerType="TOP",use=True,layerId=1),1)+row("LAYER",["LAYER",2],dict(layerType="BOTTOM",use=True,layerId=2),2)
    pcb+=row("LAYER_PHYS",["LAYER_PHYS",1],dict(zIndex=0,thickness=0.35),23)+row("LAYER_PHYS",["LAYER_PHYS",2],dict(zIndex=1,thickness=0.35),24)
    sch,live={},{}
    for i,(page,uid,ch) in enumerate(zip(PAGES,UIDS,CHANNELS,strict=True)):
        ref="R"+str(501+i);owner="sch-"+str(i);placed="board-"+str(i)
        n1,n2="N"+str(i)+"-01","N"+str(i)+"-1"
        text=doc("SCH_PAGE",page)+row("META","META",dict(title="same-title"))
        if not (case=="text_only" and i==1):
            text+=row("COMPONENT",owner,dict(x=20+i,y=30,rotation=0),2)+attr(owner,"Unique ID",uid,3)+attr(owner,"Designator",ref,4)+attr(owner,"Footprint","PKG",5)+attr(owner,"Channel ID",ch,6)
            for j,net in enumerate((n1,n2)):
                text+=row("WIRE","wire-"+str(j),dict(zIndex=10+j),7+j*2)+attr("wire-"+str(j),"NET",net,8+j*2)
        if case in ("labels","text_only"):
            text+=row("TEXT","plain-label",dict(text=LABEL,x=10,y=11),30)
        bodies[("left.esch2","right.esch2")[i]]=text.encode()
        pcb+=row("COMPONENT",placed,dict(x=100+i*50,y=120,angle=0,layerId=1,locked=True,
                                         attrs={"Unique ID":uid,"Channel ID":ch}),4+i*10)
        pcb+=attr(placed,"Footprint","PKG",5+i*10)+attr(placed,"Designator",ref,6+i*10)
        for j,(literal,net) in enumerate(zip(("01","1"),(n1,n2),strict=True)):
            pcb+=row("NET",["NET",net],dict(retLine=True),30+i*10+j)
            pcb+=row("PAD_NET",["PAD_NET",placed,literal,"e"+str(j+1)],dict(padNet=net),40+i*10+j)
        # Independently prespecified literal tables, no product/readback derived values.
        def part():
            return dict(props={"Designator":ref,"Unique ID":uid,"Channel ID":ch,"Footprint":"PKG"},
                        pinInfoMap={"01":dict(number="01",net=n1),"1":dict(number="1",net=n2)})
        sch["sch-key-"+str(i)]=part();live["live-key-"+str(i)]=part()
        if case=="missing_pin" and i==1:del live["live-key-"+str(i)]["pinInfoMap"]["01"]
    bodies["board.epcb2"]=pcb.encode()
    identity=dict(format=nf.IDENTITY_FORMAT,project_id=project_id,revision=revision,project_name=project_id,
                  files=[dict(relative_path=name,role=role,document_id=d,sha256=sha(bodies[name]))
                         for name,role,d in zip(names,("ENTRY","PCB","SCHEMATIC","SCHEMATIC"),(None,boardid,*PAGES),strict=True)])
    fp=project.digest({x["relative_path"]:x["sha256"] for x in identity["files"]})
    bodies["sch.json"]=wire(dict(projectId=project_id,version="2.0.0",components=sch))
    bodies["pcb.json"]=wire(dict(projectId=project_id,version="2.0.0",components=live))
    evidence=dict(format="forgepcb.native-files-consumer-evidence/1",project_id=project_id,revision=revision,
                  native_fingerprint=fp,editor="4.1.128",frame=None,pin_inventory=None,assembly_intent=None,
                  netlists=dict(schematic=dict(source_id="independent-sch-"+tag,sha256=sha(bodies["sch.json"])),
                                pcb=dict(source_id="independent-pcb-"+tag,sha256=sha(bodies["pcb.json"]))))
    bodies["identity.json"]=wire(identity);bodies["evidence.json"]=wire(evidence)
    for name,raw in bodies.items():
        with (root/name).open("xb") as f:f.write(raw)
    return identity

def call(root,case,opt,strict):
    args=["native-files","inspect","--entry",str(root/"entry.eprj3"),"--pcb",str(root/"board.epcb2"),
          "--page",str(root/"left.esch2")]
    if case!="one_page":args+=["--page",str(root/"right.esch2")]
    args+=["--identity",str(root/"identity.json"),"--evidence",str(root/"evidence.json"),
           "--schematic-netlist",str(root/"sch.json")]
    if case!="one_netlist":args+=["--pcb-netlist",str(root/"pcb.json")]
    if strict:args+=["--require","dual-netlist","--require","saved-pcb-nets"]
    if opt:args+=["--diagnose-multipage-pins"]
    out=StringIO();err=StringIO()
    with (mock.patch.object(nf,"_read",wraps=nf._read) as read,
          mock.patch.object(multi,"diagnose",wraps=multi.diagnose) as diag,
          redirect_stdout(out),redirect_stderr(err)):
        code=cli.main(args)
    inputs=[]
    for c in diag.call_args_list:
        snap,pair=c.args;inputs.append(dict(pages=[p.document_id for p in snap.pages],pair_none=pair is None,
                                           pair_roles=None if pair is None else [pair.schematic.role,pair.pcb.role]))
    return dict(args=args,exit=code,stdout=out.getvalue(),stderr=err.getvalue(),json=json.loads(out.getvalue()),
                reads=[str(c.args[1]) for c in read.call_args_list],diagnose_inputs=inputs)

def exercise(root,tag,check,keep=None):
    tests=[];results={}
    def verify(name,ok):
        tests.append(dict(label=name,ok=bool(ok)));check(bool(ok),name)
    for case in CASES:
        place=root/case;identity=fixture(place,tag,case);before=pins(place)
        off=call(place,case,False,True);on=call(place,case,True,True)
        reduced=on["json"].copy();proof=reduced.pop(SLOT)
        actual=dict(identity=identity,before=before,off=off,on=on,proof=proof)
        if keep:keep(place,"strict",actual)
        verify(case+" exact existing strict payload and exit",(on["exit"],reduced)==(off["exit"],off["json"]))
        verify(case+" opt-in identical real reads",off["reads"]==on["reads"] and not off["diagnose_inputs"])
        verify(case+" stderr empty",not off["stderr"] and not on["stderr"])
        verify(case+" source identity only diagnostic scope",proof["scope"]=="explicit_three_role_physical_pin_identity_only")
        if case=="full":
            verify(case+" complete physical pin identities",proof["state"]=="IDENTITIES_MAPPED" and proof["paired_pins"]==4)
        elif case=="labels":
            verify("same text unsupported remains conservative",proof["state"]=="UNVERIFIED" and
                   proof["reason"]=="multipage_operand_unverified" and "paired_pins" not in proof and
                   sum(g["reason"]=="unsupported_primitive" for g in on["json"]["gaps"])==2)
        elif case=="missing_pin":
            verify("missing pin retained and coverage not match",proof["state"]=="UNVERIFIED" and proof["paired_pins"]==3)
            verify("exact role uid literal",any(x["reason"]=="missing_physical_pin" and x["role"]=="pcb_live" and
                x["uid"]==UIDS[1] and x["pin"]=="01" and
                x["schematic_page"]==PAGES[1] and x["schematic_component_id"]=="sch-1" for x in proof["coverage"]["issues"]))
            verify("only proved current page and component",proof["coverage"]==dict(total=1,omitted=0,
                issues=[dict(reason="missing_physical_pin",role="pcb_live",uid=UIDS[1],pin="01",
                             schematic_page=PAGES[1],schematic_component_id="sch-1")]))
        elif case=="one_netlist":
            verify("single table no guessed peer",proof["state"]=="UNVERIFIED" and proof["reason"]=="independent_dual_netlists_missing"
                   and "pcb.json" not in on["reads"] and on["diagnose_inputs"][0]["pair_none"])
        elif case=="one_page":
            verify("explicit omitted page gate held",on["json"]["state"]=="HOLD" and proof["state"]=="UNVERIFIED" and
                   proof["reason"]=="independent_native_file_identity_unverified" and "right.esch2" not in on["reads"])
        elif case=="text_only":
            verify("same plain label not component substitute",proof["state"]=="UNVERIFIED" and
                   proof["reason"] in ("distinct_instance_scope_unverified","multipage_operand_unverified") and "paired_pins" not in proof)
        if case=="full":
            normal_off=call(place,case,False,False);normal_on=call(place,case,True,False)
            normal=normal_on["json"].copy();diag=normal.pop(SLOT)
            actual.update(normal_off=normal_off,normal_on=normal_on)
            if keep:keep(place,"ordinary",dict(off=normal_off,on=normal_on))
            verify("full ordinary same gate and reads",normal_off["json"]==normal and normal_off["exit"]==normal_on["exit"]
                   and normal_off["reads"]==normal_on["reads"] and diag==proof)
        after=pins(place)
        # private external diagnostic holder may write a receipt in place;
        # leave the original input set exact, no fixture/test env output.
        if keep:after={k:v for k,v in after.items() if not k.startswith("receipt-")}
        verify(case+" actual original files unchanged",before==after)
        actual["after"]=after;results[case]=actual
    return dict(checks=tests,cases=results)
class P169Multipage(TestCase):
    def test_new_bound_role_fixture(self):
        with TemporaryDirectory() as root:exercise(Path(root),"ordinary",self.assertTrue)
