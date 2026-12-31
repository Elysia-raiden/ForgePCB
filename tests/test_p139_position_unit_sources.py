"""New, static synthetic inputs for the selected read-only position table lane.

No original scene, publication, real editor, export or external tool is used.
"""
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path
from hashlib import sha256
from tempfile import TemporaryDirectory
from unittest import TestCase
from copy import deepcopy
import csv, io, json
from forgepcb.__main__ import main

ROLES = ("bom.tsv", "positions.tsv", "assembly-bom.tsv", "assembly-positions.tsv")
ARMS = ("valid", "unknown-table-unit", "missing-design-unit", "wrong-design-frame", "wrong-design-angle", "wrong-face", "old-report", "old-observation", "missing-table-y", "unknown-rotation", "unbound-table", "missing-coordinates")
COORDS = dict(frame="native_top", length_unit="mil", angle_unit="deg")
EDITOR = "4.1.128"
PID = "p139-test-owned-distinct"
PCB = "p139-board"
PAGE = "p139-page"
SPEC = (("J139", "uid-test-00139", "V1", "PKG-J", "machine", "B"), ("R139", "uid-test-139", "V2", "PKG-R", "hand", "T"))
def h(data): return sha256(data).hexdigest()
def j(value): return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
def put(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as f: f.write(data)
    return path
def record(k, b, key=None):
    header={"type":k} if key is None else {"type":k,"id":json.dumps(key) if type(key) is list else key,"ticket":1}
    return j(header)+b"||"+j(b)+b"|\n"
def table(fields, rows):
    s=io.StringIO(newline=""); w=csv.DictWriter(s,fieldnames=fields,delimiter="\t")
    w.writeheader(); w.writerows(rows); return s.getvalue().encode("utf-16")
def seal(body, fingerprint):
    # Synthetic producer format, not authentication or real export.
    marker=dict(fingerprint=fingerprint,editor=EDITOR,schema=1)
    return marker|{"sha256": h(j([marker,body["value"]]))}
def fixture(root, arm):
    native=root/"saved"; native.mkdir(parents=True)
    raw={
        "entry.eprj3": j({"name":PID,"format":"folder","profile":{"pcbs":{PCB:{}},"sheets":{PAGE:{}}}}),
        "page.esch2": record("DOCHEAD",{"docType":"SCH_PAGE","uuid":PAGE,"client":"p139-fixture"}),
        "board.epcb2": record("DOCHEAD",{"docType":"PCB","uuid":PCB,"client":"p139-fixture"})
    }
    board=raw["board.epcb2"]
    board+=record("CANVAS",dict(originX=500,originY=200,unit="mm"),"CANVAS")
    for layer,role,order in ((1,"TOP",0),(2,"BOTTOM",2)):
        board+=record("LAYER",dict(layerId=layer,layerType=role,use=True),["LAYER",layer])
        board+=record("LAYER_PHYS",dict(zIndex=order),["LAYER_PHYS",layer])
    parts, places, states, plan, bom, pos, mb, mp, obs, netparts=[],{},[],[],[],[],[],[],[],{}
    for i,(ref,uid,value,pkg,method,face) in enumerate(SPEC):
        layer=1 if face=="T" else 2
        row=dict(x=125,y=-40.5,angle=270,layerId=layer,locked=(face=="B"),attrs={"Designator":ref,"Unique ID":uid})
        board+=record("COMPONENT",row,"component-"+str(i))
        parts.append({"id":ref,"object_id":uid,"value":value,"pins":{"1":"synthetic-net"},"footprint":{"name":pkg}})
        places[ref]=[125,-40.5,270]
        states.append(dict(object_id=uid,state="FIT",installation=method,layer=face))
        plan.append(dict(object_id=uid,designator=ref,state="FIT",installation=method,included=(method=="machine"),pose=dict(layer=face,x_nm=3175000,y_nm=-1028700,rotation_mdeg=270000)))
        common={"Designator":ref,"Value":value,"Footprint":pkg,"Unique ID":uid}
        b=common|{"Quantity":"1"}
        q=common|{"Mid X":"3.175mm","Mid Y":"-40.5mil","Layer":face,"Rotation":"-90","Pins":"1"}
        if ref=="J139" and arm=="unknown-table-unit": q["Mid X"]="3.175furlong"
        if ref=="J139" and arm=="missing-table-y": q["Mid Y"]="-40.5"
        if ref=="J139" and arm=="unknown-rotation": q["Rotation"]="-90radians"
        if ref=="J139" and arm=="unbound-table": q["Mid X"]="3.175furlong"
        if ref=="J139" and arm=="wrong-face": q["Layer"]="T"
        bom.append(b); pos.append(q)
        if method=="machine": mb.append(b); mp.append(q)
        obs.append(dict(ref=ref,object_id=uid,x=125,y=-40.5,angle=270,layer=layer,locked=(face=="B")))
        netparts[ref]=dict(props={"Designator":ref,"Unique ID":uid},pinInfoMap={"1":{"number":"1","net":"synthetic-net"}})
    raw["board.epcb2"]=board
    for n,v in raw.items(): put(native/n,v)
    sums={k:h(v) for k,v in raw.items()}; fingerprint=h(j(sums))
    identities=(("entry.eprj3","ENTRY",None),("page.esch2","SCHEMATIC",PAGE),("board.epcb2","PCB",PCB))
    identity=dict(format="forgepcb.native-files-identity/1",project_id=PID,project_name=PID,revision="held-current",files=[dict(relative_path=n,role=r,document_id=d,sha256=sums[n]) for n,r,d in identities])
    variant="p139-fictional"
    intent=dict(revision=fingerprint,variant=variant,parts=parts,pcb={"place":places},assembly=dict(revision=fingerprint,variant=variant,coordinates=deepcopy(COORDS),items=states))
    if arm=="missing-design-unit": del intent["assembly"]["coordinates"]["length_unit"]
    if arm=="wrong-design-frame": intent["assembly"]["coordinates"]["frame"]="bottom_view"
    if arm=="missing-coordinates": del intent["assembly"]["coordinates"]
    if arm=="wrong-design-angle": intent["assembly"]["coordinates"]["angle_unit"]="radians"
    bf=["Designator","Value","Footprint","Unique ID","Quantity"]
    pf=["Designator","Value","Footprint","Unique ID","Mid X","Mid Y","Layer","Rotation","Pins"]
    tables={k:table(fields,rows) for k,fields,rows in zip(ROLES,(bf,pf,bf,pf),(bom,pos,mb,mp),strict=True)}
    for k,v in tables.items(): put(root/k,v)
    report=dict(status="PASS",scope="timer_export_checks",release="REVIEW",fingerprint=("a"*64 if arm=="old-report" else fingerprint),
                assembly=dict(source="explicit",revision=fingerprint,variant=variant,coordinates=deepcopy(COORDS),items=sorted(plan,key=lambda v:v["object_id"])),assembly_parts=1,files={k:h(v) for k,v in tables.items()})
    side=dict(projectId=PID,version="2.0.0",components=netparts)
    observations=dict(ok=True,value=dict(sch=side,pcb=deepcopy(side),poses=obs))
    observations["forgepcb"]=seal(observations,"b"*64 if arm=="old-observation" else fingerprint)
    data={"identity.json":j(identity),"intent.json":j(intent),"report.json":j(report),"observations.json":j(observations)}
    if arm=="unbound-table":
        report["files"]["positions.tsv"]="a"*64
        data["report.json"]=j(report)
    for k,v in data.items(): put(root/k,v)
    evidence=dict(format="forgepcb.native-files-consumer-evidence/1",project_id=PID,revision="held-current",native_fingerprint=fingerprint,editor=EDITOR,frame=None,pin_inventory=None,netlists=None)
    for label,name in (("assembly_intent","intent.json"),("verification_report","report.json"),("pose_observation","observations.json")):
        evidence[label]=dict(source_id="p139-separate-synthetic-"+label,sha256=h(data[name]))
    put(root/"evidence.json",j(evidence))
def pins(root):
    return {p.relative_to(root).as_posix():dict(sha256=h(p.read_bytes()),length=p.stat().st_size,mtime=p.stat().st_mtime_ns,ino=p.stat().st_ino) for p in sorted(root.rglob("*")) if p.is_file()}
def arguments(root, required=True):
    opts=(("--entry","saved/entry.eprj3"),("--page","saved/page.esch2"),("--pcb","saved/board.epcb2"),("--identity","identity.json"),("--evidence","evidence.json"),("--assembly-intent","intent.json"),("--pose-observation","observations.json"),("--verification-report","report.json"),("--bom","bom.tsv"),("--positions","positions.tsv"),("--assembly-bom","assembly-bom.tsv"),("--assembly-positions","assembly-positions.tsv"))
    args=[a for flag,name in opts for a in (flag,str(root/name))]
    if required: args += ["--require","saved-position-tables"]
    return args

class PositionUnitSources(TestCase):
    def invoke(self, root, required=True):
        before=pins(root)
        stdout,stderr=io.StringIO(),io.StringIO()
        with redirect_stdout(stdout),redirect_stderr(stderr):
            code=main(["native-files","inspect",*arguments(root,required)])
        self.assertEqual(stderr.getvalue(),"")
        self.assertEqual(pins(root),before)
        return code,json.loads(stdout.getvalue())

    def test_selected_same_cut_and_precise_refusals(self):
        with TemporaryDirectory(prefix="forgepcb-p139-own-") as d:
            root=Path(d)
            for arm in ARMS:
                with self.subTest(arm=arm):
                    scene=root/arm
                    fixture(scene,arm)
                    code,body=self.invoke(scene)
                    [lane]=body["strict"]["domains"]
                    issues=lane["issues"]
                    first=body["strict"]["summary"]["first"]
                    self.assertEqual(body["identity_state"],"MATCH")
                    self.assertIn("manufacturing",lane["outside_scope"])
                    if arm=="valid":
                        self.assertEqual((code,lane["state"],lane["native_status"]),(0,"MATCH","BOUND"))
                        self.assertEqual([r["rows"] for r in lane["tables"]],[2,2,1,1])
                        self.assertIsNone(first)
                        default_code,default=self.invoke(scene,False)
                        self.assertEqual(default_code,0)
                        self.assertNotIn("strict",default)
                    elif arm in ("missing-design-unit","wrong-design-frame","wrong-design-angle","missing-coordinates"):
                        expected={"missing-design-unit":"assembly_coordinate_length_unit_missing","wrong-design-frame":"assembly_coordinate_frame_unverified","wrong-design-angle":"assembly_coordinate_angle_unit_unverified","missing-coordinates":"assembly_coordinate_contract_unverified"}[arm]
                        self.assertEqual((code,lane["state"],lane["native_status"],lane["tables"]),(1,"UNVERIFIED","UNKNOWN",[]))
                        self.assertEqual((first["reason"],first["input"],first["file"]),("invalid_assembly_intent","design","assembly_intent/intent.json"))
                        found=[r for r in issues if r["reason"]==expected]
                        self.assertEqual([(r["input"],r["file"],r["state"]) for r in found],[("design","assembly_intent/intent.json","UNVERIFIED")])
                    elif arm in ("unknown-table-unit","missing-table-y","unknown-rotation","wrong-face"):
                        field={"unknown-table-unit":"x_nm","missing-table-y":"y_nm","unknown-rotation":"rotation_mdeg","wrong-face":"layer"}[arm]
                        self.assertEqual((code,lane["state"],lane["native_status"]),(1,"MISMATCH","BOUND"))
                        self.assertEqual(first["reason"],"layer_mismatch" if arm=="wrong-face" else "invalid_pose")
                        found=[r for r in issues if "comparison" in r]
                        self.assertEqual([r["input"] for r in found],["positions.tsv","assembly-positions.tsv"])
                        for row in found:
                            c=row["comparison"]
                            self.assertEqual((row["object_id"],row["line"],c["saved"]["locator"],c["fields"]),("uid-test-00139",2,"board.epcb2:7",[field]))
                    elif arm=="old-report":
                        self.assertEqual((code,lane["state"],lane["native_status"],first["reason"]),(1,"MISMATCH","UNKNOWN","candidate_version_mismatch"))
                        self.assertEqual(lane["tables"],[])
                    elif arm=="old-observation":
                        self.assertEqual((code,lane["state"],lane["native_status"],first["reason"]),(1,"UNVERIFIED","UNKNOWN","native_pose_observation_cut_or_project_unverified"))
                    elif arm=="unbound-table":
                        self.assertEqual((code,lane["state"]),(1,"MISMATCH"))
                        self.assertTrue(any(r["reason"]=="table_digest_mismatch" and r["input"]=="positions.tsv" for r in issues))
                        self.assertFalse(any(r["input"]=="positions.tsv" and r.get("comparison",{}).get("fields") for r in issues))
                    else:
                        self.fail("unknown test arm")
