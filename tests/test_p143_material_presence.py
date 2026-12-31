"""Own static material-source controls through the existing cold inspect path."""
from pathlib import Path
from hashlib import sha256
from copy import deepcopy
from tempfile import TemporaryDirectory
from contextlib import redirect_stdout, redirect_stderr
from unittest import TestCase
from unittest.mock import patch
import csv, io, json
from forgepcb.__main__ import main
from forgepcb import assembly_reconcile

ROLES=("bom.tsv","positions.tsv","assembly-bom.tsv","assembly-positions.tsv")
ARMS=("mixed","absent-column","all-empty","all-populated","old-cut","wrong-digest","duplicate","unbound-report","missing-table")
PID="p143-test-distinct-material"; PCB="p143-board"; PAGE="p143-page"
ORDER=(5,1,8,3,2,7,4,6); MACHINES={1,2,3,8}
HIDDEN="P143-UNVERIFIED-LITERAL-"; SUPPLIER="P143-SUPPLIER-HIDDEN"
def h(raw):return sha256(raw).hexdigest()
def j(value):return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode("utf-8")
def put(path,raw):
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.open("xb") as f:f.write(raw)
    return path
def record(kind,body,key=None):
    head={"type":kind} if key is None else {"type":kind,"id":key,"ticket":1}
    return j(head)+b"||"+j(body)+b"|\n"
def table(fields,rows):
    text=io.StringIO(newline=""); writer=csv.DictWriter(text,fieldnames=fields,delimiter="\t")
    writer.writeheader();writer.writerows(rows);return text.getvalue().encode("utf-16")
def fixture(root,arm,*,older_report=None):
    native=root/"saved";native.mkdir(parents=True)
    old=arm=="prior"; revision="prior-cut" if old else "held-current"
    raw=dict()
    raw["entry.eprj3"]=j({"name":PID,"format":"folder","profile":{"pcbs":{PCB:{}},"sheets":{PAGE:{}}}})
    raw["page.esch2"]=record("DOCHEAD",dict(docType="SCH_PAGE",uuid=PAGE,client="p143-fictional"))
    board=record("DOCHEAD",dict(docType="PCB",uuid=PCB,client="p143-fictional"))
    parts,places,states,plan,bom,pos=[],{},[],[],{},{}
    fields=["Designator","Value","Footprint","Unique ID","Quantity","Supplier"]
    if arm!="absent-column":fields.append("Supplier Part")
    pf=["Designator","Value","Footprint","Unique ID","Mid X","Mid Y","Layer","Rotation","Pins"]
    for n in range(1,9):
        ref=f"R143{n:02}"
        uid=f"uid-p143-{n:02}"+("-prior" if old and n==1 else "")
        method="machine" if n in MACHINES else "hand"
        value="4700" if n==1 else "5100" if n==2 else str(100+n)
        pkg="PKG-"+str(n)
        x=n*2+(-1 if old and n==1 else 0); y=-n
        board+=record("COMPONENT",dict(x=x,y=y,angle=0,layerId=1,locked=False,attrs={"Designator":ref,"Unique ID":uid}),"anchor-"+str(n))
        parts.append(dict(id=ref,object_id=uid,value=value,pins={"1":"toy-net"},footprint={"name":pkg}))
        places[ref]=[x,y,0];states.append(dict(object_id=uid,state="FIT",installation=method,layer="T"))
        plan.append(dict(object_id=uid,designator=ref,state="FIT",installation=method,included=method=="machine",
                         pose=dict(layer="T",x_nm=x*25400,y_nm=y*25400,rotation_mdeg=0)))
        common={"Designator":ref,"Value":value,"Footprint":pkg,"Unique ID":uid}
        row=common|{"Quantity":"1","Supplier":SUPPLIER}
        if arm!="absent-column":
            if arm=="all-empty":number=""
            elif arm=="all-populated":number=HIDDEN+str(n)
            elif old:number=HIDDEN+"PRIOR-"+str(n)
            else:number=(HIDDEN+"SHARED" if n in (1,2) else HIDDEN+"SAVED-LABEL" if n==8 else "")
            row["Supplier Part"]=number
        bom[n]=row
        pos[n]=common|{"Mid X":f"{x}mil","Mid Y":f"{y}mil","Layer":"T","Rotation":"0","Pins":"1"}
    raw["board.epcb2"]=board
    for name,data in raw.items():put(native/name,data)
    sums={k:h(v) for k,v in raw.items()};fp=h(j(sums))
    ids=(("entry.eprj3","ENTRY",None),("page.esch2","SCHEMATIC",PAGE),("board.epcb2","PCB",PCB))
    identity=dict(format="forgepcb.native-files-identity/1",project_id=PID,project_name=PID,revision=revision,
                  files=[dict(relative_path=n,role=r,document_id=d,sha256=sums[n]) for n,r,d in ids])
    coords=dict(frame="native_top",length_unit="mil",angle_unit="deg");variant="p143-fictitious"
    intent=dict(revision=fp,variant=variant,parts=parts,pcb={"place":places},assembly=dict(revision=fp,variant=variant,coordinates=coords,items=states))
    brows=[bom[n] for n in ORDER]; machine=[bom[n] for n in ORDER if n in MACHINES]
    if arm=="duplicate":brows=brows+[deepcopy(bom[1])]
    tables={k:v for k,v in zip(ROLES,(table(fields,brows),table(pf,list(pos.values())),table(fields,machine),table(pf,[pos[n] for n in range(1,9) if n in MACHINES])),strict=True)}
    report=dict(status="PASS",scope="timer_export_checks",release="REVIEW",fingerprint=fp,
                assembly=dict(source="explicit",revision=fp,variant=variant,coordinates=coords,items=sorted(plan,key=lambda v:v["object_id"])),
                assembly_parts=len(MACHINES),files={k:h(v) for k,v in tables.items()})
    if arm=="wrong-digest":
        changed=[v|{"Supplier Part":HIDDEN+"UNBOUND"} if v["Designator"]=="R14303" else v for v in brows]
        tables["bom.tsv"]=table(fields,changed)
    for name,data in tables.items():put(root/name,data)
    data={"identity.json":j(identity),"intent.json":j(intent),"report.json":j(report)}
    for name,value in data.items():put(root/name,value)
    evidence=dict(format="forgepcb.native-files-consumer-evidence/1",project_id=PID,revision=revision,native_fingerprint=fp,
                  editor="4.1.128",frame=None,pin_inventory=None,netlists=None,
                  assembly_intent=dict(source_id="p143-separate-intent",sha256=h(data["intent.json"])))
    if arm!="unbound-report":
        checksum=h(older_report.read_bytes()) if arm=="old-cut" else h(data["report.json"])
        evidence["verification_report"]=dict(source_id="p143-separate-report",sha256=checksum)
    put(root/"evidence.json",j(evidence))
def pins(root):
    return {p.relative_to(root).as_posix():dict(sha256=h(p.read_bytes()),length=p.stat().st_size,mtime=p.stat().st_mtime_ns,ino=p.stat().st_ino)
            for p in sorted(root.rglob("*")) if p.is_file()}
def arguments(root,arm,required=True):
    table_root=root.parent/"prior" if arm=="old-cut" else root
    opts=(("--entry",root/"saved/entry.eprj3"),("--page",root/"saved/page.esch2"),("--pcb",root/"saved/board.epcb2"),
          ("--identity",root/"identity.json"),("--evidence",root/"evidence.json"),("--assembly-intent",root/"intent.json"),
          ("--verification-report",table_root/"report.json"),("--bom",table_root/"bom.tsv"),("--positions",table_root/"positions.tsv"),
          ("--assembly-bom",table_root/"assembly-bom.tsv"),("--assembly-positions",table_root/"assembly-positions.tsv"))
    args=[v for key,path in opts if not(arm=="missing-table" and key=="--assembly-positions") for v in (key,str(path))]
    if required:args += ["--require","assembly-tables"]
    return args

class MaterialPresence(TestCase):
    def read(self,root,arm,required=True):
        before=pins(root.parent)
        stdout,stderr=io.StringIO(),io.StringIO()
        with redirect_stdout(stdout),redirect_stderr(stderr),patch.object(
                assembly_reconcile,"_read_table",wraps=assembly_reconcile._read_table) as reader:
            code=main(["native-files","inspect",*arguments(root,arm,required)])
        self.assertEqual(stderr.getvalue(),"")
        self.assertEqual(before,pins(root.parent))
        self.assertNotIn(HIDDEN,stdout.getvalue())
        self.assertNotIn(SUPPLIER,stdout.getvalue())
        return code,json.loads(stdout.getvalue()),reader.call_count

    def test_exact_field_absence_empty_and_preserved_unconfirmed_values(self):
        with TemporaryDirectory(prefix="forgepcb-p143-own-") as folder:
            root=Path(folder)
            fixture(root/"prior","prior")
            for arm in ARMS:
                fixture(root/arm,arm,older_report=root/"prior"/"report.json")
            for arm in ARMS:
                with self.subTest(arm=arm):
                    scene=root/arm
                    code,body,parses=self.read(scene,arm)
                    [lane]=body["strict"]["domains"]
                    if arm in ("mixed","absent-column","all-empty","all-populated"):
                        self.assertEqual((code,lane["state"],lane["total"],body["strict"]["summary"]["first"]),(0,"MATCH",0,None))
                        self.assertEqual([(r["rows"],r["expected"],r["binding"]) for r in lane["tables"]],
                                         [(8,8,"MATCH"),(8,8,"MATCH"),(4,4,"MATCH"),(4,4,"MATCH")])
                        self.assertEqual(parses,5 if arm=="mixed" else 4)
                        if arm=="all-populated":
                            self.assertNotIn("procurement_reviews",lane)
                            continue
                        review=lane["procurement_reviews"]
                        m=review["material_presence"]
                        self.assertEqual((m["state"],m["current_procurement"],m["table"],m["field"],m["file"],m["total_rows"]),
                                         ("REFERENCE_ONLY","UNKNOWN","bom.tsv","Supplier Part","bom.tsv/bom.tsv",8))
                        counts={g["kind"]:(g["total"],g["omitted"]) for g in m["groups"]}
                        want={"mixed":{"explicit_empty":(5,1),"field_absent":(0,0),"saved_nonempty_unconfirmed":(3,0)},
                              "all-empty":{"explicit_empty":(8,4),"field_absent":(0,0),"saved_nonempty_unconfirmed":(0,0)},
                              "absent-column":{"explicit_empty":(0,0),"field_absent":(8,4),"saved_nonempty_unconfirmed":(0,0)}}[arm]
                        self.assertEqual(counts,want)
                        first=m["first_missing"]
                        self.assertEqual((first["kind"],first["line"],first["row_line"],first["designator"]),
                                         ("field_absent",1,2,"R14305") if arm=="absent-column" else ("explicit_empty",2,2,"R14305"))
                        if arm=="mixed":
                            self.assertEqual((review["total"],review["omitted"]),(1,0))
                            self.assertEqual(review["items"][0]["locations"],
                                             [{"designator":"R14301","line":3},{"designator":"R14302","line":6}])
                            self.assertEqual(m["groups"][0]["locations"],[
                                {"designator":"R14305","line":2},{"designator":"R14303","line":5},
                                {"designator":"R14307","line":7},{"designator":"R14304","line":8}])
                            self.assertEqual(m["groups"][2]["locations"],[
                                {"designator":"R14301","line":3},{"designator":"R14308","line":4},{"designator":"R14302","line":6}])
                            self.assertEqual(m["groups"][0]["omitted"],1)
                        else:
                            self.assertEqual((review["total"],review["omitted"],review["items"]),(0,0,[]))
                        # Old low-level unselected call remains unchanged.
                        original=json.loads((scene/"intent.json").read_bytes())
                        report=(scene/"report.json").read_bytes()
                        result=assembly_reconcile.reconcile(original,{k:(scene/k).read_bytes() for k in ROLES},
                            expected_fingerprint=original["revision"],report=report,expected_report_sha256=h(report))
                        self.assertEqual(result["status"],"MATCH")
                        self.assertNotIn("material_presence",result)
                    else:
                        self.assertEqual(code,1)
                        want={"old-cut":("MISMATCH","candidate_version_mismatch"),
                              "wrong-digest":("MISMATCH","native_row_mismatch"),
                              "duplicate":("MISMATCH","duplicate_designator"),
                              "unbound-report":("UNVERIFIED","missing_report_binding"),
                              "missing-table":("UNVERIFIED","missing_table")}[arm]
                        self.assertEqual((lane["state"],body["strict"]["summary"]["first"]["reason"]),want)
                        self.assertNotIn("procurement_reviews",json.dumps(body))
            code,default,reads=self.read(root/"mixed","mixed",False)
            self.assertEqual((code,reads),(0,0))
            self.assertNotIn("procurement_reviews",json.dumps(default))
