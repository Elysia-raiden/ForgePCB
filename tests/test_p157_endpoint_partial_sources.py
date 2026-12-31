"""Independent strictly private synthetic saved-file crosscheck fixtures."""
from contextlib import redirect_stdout, redirect_stderr
from dataclasses import asdict, replace
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from forgepcb import board, native_files, native_file_pads, native_file_endpoints
from forgepcb import native_file_endpoint_pad_compare as cross
from forgepcb.__main__ import main
import test_a24_native_file_pads as helper
import test_pcb_preflight as raw

CASES=("full","board_only","library_only","local_diff","alias","wrong_cut")
PIN="001"
SIBLING="1"
LIB=raw.BOTTOM
LOCAL="e6"

def pins(root):
    return {str(p.relative_to(root)): dict(sha256=sha256(p.read_bytes()).hexdigest(),
        size=p.stat().st_size,mtime_ns=p.stat().st_mtime_ns,inode=p.stat().st_ino)
        for p in sorted(root.rglob("*")) if p.is_file()}

def rows(pcb,owner):
    doc=None; board_rows=[]; lib_rows=[]
    for line_no,line in enumerate(pcb.read_bytes().splitlines(),1):
        h,sep,b=line.partition(b"||"); head=json.loads(h); payload=json.loads(b[:-1]) if b[:-1] else None
        kind=head["type"]
        if kind=="DOCHEAD":
            doc=payload["uuid"]
        elif doc=="p-b" and kind=="PAD_NET":
            key=json.loads(head["id"])
            if key[1]==owner:
                board_rows.append(dict(line=line_no,doc=doc,kind=kind,object_id=board.normalized(head["id"]),pin=key[2],local=key[3],net=payload["padNet"]))
        elif doc==LIB and kind=="PAD":
            lib_rows.append(dict(line=line_no,doc=doc,kind=kind,object_id=head["id"],pin=payload["num"],local=head["id"]))
    return {"board":board_rows,"library":lib_rows}

def make(root,tag,case):
    root.mkdir()
    scene=helper.CapturedPadTests()
    scene.setUp()
    try:
        previous,original=scene.make_files(library_first=(case not in ("library_only","alias")),saved_ids=True)
        uid="p157-"+tag+"-"+case+"-uid"; owner="local:"+uid
        entry=root/"entry.eprj3"; page=root/"not-opened.esch2"; pcb=root/"pcb/generated.epcb2"
        pcb.parent.mkdir()
        entry.write_bytes(original.entry.read_bytes())
        page.write_bytes(original.pages[0].read_bytes())
        pcb.write_bytes(original.pcb.read_bytes().replace(b"uid-b",uid.encode()))
    finally:
        scene.doCleanups()
    def board_edit(records):
        index, (h,b)=next((i,(h,b)) for i,(h,b) in enumerate(records) if h["type"]=="PAD_NET" and
                            json.loads(h["id"])[1:]==[owner,"01",LOCAL])
        if case=="library_only":
            del records[index]
        else:
            records[index]=h|{"id":json.dumps(["PAD_NET",owner,PIN,LOCAL])},b
    raw.edit(pcb,"PCB","p-b",board_edit)
    def library_edit(records):
        index,(h,b)=next((i,(h,b)) for i,(h,b) in enumerate(records) if h["type"]=="PAD" and h["id"]==LOCAL)
        if case=="board_only":
            del records[index]
        else:
            records[index]=(h|{"id":"e157-local"} if case=="local_diff" else h,
                           b|{"num":"01" if case=="alias" else PIN})
    raw.edit(pcb,"FOOTPRINT",LIB,library_edit)
    files=native_files.NativeFileSet(entry,(page,),pcb)
    members=tuple(native_files.ExpectedNativeFile(p.relative_to(root).as_posix(),role,doc,sha256(p.read_bytes()).hexdigest())
                  for p,role,doc in ((entry,"ENTRY",None),(page,"SCHEMATIC","not-opened"),(pcb,"PCB","p-b")))
    ident=native_files.NativeFileIdentity("p157-"+tag+"-"+case,"fixture-1","stage",members)
    actualrows=rows(pcb,owner)
    provided=ident
    if case=="wrong_cut":
        provided=replace(ident,files=(*ident.files[:2],replace(ident.files[2],sha256="0"*64)))
    identity=root/"identity.json"
    identity.write_text(json.dumps({"format":native_files.IDENTITY_FORMAT,**asdict(provided)}),encoding="utf8")
    return files,ident,provided,identity,owner,actualrows

def call(files,identity,required):
    args=["native-files","inspect","--entry",str(files.entry),"--page",str(files.pages[0]),"--pcb",str(files.pcb),"--identity",str(identity)]
    if required:args.extend(("--require","endpoint-pad-crosscheck"))
    out=StringIO();err=StringIO()
    with redirect_stdout(out),redirect_stderr(err):
        code=main(args)
    return dict(argv=args,exit=code,stdout=out.getvalue(),stderr=err.getvalue(),json=json.loads(out.getvalue()))

def exercise(root,tag,check):
    results={}; checks=[]
    def verify(label,ok):
        checks.append({"label":label,"ok":bool(ok)})
        check(bool(ok),label)
    for case in CASES:
        place=root/case
        files,identity,provided,idpath,owner,original=make(place,tag,case)
        before=pins(place)
        provided_report,snapshot=native_files._inspect(files,expected=provided)
        strict=call(files,idpath,True)
        default=call(files,idpath,False)
        domain,=strict["json"]["strict"]["domains"]
        verify(case+" strict selected only",domain["domain"]=="endpoint-pad-crosscheck")
        verify(case+" stderr empty",not strict["stderr"] and not default["stderr"])
        verify(case+" physical outside","physical_connectivity" in domain["outside_scope"] and "manufacturing" in domain["outside_scope"])
        verify(case+" default not selected","strict" not in default["json"])
        row_board=[r for r in original["board"] if r["pin"]==PIN]
        row_lib=[r for r in original["library"] if r["pin"]==PIN]
        verify(case+" explicit board member",len(row_board)==(0 if case=="library_only" else 1))
        verify(case+" explicit lib member",len(row_lib)==(0 if case in ("board_only","alias") else 1))
        verify(case+" sibling independent",len([r for r in original["board"] if r["pin"]==SIBLING])==1 and
               len([r for r in original["library"] if r["pin"]==SIBLING])==1)
        item=dict(owner=owner,original=original,actual_identity=asdict(identity),submitted_identity=asdict(provided),
                  strict=strict,default=default,capture_identity=provided_report.identity_state)
        if case=="wrong_cut":
            verify("wrong cut held",provided_report.identity_state!="MATCH" and strict["exit"]!=0 and domain["state"]=="UNVERIFIED")
        else:
            verify(case+" current captured",provided_report.identity_state=="MATCH" and snapshot is not None)
            saved=native_file_endpoints.read_saved_pcb_endpoints(snapshot)
            embedded=native_file_pads.inspect(snapshot,partial_assignments=True)
            actual=cross.compare(snapshot,embedded)
            item.update(saved=saved,embedded=embedded,compare=actual)
            verify(case+" same strict direct state",domain["state"]==actual["state"] and domain["coverage"]==actual["counts"])
            if case=="full":
                verify("full match",strict["exit"]==0 and actual["state"]=="MATCH" and actual["counts"]["matched"]==8)
                member=next(r for r in saved["items"] if r["owner_id"]==owner and r["pin"]==PIN)
                emb=next(r for r in embedded["assignments"]["items"] if r["owner_id"]==owner and r["pin"]==PIN)
                verify("positive exact literal original source",member["pad_net_source"]["line"]==row_board[0]["line"] and
                       emb["pad_source"]["line"]==row_lib[0]["line"] and emb["pin"]==PIN and member["local_pad_id"]==LOCAL)
                changed=[r|{"pcb_pad_net":"$synthetic-comparator-disagreement"} if r["owner_id"]==owner and r["pin"]==PIN else r for r in embedded["assignments"]["items"]]
                synthetic=embedded|{"assignments":embedded["assignments"]|{"items":changed}}
                hard=cross.compare(snapshot,synthetic)
                item["synthetic_comparator_only"]=hard
                verify("synthetic boundary hard mismatch",hard["state"]=="MISMATCH" and hard["counts"]["mismatched"]==1)
                mism=[r for r in hard["issues"] if r["state"]=="MISMATCH"]
                verify("synthetic exact owner/literal/field",len(mism)==1 and (mism[0]["owner_id"],mism[0]["pin"],mism[0]["field"])==(owner,PIN,"pcb_pad_net"))
            else:
                verify(case+" held literal not match",strict["exit"]==1 and actual["state"]=="UNVERIFIED" and
                       actual["counts"]["mismatched"]==0)
                if case=="local_diff":
                    verify("two actual local literals conflict",row_board[0]["local"]!=row_lib[0]["local"] and row_board[0]["pin"]==row_lib[0]["pin"]==PIN)
                if case=="library_only":
                    verify("library own exact pin remains",row_lib[0]["local"]==LOCAL and actual["counts"]["matched"]==7)
                    gap=actual["issues"][0]
                    verify("library only existing exact related location",gap["related_locator"]["line"]==row_lib[0]["line"]
                           and gap["comparison"]=={"saved_endpoint":None,"embedded_pad":None})
                if case in ("board_only","local_diff","alias"):
                    gap=actual["issues"][0]; operand=gap["comparison"]["saved_endpoint"]
                    verify(case+" exact saved operand",gap["owner_id"]==owner and gap["pin"]==PIN and operand is not None
                           and operand["owner_id"]==owner and operand["pin"]==PIN and operand["local_pad_id"]==LOCAL
                           and operand["pad_net_source"]["line"]==row_board[0]["line"] and operand["pcb_pad_net"]=="B")
                    verify(case+" missing full embedded operand",gap["comparison"]["embedded_pad"] is None)
                    if case=="local_diff":
                        verify("exact footprint conflicting literal only",gap["related_locator"]["line"]==row_lib[0]["line"]
                               and gap["related_locator"]["object_id"]==row_lib[0]["local"])
                    else:
                        verify(case+" no guessed library pointer","related_locator" not in gap)
        after=pins(place)
        verify(case+" files preserved",before==after)
        item["before"]=before;item["after"]=after;results[case]=item
    return dict(cases=results,checks=checks)

class P157EndpointPartial(unittest.TestCase):
    def test_new_owned_partial_sources(self):
        with TemporaryDirectory() as root:
            exercise(Path(root),"ordinary",self.assertTrue)
