"""Pure synthetic independently held workbook windows; no actual authority."""
from dataclasses import asdict,replace
from hashlib import sha256
from io import BytesIO
from zipfile import ZipFile
import json
from unittest import TestCase,mock
from decimal import Decimal
import xml.etree.ElementTree as ET
from forgepcb import assembly_cut as cut,assembly_workbook as wb,assembly_window_contract as window
from test_assembly_window_contract import inputs,bind
from test_assembly_workbook import bom,bom_row,pnp,pnp_row,workbook,MISSING,BLANK,WORKBOOK_ROW,cell,N

CASES=("valid","blank","missing","unit","header","bom_qty","pnp_repeat",
       "missing_artifact","wrong_role","digest_mismatch","journal_mismatch")
REASONS={"blank":"missing position in mm","missing":"missing position in mm",
         "unit":"coordinate is not an mm literal of at most three decimals",
         "header":"BOM/PNP header unsupported, reordered, duplicated or missing",
         "bom_qty":"BOM quantity does not equal explicit designators",
         "pnp_repeat":"repeated or case-conflicting designator: R42"}

def digest(value):
    return sha256(value).hexdigest()
def fingerprints(files,art,journal):
    return {"files":{k:(len(v),digest(v)) for k,v in files.items()},
            "artifacts":{k:(len(v),digest(v)) for k,v in art.items()},"journal":(len(journal),digest(journal))}
def raw_cell(raw,address):
    with ZipFile(BytesIO(raw)) as z: data=z.read(WORKBOOK_ROW)
    tree=ET.fromstring(data)
    node=cell(tree,address)
    return {"address":address,"present":node is not None,
            "kind":None if node is None else node.get("t","n"),
            "text":None if node is None else "".join(node.itertext()),"xml_sha256":digest(data)}
def construct(case):
    h,r,files,art=inputs()
    h=replace(h,copy_entry_path="/tmp/p160-owned-"+case+"/"+r.inventory.entry)
    art=art.copy()
    # New independently constructed literal workbook rows, not a previous result.
    row=list(pnp_row(face="B",angle=270));row[3:7]=["4.250mm","-2.125mm","1.270mm","-2.540mm"]
    if case=="blank":row[5]=BLANK
    if case=="missing":row[5]=MISSING
    if case=="unit":row[7]="7.125mil"
    if case in ("blank","missing","unit"):art["PNP"]=pnp(tuple(row))
    elif case=="header":art["PNP"]=workbook((*wb.PNP_HEAD[:5],"Alien Coord",*wb.PNP_HEAD[6:]),(tuple(row),))
    elif case=="bom_qty":art["BOM"]=bom(bom_row(),bom_row(2,2,"R73"))
    elif case=="pnp_repeat":art["PNP"]=pnp(tuple(row),tuple(row))
    held,journal=bind(h,art)
    if case=="missing_artifact":art={k:v for k,v in art.items() if k!="PNP"}
    elif case=="wrong_role":held=replace(held,artifact_roles=tuple(replace(s,name="PNP_PREVIOUS") if s.name=="PNP" else s for s in held.artifact_roles))
    elif case=="digest_mismatch":art={**art,"PNP":pnp(tuple(row[:7]+["7.125mil"]+row[8:]))}
    elif case=="journal_mismatch":journal+=b" "
    return held,r,files,art,journal

def caught(fn):
    try:return {"result":fn(),"error":None}
    except (wb.WorkbookError,cut.CutMismatch) as e:
        return {"result":None,"error":dict(type=type(e).__name__,text=str(e),args=e.args)}

def observe(case,h,r,files,art,journal,verify):
    before=fingerprints(files,art,journal)
    with (mock.patch.object(wb,"parse_bom",wraps=wb.parse_bom) as br,
          mock.patch.object(wb,"parse_pick_place",wraps=wb.parse_pick_place) as pr):
        actual=caught(lambda:window.review_single_window(h,r,files=files,artifacts=art,journal=journal))
        calls={"bom":br.call_count,"pnp":pr.call_count}
    data=dict(bound=actual,parse_counts=calls,before=before)
    if case=="valid":
        result=actual["result"]
        verify("valid reference only",actual["error"] is None and result["status"]=="REFERENCE_ONLY" and
               result["cut_binding"]=="MATCH_INDEPENDENT_WINDOW_ARTIFACTS")
        verify("valid no authority",all(result[name] is False for name in ("live_grant","engineering_approval","authorizes_write","authorizes_release"))
               and result["physical_identity"]==result["procurement_identity"]=="UNVERIFIED")
        verify("valid no coordinate conflict",result["placement"]["coordinate_conflicts"]==[])
    elif case in REASONS:
        role="BOM" if case=="bom_qty" else "PNP"
        parser=wb.parse_bom if role=="BOM" else wb.parse_pick_place
        direct=caught(lambda:parser(art[role]))
        scope={k:files[k] for k in {r.inventory.entry,*(d.path for d in r.inventory.documents)}}
        ordinary=caught(lambda:wb.compare_workbook_references(r,h.requested,scope,h.session,(art["PRE_SCH"],art["PRE_PCB"]),
                                                               bom_raw=art["BOM"],pnp_raw=art["PNP"]))
        data.update(direct=direct,ordinary=ordinary)
        why=REASONS[case]
        verify(case+" old direct exact type text args",direct["error"]==dict(type="WorkbookError",text=why,args=(why,)))
        verify(case+" old ordinary exact",ordinary["error"]==direct["error"])
        expected=why+ (f" [role={role}, row=3]" if case in ("bom_qty","pnp_repeat") else "")
        if case in ("blank","missing","unit"):
            column,address=("Pad X","H2") if case=="unit" else ("Ref X","F2")
            expected=why+f" [role=PNP, row=2, column={column}, cell={address}]"
        verify(case+" bound exception intact",actual["error"]==dict(type="WorkbookError",text=expected,args=(expected,)))
        verify(case+" triggered genuine parser",calls["bom"]==1 and calls["pnp"]==(0 if case=="bom_qty" else 1))
        if case in ("blank","missing","unit","header"):
            address="H2" if case=="unit" else "F2"
            source=raw_cell(art["PNP"],address)
            header=raw_cell(art["PNP"],address[0]+"1")
            data.update(source=source,header=header)
            verify(case+" independent header",header["text"]==("Alien Coord" if case=="header" else "Pad X" if case=="unit" else "Ref X"))
            if case=="blank":verify("actual blank cell",source["present"] and source["text"]=="")
            if case=="missing":verify("actual missing cell",not source["present"] and source["text"] is None)
            if case=="unit":verify("actual unsupported literal",source["text"]=="7.125mil")
    else:
        verify(case+" no parser invocation",calls=={"bom":0,"pnp":0})
        err=actual["error"]
        expected={"missing_artifact":"missing independently retained artifacts: PNP",
                  "wrong_role":"wrong retained export roles; missing independently retained workbook roles: PNP",
                  "digest_mismatch":"single-window role digest mismatch: PNP",
                  "journal_mismatch":"independent window journal digest mismatch"}[case]
        verify(case+" structural refusal",err is not None and err["text"]==expected and err["args"]==(expected,))
        verify(case+" no rejected contents or coordinate",all(x not in err["text"] for x in ("7.125mil","Ref X","Pad X","row=","column=","F2","H2")))
    after=fingerprints(files,art,journal)
    verify(case+" original byte pins unchanged",before==after)
    data["after"]=after
    return data

def exercise(check,retain=None):
    checks=[];actual={}
    def verify(label,ok):
        checks.append(dict(label=label,ok=bool(ok)));check(bool(ok),label)
    for case in CASES:
        h,r,files,art,journal=construct(case)
        if retain:retain(case,h,r,files,art,journal)
        actual[case]=observe(case,h,r,files,art,journal,verify)
    return dict(checks=checks,cases=actual)

class P160Coordinates(TestCase):
    def test_independently_bound_coordinate_refusal(self):
        exercise(self.assertTrue)
