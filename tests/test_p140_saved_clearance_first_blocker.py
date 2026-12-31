"""New saved-software clearance source tests; not physical, manufacturing or DRC."""
from base64 import b64encode
from hashlib import sha256
import json
from pathlib import Path
import unittest
from unittest.mock import patch
from forgepcb import build_routing, clearance, native_files, native_file_strict, board, pcb_preflight
import test_a24_native_file_pads as fixture
import test_pcb_preflight as pcb_rows

CASES=("valid","hard","old-rule-cut","frame-unit","frame-unbound","rule-layer","native-layer","default")
def digest(raw):return sha256(raw).hexdigest()
def encoded(v):return json.dumps(v,sort_keys=True,separators=(",",":")).encode()
def snap(paths):
    return {k:dict(sha=digest(p.read_bytes()),size=p.stat().st_size,mtime_ns=p.stat().st_mtime_ns,ino=p.stat().st_ino,raw_b64=b64encode(p.read_bytes()).decode()) for k,p in paths.items()}
def spy_stop(*args,**kwargs):raise AssertionError("whole board or real DRC path forbidden")
def new_case(held, mode, reverse=False):
    root, files=held.make_files(library_first=not reverse)
    layer_key=None; layer_line=None
    if mode=="native-layer":
        def wrong(rows):
            nonlocal layer_key
            h,b=next((h,b) for h,b in rows if h.get("type")=="LAYER" and b["layerId"]==1)
            layer_key=board.normalized(h["id"]);b["layerType"]="BOT"
        pcb_rows.edit(files.pcb,"PCB","p-b",wrong)
        layer_line=pcb_rows.location(files.pcb,"p-b",layer_key)
    paths={"entry":files.entry,"page":files.pages[0],"pcb":files.pcb,"identity":root/"independent-identity.json","frame":root/"independent-frame.json","rule":root/"independent-rule.json","evidence":root/"independent-evidence.json"}
    originals=[(paths[k],role,doc) for k,role,doc in (("entry","ENTRY",None),("page","SCHEMATIC","not-opened"),("pcb","PCB","p-b"))]
    identity=dict(format="forgepcb.native-files-identity/1",project_id="p140-independent-"+mode,revision=("second-" if reverse else "first-")+mode,project_name="stage",files=[dict(relative_path=p.relative_to(root).as_posix(),role=role,document_id=doc,sha256=digest(p.read_bytes())) for p,role,doc in originals])
    fp=digest(encoded({r["relative_path"]:r["sha256"] for r in identity["files"]}))
    frame=dict(unit="mm" if mode=="frame-unit" else "mil",width=600,height=450)
    rules=dict(format="forgepcb.native-files-clearance-rules/1",source_id="p140-independent-rule",project_id=identity["project_id"],revision=identity["revision"],native_fingerprint="f"*64 if mode=="old-rule-cut" else fp,
               native_layers={"T":2,"B":1} if mode=="rule-layer" else {"T":1,"B":2},unit="mil",edge=14,clearance=3 if mode=="hard" else 2,diameter=24,drill=12)
    evidence=dict(format="forgepcb.native-files-consumer-evidence/1",project_id=identity["project_id"],revision=identity["revision"],native_fingerprint=fp,editor="4.1.128",frame=None,pin_inventory=None,netlists=None,assembly_intent=None,clearance_rules=dict(source_id=rules["source_id"],sha256=digest(encoded(rules))))
    if mode!="frame-unbound": evidence["board_outline"]=dict(source_id="p140-independent-frame",sha256=digest(encoded(frame)))
    for k,v in (("identity",identity),("frame",frame),("rule",rules),("evidence",evidence)):paths[k].write_bytes(encoded(v))
    before=snap(paths)
    with (patch.object(build_routing,"verify_saved",side_effect=spy_stop),
          patch.object(build_routing,"_saved_clearance",side_effect=spy_stop),
          patch.object(clearance,"verify",side_effect=spy_stop),
          patch.object(pcb_preflight,"preflight",side_effect=spy_stop)):
        if mode=="default":
            # optional paths are unselected: compare actual default observations.
            report=native_files.inspect_retained(files,identity_path=paths["identity"])
            ignored=native_files.inspect_retained(files,identity_path=paths["identity"],board_outline_path=paths["frame"],clearance_rules_path=paths["rule"])
            strict=None;default_equal=report.record()==ignored.record()
        else:
            report=native_files.inspect_retained(files,identity_path=paths["identity"],evidence_path=paths["evidence"],board_outline_path=paths["frame"],
                    clearance_rules_path=paths["rule"],clearance_inputs=True,saved_clearance=True)
            strict=native_file_strict.record(report,required=("clearance-inputs","saved-clearance"))
            default_equal=None
    return dict(mode=mode,raw=report.record(),strict=strict,originals=before,unchanged=before==snap(paths),
                expected_layer_key=layer_key,expected_layer_line=layer_line,default_equal=default_equal)
def lane(result,key):
    return next(d for d in result["strict"]["strict"]["domains"] if d["domain"]==key)
def assessments(r):
    name=r["mode"]; raw=r["raw"]
    checks=[("originals unchanged",r["unchanged"]),("identity matched",raw["identity_state"]=="MATCH")]
    if name=="default":
        return checks+[("unselected default exact",r["default_equal"] and "consumers" not in raw)]
    source=raw["consumers"]["clearance_inputs"]; saved=raw["consumers"]["saved_clearance"]
    a=lane(r,"clearance-inputs"); b=lane(r,"saved-clearance")
    checks += [("scope preserved","drc" in a["outside_scope"] and "manufacturing" in b["outside_scope"]),
               ("input never claims numerical result",not source["clearance_check"]["evaluated"]),
               ("saved check same projection",saved["clearance_check"]==b["clearance_check"])]
    if name in ("valid","hard"):
        checks += [("actual known result",b["state"]==("MATCH" if name=="valid" else "MISMATCH") and saved["clearance_check"]["evaluated"]),
                   ("known source input observed",source["inputs"]["state"]=="OBSERVED" and source["inputs"]["counts"]==dict(lines=2,vias=1)),
                   ("known fixed worst",saved.get("worst_known",{}).get("pair",{}).get("measured_mil")=="2.071067811865")]
    else:
        checks += [("unverified saved",b["state"]=="UNVERIFIED" and not saved["clearance_check"]["evaluated"] and not saved.get("worst_known")),
                   ("source diagnostic exists",bool(b["issues"]))]
        reasons=[row["reason"] for row in b["issues"]]
        needed={"old-rule-cut":"CLEARANCE_RULE_SCOPE_UNVERIFIED","frame-unit":"INDEPENDENT_OUTLINE_UNIT_UNVERIFIED",
                "frame-unbound":"independent_board_outline_binding_required","rule-layer":"CLEARANCE_RULE_LAYER_SCOPE_UNVERIFIED"}
        if name in needed: checks.append(("known blocker",needed[name] in reasons))
        if name=="native-layer":
            checks.append(("native layer refused",source["inputs"]["state"]=="UNVERIFIED" and a["state"]=="UNVERIFIED"))
            first=b["issues"][0]
            checks.append(("true saved layer first",first["reason"]=="LAYER_EVIDENCE" and
                           first.get("line")==r["expected_layer_line"] and
                           first.get("native_object_id")==r["expected_layer_key"]))
    return checks
class P140SavedClearanceFirstBlockerTests(unittest.TestCase):
    def test_new_original_software_readouts(self):
        h=fixture.CapturedPadTests();h.setUp();self.addCleanup(h.doCleanups)
        for name in CASES:
            with self.subTest(case=name):
                result=new_case(h,name)
                for label,ok in assessments(result):
                    self.assertTrue(ok,(name,label,result["strict"]))