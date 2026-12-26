"""Only retained clearance rule input admission on original A22 synthetic snapshot roles."""
from dataclasses import replace
from fractions import Fraction
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
import json

from forgepcb.native_file_clearance_rules import PinnedClearanceRules, ClearanceThresholds, read_rules
from forgepcb.native_file_consumers import project_saved_clearance
from test_a22_native_file_endpoints import NativeFileEndpointsTests as _A22


class RuleCutTests(TestCase):
    FP="89703535eef8b2177c51a8ae29a5a786f670fe915b15bb72c01ced508a4f7047"
    ID="rules-cut-exclusive-A267"
    FILE="rules-cut.json"

    def setUp(self):
        t=TemporaryDirectory();self.addCleanup(t.cleanup)
        f=_A22();f.root=Path(t.name)
        self.snapshot,fp=f.capture();self.assertEqual(fp,self.FP)
        s=self.snapshot;by_path={row.relative_path:row for row in (s.entry,*s.pages,s.pcb)}
        self.records={"E":by_path["入口 .eprj3"],"A":by_path["页 added.esch2"],"P":by_path["页 p.esch2"],"B":by_path["图 .epcb2"]}
        self.assertEqual([self.records[x].role for x in ("E","A","P","B")],["ENTRY","SCHEMATIC","SCHEMATIC","PCB"])
        self.raw=json.dumps({"format":"forgepcb.native-files-clearance-rules/1","source_id":self.ID,"project_id":"测试::工程",
                            "revision":"r1","native_fingerprint":self.FP,"unit":"mil","native_layers":{"T":1,"B":2},
                            "edge":8,"clearance":0,"diameter":24,"drill":11},ensure_ascii=False).encode()
        self.sha=sha256(self.raw).hexdigest()
        self.rule=PinnedClearanceRules(self.ID,self.FILE,self.raw,self.sha,"测试::工程","r1",self.FP)
        self.disk={row.relative_path:(f.root/row.relative_path).read_bytes() for row in self.records.values()}
        self.root=f.root

    def metadata(self):
        return {"format":"forgepcb.native-files-consumer-evidence/1","project_id":"测试::工程","revision":"r1","native_fingerprint":self.FP,
                "editor":"4.1.128","frame":None,"pin_inventory":None,"netlists":None,"assembly_intent":None,
                "clearance_rules":{"source_id":self.ID,"sha256":self.sha}}

    def slots(self,names):
        a,b,c,d=[self.records[x] for x in names]
        return replace(self.snapshot,entry=a,pages=(b,c),pcb=d)

    def both(self,s,supplied,metadata=None,gap=None):
        e=self.metadata() if metadata is None else metadata
        self.assertNotIn("board_outline",e)
        self.assertNotIn("copper_terminals",e)
        a=read_rules(s,supplied=supplied)
        b=project_saved_clearance(s,raw=json.dumps(e,ensure_ascii=False).encode(),outline=("outline.json",b"{}"),
                                  rule=(supplied.locator,supplied.data) if supplied is not None else None,rule_gap=gap)
        self.assertEqual(b["clearance_check"],{"state":"UNVERIFIED","evaluated":False})
        self.assertEqual({p:(self.root/p).read_bytes() for p in self.disk},self.disk)
        return a,b

    def proof(self,kind):
        if kind=="bound":
            return {"state":"BOUND","scope":"retained_two_layer_clearance_rules_only",
                    "thresholds_mil":{"edge":"8","clearance":"0","diameter":"24","drill":"11"},"native_layers":{"T":1,"B":2},
                    "source":{"source_id":self.ID,"project_id":"测试::工程","revision":"r1","native_fingerprint":self.FP,
                              "locator":self.FILE,"sha256":self.sha},"issues":[]}
        code,reason,file={
            "cut":("NATIVE_FILE_CUT_UNVERIFIED","捕获文件与独立同版清单不符",None),
            "missing":("INDEPENDENT_CLEARANCE_RULES_MISSING","缺独立留存的净距规则",None),
            "identity":("INDEPENDENT_NATIVE_IDENTITY_REQUIRED","缺独立固定的保存文件版本",None),
            "digest":("CLEARANCE_RULE_DIGEST_UNVERIFIED","规则原件与独立留存摘要不符",self.FILE)}[kind]
        return {"state":"UNVERIFIED","scope":"retained_two_layer_clearance_rules_only","thresholds_mil":None,"native_layers":None,"source":None,
                "issues":[{"state":"UNVERIFIED","code":code,"reason":reason,"input":"clearance_rules","file":file,
                           "location":{"path":file,"line":None,"object_id":None},"next_step":"select_same_cut_clearance_rules"}]}

    def assert_direct(self,a,kind):
        wanted=ClearanceThresholds(Fraction(8),Fraction(0),Fraction(24),Fraction(11),(("T",1),("B",2))) if kind=="bound" else None
        self.assertEqual(a,(wanted,self.proof(kind)))

    def assert_outer(self,b,kind):
        if kind in ("scope","binding","gap","competition"):
            code,input,file={
                "scope":("clearance_rules_evidence_scope_unverified","evidence",None),
                "binding":("clearance_rules_independent_binding_required","clearance_rules",self.FILE),
                "gap":("RULE_ORIGINAL_GAP","clearance_rules","missing-rules.json"),
                "competition":("clearance_rules_source_not_independent","clearance_rules",self.FILE)}[kind]
            proof={"state":"UNVERIFIED","issues":({"state":"UNVERIFIED","code":code,"input":input,"file":file},)}
        else:proof=self.proof(kind)
        issues=({"state":"UNVERIFIED","code":"independent_board_outline_binding_required","input":"board_outline","file":"outline.json"},) if kind=="bound" else ()
        self.assertEqual(b,{"rule_evidence":proof,"clearance_check":{"state":"UNVERIFIED","evaluated":False},"issues":issues})

    def blocked(self,s):
        a,b=self.both(s,self.rule)
        self.assert_direct(a,"cut");self.assert_outer(b,"cut")

    def test_each_cross_role_swap(self):
        for names in ("EBPA","EABP","BAPE","AEPB","PAEB"):
            with self.subTest(slots=names):
                self.blocked(self.slots(names))

    def test_two_three_way_cycles_per_page(self):
        for names in ("BEPA","ABPE","BAEP","PABE"):
            with self.subTest(slots=names):
                self.blocked(self.slots(names))

    def test_rule_digest_after_cut_guard(self):
        meta=self.metadata();meta["clearance_rules"]["sha256"]="a"*64
        wrong=replace(self.rule,expected_sha256="a"*64)
        a,b=self.both(self.snapshot,wrong,meta);self.assert_direct(a,"digest");self.assert_outer(b,"digest")
        a,b=self.both(self.slots("EBPA"),wrong,meta)
        self.assert_direct(a,"cut");self.assert_outer(b,"cut")

    def test_missing_rule_and_identity_precedence(self):
        swapped=self.slots("EBPA")
        for s in (self.snapshot,swapped,replace(swapped,matched_identity=None)):
            a,b=self.both(s,None);self.assert_direct(a,"missing");self.assert_outer(b,"missing")
        for s in (replace(self.snapshot,matched_identity=None),replace(swapped,matched_identity=None)):
            a,b=self.both(s,self.rule);self.assert_direct(a,"identity");self.assert_outer(b,"scope")

    def test_earlier_wrapper_gates_protected(self):
        for kind in ("scope","binding","gap","competition"):
            with self.subTest(kind=kind):
                meta=self.metadata();gap=None
                if kind=="scope":meta["revision"]="wrong"
                elif kind=="binding":meta.pop("clearance_rules")
                elif kind=="gap":gap=("RULE_ORIGINAL_GAP","missing-rules.json")
                else:meta["pin_inventory"]={"source_id":self.ID,"sha256":"b"*64}
                a,b=self.both(self.snapshot,self.rule,meta,gap)
                self.assert_direct(a,"bound");self.assert_outer(b,kind)
                a,b=self.both(self.slots("EBPA"),self.rule,meta,gap)
                self.assert_outer(b,kind);self.assert_direct(a,"cut")

    def test_normal_reverse_restore_and_existing_cut_checks(self):
        s=self.snapshot
        for v in (s,self.slots("EPAB"),s):
            a,b=self.both(v,self.rule);self.assert_direct(a,"bound");self.assert_outer(b,"bound")
        a,b=self.both(replace(s,project_name="out-of-cut"),self.rule);self.assert_direct(a,"cut");self.assert_outer(b,"cut")
        a,b=self.both(replace(s,observed_fingerprint="0"*64),self.rule);self.assert_direct(a,"cut");self.assert_outer(b,"scope")
        a,b=self.both(replace(s,pcb=replace(s.pcb,data=s.pcb.data+b"\n")),self.rule);self.assert_direct(a,"cut");self.assert_outer(b,"cut")
