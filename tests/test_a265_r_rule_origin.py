"""Source reuse admission only: no bound outline or supported copper terminal pair."""
import json
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase

from forgepcb.native_file_consumers import project_saved_clearance, project_saved_copper_path
from test_a22_native_file_endpoints import NativeFileEndpointsTests as _A22


class RuleOriginTests(TestCase):
    FP="89703535eef8b2177c51a8ae29a5a786f670fe915b15bb72c01ced508a4f7047"
    ID="rule-origin-A265"
    TERM="terminal-origin-A265"
    BODY=b"{}"

    @staticmethod
    def sha(raw):
        return sha256(raw).hexdigest()

    @staticmethod
    def descriptor(source,digest):
        return {"source_id":source,"sha256":digest}

    def setUp(self):
        temp=TemporaryDirectory();self.addCleanup(temp.cleanup)
        f=_A22();f.root=Path(temp.name)
        self.snapshot,fp=f.capture();self.assertEqual(fp,self.FP)

    def independent(self,source=None):
        source=self.ID if source is None else source
        raw=json.dumps({"format":"forgepcb.native-files-clearance-rules/1","source_id":source,
                        "project_id":"测试::工程","revision":"r1","native_fingerprint":self.FP,
                        "unit":"mil","native_layers":{"T":1,"B":2},"edge":8,"clearance":0,"diameter":24,"drill":11},ensure_ascii=False).encode()
        evidence={"format":"forgepcb.native-files-consumer-evidence/1","project_id":"测试::工程","revision":"r1",
                  "native_fingerprint":self.FP,"editor":"4.1.128","frame":None,"pin_inventory":None,
                  "netlists":None,"assembly_intent":None,"clearance_rules":self.descriptor(source,self.sha(raw)),
                  "copper_terminals":self.descriptor(self.TERM,self.sha(self.BODY))}
        return evidence,raw

    def both(self,e,rule,terminal=b"{}",gap=None):
        self.assertNotIn("board_outline",e)
        self.assertTrue(terminal is None or terminal==self.BODY or terminal==rule)
        raw=json.dumps(e,ensure_ascii=False).encode()
        a=project_saved_clearance(self.snapshot,raw=raw,outline=("outline.json",self.BODY),
                                  rule=("rules.json",rule) if rule is not None else None,rule_gap=gap)
        b=project_saved_copper_path(self.snapshot,raw=raw,terminal=("terminal.json",terminal) if terminal is not None else None,
                                    terminal_gap=None)
        self.assertEqual(a["clearance_check"],{"state":"UNVERIFIED","evaluated":False})
        self.assertEqual(b["copper_path"],{"state":"UNKNOWN","evaluated":False})
        return a,b

    def assert_rule_stop(self,a,code="clearance_rules_source_not_independent",file="rules.json",field="clearance_rules"):
        self.assertEqual(a,{"rule_evidence":{"state":"UNVERIFIED","issues":({"state":"UNVERIFIED","code":code,"input":field,"file":file},)},
                            "clearance_check":{"state":"UNVERIFIED","evaluated":False},"issues":()})
        self.assertFalse(set(a["rule_evidence"]) & {"thresholds_mil","native_layers","source"})

    def assert_bound(self,a,e):
        d=e["clearance_rules"]
        self.assertEqual(a,{"rule_evidence":{"state":"BOUND","scope":"retained_two_layer_clearance_rules_only",
                       "thresholds_mil":{"edge":"8","clearance":"0","diameter":"24","drill":"11"},
                       "native_layers":{"T":1,"B":2},"source":{"source_id":d["source_id"],"project_id":"测试::工程",
                       "revision":"r1","native_fingerprint":self.FP,"locator":"rules.json","sha256":d["sha256"]},"issues":[]},
                       "clearance_check":{"state":"UNVERIFIED","evaluated":False},
                       "issues":({"state":"UNVERIFIED","code":"independent_board_outline_binding_required",
                                  "input":"board_outline","file":"outline.json"},)})

    def assert_terminal(self,b,code):
        if code in ("independent_copper_terminal_pair_missing","copper_terminal_independent_binding_required","copper_terminal_evidence_scope_unverified"):
            file="terminal.json" if code=="copper_terminal_independent_binding_required" else None
            field="evidence" if code=="copper_terminal_evidence_scope_unverified" else "copper_terminals"
            proof={"state":"UNVERIFIED","issues":({"state":"UNVERIFIED","code":code,"input":field,"file":file},)}
        else:
            proof={"state":"UNVERIFIED","scope":"one_declared_connection_pair_in_saved_pcb","source":None,"terminals":(),
                   "outside_scope":("copper_connectivity","clearance","drc","manufacturing"),
                   "issues":({"state":"UNVERIFIED","code":code,"reason":code,"input":"copper_terminals",
                              "file":"terminal.json","line":None,"location":{"path":"terminal.json","line":None,"object_id":None},
                              "expected_location":{"path":"terminal.json","json_pointer":None},"identity":None,
                              "next_step":"retain_same_cut_expected_terminal_pair"},)}
        self.assertEqual(b,{"terminal_evidence":proof,"copper_path":{"state":"UNKNOWN","evaluated":False},"issues":()})

    def test_same_id_sha_and_both(self):
        for label in ("id","sha","both"):
            with self.subTest(label=label):
                e,rule=self.independent()
                src=self.ID if label in ("id","both") else self.TERM
                terminal=self.BODY if label=="id" else rule
                e["copper_terminals"]=self.descriptor(src,self.sha(terminal))
                a,b=self.both(e,rule,terminal)
                self.assert_terminal(b,"EXPECTED_TERMINALS_SOURCE_NOT_DISTINCT")
                self.assert_rule_stop(a)

    def test_descriptor_without_selected_terminal(self):
        for key in ("id","sha"):
            with self.subTest(key=key):
                e,rule=self.independent()
                e["copper_terminals"]=self.descriptor(self.ID if key=="id" else self.TERM,
                                                        self.sha(self.BODY if key=="id" else rule))
                a,b=self.both(e,rule,None)
                self.assert_terminal(b,"independent_copper_terminal_pair_missing")
                self.assert_rule_stop(a)

    def test_parser_contract_and_competition_before_rule_digest(self):
        for kind in ("source-parser","digest"):
            with self.subTest(kind=kind):
                e,rule=self.independent()
                if kind=="source-parser":
                    e["copper_terminals"]=self.descriptor(" terminal-origin-A265 ",self.sha(rule))
                    terminal=rule;code="EXPECTED_TERMINALS_SOURCE_UNVERIFIED"
                else:
                    e["clearance_rules"]["sha256"]="a"*64
                    e["copper_terminals"]["source_id"]=self.ID
                    terminal=self.BODY;code="EXPECTED_TERMINALS_SOURCE_NOT_DISTINCT"
                a,b=self.both(e,rule,terminal)
                self.assert_terminal(b,code);self.assert_rule_stop(a)

    def test_cross_fields_and_case_distinction(self):
        for kind in ("terminal-id","rule-id","both-cross","case"):
            with self.subTest(kind=kind):
                e,rule=self.independent(self.sha(self.BODY) if kind in ("rule-id","both-cross") else self.ID)
                if kind in ("terminal-id","both-cross"):
                    e["copper_terminals"]["source_id"]=self.sha(rule)
                if kind=="case":e["copper_terminals"]["source_id"]=self.ID.upper()
                a,b=self.both(e,rule)
                self.assert_bound(a,e);self.assert_terminal(b,"EXPECTED_TERMINALS_FORMAT_UNVERIFIED")

    def test_absent_and_invalid_descriptor(self):
        for kind in ("absent","null","extra","no-sha","uppercase-sha","blank-id"):
            with self.subTest(kind=kind):
                e,rule=self.independent()
                d=self.descriptor(self.ID,self.sha(self.BODY))
                if kind=="absent":e.pop("copper_terminals")
                else:
                    if kind=="null":d=None
                    elif kind=="extra":d["extra"]=False
                    elif kind=="no-sha":del d["sha256"]
                    elif kind=="uppercase-sha":d["sha256"]=self.sha(self.BODY).upper()
                    elif kind=="blank-id":d["source_id"]=" "
                    e["copper_terminals"]=d
                a,b=self.both(e,rule)
                self.assert_bound(a,e);self.assert_terminal(b,"copper_terminal_independent_binding_required")

    def test_early_and_other_competing_sources_restore(self):
        e,rule=self.independent();e["copper_terminals"]["source_id"]=self.ID;e["revision"]="other"
        a,b=self.both(e,rule)
        self.assert_rule_stop(a,"clearance_rules_evidence_scope_unverified",None,"evidence")
        self.assert_terminal(b,"copper_terminal_evidence_scope_unverified")
        e,rule=self.independent();e["copper_terminals"]["source_id"]=self.ID
        a,b=self.both(e,rule,gap=("RULE_ORIGINAL_GAP","missing-rules.json"))
        self.assert_rule_stop(a,"RULE_ORIGINAL_GAP","missing-rules.json")
        self.assert_terminal(b,"EXPECTED_TERMINALS_SOURCE_NOT_DISTINCT")
        e,rule=self.independent();e.pop("clearance_rules")
        a,b=self.both(e,rule);self.assert_rule_stop(a,"clearance_rules_independent_binding_required")
        self.assert_terminal(b,"EXPECTED_TERMINALS_FORMAT_UNVERIFIED")
        e,rule=self.independent();e["pin_inventory"]=self.descriptor(self.ID,"b"*64)
        a,b=self.both(e,rule);self.assert_rule_stop(a);self.assert_terminal(b,"EXPECTED_TERMINALS_FORMAT_UNVERIFIED")
        e,rule=self.independent();e["netlists"]={"schematic":self.descriptor("other",self.sha(rule))}
        a,b=self.both(e,rule);self.assert_rule_stop(a);self.assert_terminal(b,"EXPECTED_TERMINALS_FORMAT_UNVERIFIED")
        e,rule=self.independent();a,b=self.both(e,rule)
        self.assert_bound(a,e);self.assert_terminal(b,"EXPECTED_TERMINALS_FORMAT_UNVERIFIED")
