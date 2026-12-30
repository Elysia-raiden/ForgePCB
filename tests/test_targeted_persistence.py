"""Synthetic targeted persistence and POST-window regressions."""
from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
import json
import unittest

from forgepcb.targeted_persistence import PrecheckReceipt, evaluate


def sha(x):
    return sha256(x).hexdigest()


def encoded(x):
    return json.dumps(x,sort_keys=True,separators=(",",":")).encode()


class Synthetic:
    """Build a complete invented capture without importing any original producer."""
    def __init__(self, *, extra_change=False):
        self.plan={"project_snapshot_id":sha(b"synthetic independent digest"),"runtime_entry":"/fixture/demo.eprj3",
            "expected_runtime_token":"runtime-demo","bridge_build":"fixture-build",
            "document_scope":{"board":"board","pcb":"pcb","sch":"container","page":"active-page"}}
        self.original={"demo.eprj3":b"old entry","board.epcb2":b"old pcb","protected.epcb2":b"other pcb"}
        self.closed={"demo.eprj3":b"new entry","board.epcb2":b"new pcb","protected.epcb2":b"other pcb"}
        self.startfile=self.inventory(self.original,100)
        self.savedfile=self.inventory(self.closed,120)
        self.savedfile["protected.epcb2"]["mtime_ns"]=100
        self.plan["members"]={k:{f:v[f] for f in ("bytes","sha256")} for k,v in self.startfile.items()}
        self.input_version=sha(b"fixture edit manifest")
        self.ticket_sha=sha(b"fixture raw ticket bytes")
        self.ticket={"launch_id":"launch-fixture","clock_id":"one-clock",
            "independent_edit":{"manifest_sha256":self.input_version,
                "project_snapshot_id":self.plan["project_snapshot_id"],"runtime_token":"runtime-demo",
                "document_scope":self.plan["document_scope"]},
            "targeted_ack_policy":{"scope":self.plan["document_scope"],"runtime_token":"runtime-demo",
                "operation_id":"mut-test","modify_invoke_id":"modify-invoke","fresh_invoke_id":"fresh-invoke",
                "explicit_bool_compatibility":True,
                "target":{"id":"p1","uid":"u1","ref":"R1","from":"2k","to":"3k"}},
            "prospective_disk_contract":{"expected_write_paths":["demo.eprj3","board.epcb2"],
                                          "protected_paths":["protected.epcb2"]}}
        self.registration={"launch_id":"launch-fixture","clock_id":"one-clock",
                           "ticket_sha256":self.ticket_sha,"monotonic_ns":1}
        self.events=[]
        self.raw={}
        self.transfer={}
        self.requests=[]
        self.callbacks=[]
        e=self.event
        e("BUNDLE",{"edit_packaged_directly":True,"manifest_sha256":self.input_version})
        e("BEFORE",self.startfile)
        e("TARGETED_PUBLIC_DOCS",{
            "modify":{"visibility":"beta","isAsync":True,"params":[{"name":k,"required":True} for k in ("primitiveId","property")],
                      "returns":{"type":"IPCB_PrimitiveComponent"}},
            "get":{"visibility":"beta","isAsync":True,"params":[{"name":"primitiveIds","required":True}],
                   "returns":{"type":"IPCB_PrimitiveComponent"}},
            "save":{"returns":{"type":"boolean"}}})
        e("SESSION",{"session":"first","path":self.plan["runtime_entry"],"mode":"OFFLINE"})
        e("BRIDGE",{"version":"fixture-build","mode":"OFFLINE"})
        tree={"pages":[{"uuid":"active-page"}],"pcbs":[{"uuid":"pcb"}],"project":"runtime-demo","ready":True}
        e("LIVE_TREE",dict(tree,session="first"))
        self.export("PRE_SCH","sch","first","3k")
        self.export("PRE_PCB","pcb","first","2k")
        e("APPLY_SCOPE",{})
        identity={"id":"p1","uid":"u1","ref":"R1"}
        host_scope={"board":"board","focused":"pcb","pcb":"pcb","schematic":"container","project":"runtime-demo"}
        e("APPLY_ATTEMPT",{"session":"first","attempt":1,"method":"PCB_PrimitiveComponent.modify",
                           "operation_id":"mut-test","invoke_id":"modify-invoke","primitive":"p1","uid":"u1","ref":"R1",
                           "options":{"otherProperty":{"Value":"3k"}}})
        e("APPLY_RETURN",{"collector_binding":self.handle("modify","modify-invoke"),"reply_focus":host_scope,
                          "inventory":{"target":dict(identity,value="2k")},
                          "native_reply":{"kind":"object","non_null":True,"handle":identity}})
        e("DISK_AFTER_MODIFY",self.startfile)
        e("FRESH_GET_ATTEMPT",self.handle("get","fresh-invoke"))
        e("FRESH_GET_AFTER_MODIFY",{"collector_binding":self.handle("get","fresh-invoke"),"fresh_focus":host_scope,
                                  "target":dict(identity,value="3k")})
        e("DISK_BEFORE_EXPLICIT_SAVE",self.startfile)
        e("SAVE_ATTEMPT",{"session":"first","method":"PCB_Document.save","attempt":1})
        e("SAVE_RETURN",{"result":True,"resultType":"boolean","scope":dict(host_scope,currentBoard={
                   "uuid":"board","pcb":"pcb","schematic":"container"}),"target":dict(identity,value="3k")})
        e("DISK_AFTER_EXPLICIT_SAVE",self.savedfile)
        self.export("POST_PCB","pcb","first","3k",extra=extra_change)
        self.export("POST_SCH","sch","first","3k")
        e("BEFORE_CLOSE",self.savedfile)
        e("CLOSED",{"session":"first","status":"closed"})
        e("AFTER",{"files":self.savedfile})
        e("CUT_START",{"session":"first","cut":"after-first-closed-before-reopen"})
        e("CUT_COMPLETE",{"session":"first","cut":"after-first-closed-before-reopen"})
        e("DISK_BEFORE_REOPEN",self.savedfile)
        e("REOPEN_SESSION",{"session":"second","previous":"first","path":self.plan["runtime_entry"],"mode":"OFFLINE"})
        e("DISK_AFTER_REOPEN",self.savedfile)
        e("BRIDGE_REOPEN",{"session":"second","version":"fixture-build","mode":"OFFLINE"})
        e("REOPEN_TREE",dict(tree,session="second"))
        self.export("REOPEN_PCB","pcb","second","3k",extra=extra_change)
        self.export("REOPEN_SCH","sch","second","3k")
        e("DISK_AFTER_REEXPORT",self.savedfile)
        e("REOPEN_CLOSED",{"session":"second","status":"closed"})
        e("DISK_AFTER_REOPEN_CLOSE",self.savedfile)

    def inventory(self,files,tick):
        return {k:{"bytes":len(v),"sha256":sha(v),"mtime_ns":tick} for k,v in files.items()}

    def handle(self,method,invoke):
        return {"method":"PCB_PrimitiveComponent."+method,"operation_id":"mut-test","invoke_id":invoke,
                "session":"first","primitive_id":"p1"}

    def event(self,name,payload):
        n=len(self.events)+1
        key=f"launch-fixture:{n}"
        clock={"event":name,"event_id":key,"clock_id":"one-clock","monotonic_ns":n+1}
        self.events.append({"event":name,"event_id":key,"clock":clock,"payload":deepcopy(payload)})

    def by(self,name):
        return next(row for row in self.events if row["event"]==name)

    def export(self,role,side,sid,value,extra=False):
        props={"Unique ID":"u1","Value":value,"Part":"fixed"}
        if extra:
            props["Part"]=""
        raw=encoded({"version":"2.0.0","projectId":"runtime-demo","components":{
            "U1":{"props":props,"pinInfoMap":{"1":{"number":"1","net":"net-a"}}}}})
        self.raw[role]=raw
        active="active-page" if side=="sch" else "pcb"
        scope={"board":"board","pcb":"pcb","schematic":"container","doc":active,
               "tab":active+"@runtime-demo","project":"runtime-demo"}
        digest={"bytes":len(raw),"sha256":sha(raw)}
        self.event("EXPORT_"+role,{"focus_before":scope,"focus_after":scope,"session":sid,
                                   "size":digest["bytes"],"sha256":digest["sha256"]})
        self.transfer[role]=dict(digest,event_id=self.events[-1]["event_id"])

    def before(self,request):
        self.callbacks.append(request)
        assert request.events[-1]["event"]=="EXPORT_PRE_PCB"
        observed=next(e["payload"] for e in request.events if e["event"]=="BEFORE")
        assert all((metadata["sha256"],metadata["bytes"])==(sha(self.original[name]),len(self.original[name]))
                   for name,metadata in observed.items())
        assert request.binding.native_sch_sha256==sha(request.native["PRE_SCH"]) and \
               request.binding.native_pcb_sha256==sha(request.native["PRE_PCB"])
        return PrecheckReceipt(request.binding,"synthetic-pre-reader","PASS")

    def run(self,**kw):
        def read_native(role):
            self.requests.append(("native",role))
            return self.raw.get(role)
        def read_archived(path):
            self.requests.append(("archive",path))
            return self.closed.get(path)
        default=dict(ticket=self.ticket,ticket_sha256=self.ticket_sha,registration=self.registration,events=self.events,
            transfer_pins=self.transfer,archive_index=self.savedfile,native_read=read_native,archive_read=read_archived,
            precheck=self.before,plan=self.plan)
        return evaluate(**dict(default,**kw))


class Tests(unittest.TestCase):
    def expect(self,r,stage,status,reason):
        self.assertEqual(r["stages"][stage],{"status":status,"reason":reason})
        self.assertEqual(r["first_issue"]["stage"],stage)

    def test_review_cannot_replace_pending_close(self):
        for bad in (True, False):
            s=Synthetic()
            def change(_):
                s.by("REOPEN_CLOSED")["payload"]["session"]="second" if bad else "wrong"
                return {"status":"BLOCKED"}
            if bad:
                s.by("REOPEN_CLOSED")["payload"]["session"]="wrong"
            r=s.run(review_value=change)
            self.assertEqual(r["status"],"REJECT" if bad else "PASS")
            self.assertEqual(r["product_value_sync_review"]["status"],"BLOCKED")

    def test_review_fault_is_not_a_persistence_fault(self):
        for fault in (RuntimeError, IndexError):
            def fail(_):
                raise fault("callback")
            r=Synthetic().run(review_value=fail)
            self.assertEqual(r.pop("product_value_sync_review")["status"],"REJECT")
            self.assertEqual(r,Synthetic().run())

    def test_entirely_portable_success(self):
        s=Synthetic()
        r=s.run()
        self.assertEqual({row["status"] for row in r["stages"].values()},{"PASS"})
        self.assertEqual(r["strict_single_value"]["status"],"PASS")
        self.assertTrue(r["no_product_or_hardware_release"])
        self.assertEqual(r["additional_source_references"]["independent_precheck"]["binding"]["session_id"],"first")
        self.assertEqual(len(s.callbacks),1)

    def test_strict_field_rejection_is_independent_even_when_archive_is_missing(self):
        s=Synthetic(extra_change=True)
        s.closed.pop("board.epcb2")
        r=s.run()
        self.expect(r,"first_close","HOLD","MISSING_ARCHIVE_BYTES")
        self.assertEqual(r["strict_single_value"]["status"],"REJECT")

    def test_missing_precheck_is_a_hold(self):
        s=Synthetic()
        r=s.run(precheck=lambda _:None)
        self.expect(r,"before","HOLD","MISSING_PRECHECK_RECEIPT")
        self.assertEqual(s.requests,[("native","PRE_SCH"),("native","PRE_PCB")])

    def test_precheck_receipt_cannot_be_substituted(self):
        for key in ("launch_id","ticket_sha256","project_snapshot_id","edit_manifest_sha256","runtime_token",
                    "session_id","final_pre_event_id","native_sch_sha256","native_pcb_sha256"):
            with self.subTest(key=key):
                s=Synthetic()
                r=s.run(precheck=lambda req:PrecheckReceipt(replace(req.binding,**{key:"unrelated"}),"reviewer","PASS"))
                self.expect(r,"before","REJECT","PRECHECK_RECEIPT_BINDING_MISMATCH")
                self.assertEqual(s.requests,[("native","PRE_SCH"),("native","PRE_PCB")])

    def test_unavailable_adapter_is_not_an_evidence_conflict(self):
        s=Synthetic()
        def unavailable(_):
            raise PermissionError("adapter unavailable")
        self.expect(s.run(precheck=unavailable),"before","HOLD","PRECHECK_SOURCE_UNAVAILABLE")

    def test_signed_registration_for_another_ticket(self):
        s=Synthetic()
        r=s.run(ticket_sha256="0"*64)
        self.expect(r,"before","REJECT","COLLECTOR_REGISTRATION_WRONG")
        self.assertEqual(s.requests,[])

    def test_read_failure_does_not_overwrite_first_close(self):
        s=Synthetic()
        def read(role):
            if role=="REOPEN_PCB":
                raise OSError("permission boundary")
            return s.raw.get(role)
        r=s.run(native_read=read)
        self.expect(r,"reopen","HOLD","NATIVE_READ_NOT_AVAILABLE")
        self.assertEqual(r["stages"]["first_close"]["status"],"PASS")

    def test_save_true_cannot_replace_missing_modify_return(self):
        s=Synthetic()
        r=s.run(withheld_events=("APPLY_RETURN",))
        self.expect(r,"written","HOLD","MISSING_EVENT")
        self.assertEqual(r["first_issue"]["event"],"APPLY_RETURN")
        self.assertNotIn("explicit_save",r["facts"])

    def test_wrong_returned_handle_does_not_advance_write(self):
        s=Synthetic()
        s.by("APPLY_RETURN")["payload"]["native_reply"]["handle"]["uid"]="alien"
        r=s.run()
        self.expect(r,"written","REJECT","RETURNED_HANDLE_WRONG_PRIMITIVE")

    def test_current_native_bytes_must_match_original_transfer_pin(self):
        s=Synthetic()
        s.raw["REOPEN_SCH"]+=b" "
        r=s.run()
        self.expect(r,"reopen","REJECT","NATIVE_BYTES_MISMATCH")
        self.assertEqual(r["stages"]["first_close"]["status"],"PASS")

    def test_last_clock_change_retains_reopen(self):
        s=Synthetic()
        s.by("REOPEN_CLOSED")["clock"]["clock_id"]="other-clock"
        r=s.run()
        self.expect(r,"second_close","REJECT","CLOCK_DOMAIN_MISMATCH")
        self.assertEqual(r["stages"]["reopen"]["status"],"PASS")

    def test_untrusted_literal_before_never_used_as_baseline(self):
        s=Synthetic()
        s.ticket["independent_edit"]["project_snapshot_id"]="0"*64
        r=s.run()
        self.expect(r,"before","REJECT","TICKET_INDEPENDENT_PLAN_MISMATCH")
        self.assertEqual(s.requests,[])

POST=("EXPORT_POST_PCB","EXPORT_POST_SCH")


def reorder(fixture, move, after):
    """Arrange shape-consistent synthetic events; use the pre-existing clock slots."""
    base=fixture.events
    rows=[deepcopy(row) for row in base if row["event"] not in move]
    part=[deepcopy(row) for row in base if row["event"] in move]
    at=next(j for j,row in enumerate(rows) if row["event"]==after)+1
    rows[at:at]=part
    transfers=deepcopy(fixture.transfer)
    for fixed,row in zip(base,rows):
        row["event_id"]=fixed["event_id"]
        row["clock"]=dict(fixed["clock"],event=row["event"])
        if row["event"].startswith("EXPORT_"):
            transfers[row["event"][7:]]["event_id"]=row["event_id"]
    return rows,transfers


class Posts(unittest.TestCase):
    def no_post_reads(self,s):
        self.assertEqual([name for kind,name in s.requests if kind=="native"],["PRE_SCH","PRE_PCB"])

    def test_three_reviewer_windows_still_have_valid_envelopes(self):
        for marker in ("FRESH_GET_AFTER_MODIFY","CLOSED","DISK_AFTER_REOPEN_CLOSE"):
            with self.subTest(marker=marker):
                s=Synthetic(extra_change=True)
                rows,pins=reorder(s,POST,marker)
                r=s.run(events=rows,transfer_pins=pins)
                self.assertEqual(r["stages"]["reopen"],{"status":"REJECT","reason":"POST_EXPORT_OUTSIDE_SAVE_WINDOW"})
                self.assertEqual(r["stages"]["first_close"]["status"],"PASS")
                self.assertEqual(r["stages"]["second_close"]["status"],"HOLD")
                self.assertEqual(r["strict_single_value"]["status"],"HOLD")
                self.assertNotIn("post_source_events",r["additional_source_references"])
                self.no_post_reads(s)

    def test_before_close_snapshot_is_the_fence_not_only_closed(self):
        s=Synthetic(extra_change=True)
        rows,pins=reorder(s,POST,"BEFORE_CLOSE")
        r=s.run(events=rows,transfer_pins=pins)
        self.assertEqual(r["first_issue"]["position"],"after_preclose_snapshot")
        self.assertEqual(r["stages"]["first_close"]["status"],"PASS")
        self.no_post_reads(s)

    def test_late_post_cannot_backfill_a_comparison_when_ack_is_missing(self):
        s=Synthetic(extra_change=True)
        rows,pins=reorder(s,POST,"DISK_AFTER_REOPEN_CLOSE")
        r=s.run(events=rows,transfer_pins=pins,withheld_events=("APPLY_RETURN",))
        self.assertEqual(r["stages"]["written"],{"status":"HOLD","reason":"MISSING_EVENT"})
        self.assertEqual(r["strict_single_value"]["reason"],"POST_EXPORT_OUTSIDE_SAVE_WINDOW")
        self.no_post_reads(s)

    def test_valid_bounded_post_can_prove_side_fact_without_a_later_close(self):
        s=Synthetic(extra_change=True)
        close=next(i for i,row in enumerate(s.events) if row["event"]=="CLOSED")
        r=s.run(events=s.events[:close])
        self.assertEqual(r["stages"]["first_close"]["status"],"HOLD")
        self.assertEqual(r["strict_single_value"]["status"],"REJECT")
        self.assertEqual(r["additional_source_references"]["post_source_events"]["BEFORE_CLOSE"]["event_id"],
                         s.by("BEFORE_CLOSE")["event_id"])

    def test_missing_fence_does_not_use_the_other_close_events(self):
        s=Synthetic(extra_change=True)
        r=s.run(withheld_events=("BEFORE_CLOSE",))
        self.assertEqual(r["stages"]["written"]["status"],"PASS")
        self.assertEqual(r["first_issue"]["event"],"BEFORE_CLOSE")
        self.assertEqual(r["strict_single_value"]["status"],"HOLD")
        self.no_post_reads(s)

    def test_close_already_in_tape_cannot_be_ignored_for_independent_compare(self):
        s=Synthetic(extra_change=True)
        rows,pins=reorder(s,("CLOSED",),"DISK_AFTER_EXPLICIT_SAVE")
        r=s.run(events=rows,transfer_pins=pins)
        self.assertEqual(r["stages"]["first_close"]["reason"],"EVENT_OUT_OF_ORDER")
        self.assertEqual(r["strict_single_value"]["reason"],"POST_WINDOW_ALREADY_CLOSED")
        self.no_post_reads(s)

    def test_invalid_fence_clock_is_checked_before_any_post_bytes(self):
        s=Synthetic(extra_change=True)
        s.by("BEFORE_CLOSE")["clock"]["clock_id"]="other-clock"
        r=s.run()
        self.assertEqual(r["stages"]["first_close"]["reason"],"CLOCK_DOMAIN_MISMATCH")
        self.assertEqual(r["strict_single_value"]["reason"],"CLOCK_DOMAIN_MISMATCH")
        self.no_post_reads(s)

    def test_valid_normal_post_bytes_are_not_reread_by_strict_branch(self):
        s=Synthetic(extra_change=True)
        r=s.run()
        self.assertEqual(r["status"],"PASS")
        self.assertEqual(r["strict_single_value"]["status"],"REJECT")
        self.assertEqual(s.requests.count(("native","POST_PCB")),1)
        self.assertEqual(s.requests.count(("native","POST_SCH")),1)

    def test_later_duplicate_cannot_erase_independently_bound_post_pair(self):
        s=Synthetic(extra_change=True)
        rows=deepcopy(s.events)
        at=next(i for i,row in enumerate(rows) if row["event"]=="DISK_AFTER_REOPEN")+1
        repeated=deepcopy(s.by("EXPORT_POST_PCB"))
        rows.insert(at,repeated)
        pins=deepcopy(s.transfer)
        for index,row in enumerate(rows,1):
            eid=f"launch-fixture:{index}"
            row["event_id"]=eid
            row["clock"]=dict(row["clock"],event_id=eid,monotonic_ns=index+1)
            if row["event"].startswith("EXPORT_") and row is not repeated:
                pins[row["event"][7:]]["event_id"]=eid
        result=s.run(events=rows,transfer_pins=pins)
        self.assertEqual(result["stages"]["reopen"]["reason"],"DUPLICATE_EVENT")
        self.assertEqual(result["stages"]["first_close"]["status"],"PASS")
        self.assertEqual(result["strict_single_value"]["status"],"REJECT")
        self.assertEqual(s.requests.count(("native","POST_PCB")),1)



class CallerSelectedTarget(unittest.TestCase):
    def test_alternate_primitive_uid_reference_and_value_are_supplied(self):
        s=Synthetic()
        target={"id":"component-instance-82","uid":"prototype-sense-resistor",
                "ref":"R301","from":"470Ω","to":"390Ω"}
        s.ticket["targeted_ack_policy"]["target"]=target
        keyset=("id","uid","ref")
        handle={k:target[k] for k in keyset}
        m=s.by("APPLY_ATTEMPT")["payload"]
        m.update(primitive=target["id"],uid=target["uid"],ref=target["ref"],
                 options={"otherProperty":{"Value":target["to"]}})
        reply=s.by("APPLY_RETURN")["payload"]
        reply["inventory"]["target"]=dict(handle,value=target["from"])
        reply["native_reply"]["handle"]=handle
        reply["collector_binding"]["primitive_id"]=target["id"]
        s.by("FRESH_GET_ATTEMPT")["payload"]["primitive_id"]=target["id"]
        getter=s.by("FRESH_GET_AFTER_MODIFY")["payload"]
        getter["collector_binding"]["primitive_id"]=target["id"]
        getter["target"]=dict(handle,value=target["to"])
        s.by("SAVE_RETURN")["payload"]["target"]=dict(handle,value=target["to"])
        for role,raw in list(s.raw.items()):
            body=json.loads(raw)
            component=body["components"]["U1"]
            component["props"]["Unique ID"]=target["uid"]
            component["props"]["Value"]=target["from"] if role=="PRE_PCB" else target["to"]
            native=encoded(body)
            s.raw[role]=native
            st={"sha256":sha(native),"bytes":len(native)}
            s.transfer[role].update(st)
            s.by("EXPORT_"+role)["payload"].update(size=st["bytes"],sha256=st["sha256"])
        outcome=s.run()
        self.assertEqual(outcome["status"],"PASS")
        self.assertEqual(outcome["facts"]["apply_response"]["returned_target"],handle)
        self.assertEqual(outcome["facts"]["fresh_get"]["observed_value"],target["to"])
        self.assertEqual(outcome["strict_single_value"]["status"],"PASS")
        self.assertEqual(outcome["strict_single_value"]["changes"]["pcb"][0]["path"],
                         "/components/prototype-sense-resistor/props/Value")


if __name__ == "__main__":
    unittest.main(verbosity=2)
