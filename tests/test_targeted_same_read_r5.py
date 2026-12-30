"""Portable same-read integration tests (synthetic; no project/EDA files)."""
from collections import Counter
from copy import deepcopy
from dataclasses import asdict, replace
from pathlib import Path
import json
import unittest
from unittest.mock import patch

from forgepcb import sync_review
from forgepcb.targeted_persistence import evaluate, sync_handoff
from test_sync_paste_consumer import export
from test_sync_review_portable import NEW, OLD, PEER, PROJECT, UID, wire
from test_targeted_persistence import Synthetic, sha

ANCHORS = (
    "DISK_AFTER_EXPLICIT_SAVE", "BEFORE_CLOSE", "CLOSED", "AFTER",
    "CUT_START", "CUT_COMPLETE", "REOPEN_SESSION", "DISK_AFTER_REEXPORT",
)


def stamp(record):
    clock=record["clock"]
    return {"event_id":record["event_id"],"clock_id":clock["clock_id"],
            "monotonic_ns":clock["monotonic_ns"],"source_utc_unix_ns":clock.get("utc_unix_ns")}


class SameRead:
    def __init__(self, *, ancillary=1):
        s=Synthetic()
        pre=export("before",OLD)
        post=export("after",NEW,ancillary=ancillary)
        before_pin=pre.registration.inventory
        post_pin=post.registration.inventory
        after=dict(post.members)
        entry=post_pin.entry
        doc=json.loads(after[entry])
        doc["synthetic_version_marker"]="closed-after"
        after[entry]=wire(doc)
        post_pin=replace(post_pin,entry_sha256=sha(after[entry]))
        p=before_pin.request
        scope=asdict(p)
        target={"id":"fixture-primitive","uid":UID,"ref":"R1","from":OLD,"to":NEW}
        tuple_=dict(id=target["id"],uid=target["uid"],ref=target["ref"])
        s.original=dict(pre.members)
        s.closed=after
        s.startfile=s.inventory(s.original,100)
        s.savedfile=s.inventory(after,120)
        changed={name for name in s.original if s.original[name]!=after[name]}
        for name in set(after)-changed:
            s.savedfile[name]["mtime_ns"]=s.startfile[name]["mtime_ns"]
        s.plan.update(document_scope=scope,expected_runtime_token=PROJECT,runtime_entry="/fixture/"+entry,
                      members={k:{f:v[f] for f in ("bytes","sha256")} for k,v in s.startfile.items()})
        s.ticket["independent_edit"].update(document_scope=scope,runtime_token=PROJECT)
        s.ticket["targeted_ack_policy"].update(scope=scope,runtime_token=PROJECT,target=target)
        s.ticket["prospective_disk_contract"]={"expected_write_paths":sorted(changed),
                                                  "protected_paths":sorted(set(after)-changed)}
        # New fixture-only disk observations, never a real capture reconstruction.
        for label in ("BEFORE","DISK_AFTER_MODIFY","DISK_BEFORE_EXPLICIT_SAVE"):
            s.by(label)["payload"]=deepcopy(s.startfile)
        for label in ("DISK_AFTER_EXPLICIT_SAVE","BEFORE_CLOSE","DISK_BEFORE_REOPEN","DISK_AFTER_REOPEN",
                      "DISK_AFTER_REEXPORT","DISK_AFTER_REOPEN_CLOSE"):
            s.by(label)["payload"]=deepcopy(s.savedfile)
        s.by("AFTER")["payload"]={"files":deepcopy(s.savedfile)}
        for label in ("SESSION","REOPEN_SESSION"):
            s.by(label)["payload"]["path"]=s.plan["runtime_entry"]
        for label in ("LIVE_TREE","REOPEN_TREE"):
            s.by(label)["payload"].update(project=PROJECT,
                pages=[{"uuid":d.uid,"parent":d.parent} for d in before_pin.documents if d.role=="page"],
                pcbs=[{"uuid":d.uid} for d in before_pin.documents if d.role=="pcb"])
        s.by("APPLY_ATTEMPT")["payload"].update(primitive=target["id"],uid=UID,ref=target["ref"],
                                                options={"otherProperty":{"Value":NEW}})
        host={"board":p.board,"focused":p.pcb,"pcb":p.pcb,"schematic":p.sch,"project":PROJECT}
        a=s.by("APPLY_RETURN")["payload"]
        a["collector_binding"]["primitive_id"]=target["id"]
        a.update(reply_focus=host,inventory={"target":dict(tuple_,value=OLD)},
                 native_reply={"kind":"object","non_null":True,"handle":tuple_})
        s.by("FRESH_GET_ATTEMPT")["payload"]["primitive_id"]=target["id"]
        fresh=s.by("FRESH_GET_AFTER_MODIFY")["payload"]
        fresh["collector_binding"]["primitive_id"]=target["id"]
        fresh.update(fresh_focus=host,target=dict(tuple_,value=NEW))
        s.by("SAVE_RETURN")["payload"].update(
            scope=dict(host,currentBoard={"uuid":p.board,"pcb":p.pcb,"schematic":p.sch}),
            target=dict(tuple_,value=NEW))
        roles={}
        for phase,source,sid in (("PRE",pre,"first"),("POST",post,"first"),("REOPEN",post,"second")):
            for side,raw in zip(("SCH","PCB"),source.originals):
                role=f"{phase}_{side}"
                row=s.by("EXPORT_"+role)
                active=p.page if side=="SCH" else p.pcb
                view={"doc":active,"tab":active+"@"+PROJECT,"board":p.board,"pcb":p.pcb,
                      "schematic":p.sch,"project":PROJECT}
                row["payload"].update(session=sid,focus_before=view,focus_after=view,size=len(raw),sha256=sha(raw))
                s.raw[role]=raw
                s.transfer[role]=dict(s.transfer[role],bytes=len(raw),sha256=sha(raw))
                roles[role]=dict(stamp(row),session=sid,bytes=len(raw),sha256=sha(raw))
        self.s=s
        self.held=sync_handoff.HeldReviewSources(
            s.ticket["launch_id"],s.ticket_sha,p,before_pin,post_pin,s.original,
            deepcopy(s.savedfile),roles,{k:stamp(s.by(k)) for k in ANCHORS},(PEER,UID))


class SameReadR5Tests(unittest.TestCase):
    def rejected(self, fixture, callback, detail):
        observed=[]
        def held_review(request):
            try:
                return callback(request)
            except ValueError as exc:
                observed.append((str(exc),type(exc).__name__))
                raise
        result=fixture.s.run(review_value=held_review)
        self.assertEqual(len(observed),1)
        self.assertEqual(observed[0][0],detail)
        self.assertEqual(result["product_value_sync_review"],
            {"status":"REJECT","reason":"VALUE_REVIEW_NOT_ADMITTED","error_type":observed[0][1]})
        return result

    def test_hook_parity_and_original_objects_reused_without_reading_again(self):
        f=SameRead()
        s=f.s
        no_hook=s.run()
        self.assertEqual(no_hook["status"],"PASS")
        self.assertNotIn("product_value_sync_review",no_hook)
        s.requests.clear()
        scoped=[]
        original=sync_review.review_value_sync
        actual_requests=[]
        def using_same_objects(a,b,**kw):
            scoped.append((a,b))
            self.assertIs(a.originals[0],s.raw["PRE_SCH"])
            self.assertIs(a.originals[1],s.raw["PRE_PCB"])
            self.assertIs(b.originals[0],s.raw["POST_SCH"])
            self.assertIs(b.originals[1],s.raw["POST_PCB"])
            for k,data in a.members.items():
                self.assertIs(data,s.original[k])
            for k,data in b.members.items():
                self.assertIs(data,s.closed[k])
            return original(a,b,**kw)
        def hook(req):
            actual_requests.append(req)
            self.assertEqual(set(f.held.original_phase_witnesses),set(ANCHORS))
            self.assertEqual({key:req.phase_witnesses[key] for key in ANCHORS},f.held.original_phase_witnesses)
            self.assertIs(req.native["REOPEN_SCH"],s.raw["REOPEN_SCH"])
            self.assertIs(req.native["REOPEN_PCB"],s.raw["REOPEN_PCB"])
            with patch.object(Path,"open",side_effect=AssertionError("hook reopens a file")), \
                 patch("builtins.open",side_effect=AssertionError("hook reopens a file")), \
                 patch.object(sync_review,"review_value_sync",side_effect=using_same_objects):
                return sync_handoff.review(req,f.held)
        result=s.run(review_value=hook)
        self.assertEqual({k:v for k,v in result.items() if k!="product_value_sync_review"},no_hook)
        pr=result["product_value_sync_review"]
        self.assertEqual((pr["status"],pr["blockers"],pr["paste_review"]["state"]),
                         ("BLOCKED",["literal_export_delta"],"MATCH"))
        self.assertEqual(pr["paste_review"]["protected_uids"],[PEER,UID])
        self.assertEqual(pr["value_review"]["unexpected_property_count"],1)
        self.assertFalse(pr["authorizes_write"])
        self.assertEqual((len(scoped),len(actual_requests)),(1,1))
        self.assertEqual(Counter(s.requests),Counter([("native",k) for k in s.raw]+[("archive",k) for k in s.closed]))

    def test_empty_or_one_missing_of_eight_anchors_never_reaches_product_review(self):
        for missing in (None,*ANCHORS):
            with self.subTest(missing=missing):
                f=SameRead()
                anchors={} if missing is None else {k:v for k,v in f.held.original_phase_witnesses.items() if k!=missing}
                bad=replace(f.held,original_phase_witnesses=anchors)
                with patch.object(sync_review,"review_value_sync",side_effect=AssertionError("review must not be dispatched")) as called:
                    result=self.rejected(f,lambda req:sync_handoff.review(req,bad),
                                         "REVIEW_INCOMPLETE_PHASE_WITNESSES")
                self.assertEqual(result["status"],"PASS")
                called.assert_not_called()

    def test_changed_phase_witness_cannot_be_reconstituted_from_later_bytes(self):
        f=SameRead()
        def hook(req):
            anchors=deepcopy(req.phase_witnesses)
            anchors["CUT_COMPLETE"]["event_id"]="rewritten-anchor"
            return sync_handoff.review(replace(req,phase_witnesses=anchors),f.held)
        with patch.object(sync_review,"review_value_sync") as called:
            r=self.rejected(f,hook,"REVIEW_WRONG_PHASE_WITNESS:CUT_COMPLETE")
        self.assertEqual(r["status"],"PASS")
        called.assert_not_called()

    def test_coherently_relabelled_cold_role_does_not_become_post(self):
        f=SameRead()
        def hook(req):
            forged=deepcopy(req.native_witnesses)
            forged["REOPEN_SCH"]["session"]=req.before_binding.session_id
            # Change both apparent envelopes, but the independently observed
            # different reopened session in request must still win.
            return sync_handoff.review(replace(req,native_witnesses=forged),
                                       replace(f.held,original_role_witnesses=forged))
        with patch.object(sync_review,"review_value_sync") as called:
            r=self.rejected(f,hook,"REVIEW_POST_IS_NOT_COLD_REOPEN")
        self.assertEqual(r["status"],"PASS")
        called.assert_not_called()

    def test_same_open_session_rejects_before_handoff(self):
        f=SameRead()
        moved=deepcopy(f.s.events)
        next(row for row in moved if row["event"]=="REOPEN_SESSION")["payload"]["session"]="first"
        with patch.object(sync_handoff,"review") as called:
            r=f.s.run(events=moved,review_value=lambda req:sync_handoff.review(req,f.held))
        self.assertEqual(r["first_issue"]["reason"],"REOPEN_SESSION_NOT_FRESH_OR_LINKED")
        called.assert_not_called()

    def test_wrong_saved_revision_checked_by_existing_product(self):
        for which in ("before","after"):
            with self.subTest(which=which):
                f=SameRead()
                bad=replace(f.held,**({"before_pin":f.held.after_pin} if which=="before" else {"after_pin":f.held.before_pin}))
                r=self.rejected(f,lambda req:sync_handoff.review(req,bad),"entry_digest_mismatch")
                self.assertEqual(r["status"],"PASS")
                self.assertEqual(r["product_value_sync_review"]["status"],"REJECT")

    def test_missing_or_inconsistent_sealed_cut_blocks_callback(self):
        for choice in ("missing-member","index-drift","missing-seal-event"):
            with self.subTest(choice=choice):
                f=SameRead()
                kwargs={}
                if choice=="missing-member":
                    member=f.held.after_pin.entry
                    def reader(name):
                        return None if name==member else f.s.closed.get(name)
                    kwargs["archive_read"]=reader
                    expected=("HOLD","MISSING_ARCHIVE_BYTES")
                elif choice=="index-drift":
                    changed=deepcopy(f.s.savedfile)
                    changed[f.held.after_pin.entry]["sha256"]="0"*64
                    kwargs["archive_index"]=changed
                    expected=("REJECT","ARCHIVE_SOURCE_INDEX_MISMATCH")
                else:
                    kwargs["withheld_events"]=("CUT_COMPLETE",)
                    expected=("HOLD","MISSING_EVENT")
                with patch.object(sync_handoff,"review") as called:
                    r=f.s.run(review_value=lambda req:sync_handoff.review(req,f.held),**kwargs)
                self.assertEqual((r["stages"]["first_close"]["status"],r["stages"]["first_close"]["reason"]),expected)
                self.assertEqual(r["product_value_sync_review"]["status"],"HOLD")
                self.assertEqual(r["stages"]["written"]["status"],"PASS")
                called.assert_not_called()


if __name__=="__main__":
    unittest.main(verbosity=2)
