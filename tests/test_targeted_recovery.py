"""Standalone recovery acceptance fixtures; no project paths or native files."""
from copy import deepcopy
from dataclasses import replace
import json
import unittest

from forgepcb.targeted_persistence import recovery
from test_targeted_persistence import Synthetic


def encode(obj):
    return json.dumps(obj,sort_keys=True,separators=(",",":")).encode()


class Case:
    def __init__(self):
        s=Synthetic(extra_change=True)
        self.source=s
        self.tape=dict(ticket=s.ticket,ticket_sha256=s.ticket_sha,registration=s.registration,events=s.events,
            transfer_pins=s.transfer,archive_index=s.savedfile,native_read=s.raw.get,archive_read=s.closed.get,
            precheck=s.before,plan=s.plan)
        self.pre={k:recovery.ReadFile(data,(1,n),100) for n,(k,data) in enumerate(sorted(s.original.items()),1)}
        seed={k:{"sha256":recovery.sha(data),"bytes":len(data),"identity":[2,n],"mtime_ns":120}
              for n,(k,data) in enumerate(sorted(s.closed.items()),1)}
        changed={k for k in s.original if s.original[k]!=s.closed[k]}
        keep=sorted(set(s.original)-changed)
        self.restored={}
        new={}
        clone_m={}
        self.clone={}
        for n,(k,data) in enumerate(sorted(s.original.items()),1):
            ident=(3,n) if k in changed else tuple(seed[k]["identity"])
            time=130 if k in changed else seed[k]["mtime_ns"]
            self.restored[k]=recovery.ReadFile(data,ident,time)
            new[k]={"sha256":recovery.sha(data),"bytes":len(data),"identity":list(ident),"mtime_ns":time}
            self.clone[k]=recovery.ReadFile(data,(4,n),140)
            clone_m[k]={"sha256":recovery.sha(data),"bytes":len(data),"dev":4,"ino":n,"mtime_ns":140}
        seed_blob=encode({"status":"VERIFIED_REAL_POST_SEED","physical_project_directory":[20,1],"reader_pid":50,
                          "files":seed,"actually_different_from_PRE":sorted(changed)})
        restore_blob=encode({"status":"VERIFIED_REAL_POST_TO_PRE_RESTORE","initial_witness_sha256":recovery.sha(seed_blob),
            "physical_project_directory":[20,1],"initial_reader_pid":50,"reader_pid":51,"files":new,
            "restored_paths":sorted(changed),"unchanged_file_entities":keep})
        init=encode({"status":"PREPARED_NO_EDA","source_restored_receipt_sha256":recovery.sha(restore_blob),
            "source_post_seed_receipt_sha256":recovery.sha(seed_blob),"nonce":"independent-cold-nonce",
            "source_before":{"restored":new},"clone":clone_m})
        self.wire=b"synthetic cold observation packet"
        clone_content={k:{f:v[f] for f in ("sha256","bytes","mtime_ns")} for k,v in clone_m.items()}
        manifest=s.ticket["independent_edit"]["manifest_sha256"]
        self.cold_native={side:s.raw["PRE_"+side] for side in ("SCH","PCB")}
        begin={"nonce":"independent-cold-nonce","exact_manifest":True,"manifest_sha256":manifest}
        observed={"session":"different-cold-session","new_reopen":True,"mode":"OFFLINE","manifest_sha256":manifest}
        scope=s.plan["document_scope"]
        def role(side,**data):
            raw=self.cold_native[side]
            return dict(session=observed["session"],size=len(raw),sha256=recovery.sha(raw),**data)
        focus={"active":scope["pcb"],"current_pcb":scope["pcb"],"pcb":scope["pcb"],"board":scope["board"],
               "schematic":scope["sch"],"project":s.plan["expected_runtime_token"]}
        goal=s.ticket["targeted_ack_policy"]["target"]
        self.getter={"session":observed["session"],"method":"PCB_PrimitiveComponent.get","getter":{
            "before":focus,"after":focus,"target":{"id":goal["id"],"uid":goal["uid"],"designator":goal["ref"]},
            "value":{"kind":"string","present":True,"literal":goal["from"]}}}
        self.events={"BUNDLE":begin,"BEFORE":clone_content,"SESSION":observed,
            "SCOPE":{"board":scope["board"],"schematic":scope["sch"],"pcb":scope["pcb"],"other_pcb":"aux-board",
                     "v1_pages":[scope["page"]]},
            "BRIDGE":{"mode":"OFFLINE","version":s.plan["bridge_build"]},
            "LIVE_TREE":{"ready":True,"pcbs":[{"uuid":scope["pcb"]},{"uuid":"aux-board"}],
                         "pages":[{"uuid":scope["page"],"parent":scope["sch"]}]},
            "EXPORT_SCH":role("SCH",active=scope["page"],ready=[scope["page"]],barrier=True),
            "EXPORT_PCB":role("PCB",active=scope["pcb"],board=scope["board"],schematic=scope["sch"],excluded="aux-board"),
            "BEFORE_CLOSE":deepcopy(clone_content),"CLOSED":{"session":observed["session"],"status":"closed"},
            "AFTER":{"files":deepcopy(clone_content),"content_unchanged":True,"mtime_changed":[]}}
        self.order=("BUNDLE","BEFORE","SCOPE","SESSION","BRIDGE","LIVE_TREE","EXPORT_SCH","RAW_SCH",
                    "EXPORT_PCB","RAW_PCB","NATIVE_GET",
                    "BEFORE_CLOSE","CLOSED","AFTER")
        self.result={"frozen_restore_witness":recovery.sha(restore_blob),"getter":{"receipt":self.getter},
                     "slot_exit":0,"host_clone_unchanged":True,"host_sources_unchanged":True,
                     "ordinary_slot_removed":True,"session":{"session":observed["session"]}}
        summary=encode({"exit_code":0,"raw_sha256":recovery.sha(self.wire),"observations":self.events})
        report=encode(self.result)
        self.evidence=recovery.Evidence(seed_blob,restore_blob,init,summary,self.wire,report)
        self.held=recovery.HeldRecovery(
             s.ticket_sha,s.input_version,s.plan["members"],s.savedfile,recovery.sha(seed_blob),recovery.sha(restore_blob),
             recovery.sha(init),recovery.sha(summary),recovery.sha(self.wire),recovery.sha(report),
             "independent-cold-nonce","different-cold-session",("older-cold-session",),"demo.eprj3","aux-board")
        self.decoder_calls=0

    def reseal(self):
        """Synthetic test mutation only; not a path for issuing live receipts."""
        summary=encode({"exit_code":0,"raw_sha256":recovery.sha(self.wire),"observations":self.events})
        report=encode(self.result)
        self.evidence=replace(self.evidence,cold_summary=summary,cold_result=report)
        self.held=replace(self.held,cold_summary_sha256=recovery.sha(summary),cold_result_sha256=recovery.sha(report))

    def decode(self,wire):
        self.decoder_calls+=1
        assert wire==self.wire
        return recovery.ColdObservation(self.events,self.order,self.cold_native,{"NATIVE_GET":self.getter})

    def run(self):
        return recovery.evaluate_recovery(pinned_case=self.held,source_inputs=self.tape,evidence=self.evidence,
            pre_read=self.pre.get,restored_read=self.restored.get,clone_read=self.clone.get,decode_cold=self.decode)


class RecoveryTests(unittest.TestCase):
    def issue(self,r,stage,reason):
        self.assertEqual((r["first_issue"]["stage"],r["first_issue"]["reason"]),(stage,reason))
        self.assertFalse(r["authorizes_restore"])
        self.assertFalse(r["authorizes_release"])

    def test_real_flow_shape_restores_post_to_pre_and_keeps_source_strict_rejection(self):
        f=Case()
        r=f.run()
        self.assertEqual({x["status"] for x in r["stages"].values()},{"PASS"})
        self.assertEqual(r["facts"]["source_persistence"]["independent_strict_source_verdict"],"REJECT")
        self.assertTrue(r["facts"]["new_cold_open"]["both_original_PRE_enet_equal"])
        self.assertEqual(f.decoder_calls,1)
        self.assertFalse(r["authorizes_write"])

    def test_template_even_with_coherently_updated_synthetic_receipt_is_not_post_seed(self):
        f=Case()
        seed=json.loads(f.evidence.seeded_witness)
        for name,row in seed["files"].items():
            data=f.pre[name].data
            row.update(sha256=recovery.sha(data),bytes=len(data))
        raw=encode(seed)
        f.evidence=replace(f.evidence,seeded_witness=raw)
        f.held=replace(f.held,seeded_witness_sha256=recovery.sha(raw))
        self.issue(f.run(),"post_seed","UNTOUCHED_TEMPLATE_OR_WRONG_SAVED_SEED")
        self.assertEqual(f.decoder_calls,0)

    def test_old_sessions_even_when_all_cold_descriptors_agree(self):
        for old in ("first","second","older-cold-session"):
            with self.subTest(old=old):
                f=Case()
                for k in ("SESSION","EXPORT_SCH","EXPORT_PCB","CLOSED"):
                    f.events[k]["session"]=old
                f.getter["session"]=old
                f.result["session"]["session"]=old
                f.held=replace(f.held,cold_session=old)
                f.reseal()
                self.issue(f.run(),"new_cold_open","OLD_SESSION_IS_NOT_NEW_COLD_OPEN")

    def test_original_source_not_a_pass_stops_before_restoration(self):
        f=Case()
        f.tape["withheld_events"]=("REOPEN_CLOSED",)
        self.issue(f.run(),"source_persistence","SOURCE_PERSISTENCE_NOT_ESTABLISHED")
        self.assertEqual(f.decoder_calls,0)

    def test_restore_with_another_project_root_is_rejected(self):
        f=Case()
        restored=json.loads(f.evidence.restored_witness)
        restored["physical_project_directory"]=[20,9]
        evidence=encode(restored)
        f.evidence=replace(f.evidence,restored_witness=evidence)
        f.held=replace(f.held,restored_witness_sha256=recovery.sha(evidence))
        self.issue(f.run(),"restored_pre","RESTORE_NOT_INDEPENDENT_SAME_ROOT")

    def test_clone_with_equal_bytes_but_not_from_the_proven_restored_entity(self):
        f=Case()
        plan=json.loads(f.evidence.cold_preflight)
        for meta in plan["source_before"]["restored"].values():
            meta["identity"]=[99,14]
        data=encode(plan)
        f.evidence=replace(f.evidence,cold_preflight=data)
        f.held=replace(f.held,cold_preflight_sha256=recovery.sha(data))
        self.issue(f.run(),"new_cold_open","COLD_CLONE_NOT_FROM_RESTORED_INSTANCE")

    def test_clone_cannot_share_restored_physical_entities(self):
        f=Case()
        plan=json.loads(f.evidence.cold_preflight)
        name=next(iter(plan["clone"]))
        plan["clone"][name]["dev"],plan["clone"][name]["ino"]=f.restored[name].identity
        data=encode(plan)
        f.evidence=replace(f.evidence,cold_preflight=data)
        f.held=replace(f.held,cold_preflight_sha256=recovery.sha(data))
        self.issue(f.run(),"new_cold_open","SHARED_OR_ALIASED_MEMBER_IDENTITY")

    def test_separately_held_cold_hash_rejects_substitution_before_decoder(self):
        f=Case()
        f.evidence=replace(f.evidence,cold_wire=b"unrelated cold report")
        self.issue(f.run(),"new_cold_open","WRONG_HELD_EVIDENCE_HASH")
        self.assertEqual(f.decoder_calls,0)

    def test_missing_cold_remains_hold_after_valid_restore(self):
        f=Case()
        f.evidence=replace(f.evidence,cold_wire=None)
        r=f.run()
        self.issue(r,"new_cold_open","MISSING_HELD_EVIDENCE")
        self.assertEqual(r["stages"]["restored_pre"]["status"],"PASS")
        self.assertEqual(r["status"],"HOLD")

    def test_clones_must_not_alias_any_original_pre_or_retired_post_entity(self):
        for from_pre in (True,False):
            with self.subTest(from_pre=from_pre):
                f=Case()
                member="board.epcb2"
                old=json.loads(f.evidence.seeded_witness)["files"][member]
                other=f.pre[member] if from_pre else recovery.ReadFile(
                    f.clone[member].data,tuple(old["identity"]),old["mtime_ns"])
                preflight=json.loads(f.evidence.cold_preflight)
                preflight["clone"][member].update(dev=other.identity[0],ino=other.identity[1],mtime_ns=other.mtime_ns)
                raw=encode(preflight)
                f.evidence=replace(f.evidence,cold_preflight=raw)
                f.held=replace(f.held,cold_preflight_sha256=recovery.sha(raw))
                f.clone[member]=other
                self.issue(f.run(),"new_cold_open","SHARED_OR_ALIASED_MEMBER_IDENTITY")
                self.assertEqual(f.decoder_calls,0)

    def test_mtime_exception_cannot_be_reassigned_to_protected_member(self):
        f=Case()
        f.events["AFTER"]["files"]["protected.epcb2"]["mtime_ns"]+=1
        f.events["AFTER"]["mtime_changed"]=["protected.epcb2"]
        f.held=replace(f.held,entry="protected.epcb2")
        f.reseal()
        r=f.run()
        self.issue(r,"new_cold_open","UNBOUND_COLD_ENTRY_MEMBER")
        self.assertEqual(r["stages"]["restored_pre"]["status"],"PASS")

    def test_pinned_wire_with_wrong_scope_or_native_body_order_is_rejected(self):
        for tag,dest in (("SCOPE","AFTER"),("RAW_PCB","SESSION"),("RAW_SCH","RAW_PCB")):
            with self.subTest(tag=tag,dest=dest):
                f=Case()
                order=list(f.order)
                order.remove(tag)
                order.insert(order.index(dest),tag)
                f.order=tuple(order)
                f.wire=encode(order)
                f.held=replace(f.held,cold_wire_sha256=recovery.sha(f.wire))
                f.evidence=replace(f.evidence,cold_wire=f.wire)
                f.reseal()
                self.issue(f.run(),"new_cold_open","COLD_WIRE_ORDER_MISMATCH")

    def test_cold_roles_cannot_replace_PRE_with_POST(self):
        f=Case()
        wrong=f.source.raw["POST_PCB"]
        f.cold_native["PCB"]=wrong
        f.events["EXPORT_PCB"].update(size=len(wrong),sha256=recovery.sha(wrong))
        f.reseal()
        self.issue(f.run(),"new_cold_open","COLD_EXPORT_NOT_ORIGINAL_PRE")

    def test_cold_protected_mtime_drift_does_not_pass(self):
        f=Case()
        f.events["AFTER"]["files"]["protected.epcb2"]["mtime_ns"]+=1
        f.events["AFTER"]["mtime_changed"]=["protected.epcb2"]
        f.reseal()
        self.issue(f.run(),"new_cold_open","COLD_PROTECTED_TIMESTAMP_MOVED")


if __name__=="__main__":
    unittest.main(verbosity=2)
