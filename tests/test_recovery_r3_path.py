"""New path evidence is affirmative only on the explicit R3 wire and held originals."""
from base64 import b64encode
from copy import deepcopy
from dataclasses import replace
import json
import unittest

from forgepcb.targeted_persistence import cold_report,recovery
from test_restore_wire import Wire,encode


def wrapped(data):
    raw=encode(data) if type(data) is dict else data
    return {"returncode":0,"stdout_b64":b64encode(raw).decode(),"stderr_b64":""},recovery.sha(raw)


class R3:
    def __init__(self):
        self.old=Wire()
        self.old.hold()
        self.case=self.old.case
        self.path=self.case.tape["plan"]["runtime_entry"]
        self.request=["open","--path",self.path,"--headless","false","--mode","offline"]
        self.active=self.case.held.cold_session
        self.rows=self.old.rows[:]
        self.events=deepcopy(self.old.events)
        self.events["SESSION"]["opened"]={"path":self.path}
        self.opened={"ok":True,"value":{"sessionId":self.active,"path":self.path,"mode":"OFFLINE","headless":False}}
        self.closed={"ok":True,"value":{"sessionId":self.active,"status":"closed","headless":False}}
        self.prepare=json.loads(self.case.evidence.cold_preflight)
        self.prepare["restoration_sha256"]=self.case.held.restored_witness_sha256
        self.prepare["expected_open"]=self.request[:]
        entries={"project/"+k:dict(v) for k,v in self.case.held.before_inventory.items()}
        entries["probe.py"]={"sha256":recovery.sha(b"new probe"),"bytes":9}
        self.prepare["probe_sha256"]=entries["probe.py"]["sha256"]
        self.prepare["expected_entries"]=deepcopy(entries)
        self.packet={"entries":entries,"open_argv":self.request[:],"stdin_sha256":recovery.sha(b"r3 stdin")}
        self.pretend_old=False

    def assemble(self, *, drop=None, repeat=None, wrong_held_reply=False):
        extra={}
        open_event,open_sha=wrapped(self.opened)
        close_event,close_sha=wrapped(self.closed)
        extra["OPEN_CLI_WIRE"]=open_event
        extra["CLOSE_CLI_WIRE"]=close_event
        extra["OPEN_REQUEST"]={"argv":self.request}
        wire=[]
        for row in self.rows:
            tag=row.partition(b" ")[0].decode()
            before=("OPEN_REQUEST","OPEN_CLI_WIRE") if tag=="SESSION" else ("CLOSE_CLI_WIRE",) if tag=="CLOSED" else ()
            if not self.pretend_old:
                for injected in before:
                    if injected!=drop:
                        line=injected.encode()+b" "+encode(extra[injected])
                        wire.extend([line]*(2 if injected==repeat else 1))
            if tag=="SESSION":
                row=b"SESSION "+encode(self.events[tag])
            wire.append(row)
        raw=b"\n".join(wire)+b"\n"
        summary=encode({"observations":{"CLIENT":"synthetic client",**self.events},
                        "raw_sha256":recovery.sha(raw),"slot_exit":0})
        proof=encode({"status":"INDEPENDENT_OFFLINE_PATH_AND_RECOVERY_MATCH","started_editor_in_verifier":False,
             "restoration_sha256":self.case.held.restored_witness_sha256,"stdin_sha256":self.packet["stdin_sha256"],
             "probe_sha256":self.prepare["probe_sha256"],"wire_sha256":recovery.sha(raw),
             "exact_stdin_manifest_reproduced":True,"readonly_getter":{"receipt":self.events["NATIVE_GET"]},
             "raw_cli_sha256":{"OPEN_CLI_WIRE-stdout":open_sha,"CLOSE_CLI_WIRE-stdout":close_sha,
                               "OPEN_CLI_WIRE-stderr":recovery.sha(b""),"CLOSE_CLI_WIRE-stderr":recovery.sha(b"")},
             "normal_close_and_slot_released":True,"host_inputs_and_clones_unchanged":True,"session":self.active})
        packet=encode(self.packet)
        pre=encode(self.prepare)
        pin=replace(self.case.held,cold_wire_sha256=recovery.sha(raw),cold_summary_sha256=recovery.sha(summary),
                    cold_result_sha256=recovery.sha(proof),cold_preflight_sha256=recovery.sha(pre))
        evidence=replace(self.case.evidence,cold_wire=raw,cold_summary=summary,cold_result=proof,
                         cold_preflight=pre,cold_stdin_manifest=packet)
        path_pin=recovery.HeldR3Path(self.path,tuple(self.request),recovery.sha(packet),
                                    "0"*64 if wrong_held_reply else open_sha,close_sha)
        return dict(pinned_case=pin,source_inputs=self.case.tape,evidence=evidence,pre_read=self.case.pre.get,
                    restored_read=self.case.restored.get,clone_read=self.case.clone.get,r3_path=path_pin)


class R3PathTests(unittest.TestCase):
    def reject(self,kwargs,reason):
        internal=recovery.evaluate_recovery(**kwargs)
        report=cold_report.report_offline_recovery(**kwargs)
        self.assertIsNotNone(internal["first_issue"],f"unexpected acceptance: {internal['status']}")
        self.assertEqual(internal["first_issue"]["reason"],reason)
        self.assertEqual(report["cold_open_path_receipt"]["status"],"NOT_ASSESSED")
        self.assertEqual(report["recovery_status"],"REJECT")
        self.assertEqual([s["status"] for s in report["stages"]],["PASS"]*3+["REJECT"])
        self.assertNotIn("/independent/private/",json.dumps(report))

    def test_r3_path_is_affirmative_without_exposing_it_or_granting_authority(self):
        check=R3()
        report=cold_report.report_offline_recovery(**check.assemble())
        self.assertEqual(report["cold_open_path_receipt"]["status"],"VERIFIED")
        self.assertEqual(report["recovery_status"],"PASS")
        self.assertEqual(report["original_strict_single_value"]["status"],"REJECT")
        self.assertFalse(report["authorization"]["site_session"])
        self.assertNotIn(check.path,json.dumps(report))
        self.assertNotIn(check.active,json.dumps(report))

    def test_legacy_not_upgraded_even_with_a_path_shaped_field_or_new_pins(self):
        f=R3()
        f.old.change("SESSION","path",f.path)
        f.old.hold()
        c=f.case
        report=cold_report.report_offline_recovery(pinned_case=c.held,source_inputs=c.tape,evidence=c.evidence,
             pre_read=c.pre.get,restored_read=c.restored.get,clone_read=c.clone.get)
        self.assertEqual(report["cold_open_path_receipt"]["status"],"PRESENT_UNVERIFIED")
        f.pretend_old=True
        self.reject(f.assemble(),"COLD_WIRE_ORDER_MISMATCH")

    def test_same_normalized_path_is_not_exact(self):
        f=R3()
        parent,_,leaf=f.path.rpartition("/")
        f.opened["value"]["path"]=parent+"/./"+leaf
        self.reject(f.assemble(),"R3_OPENED_PATH_MISMATCH")

    def test_coherently_reheld_same_filename_in_another_root_stays_rejected(self):
        for injected_mapping in (False,True):
            with self.subTest(injected_mapping=injected_mapping):
                f=R3()
                original=f.case.tape["plan"]["runtime_entry"]
                f.path="/independent/private/design/demo.eprj3"
                f.request[2]=f.path
                f.prepare["expected_open"][2]=f.packet["open_argv"][2]=f.path
                f.opened["value"]["path"]=f.path
                f.events["SESSION"]["opened"]["path"]=f.path
                if injected_mapping:
                    # Even two matching new declarations cannot issue a registered root mapping.
                    fake={"from":original,"to":f.path}
                    f.prepare["root_mapping"]=f.packet["root_mapping"]=fake
                self.assertEqual(f.case.tape["plan"]["runtime_entry"],original)
                self.reject(f.assemble(),"R3_RUNTIME_ENTRY_MISMATCH")

    def test_wrong_old_open_or_close_sid_fails_even_with_reheld_cli_reply(self):
        for attr,reason in (("opened","R3_OPENED_SESSION_MISMATCH"),("closed","R3_CLOSED_SESSION_MISMATCH")):
            f=R3()
            getattr(f,attr)["value"]["sessionId"]="older-cold-session"
            self.reject(f.assemble(),reason)

    def test_missing_repeated_or_wrong_digest_for_original_reply(self):
        self.reject(R3().assemble(drop="OPEN_CLI_WIRE"),"COLD_WIRE_ORDER_MISMATCH")
        self.reject(R3().assemble(repeat="CLOSE_CLI_WIRE"),"COLD_WIRE_ORDER_MISMATCH")
        self.reject(R3().assemble(wrong_held_reply=True),"R3_HELD_CLI_REPLY_MISMATCH")

    def test_wrong_preheld_open_or_project_packet_does_not_sign_off(self):
        f=R3()
        f.prepare["expected_open"][2]="/different/demo.eprj3"
        self.reject(f.assemble(),"R3_HELD_OPEN_REQUEST_MISMATCH")
        f=R3()
        f.packet["entries"]["project/demo.eprj3"]["sha256"]="1"*64
        self.reject(f.assemble(),"R3_STDIN_MANIFEST_MISMATCH")

    def test_missing_packet_is_hold_prefix_unaffected(self):
        kwargs=R3().assemble()
        kwargs["evidence"]=replace(kwargs["evidence"],cold_stdin_manifest=None)
        report=cold_report.report_offline_recovery(**kwargs)
        self.assertEqual([s["status"] for s in report["stages"]],["PASS"]*3+["HOLD"])
        self.assertEqual(report["cold_open_path_receipt"]["status"],"NOT_ASSESSED")
