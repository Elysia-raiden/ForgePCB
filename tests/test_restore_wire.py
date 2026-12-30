"""The portable decoder and actual recovery admission, using synthetic captures."""
from base64 import b64encode
from copy import deepcopy
from dataclasses import replace
import json
import unittest

from forgepcb.targeted_persistence import recovery, restore_wire
from test_targeted_recovery import Case, encode


class Wire:
    def __init__(self):
        self.case=Case()
        self.events={**deepcopy(self.case.events),"NATIVE_GET":deepcopy(self.case.getter)}
        self.rows=["CLIENT \"synthetic client\"".encode(),b'API {"cls":"Doc","method":"read"}']
        for tag in recovery.cold_wire_order("NATIVE_GET"):
            payload=(b64encode(self.case.cold_native[tag[4:]]) if tag.startswith("RAW_")
                     else encode(self.events[tag]))
            self.rows.append(tag.encode()+b" "+payload)
        self.case.decode=restore_wire.decode_cold_wire

    def locate(self, label):
        return next(i for i,row in enumerate(self.rows) if row.startswith(label.encode()+b" "))

    def change(self, tag, key, value):
        self.events[tag][key]=value
        self.rows[self.locate(tag)]=tag.encode()+b" "+encode(self.events[tag])

    def raw(self):
        return b"\n".join(self.rows)+b"\n"

    def hold(self, *, repin=True):
        wire=self.raw()
        self.case.wire=wire
        self.case.evidence=replace(self.case.evidence,cold_wire=wire)
        if repin:
            self.case.held=replace(self.case.held,cold_wire_sha256=recovery.sha(wire))
        summary={"exit_code":0,"raw_sha256":self.case.held.cold_wire_sha256,
                 "observations":{"CLIENT":"synthetic client",**self.events}}
        b=encode(summary)
        self.case.evidence=replace(self.case.evidence,cold_summary=b)
        self.case.held=replace(self.case.held,cold_summary_sha256=recovery.sha(b))
        result=encode({**self.case.result,"getter":{"receipt":self.events["NATIVE_GET"]}})
        self.case.evidence=replace(self.case.evidence,cold_result=result)
        self.case.held=replace(self.case.held,cold_result_sha256=recovery.sha(result))

    def run(self):
        return self.case.run()


class RestoreWireTests(unittest.TestCase):
    def reason(self,w,expected):
        r=w.run()
        self.assertEqual(r["stages"]["restored_pre"]["status"],"PASS")
        self.assertEqual(r["stages"]["new_cold_open"]["status"],"REJECT")
        self.assertEqual(r["first_issue"]["reason"],expected)

    def test_actual_wire_type_is_consumed_by_recovery_no_path_synthesized(self):
        w=Wire()
        w.hold()
        self.assertEqual(w.run()["status"],"PASS")
        plain=restore_wire.decode_cold_wire(w.raw())
        moved=restore_wire.decode_cold_wire(w.raw(),getter_separately_recorded=True)
        self.assertNotIn("opened.path",plain.events["SESSION"])
        self.assertNotIn("path",plain.events["SESSION"])
        self.assertNotIn("NATIVE_GET",moved.events)
        self.assertEqual(plain.events["NATIVE_GET"],moved.separately_recorded["NATIVE_GET"])
        self.assertEqual(plain.native,moved.native)
        self.assertEqual(plain,restore_wire.decode_cold_wire(w.raw().replace(b"\n",b"\r\n")))

    def test_strict_duplicates_even_on_recustodied_wire(self):
        for tag in ("SCOPE","RAW_PCB","NATIVE_GET","CLOSED"):
            with self.subTest(tag=tag):
                w=Wire()
                i=w.locate(tag)
                w.rows.insert(i,w.rows[i])
                w.hold()
                self.reason(w,"COLD_WIRE_ORDER_MISMATCH")
        w=Wire()
        w.rows[w.locate("SESSION")]=b'SESSION {"session":"other","session":"same"}'
        w.hold()
        self.reason(w,"COLD_WIRE_JSON_INVALID")

    def test_raw_move_scope_move_and_intervening_text_fail_closed(self):
        for tag,before in (("RAW_PCB","SESSION"),("SCOPE","AFTER"),(None,"RAW_SCH")):
            with self.subTest(tag=tag):
                w=Wire()
                row=w.rows.pop(w.locate(tag)) if tag else b"API diagnostic"
                w.rows.insert(w.locate(before),row)
                w.hold()
                self.reason(w,"COLD_WIRE_ORDER_MISMATCH")

    def test_wrong_full_pin_wrong_native_digest_and_crossed_raw_roles(self):
        w=Wire()
        w.hold(repin=False)
        self.reason(w,"WRONG_HELD_EVIDENCE_HASH")
        for action in ("digest","swap"):
            w=Wire()
            if action=="digest":
                w.change("EXPORT_PCB","sha256","0"*64)
            else:
                sch,pcb=(w.locate("RAW_"+side) for side in ("SCH","PCB"))
                a,b=(w.rows[i].split(b" ",1)[1] for i in (sch,pcb))
                w.rows[sch],w.rows[pcb]=b"RAW_SCH "+b,b"RAW_PCB "+a
            w.hold()
            self.reason(w,"COLD_EXPORT_NOT_ORIGINAL_PRE")

    def test_export_getter_and_close_are_bound_to_same_fresh_session(self):
        for tag,expected in (("EXPORT_PCB","COLD_EXPORT_NOT_ORIGINAL_PRE"),
                             ("NATIVE_GET","GETTER_SCOPE_MISMATCH"),
                             ("CLOSED","COLD_CLOSE_OR_DURABLE_BYTES_MISMATCH")):
            with self.subTest(tag=tag):
                w=Wire()
                w.change(tag,"session","older-cold-session")
                w.hold()
                self.reason(w,expected)

    def test_entire_reheld_old_capture_is_not_fresh(self):
        w=Wire()
        old=w.case.held.prior_sessions[0]
        for tag in ("SESSION","EXPORT_SCH","EXPORT_PCB","NATIVE_GET","CLOSED"):
            w.change(tag,"session",old)
        w.case.held=replace(w.case.held,cold_session=old)
        w.case.result["session"]={"session":old}
        w.hold()
        self.reason(w,"OLD_SESSION_IS_NOT_NEW_COLD_OPEN")

    def test_evidence_mode_does_not_fill_missing_getter(self):
        w=Wire()
        w.rows.pop(w.locate("NATIVE_GET"))
        with self.assertRaises(recovery.Refused):
            restore_wire.decode_cold_wire(w.raw(),getter_separately_recorded=True)


if __name__=="__main__":
    unittest.main()
