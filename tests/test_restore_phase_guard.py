"""Restore is exact-to-original even when the original native roles disagree."""
from base64 import b64encode
from collections import Counter
from dataclasses import replace
import json
import unittest

from forgepcb.targeted_persistence import cold_report,recovery
from test_restore_wire import Wire,encode
from test_recovery_r3_path import R3


def revise_native(f,role,edit):
    source=f.case.source
    values=json.loads(source.raw[role])
    edit(values["components"])
    raw=encode(values)
    source.raw[role]=raw
    stamp={"bytes":len(raw),"sha256":recovery.sha(raw)}
    source.transfer[role].update(stamp)
    source.by("EXPORT_"+role)["payload"].update(size=stamp["bytes"],sha256=stamp["sha256"])
    if role.startswith("PRE_"):
        side=role[4:]
        f.case.cold_native[side]=raw
        event="EXPORT_"+side
        f.events[event].update(size=stamp["bytes"],sha256=stamp["sha256"])
        f.rows[f.locate(event)]=event.encode()+b" "+encode(f.events[event])
        body="RAW_"+side
        f.rows[f.locate(body)]=body.encode()+b" "+b64encode(raw)


def report(f,**patch):
    f.hold()
    c=f.case
    inputs=dict(pinned_case=c.held,source_inputs=c.tape,evidence=c.evidence,pre_read=c.pre.get,
                restored_read=c.restored.get,clone_read=c.clone.get)
    inputs.update(patch)
    return cold_report.report_offline_recovery(**inputs)


class PhaseGuardTests(unittest.TestCase):
    def pair(self,report,status):
        self.assertEqual(report["recovery_status"],"PASS")
        self.assertEqual(report["native_readback"]["same_role_original_pre_bytes"],{"SCH":"MATCH","PCB":"MATCH"})
        value=report["native_readback"]["target_native_value_agreement"]
        self.assertEqual(value["status"],status)
        return value["sides"]

    def test_different_retains_four_passes_reads_each_native_role_once(self):
        fixture=Wire()
        got=Counter()
        def native(role):
            got[role]+=1
            self.assertEqual(got[role],1)
            return fixture.case.source.raw[role]
        actual=report(fixture,source_inputs=dict(fixture.case.tape,native_read=native))
        self.assertEqual([s["status"] for s in actual["stages"]],["PASS"]*4)
        self.assertEqual(actual["original_strict_single_value"]["status"],"REJECT")
        value=self.pair(actual,"DIFFERENT")
        self.assertEqual([value[side]["literal"] for side in ("SCH","PCB")],["3k","2k"])
        self.assertEqual(set(got),{"PRE_SCH","PRE_PCB","POST_SCH","POST_PCB","REOPEN_SCH","REOPEN_PCB"})

    def test_r3_path_verified_does_not_turn_native_disagreement_into_agreement(self):
        got=cold_report.report_offline_recovery(**R3().assemble())
        self.pair(got,"DIFFERENT")
        self.assertEqual(got["cold_open_path_receipt"]["status"],"VERIFIED")

    def test_exact_matching_values_and_no_unit_normalization(self):
        for edited,expected in (("2k","MATCH"),("2000Ω","DIFFERENT"),("2K","DIFFERENT")):
            f=Wire()
            revise_native(f,"PRE_SCH",lambda rows:rows["U1"]["props"].update(Value=edited))
            fields=self.pair(report(f),expected)
            self.assertEqual(fields["SCH"]["literal"],edited)

    def test_selects_held_uid_not_a_same_ref_decoy_or_component_map_key(self):
        f=Wire()
        def rename(rows):
            rows["other-map-key"]=rows.pop("U1")
            rows["other-map-key"]["props"]["Designator"]="OTHER"
            rows["U1"]={"props":{"Unique ID":"different-uid","Designator":"R1","Value":"999k"},
                        "pinInfoMap":{"1":{"number":"1","net":"net-b"}}}
        for role in f.case.source.raw:
            revise_native(f,role,rename)
        values=self.pair(report(f),"DIFFERENT")
        self.assertEqual([values[side]["literal"] for side in ("SCH","PCB")],["3k","2k"])

    def test_missing_and_nontext_do_not_manufacture_agreement(self):
        for mode,status in (("missing","VALUE_NOT_RECORDED"),("nontext","VALUE_NOT_NONEMPTY_TEXT")):
            f=Wire()
            def lose(rows):
                if mode=="missing":
                    rows["U1"]["props"].pop("Value")
                else:
                    rows["U1"]["props"]["Value"]=2000
            revise_native(f,"PRE_SCH",lose)
            views=self.pair(report(f),"UNVERIFIED")
            self.assertEqual(views["SCH"]["status"],status)
            self.assertIsNone(views["SCH"]["literal"])
            self.assertEqual(views["PCB"]["literal"],"2k")

    def test_arbitrary_native_text_is_compared_but_path_is_not_displayed(self):
        f=Wire()
        revise_native(f,"PRE_SCH",lambda rows:rows["U1"]["props"].update(Value="/user/private/hidden.bin"))
        result=report(f)
        view=self.pair(result,"DIFFERENT")
        self.assertTrue(view["SCH"]["literal_withheld"])
        self.assertNotIn("hidden.bin",json.dumps(result))

    def test_missing_or_ambiguous_uid_is_never_guessed(self):
        row=lambda uid,value:{"props":{"Unique ID":uid,"Value":value,"Designator":"R1"}}
        result=recovery._target_value_pair({"SCH":{"components":{"ref-R1":row("another","2k")}},
            "PCB":{"components":{"p1":row("u1","2k"),"p2":row("u1","2k")}}},"u1")
        self.assertEqual(result["status"],"UNVERIFIED")
        self.assertEqual(result["sides"]["SCH"]["status"],"UID_NOT_FOUND")
        self.assertEqual(result["sides"]["PCB"]["status"],"UID_NOT_UNIQUE")

    def test_late_missing_wire_makes_no_native_agreement_claim(self):
        f=Wire()
        f.hold()
        result=report(f,evidence=replace(f.case.evidence,cold_wire=None))
        self.assertEqual(result["native_readback"]["target_native_value_agreement"]["status"],"NOT_ASSESSED")
        self.assertEqual([s["status"] for s in result["stages"]],["PASS"]*3+["HOLD"])
