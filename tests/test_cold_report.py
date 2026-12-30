"""Report-only admission, held-source behavior, and absence of path leakage."""
from dataclasses import replace
import json
import unittest

from forgepcb.targeted_persistence import cold_report, recovery
from test_restore_wire import Wire


def render(f, **overrides):
    case=f.case
    supplied=dict(pinned_case=case.held,source_inputs=case.tape,evidence=case.evidence,
                  pre_read=case.pre.get,restored_read=case.restored.get,clone_read=case.clone.get)
    supplied.update(overrides)
    return cold_report.report_offline_recovery(**supplied)


class ColdReportTests(unittest.TestCase):
    def setUp(self):
        self.w=Wire()
        self.w.hold()

    def test_four_passes_do_not_overturn_strict_reject_or_grant_any_authority(self):
        report=render(self.w)
        self.assertEqual([s["stage"] for s in report["stages"]],list(recovery.STAGES))
        self.assertEqual([s["status"] for s in report["stages"]],["PASS"]*4)
        self.assertEqual(report["recovery_status"],"PASS")
        self.assertEqual(report["original_strict_single_value"]["status"],"REJECT")
        self.assertEqual(report["cold_open_path_receipt"]["status"],"NOT_RECORDED")
        for key in ("site_session","write","restore","release"):
            self.assertIs(report["authorization"][key],False)
        printable=json.dumps(report)
        self.assertNotIn("demo.eprj3",printable)
        self.assertNotIn("different-cold-session",printable)
        self.assertNotIn("protected.epcb2",printable)

    def test_cannot_supply_fake_pass_result_or_substitute_decoder(self):
        claim={"status":"PASS","stages":{s:{"status":"PASS"} for s in recovery.STAGES}}
        for key,value in (("result",claim),("decode_cold",lambda _:claim)):
            with self.subTest(key=key), self.assertRaises(TypeError):
                render(self.w,**{key:value})
        report=render(self.w,evidence=claim)
        self.assertEqual(report["recovery_status"],"REJECT")
        self.assertEqual(report["first_unestablished_stage"],"source_persistence")

    def test_missing_wire_keeps_restored_fact_and_original_strict_reject(self):
        report=render(self.w,evidence=replace(self.w.case.evidence,cold_wire=None))
        self.assertEqual([s["status"] for s in report["stages"]],["PASS"]*3+["HOLD"])
        self.assertEqual(report["first_unestablished_stage"],"new_cold_open")
        self.assertEqual(report["cold_open_path_receipt"]["status"],"NOT_ASSESSED")
        self.assertEqual(report["original_strict_single_value"]["status"],"REJECT")

    def test_wrong_wire_cannot_be_excused_by_unchanged_held_summary(self):
        altered=self.w.case.evidence.cold_wire+b"CLOSED {}\n"
        report=render(self.w,evidence=replace(self.w.case.evidence,cold_wire=altered))
        self.assertEqual(report["recovery_status"],"REJECT")
        self.assertEqual(report["stages"][-1]["note"],"Retained evidence does not match its held digest")

    def test_bound_capture_path_field_never_grants_or_displays_path(self):
        private=r"C:\Users\private\secret\design.eprj3"
        self.w.change("SESSION","opened",{"path":private})
        self.w.hold()
        report=render(self.w)
        self.assertEqual(report["recovery_status"],"PASS")
        self.assertEqual(report["cold_open_path_receipt"]["status"],"PRESENT_UNVERIFIED")
        self.assertNotIn("secret",json.dumps(report))
        self.assertFalse(report["authorization"]["site_session"])

    def test_unknown_reader_issue_cannot_inject_a_path_or_pass(self):
        def malformed_reader(_):
            raise recovery.Refused("PASS",r"C:\Users\private\secret.epcb2")
        report=render(self.w,pre_read=malformed_reader)
        self.assertEqual(report["recovery_status"],"REJECT")
        self.assertEqual(report["first_unestablished_stage"],"restored_pre")
        self.assertNotIn("secret",json.dumps(report))


if __name__=="__main__":
    unittest.main()
