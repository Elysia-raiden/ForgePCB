"""R09p 仅用合成的联合工况、端点、通道与证据标签。"""
from dataclasses import replace
import unittest

from forgepcb import cross_domain as x
from forgepcb.source_checks import Source


PLAN = Source("demo-plan", "2", "a"*64)
COLD = x.Scene("cold-heavy", "cold", (("temp", 0), ("excitation", "step")),
               (("A", 5), ("B", 10)), PLAN, "scenario.1")
WARM = x.Scene("warm-light", "warm", (("temp", 10), ("excitation", "idle")),
               (("A", 3), ("B", 8)), PLAN, "scenario.2")
SCENES = (COLD, WARM)
LIMITS = tuple(x.Limit(sub + "_" + what, scene.id, sub, what, minimum, None, PLAN, "limit")
               for scene in SCENES for sub, what, minimum in (
                   ("A","loaded_voltage",1000), ("B","loaded_voltage",1000), ("enable","delay",500)))
CH = tuple(x.Channel(scene.id, "wire", ("input", "output"), PLAN, "channel") for scene in SCENES)
BASE = x.Frame("demo", "r1", "1"*64, "stack4", "fit1", "synthetic", "filled", "2"*64)
EDIT = x.Frame("demo", "r2", "3"*64, "stack4", "fit1", "synthetic", "filled", "4"*64)


def proof(frame, scene, kind):
    source = Source("synthetic-" + kind, "1", {"numeric":"b","channel":"c","risk_screen":"d",
                                                "measurement":"e"}[kind]*64)
    return x.Proof(frame.fingerprint,scene.fingerprint,frame.origin,kind,source,"record.1","fixture-1",True)


def view(frame, *, cold_a=1120,cold_b=1040, delay=500, reference="COVERED", topology="CONNECTED",
         risk="none_observed", length=100):
    by_id = {s.id:s for s in SCENES}
    readings = tuple(x.Reading(limit.key,limit.subject,
                               {"A":cold_a if limit.scene == COLD.id else 1150,
                                "B":cold_b if limit.scene == COLD.id else 1100,
                                "enable":delay if limit.scene == COLD.id else 605}[limit.subject],
                               x.UNITS[limit.metric],proof(frame,by_id[limit.scene],"numeric"),True)
                     for limit in LIMITS)
    returns = tuple(x.Return(ch.key,ch.endpoints,topology,reference,
                             (("input","section","output"),) if topology == "CONNECTED" else (),
                             ("tee",),"bound plane evidence",proof(frame,by_id[ch.scene],"channel")) for ch in CH)
    screens = tuple(x.Risk(ch.key,risk,"isolated screening",
                           proof(frame,by_id[ch.scene],"risk_screen")) for ch in CH)
    return x.View(frame, readings, returns, screens, route_length_nm=length)


def compare(before=None,after=None,**opts):
    before = view(BASE) if before is None else before
    after = view(EDIT,length=70) if after is None else after
    settings = dict(scenes=SCENES,limits=LIMITS,channels=CH,complete=True)
    return x.compare(before,after,**(settings | opts))


class CrossDomainTests(unittest.TestCase):
    def test_baseline_synthetic_only_and_order_invariance(self):
        result = compare()
        self.assertEqual(result["status"], "SYNTHETIC_ONLY")
        self.assertEqual(result["worst"][1]["after"], dict(subject="B",margin=40,unit="uV"))
        self.assertEqual(result["numeric"][2]["after"]["margin"],0)
        self.assertEqual(result["emi_compliance"], "UNKNOWN")
        self.assertEqual(result["hardware_verdict"], "UNKNOWN")
        self.assertFalse(result["release_authorized"])
        self.assertEqual(result,compare(scenes=SCENES[::-1],limits=LIMITS[::-1],channels=CH[::-1]))

    def test_y15_shorter_route_does_not_hide_worst_voltage_or_reference(self):
        after = view(EDIT,cold_a=1250,cold_b=990,reference="GAP",length=45)
        result = compare(after=after)
        self.assertEqual((result["status"],result["route_length_nm"]), ("REJECT",(100,45)))
        self.assertEqual(result["worst"][1]["after"], dict(subject="B",margin=-10,unit="uV"))
        self.assertIn("numeric_limit", {i["code"] for i in result["issues"]})
        self.assertIn("reference_gap", {i["code"] for i in result["issues"]})
        self.assertEqual(result["channels"][0]["after"]["stubs"],("tee",))
        self.assertEqual(result["channels"][0]["after"]["reference"],"GAP")

    def test_t10_regression_above_limit_and_cut_path(self):
        result = compare(after=view(EDIT,cold_a=1400,cold_b=1020,length=10))
        self.assertEqual(result["status"],"REJECT")
        self.assertEqual({i["code"] for i in result["issues"]},{"margin_regression"})
        result = compare(after=view(EDIT,topology="DISCONNECTED",reference="UNKNOWN"))
        self.assertEqual(result["status"],"REJECT")
        self.assertIn("channel_disconnected",{i["code"] for i in result["issues"]})

    def test_y13_timing_keeps_joint_scene_and_boundary(self):
        result = compare(after=view(EDIT,delay=300))
        self.assertEqual(result["status"],"REJECT")
        self.assertEqual(result["worst"][0]["after"],dict(subject="enable",margin=-200,unit="us"))
        prior = view(BASE)
        candidate = view(EDIT)
        by_key = {m.site:m for m in candidate.numeric}
        cold_delay = (COLD.id,"enable_delay")
        changed = replace(by_key[cold_delay],proof=proof(EDIT,WARM,"numeric"))
        wrong = replace(candidate,numeric=tuple(changed if m.site==cold_delay else m for m in candidate.numeric))
        result = compare(prior,wrong)
        self.assertEqual(result["status"],"UNKNOWN")
        self.assertIsNone(result["worst"][0]["after"])
        self.assertTrue(any(i["code"]=="binding_mismatch" for i in result["issues"]))

    def test_t13_missing_fill_and_mixed_revision_do_not_reuse_coverage(self):
        no_fill = replace(EDIT,fill_state="outline",fill_hash=None)
        result = compare(after=view(no_fill))
        self.assertEqual(result["status"],"UNKNOWN")
        self.assertTrue(any(i["code"]=="missing_filled_copper" for i in result["issues"]))
        old = view(BASE)
        current = replace(view(EDIT),channels=old.channels)
        self.assertEqual(compare(after=current)["status"],"UNKNOWN")
        for incompatible in (replace(EDIT,project="other"),replace(EDIT,origin="actual"),
                             replace(EDIT,stack="other"),replace(EDIT,assembly="other"),BASE):
            with self.subTest(incompatible=incompatible), self.assertRaises(ValueError):
                compare(after=view(incompatible))
        stale_fill = replace(EDIT,fill_hash=BASE.fill_hash)
        self.assertEqual(compare(after=view(stale_fill))["status"],"UNKNOWN")

    def test_missing_endpoint_and_model_outside_domain_do_not_report_worst(self):
        omit = tuple(l for l in LIMITS if l.key != (COLD.id,"B_loaded_voltage"))
        result = compare(limits=omit)
        self.assertEqual(result["status"],"UNKNOWN")
        self.assertIsNone(result["worst"][1]["after"])
        self.assertIn("loaded_endpoint_omitted",{i["code"] for i in result["issues"]})
        after = view(EDIT)
        invalid = replace(after.numeric[0],within_model=False)
        report = compare(after=replace(after,numeric=(invalid,)+after.numeric[1:]))
        self.assertEqual(report["status"],"UNKNOWN")
        self.assertTrue(any(i["code"]=="model_domain_unconfirmed" for i in report["issues"]))

    def test_screen_does_not_change_reference_numeric_or_compliance(self):
        report = compare(after=view(EDIT,reference="GAP",risk="none_observed"))
        self.assertEqual(report["status"],"REJECT")
        self.assertEqual(report["risk_screen"][0]["after"]["level"],"none_observed")
        self.assertEqual(report["emi_compliance"],"UNKNOWN")
        report = compare(after=view(EDIT,risk="flagged"))
        self.assertEqual(report["risk_screen"][0]["after"]["level"],"flagged")
        self.assertEqual(report["status"],"SYNTHETIC_ONLY")
        self.assertEqual(report["emi_compliance"],"UNKNOWN")

    def test_measurement_is_never_created_from_model_or_synthetic_evidence(self):
        candidate = view(EDIT)
        first = candidate.numeric[0]
        report = compare(after=replace(candidate,measurements=(first,)))
        self.assertEqual(report["measurements"][0]["after"]["gap"],"evidence_kind_mismatch")
        fake = replace(first,within_model=None,proof=proof(EDIT,COLD,"measurement"))
        report = compare(after=replace(candidate,measurements=(fake,)))
        self.assertEqual(report["measurements"][0]["after"]["gap"],"physical_measurement_missing")
        self.assertEqual(report["hardware_verdict"],"UNKNOWN")

        # 仍全是合成数值，仅测试上游真实来源标记的分流，不采集任何实物。
        real_base, real_edit = (replace(frame,origin="actual") for frame in (BASE,EDIT))
        candidate = view(real_edit)
        measured = replace(candidate.numeric[0],value=990,within_model=None,
                           proof=proof(real_edit,COLD,"measurement"))
        report = compare(view(real_base),replace(candidate,measurements=(measured,)))
        self.assertEqual(report["status"],"REJECT")
        self.assertEqual(report["numeric"][0]["after"]["margin"],120)
        self.assertEqual(report["measurements"][0]["after"]["margin"],-10)
        self.assertIn("measured_limit",{i["code"] for i in report["issues"]})
