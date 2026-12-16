"""R09c 全用合成联合工况、场景与归一化记录。"""
from dataclasses import replace
from hashlib import sha256
import json
import unittest

from forgepcb import cross_domain as xd
from forgepcb.correction_review import (Goal, Option, Policy, Probe, ProbeAccess, Receipt, compare,
                                         context_hash, model_digest)
from forgepcb.eco_review import Plan, Slice
from forgepcb.manufacturing_review import REQUIRED_DOMAINS, VERSION as MANUFACTURING_VERSION
from forgepcb.placement_review import Rect
from forgepcb.project import canonical, digest
from forgepcb.route_review import Edit, Native, Proposal, Shape
from forgepcb.source_checks import Source


def fake_source(name):
    return Source("fixture:" + name, "v1", sha256(name.encode()).hexdigest())


def packet(domain, scene, binding, report, name=None):
    raw = canonical(dict(domain=domain, scene=scene, context_hash=binding, report=report))
    return Receipt(Source("fixture:" + (name or str((domain, scene))), "v1", sha256(raw.encode()).hexdigest()), raw)


class CorrectionTests(unittest.TestCase):
    def setUp(self):
        self.firmware = fake_source("firmware-v1")
        self.cold = xd.Scene("cold", "boot", (("firmware_sha256", self.firmware.sha256), ("temp", -5)),
                             (("P", 1), ("Q", 2)), fake_source("cold-scene"), "model:case:cold")
        self.warm = xd.Scene("warm", "run", (("firmware_sha256", self.firmware.sha256), ("temp", 5)),
                             (("P", 2), ("Q", 1)), fake_source("warm-scene"), "model:case:warm")
        self.scenes = (self.cold, self.warm)
        self.parent_shape = Shape("tail", "net-x", "trace", ("a",), Rect(0, 0, 1, 50), "trace:1")
        self.fixed = Shape("locked", "net-x", "protected", ("a",), Rect(1, 1, 2, 2), "pad:locked")
        self.original = Native("project", "r1", "nm", "stack", (self.parent_shape, self.fixed), True)
        self.trim = replace(self.parent_shape, envelope=Rect(0, 0, 1, 30), geometry_ref="trace:2")
        self.candidate = replace(self.original, revision="r2", shapes=(self.trim, self.fixed))
        self.baseline = xd.Frame("project", "r1", self.original.fingerprint, "stack", "partial", "synthetic",
                                 "filled", digest("prior filled"))
        self.final = replace(self.baseline, revision="r2", native_hash=self.candidate.fingerprint,
                             fill_hash=digest("new filled"))
        self.limits = tuple(xd.Limit(site, s.id, site, "loaded_voltage", 1000, 1500,
                                     fake_source("limit-" + site), "design:bounds")
                            for s in self.scenes for site in ("P", "Q"))
        self.channels = tuple(xd.Channel(s.id, "rail", ("src", "sink"), fake_source("channel"), "ports")
                              for s in self.scenes)
        self.probes = tuple(Probe("P-" + s.id, (s.id, "P"), "IC-9", "pad.P", "return.3",
                                  fake_source("point:" + s.id), "仅合成限值，不代表实测",
                                  "核对工况与证据后再考虑负载差异") for s in self.scenes)
        self.initial = self.view(self.baseline, cold_p=950)
        self.after = self.view(self.final, cold_p=1060)
        self.policy = Policy(self.baseline, model_digest(self.initial), fake_source("acceptance"), self.firmware,
                             5, ("tail",), ("locked",), self.scenes, self.limits, self.channels,
                             (Goal(("cold", "P"), "numeric", fake_source("known-budget-problem")),),
                             self.probes, True)
        plan = Proposal("trim", self.original.fingerprint, "fixture:designed option", "change trimmed shape",
                        "review connected load and reference plane", (Edit("tail", self.parent_shape, self.trim),),
                        30, 0)
        self.plan = Plan("approved-operation", "r2", digest("diagnosis"), digest("route policy"),
                         (Slice("tail", "removed-fragment", (30, 50)),), plan)

    def proof(self, frame, scene, kind):
        return xd.Proof(frame.fingerprint, scene.fingerprint, "synthetic", kind,
                        fake_source(":".join((frame.revision, scene.id, kind))),
                        "fixture:input-1", "fixture-method-1", True)

    def view(self, frame, cold_p, cold_q=1120, reference="COVERED", topology="CONNECTED"):
        table = {s.id: s for s in self.scenes}
        numbers = tuple(xd.Reading(l.key, l.subject, cold_p if l.key == ("cold", "P") else (
            cold_q if l.key == ("cold", "Q") else 1120), "uV", self.proof(frame, table[l.scene], "numeric"),
            True) for l in self.limits)
        channels = tuple(xd.Return(c.key, c.endpoints, topology, reference,
                                   (("src", "trace", "sink"),) if topology == "CONNECTED" else (),
                                   (), "fixture reference", self.proof(frame, table[c.scene], "channel"))
                         for c in self.channels)
        return xd.View(frame, numbers, channels, route_length_nm=30 if frame.revision != "r1" else 50)

    def eco_report(self, option):
        return dict(state="VERIFIED_DRY_RUN", reasons=[], base_hash=self.original.fingerprint,
                    active_hash=self.original.fingerprint, candidate_hash=option.native.fingerprint,
                    write_authorized=False, release_authorized=False, route_report=dict(
                        parent_hash=self.original.fingerprint,
                        trials=[dict(candidate_id=option.plan.route.candidate_id, revision=option.native.revision,
                                     state="READY_FOR_REVIEW", issues=[], channels=[{"fixture": 1}],
                                     guards=[{"fixture": 1}])]))

    def factory_report(self, option, scene):
        return dict(version=MANUFACTURING_VERSION, scope=dict(project_id="project", revision=option.native.revision,
                               variant="partial", mode=scene.mode), parent_revision="r1",
                    status="COMPARED", candidate="NEW_CANDIDATE", blockers=[],
                    domains={k: {"status": "MATCH"} for k in REQUIRED_DOMAINS},
                    rechecks=["electrical_original_modes"], manufacturing_release="NOT_AUTHORIZED",
                    physical_verification="NOT_REQUESTED")

    def option(self, *, physical=None, policy=None, plan=None, native=None):
        p = self.policy if policy is None else policy
        bare = Option(plan or self.plan, native or self.candidate, physical or self.after, (), ())
        binding = context_hash(p, bare)
        receipts = (packet("eco", None, binding, self.eco_report(bare)), *(
            packet("manufacturing", s.id, binding, self.factory_report(bare, s)) for s in p.scenes))
        access = tuple(ProbeAccess(d.probe_id, binding, d.point_id, d.reference_id, True,
                                   fake_source("access-" + d.probe_id)) for d in p.probes)
        access = tuple(replace(a, source=replace(a.source, sha256=a.fingerprint)) for a in access)
        return replace(bare, receipts=receipts, access=access)

    def trusted(self, options):
        evidence = {r.source for o in options for r in (*o.receipts, *o.access)}
        for view in (self.initial, *(o.physical for o in options if o.physical)):
            evidence.update(r.proof.source for r in (*view.numeric, *view.channels, *view.risks))
        return tuple(sorted(evidence, key=lambda s: s.reference))

    def assess(self, option=None, *, policy=None, sources=None, base=None):
        option = option or self.option()
        sources = self.trusted((option,)) if sources is None else sources
        result = compare(policy or self.policy, self.original, base or self.initial, (option,),
                         reviewed_sources=sources)
        self.assertIsNone(result["selected"])
        self.assertFalse(result["write_authorized"])
        self.assertFalse(result["release_authorized"])
        return result["options"][0]

    def test_y18_debug_range_is_synthetic_and_links_reference_conditions_and_sources(self):
        row = self.assess()
        self.assertEqual(row["status"], "SYNTHETIC_REVIEWABLE")
        self.assertEqual(row["declared_goals"][0]["before"], -50)
        p, q = row["debug_checklist"]
        self.assertEqual((p["probe_id"], p["component_id"], p["point_id"], p["reference_id"]),
                         ("P-cold", "IC-9", "pad.P", "return.3"))
        self.assertEqual(p["expected_range"], {"lower": 1000, "upper": 1500, "unit": "uV"})
        self.assertEqual(p["scene"]["loads_ua"], (("P", 1), ("Q", 2)))
        self.assertEqual(p["model_prediction"]["value"], 1060)
        self.assertIsNone(p["measurement"])
        self.assertEqual(q["physical_status"], "NOT_MEASURED")
        self.assertIn("不代表实测", p["caveat"])
        json.dumps(row, ensure_ascii=False, allow_nan=False)

    def test_t10_original_load_improved_but_another_degraded_or_disconnected(self):
        for physical, why in (
                (self.view(self.final, 1090, cold_q=1110), "margin_regression"),
                (self.view(self.final, 1090, reference="UNKNOWN", topology="DISCONNECTED"),
                 "channel_disconnected"),
                (self.view(self.final, 1090, reference="GAP"), "reference_gap")):
            row = self.assess(self.option(physical=physical))
            self.assertEqual(row["status"], "REJECTED")
            self.assertEqual(row["declared_goals"][0]["after"], 90)
            self.assertEqual(row["debug_checklist"], [])
            self.assertIn(why, {x["code"] for x in row["issues"]})

    def test_locked_delta_returns_reject_without_debug_or_upstream_selection(self):
        touch = replace(self.fixed, geometry_ref="changed-protected-pad")
        native = replace(self.candidate, shapes=(self.trim, touch))
        plan = replace(self.plan, route=replace(self.plan.route, edits=(
            *self.plan.route.edits, Edit("locked", self.fixed, touch))),
            slices=(*self.plan.slices, Slice("locked", "fake-attempt", (1, 4))))
        result = self.assess(self.option(native=native, plan=plan))
        self.assertEqual(result["status"], "REJECTED")
        self.assertIn("protected_object_changed", {i["code"] for i in result["issues"]})
        self.assertIsNone(result["cross_domain"])

    def test_omission_of_original_scene_and_missing_probe_are_not_passes(self):
        after = replace(self.after, numeric=tuple(n for n in self.after.numeric if n.site != ("warm", "P")))
        row = self.assess(self.option(physical=after))
        self.assertEqual(row["status"], "UNKNOWN")
        self.assertIn("missing_observation", {i["code"] for i in row["issues"]})
        option = self.option()
        row = self.assess(replace(option, access=option.access[:-1]))
        self.assertEqual(row["status"], "UNKNOWN")
        self.assertEqual(row["debug_checklist"], [])
        self.assertIn("probe_access_unreviewed", {i["code"] for i in row["issues"]})

    def test_y17_manufacturing_mixed_revision_and_eco_plan_mismatch_block(self):
        option = self.option()
        old = dict(self.factory_report(option, self.cold))
        old["scope"]["revision"] = "r1"
        stale = packet("manufacturing", "cold", context_hash(self.policy, option), old)
        report = self.assess(replace(option, receipts=tuple(r for r in option.receipts
                                                            if r.source.reference != stale.source.reference) + (stale,)))
        self.assertEqual(report["status"], "STALE")
        self.assertIn("manufacturing_mixed_revision_or_scene", {r["code"] for r in report["issues"]})
        other = replace(option, plan=replace(option.plan, operation_id="different"))
        row = self.assess(other)
        self.assertEqual(row["status"], "STALE")
        self.assertIn("receipt_binding_stale", {i["code"] for i in row["issues"]})
        missing = self.assess(replace(option, receipts=option.receipts[:-1]))
        self.assertTrue(any(i["code"] == "missing_prerequisite_receipt" for i in missing["issues"]))
        self.assertEqual(missing["status"], "UNKNOWN")

    def test_firmware_or_model_changes_stale_even_with_same_board_fingerprint(self):
        option = self.option()
        new_policy = replace(self.policy, firmware=fake_source("firmware-v2"))
        new = self.assess(option, policy=new_policy)
        self.assertEqual(new["status"], "STALE")
        self.assertIn("firmware_scene_binding_stale", {e["code"] for e in new["issues"]})
        changed = self.view(self.final, 1100)
        row = self.assess(replace(option, physical=changed))
        self.assertEqual(row["status"], "STALE")
        self.assertIn("receipt_binding_stale", {e["code"] for e in row["issues"]})
        after_loss = replace(self.initial, channels=())
        row = self.assess(option, base=after_loss)
        self.assertEqual(row["status"], "STALE")
        self.assertEqual(row["issues"][0]["code"], "parent_binding_stale")

    def test_tampered_payload_no_source_approval_or_hardware_cannot_supply_a_checklist(self):
        option = self.option()
        changed = replace(option.receipts[0], packet=option.receipts[0].packet + " ")
        row = self.assess(replace(option, receipts=(changed, *option.receipts[1:])))
        self.assertIn("invalid_or_unverifiable_receipt", {i["code"] for i in row["issues"]})
        self.assertEqual(row["status"], "UNKNOWN")
        access_tampered = replace(option.access[0], accessible=False)
        row = self.assess(replace(option, access=(access_tampered, *option.access[1:])))
        self.assertIn("probe_access_source_payload_mismatch", {i["code"] for i in row["issues"]})
        row = self.assess(option, sources=())
        self.assertIn("unreviewed_receipt_source", {i["code"] for i in row["issues"]})
        self.assertEqual(row["debug_checklist"], [])
        fake_measured = replace(self.after, measurements=(self.after.numeric[0],))
        row = self.assess(self.option(physical=fake_measured))
        self.assertIn("physical_inputs_outside_synthetic_scope", {i["code"] for i in row["issues"]})
        self.assertEqual(row["physical_verification"], "NOT_MEASURED")

    def test_options_remain_unranked_and_retire_only_the_bad_trial(self):
        better_proposal = replace(self.plan.route, candidate_id="a-reviewed")
        worse_proposal = replace(self.plan.route, candidate_id="z-regression", length_nm=1)
        good = self.option(plan=replace(self.plan, route=better_proposal))
        bad = self.option(plan=replace(self.plan, route=worse_proposal),
                          physical=self.view(self.final, 1300, cold_q=1010))
        result = compare(self.policy, self.original, self.initial, (bad, good),
                         reviewed_sources=self.trusted((good, bad)))
        self.assertEqual([(r["candidate_id"], r["status"]) for r in result["options"]],
                         [("a-reviewed", "SYNTHETIC_REVIEWABLE"), ("z-regression", "REJECTED")])
        self.assertIsNone(result["selected"])
        self.assertEqual(result["parent_preserved"], "r1")
        self.assertEqual(result["options"][1]["debug_checklist"], [])
