from dataclasses import replace
from hashlib import sha256
import json
import unittest

from forgepcb.boundary import Boundary, Fact
from forgepcb.interface_locks import Pose
from forgepcb.manufacturing_review import (Access, AssemblyLink, Bom, CamLayer, Cpl, Document, Drill,
                                           Grant, Intent, MaskOpening, Process, REQUIRED_DOMAINS,
                                           Scope, Silk, Stencil, assess, fact_digest)
from forgepcb.source_checks import Source


def key_hash(value):
    return sha256(value.encode()).hexdigest()


def source(value):
    return Source("synthetic:" + value, "artifact-v1", key_hash(value))


def documents(scope, role, rows):
    return tuple(Document(k, scope, source(role + ":" + k + ":" + scope.revision), (role + ":" + k,),
                          True, True, tuple(values)) for k, values in rows.items())


class ManufacturingTests(unittest.TestCase):
    def setUp(self):
        self.scope = Scope("project", "r1", "partial-population", "pilot")
        self.target = replace(self.scope, revision="r2")
        self.process = Process("provider-test", source("checked-profile"), ("outer-a", "outer-b"))
        self.drill = Drill("npth", "round", (1, 2), None, 123, "unplated", ("outer-a", "outer-b"), False)
        self.slot = Drill("test-slot", "slot", (20, 40), (60, 40), 81, "unplated",
                          ("outer-a", "outer-b"), False)
        self.stencil = Stencil("f", "front", "present", 13, key_hash("apertures"))
        self.fit = Bom("fit", "FIT", "maker/case-x", "package-1", "machine")
        self.dnp = Bom("dnp", "DNP", "spare", "package-2", None)
        self.manual = Bom("hand", "FIT", "manual/switch", "package-3", "hand")
        self.cpl = Cpl("fit", "maker/case-x", Pose(200, 100, 270000, "front"))
        self.link = AssemblyLink("declared-open", ("TP.left:A", "TP.right:A"), False)
        self.rows = dict(cam=(CamLayer("outer-a", "copper", key_hash("copper1"), "positive"),
                              CamLayer("outer-b", "copper", key_hash("copper2"), "negative"),
                              CamLayer("board", "outline", key_hash("outline"), "positive")),
                         drill=(self.slot, self.drill),
                         mask=(MaskOpening("pad:A", "front", key_hash("mask open"), "positive"),),
                         stencil=(self.stencil, Stencil("b", "back", "absent", None, None)),
                         bom=(self.dnp, self.fit, self.manual), cpl=(self.cpl,),
                         silkscreen=(Silk("fit", "front", "polarity", key_hash("marker"), True),),
                         access=(Access("fit", "probe-test", "PASS"),), assembly_connectivity=(self.link,))
        self.parent = Intent(self.scope, None, source("parent"), self.process,
                             documents(self.scope, "expected", self.rows))
        self.limits = Boundary("project", "r1", ())

    def proposal(self, rows=None, *, scope=None, process=None):
        scope = scope or self.target
        return Intent(scope, self.scope.revision, source("proposal"), process or self.process,
                      documents(scope, "expected", self.rows if rows is None else rows))

    def evaluate(self, expected=None, observed=None, *, grants=(), limits=None):
        expected = self.proposal() if expected is None else expected
        if observed is None:
            observed = documents(expected.scope, "independent-review", self.rows)
        return assess(self.parent, expected, observed, limits=limits or self.limits, grants=grants)

    def approved(self, domain, key, before, after, *, scope=None):
        return Grant(self.scope, scope or self.target, domain, key, fact_digest(before), fact_digest(after),
                     source("reviewed change"))

    def test_complete_comparison_never_produces_production_pass(self):
        report = self.evaluate()
        self.assertEqual(report["status"], "COMPARED")
        self.assertEqual(report["candidate"], "NO_CHANGE")
        self.assertEqual(report["manufacturing_release"], "NOT_AUTHORIZED")
        self.assertEqual(report["physical_verification"], "NOT_REQUESTED")
        self.assertEqual(set(report["domains"]), set(REQUIRED_DOMAINS))
        self.assertEqual({d["status"] for d in report["domains"].values()}, {"MATCH"})
        self.assertIsNotNone(report["domains"]["cam"]["observed_source"]["sha256"])
        json.dumps(report, allow_nan=False)

    def test_t11_wrong_or_missing_cpl_and_non_machine_part_are_explained(self):
        for rows, issue in (((replace(self.cpl, manufacturer_part="look-alike"),), "bom_cpl_part_conflict"),
                            ((), "machine_part_omitted"),
                            ((self.cpl, replace(self.cpl, object_id="dnp")), "non_machine_part_in_cpl"),
                            ((replace(self.cpl, pose=replace(self.cpl.pose, face="back")),), "record_mismatch")):
            observed = documents(self.target, "independent", self.rows | {"cpl": rows})
            report = self.evaluate(observed=observed)
            self.assertEqual(report["status"], "FAIL")
            self.assertIn(issue, {b["code"] for b in report["blockers"] if b["domain"] == "cpl"})
        old_cpl = tuple(replace(d, scope=self.scope) if d.domain == "cpl" else d
                        for d in documents(self.target, "independent", self.rows))
        self.assertEqual(self.evaluate(observed=old_cpl)["status"], "STALE")

    def test_t11_same_net_jumper_and_wrong_open_from_independent_graph_facts(self):
        wrong_graph = self.rows | {"assembly_connectivity": (
            replace(self.link, closed=True), AssemblyLink("same-net-jumper", ("R1.A@n", "R2.A@n"), True))}
        report = self.evaluate(observed=documents(self.target, "independent", wrong_graph))
        self.assertEqual(report["status"], "FAIL")
        self.assertEqual({(i["key"], i["code"]) for i in report["blockers"]}, {
            (("declared-open",), "record_mismatch"), (("same-net-jumper",), "unexpected_record")})
        self.assertEqual(report["domains"]["bom"]["status"], "MATCH")

    def test_t12_drill_identity_plating_slots_and_typed_overlap(self):
        reversed_slot = replace(self.slot, start_nm=self.slot.end_nm, end_nm=self.slot.start_nm)
        self.assertEqual(reversed_slot, self.slot)
        wrong = self.rows | {"drill": (replace(self.drill, plating="plated"), reversed_slot)}
        result = self.evaluate(observed=documents(self.target, "independent", wrong))
        errors = [r for r in result["blockers"] if r["domain"] == "drill"]
        self.assertEqual(errors[0]["expected"]["plating"], "unplated")
        self.assertEqual(errors[0]["observed"]["plating"], "plated")
        wrong = self.rows | {"drill": (*self.rows["drill"], replace(self.drill, object_id="copy"))}
        result = self.evaluate(observed=documents(self.target, "independent", wrong))
        self.assertTrue(any(b["code"] == "duplicate_drill_occurrence" for b in result["blockers"]))
        typed = self.rows | {"drill": (self.drill, self.slot, replace(
            self.slot, object_id="slot-same-origin-as-hole", start_nm=self.drill.start_nm,
            end_nm=(5, 2), diameter_nm=self.drill.diameter_nm))}
        # 同起点而不同类型不是重复。新记录与合同不符，但不能靠去重掩盖。
        result = self.evaluate(observed=documents(self.target, "independent", typed))
        self.assertEqual([b["code"] for b in result["blockers"] if b["domain"] == "drill"], ["unexpected_record"])

    def test_missing_cam_unsupported_dialect_and_unknown_polarity_block(self):
        observations = documents(self.target, "independent", self.rows)
        for docs, message in (
                (tuple(d for d in observations if d.domain != "cam"), "missing_domain"),
                (tuple(replace(d, supported_dialect=False) if d.domain == "drill" else d
                       for d in observations), "unsupported_dialect"),
                (tuple(replace(d, rows=(replace(d.rows[0], polarity=None),)) if d.domain == "mask" else d
                       for d in observations), "unknown_record_fields"),
                (tuple(replace(d, complete=False) if d.domain == "silkscreen" else d
                       for d in observations), "incomplete_domain")):
            report = self.evaluate(observed=docs)
            self.assertEqual(report["status"], "UNKNOWN")
            self.assertIn(message, {r["code"] for r in report["blockers"]})
            self.assertEqual(report["manufacturing_release"], "NOT_AUTHORIZED")
        same_source = self.proposal()
        report = self.evaluate(same_source, same_source.documents)
        self.assertEqual(report["status"], "UNKNOWN")
        self.assertEqual({r["code"] for r in report["blockers"]}, {"nonindependent_evidence"})

    def test_y14_polarity_and_access_not_inferred_from_successful_cpl(self):
        shadow = replace(self.rows["silkscreen"][0], visible=False)
        blocked = Access("fit", "probe-test", "FAIL")
        altered = self.rows | {"silkscreen": (shadow,), "access": (blocked,)}
        report = self.evaluate(observed=documents(self.target, "independent", altered))
        self.assertEqual(report["status"], "FAIL")
        self.assertEqual(report["domains"]["cpl"]["status"], "MATCH")
        self.assertTrue({"polarity_mark_obscured", "assembly_access_blocked"} <= {
            r["code"] for r in report["blockers"]})

    def test_y17_fully_compared_new_candidate_still_requires_electrical_recheck(self):
        new = replace(self.stencil, thickness_nm=14, aperture_hash=key_hash("revised aperture"))
        desired = self.rows | {"stencil": (new, self.rows["stencil"][1])}
        candidate = self.proposal(desired)
        grant = self.approved("stencil", ("f", "front"), self.stencil, new)
        self.assertEqual(self.evaluate(candidate, documents(self.target, "independent", desired))["status"], "FAIL")
        report = self.evaluate(candidate, documents(self.target, "independent", desired), grants=(grant,))
        self.assertEqual((report["status"], report["candidate"]), ("COMPARED", "NEW_CANDIDATE"))
        self.assertIn("electrical_original_modes", report["rechecks"])
        self.assertIn("electrical", report["stale_evidence"])
        self.assertEqual(report["manufacturing_release"], "NOT_AUTHORIZED")
        self.assertEqual(report["changes"][0]["after"]["thickness_nm"], 14)
        wrong = self.evaluate(candidate, documents(self.target, "independent", self.rows), grants=(grant,))
        self.assertEqual(wrong["status"], "FAIL")
        reuse = self.evaluate(self.proposal(desired, scope=self.scope), documents(self.scope, "independent", desired),
                              grants=(replace(grant, after_scope=self.scope),))
        self.assertIn("optimization_requires_new_revision", {r["code"] for r in reuse["blockers"]})

    def test_process_permissions_r00_bound_scope_and_exact_delta(self):
        plated = replace(self.slot, plating="plated")
        desired = self.rows | {"drill": (self.drill, plated)}
        proposal = self.proposal(desired)
        grant = self.approved("drill", (plated.object_id,), self.slot, plated)
        observed = documents(self.target, "independent", desired)
        self.assertEqual(self.evaluate(proposal, observed, grants=(grant,))["status"], "UNKNOWN")
        allowed = Fact("manufacturing", "process:plated_slot", "allowed", "confirmed",
                       "process approval", "owner", ("pilot",), "process change", "before trial")
        for fact, status in ((allowed, "COMPARED"),
                             (replace(allowed, state="proposed"), "UNKNOWN"),
                             (replace(allowed, value="forbidden"), "FAIL"),
                             (replace(allowed, modes=("prod",)), "UNKNOWN")):
            result = self.evaluate(proposal, observed, grants=(grant,), limits=replace(self.limits, facts=(fact,)))
            self.assertEqual(result["status"], status)
            self.assertEqual(result["features"], ["plated_slot"])
        invalid_grant = replace(grant, after_scope=replace(self.target, revision="different"))
        report = self.evaluate(proposal, observed, grants=(invalid_grant,), limits=replace(self.limits, facts=(allowed,)))
        self.assertTrue(any(r["code"] == "unapproved_optimization" for r in report["blockers"]))

    def test_mixed_cam_and_order_invariance(self):
        observed = documents(self.target, "independent", self.rows)
        mixed = tuple(replace(d, scope=replace(d.scope, variant="wrong")) if d.domain == "cam" else d
                      for d in observed)
        self.assertEqual(self.evaluate(observed=mixed)["status"], "FAIL")
        same = tuple(replace(d, rows=tuple(reversed(d.rows))) for d in reversed(observed))
        self.assertEqual(self.evaluate(observed=observed), self.evaluate(observed=same))

    def test_missing_drill_is_distinct_from_extra_and_manifest_growth_keeps_new_candidate(self):
        without = self.rows | {"drill": (self.drill,)}
        report = self.evaluate(observed=documents(self.target, "independent", without))
        self.assertTrue(any(r["key"] == ("test-slot",) and r["code"] == "missing_record"
                            for r in report["blockers"]))
        old_cam = self.rows["cam"][0]
        thermal = replace(old_cam, geometry_hash=key_hash("thermal relief revised"))
        new_profile = replace(self.process, profile=source("revision-to-process"))
        edited = self.rows | {"cam": (thermal, *self.rows["cam"][1:])}
        candidate = self.proposal(edited, process=new_profile)
        grants = (self.approved("cam", (old_cam.object_id,), old_cam, thermal),
                  self.approved("process", ("profile",), self.process, new_profile))
        report = self.evaluate(candidate, documents(self.target, "independent", edited), grants=grants)
        self.assertEqual((report["status"], report["candidate"]), ("COMPARED", "NEW_CANDIDATE"))
        self.assertEqual({r["domain"] for r in report["changes"]}, {"cam", "process"})
        self.assertIn("electrical_original_modes", report["rechecks"])

    def test_unknown_parent_feature_cannot_be_laundered_into_approved_change(self):
        prior_slot = replace(self.slot, plating=None)
        old = self.rows | {"drill": (self.drill, prior_slot)}
        parent = replace(self.parent, documents=documents(self.scope, "expected", old))
        grant = self.approved("drill", (self.slot.object_id,), prior_slot, self.slot)
        result = assess(parent, self.proposal(), documents(self.target, "independent", self.rows),
                        limits=self.limits, grants=(grant,))
        self.assertEqual(result["status"], "UNKNOWN")
        self.assertTrue(result["changes"][0]["whitelisted"])
        self.assertIn("unknown_parent_optimization_fields", {x["code"] for x in result["blockers"]})
