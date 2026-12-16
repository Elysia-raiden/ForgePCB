from dataclasses import replace
from hashlib import sha256
import json
import unittest

from forgepcb.rules import Interval
from forgepcb.source_checks import Source
from forgepcb.stackup import (Cell, Fabrication, Layer, Mask, Reference, Scope, Stackup, Window,
                              evidence_state, forward, reverse)


def src(name, revision="fixture/1"):
    return Source("synthetic:" + name, revision, sha256((name + revision).encode()).hexdigest())


def rect(lo, hi, glo=5, ghi=8):
    return Window(Interval(lo, hi), Interval(glo, ghi))


class StackupTests(unittest.TestCase):
    """以下数值仅作为有限格点和区间逻辑的夹具，不能用于真实板。"""
    def setUp(self):
        self.scope = Scope("sample", "base", "channel-α", "zone 2", "test", "signal",
                           ("ref",), "differential", 1_000_000)
        self.fab = Fabrication(self.scope, "family-a", src("supplier"), src("order"), rect(8, 19),
                               rect(10, 20, 4, 9), (2, 4), rect(12, 15, 6, 7),
                               user_limit=rect(10, 18), user_limit_source=src("assembly-user"))
        copper = Layer("signal", "copper", Interval(2, 3), src("copper"))
        core = Layer("core", "dielectric", Interval(5, 6), src("dielectric"), Interval(2_100_000, 2_200_000))
        mask = Mask(src("mask"), True, Interval(1, 2), Interval(2_300_000, 2_500_000), src("mask-material"))
        self.stack = Stackup(self.scope, src("stack"), (copper, core, replace(copper, layer_id="ref")), mask)
        self.geometry_context = src("nearby-geometry")
        self.cells = (Cell(rect(10, 13), Interval(49, 51), "rows:1-4"),
                      Cell(rect(14, 18, 5, 6), Interval(56, 58), "rows:5-6"),
                      Cell(rect(14, 18, 7, 8), Interval(52, 54), "rows:7-8"))
        self.ref = Reference(self.scope, src("envelopes"), "fixture-only",
                             self.fab.fingerprint, self.stack.fingerprint, self.geometry_context,
                             rect(10, 18), 2, 1, self.cells)

    def args(self, **kwargs):
        return {"fabrication": self.fab, "stackup": self.stack, "reference": self.ref,
                "geometry_context": self.geometry_context} | kwargs

    def test_y11_inverse_positive_and_forward_have_same_bounded_references(self):
        reverse_report = reverse(self.scope, rect(8, 19), Interval(49, 54), **self.args())
        self.assertEqual(reverse_report["status"], "CANDIDATES")
        self.assertEqual(reverse_report["effective_process_nm"],
                         {"width_nm": {"lower": 10, "upper": 18}, "gap_nm": {"lower": 5, "upper": 8}})
        self.assertTrue(reverse_report["clipped_to_process"])
        self.assertEqual(reverse_report["coverage"], "COMPLETE")
        candidates = {row["locator"]: row for row in reverse_report["candidates"]}
        self.assertEqual(set(candidates), {"rows:1-4", "rows:7-8"})
        self.assertEqual(candidates["rows:1-4"]["recommended_nm"]["width_nm"], {"lower": 12, "upper": 13})
        # 推荐与硬域分列；未推荐的宽度/间距仍处在候选。
        self.assertEqual(candidates["rows:1-4"]["geometry_nm"]["width_nm"]["lower"], 10)
        self.assertEqual(candidates["rows:7-8"]["geometry_nm"]["gap_nm"]["upper"], 8)
        result = forward(self.scope, rect(13, 14, 7, 8), **self.args())
        self.assertEqual(result["status"], "ESTIMATE")
        self.assertEqual(result["envelope_mohm"], {"lower": 49, "upper": 54})
        self.assertEqual(result["reference"]["width_tolerance_nm"], 2)
        self.assertEqual(result["physical_verification"], "NOT_REQUESTED")
        self.assertEqual(result["stackup"]["layers"][1]["material"]["reference"], "synthetic:dielectric")
        json.dumps(result, allow_nan=False)

    def test_outside_process_outside_model_no_solution_and_uncertainty_are_distinct(self):
        outside_process = forward(self.scope, rect(8, 9), **self.args())
        self.assertEqual(outside_process["status"], "OUTSIDE_PROCESS")
        incomplete_domain = replace(self.ref, domain=rect(10, 13), cells=self.cells[:1])
        for query in (rect(14, 17), rect(12, 17)):
            self.assertEqual(forward(self.scope, query, **self.args(reference=incomplete_domain))["status"],
                             "OUTSIDE_MODEL")
        self.assertEqual(reverse(self.scope, rect(14, 17), Interval(49, 51),
                                 **self.args(reference=incomplete_domain))["status"], "OUTSIDE_MODEL")
        partial = reverse(self.scope, rect(10, 18), Interval(70, 75),
                          **self.args(reference=incomplete_domain))
        self.assertEqual(partial["status"], "UNKNOWN")
        self.assertTrue(partial["clipped_to_model"])
        self.assertEqual(partial["coverage"], "PARTIAL")
        self.assertEqual(reverse(self.scope, rect(10, 18), Interval(60, 65), **self.args())["status"],
                         "NO_SOLUTION")
        uncertainty = reverse(self.scope, rect(10, 18), Interval(50, 50), **self.args())
        self.assertEqual(uncertainty["status"], "UNKNOWN")
        self.assertIn("target_overlaps_uncertain_envelope", [r["code"] for r in uncertainty["reason"]])

    def test_coverage_holes_never_used_to_fabricate_result_or_no_solution(self):
        incomplete = replace(self.ref, cells=(self.cells[0], self.cells[2]))
        report = reverse(self.scope, rect(10, 18), Interval(100, 101), **self.args(reference=incomplete))
        self.assertEqual(report["status"], "UNKNOWN")
        self.assertEqual(report["reason"][0]["code"], "reference_coverage_incomplete")
        self.assertEqual((report["reason"][0]["covered_points"], report["reason"][0]["feasible_points"]), (26, 36))
        forward_report = forward(self.scope, rect(10, 18), **self.args(reference=incomplete))
        self.assertEqual(forward_report["status"], "UNKNOWN")
        self.assertIsNone(forward_report["envelope_mohm"])
        partial_candidates = reverse(self.scope, rect(10, 18), Interval(48, 51),
                                     **self.args(reference=incomplete))
        self.assertEqual((partial_candidates["status"], partial_candidates["coverage"]), ("CANDIDATES", "PARTIAL"))

    def test_fabrication_or_material_or_mask_or_geometry_changes_are_stale(self):
        before = forward(self.scope, rect(10, 13), **self.args())
        layers = self.stack.layers
        for changed, value in (
                ("fabrication", replace(self.fab, source=src("supplier", revision="fixture/2"))),
                ("stackup", replace(self.stack, layers=(
                    layers[0], replace(layers[1], material=src("other-core")), layers[2]))),
                ("stackup", replace(self.stack, mask=Mask(src("removed-mask"), False))),
                ("geometry_context", src("nearby-geometry", revision="fixture/2"))):
            after = forward(self.scope, rect(10, 13), **self.args(**{changed: value}))
            self.assertEqual(after["status"], "STALE")
            self.assertIn(changed, after["reason"][0]["changed"])
            self.assertEqual(evidence_state(before, after), {"status": "STALE", "changed": [changed]})
        self.assertEqual(evidence_state(before, forward(self.scope, rect(10, 12), **self.args())),
                         {"status": "STALE", "changed": ["request"]})
        reordered = replace(self.ref, cells=tuple(reversed(self.ref.cells)))
        self.assertEqual(evidence_state(before, forward(self.scope, rect(10, 13), **self.args(reference=reordered))),
                         {"status": "CURRENT", "changed": []})
        new_reference = replace(self.ref, source=src("envelopes", "fixture/2"))
        self.assertEqual(evidence_state(before, forward(self.scope, rect(10, 13),
                                                        **self.args(reference=new_reference)))["status"], "STALE")

    def test_reference_layer_change_cannot_reuse_even_if_both_exist(self):
        third = replace(self.stack.layers[0], layer_id="other-ref")
        core = replace(self.stack.layers[1], layer_id="core-above")
        layers = (third, core, *self.stack.layers)
        many = replace(self.stack, layers=(*layers, replace(core, layer_id="last-core"),
                                            replace(third, layer_id="below")))
        matching = replace(self.ref, stackup_hash=many.fingerprint)
        base = forward(self.scope, rect(10, 13), **self.args(stackup=many, reference=matching))
        self.assertEqual(base["status"], "ESTIMATE")
        changed_scope = replace(self.scope, reference_layers=("other-ref",))
        changed = forward(changed_scope, rect(10, 13), **self.args(
            stackup=replace(many, scope=changed_scope), fabrication=replace(self.fab, scope=changed_scope),
            reference=matching))
        self.assertEqual(changed["status"], "UNKNOWN")
        self.assertIn("reference_scope_mismatch", [reason["code"] for reason in changed["reason"]])
        self.assertEqual(evidence_state(base, changed)["status"], "STALE")

    def test_missing_scope_inputs_and_sources_explained(self):
        for values, reason in (
                ({"fabrication": None}, "fabrication_unknown"),
                ({"geometry_context": None}, "geometry_context_unknown"),
                ({"stackup": replace(self.stack, scope=replace(self.scope, revision="other"))},
                 "stackup_scope_mismatch"),
                ({"stackup": replace(self.stack, mask=None)}, "mask_unconfirmed"),
                ({"stackup": replace(self.stack, layers=(*self.stack.layers[:-1],
                                                         replace(self.stack.layers[-1], layer_id="another")))},
                 "missing_copper_layer"),
                ({"fabrication": replace(self.fab, order=None)}, "order_capability_unconfirmed"),
                ({"fabrication": replace(self.fab, user_limit_source=None)}, "user_limit_source_unconfirmed")):
            result = forward(self.scope, rect(10, 13), **self.args(**values))
            self.assertEqual(result["status"], "UNKNOWN")
            self.assertIn(reason, [r["code"] for r in result["reason"]])
            self.assertEqual(result["reason"][0]["object_id"], "channel-α")
            self.assertEqual(result["reason"][0]["region"], "zone 2")

    def test_effective_hard_intersection_reports_conflicts(self):
        disjoint = replace(self.fab, order_limit=rect(20, 25))
        report = reverse(self.scope, rect(10, 18), Interval(50, 55), **self.args(fabrication=disjoint))
        self.assertEqual(report["status"], "CONFLICT")
        self.assertEqual(report["reason"][0]["source"]["reference"], "synthetic:supplier")
        unsupported = replace(self.fab, layer_counts=(4,))
        self.assertEqual(forward(self.scope, rect(10, 13), **self.args(fabrication=unsupported))["status"],
                         "OUTSIDE_PROCESS")

    def test_reference_rejects_overlapping_noncanonical_or_cross_domain_data(self):
        with self.assertRaises(ValueError):
            replace(self.ref, cells=(self.cells[0], Cell(rect(13, 14), Interval(51, 52), "touch")))
        with self.assertRaises(ValueError):
            replace(self.ref, cells=(Cell(rect(8, 18), Interval(49, 51), "too-wide"),))
        with self.assertRaises(ValueError):
            replace(self.ref, width_tolerance_nm=10)
        with self.assertRaises(ValueError):
            replace(self.ref, stackup_hash="not-a-digest")
        with self.assertRaises(ValueError):
            Window(Interval(None, 4), None)

    def test_single_ended_has_no_fake_zero_gap(self):
        scope = replace(self.scope, topology="single")
        one_d = Window(Interval(10, 15), None)
        fab = replace(self.fab, scope=scope, supplier_limit=one_d, order_limit=one_d,
                      recommendation=None, user_limit=None, user_limit_source=None)
        stack = replace(self.stack, scope=scope)
        table = replace(self.ref, scope=scope, domain=one_d, fabrication_hash=fab.fingerprint,
                        stackup_hash=stack.fingerprint, gap_tolerance_nm=None,
                        cells=(Cell(one_d, Interval(49, 51), "single"),))
        result = reverse(scope, one_d, Interval(49, 51), **self.args(fabrication=fab, stackup=stack,
                                                                    reference=table))
        self.assertEqual(result["status"], "CANDIDATES")
        self.assertIsNone(result["candidates"][0]["geometry_nm"]["gap_nm"])
        differential = forward(self.scope, one_d, **self.args())
        self.assertEqual(differential["reason"][0]["code"], "geometry_dimension_missing_or_unsupported")
