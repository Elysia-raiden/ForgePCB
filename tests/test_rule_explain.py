"""真实 R05a 规则入口的边界见证，公开合成，不量测实铜。"""
from dataclasses import replace
from unittest import TestCase
from unittest.mock import patch

from forgepcb import rule_explain, rule_inputs, rules
from forgepcb.constraints import scaled_integer
from forgepcb.receipts import CheckResult
from forgepcb.verification_queue import VerificationQueue, from_activation

from test_rule_inputs import capture, policy
from test_rules import grant, rule, view


def windows(result):
    return {(row["fragment_id"], row["metric"]): row for row in result["windows"]}


def region(name):
    return rules.Selector(roles=("signal",), regions=(name,))


class RuleExplainTests(TestCase):
    def test_actual_conflict_pair_is_exact_local_and_not_soft_or_unrelated(self):
        candidate = view()
        minimum = rule("fab-min", interval=rules.Interval(100, None))
        another_minimum = rule("parallel-min", interval=rules.Interval(100, None))
        upper = rule("inner-upper", version="r2", selector=region("inner"), interval=rules.Interval(None, 99))
        outside = rule("outer-upper", selector=region("boundary"), interval=rules.Interval(None, 155))
        soft = rule("soft", interval=rules.Interval(500, 600), hard=False)
        catalog = (soft, outside, upper, another_minimum, minimum)
        with patch.object(rules, "precheck", wraps=rules.precheck) as compile_rules:
            output = rule_explain.precheck(candidate, catalog)
            compile_rules.assert_called_once_with(candidate, catalog, exceptions=())
        self.assertEqual(output, rule_explain.precheck(candidate, catalog[::-1]))
        self.assertEqual(output["upstream_status"], "FAIL")
        self.assertIsNone(output["upstream_gate"])
        self.assertFalse(output["authorizes_write"])
        self.assertEqual({a["rule_id"] for a in output["advisory"]}, {"soft"})
        inner, outer = (windows(output)[part, "width"] for part in ("a", "b"))
        self.assertEqual((inner["object_id"], inner["region"], inner["layer"], inner["unit"]),
                         ("trace", "inner", "top", "nm"))
        self.assertEqual(inner["status"], "CONFLICT")
        self.assertEqual(inner["observed_bounds"], {"lower": 100, "upper": 99})
        self.assertIsNone(inner["effective_range"])
        self.assertEqual({r["rule_id"] for r in inner["lower_sources"]}, {"fab-min", "parallel-min"})
        a, b = inner["witness"]["lower"], inner["witness"]["upper"]
        self.assertEqual((a["source"], a["side"], a["threshold"]), ("source:fab-min", "lower", 100))
        self.assertEqual((b["source"], b["version"], b["side"], b["threshold"]),
                         ("source:inner-upper", "r2", "upper", 99))
        direct = rules.precheck(candidate, catalog)
        actual = {row["scope"]: row for row in direct["activations"]}
        for end in (a, b):
            self.assertEqual((end["object_id"], end["fragment_id"]), ("trace", "a"))
            self.assertEqual(actual[end["scope"]]["interval"][end["side"]], end["threshold"])
        self.assertEqual((outer["status"], outer["effective_range"], outer["witness"]),
                         ("RANGE", {"lower": 100, "upper": 155}, None))

    def test_incomplete_interval_partial_inputs_and_proven_conflict_stay_distinct(self):
        minimum = rule("min", require_both=True, interval=rules.Interval(100, None))
        alone = rule_explain.precheck(view(), (minimum,))
        self.assertEqual({i["reason"] for i in alone["upstream_issues"]}, {"incomplete_interval"})
        self.assertEqual({r["status"] for r in alone["windows"]}, {"UNKNOWN"})
        unseen = rule("unseen", interval=rules.Interval(None, 97), required_inputs=("observation:stack",))
        partial = rule_explain.precheck(view(), (minimum, unseen))
        self.assertEqual(partial["upstream_status"], "UNKNOWN")
        self.assertEqual(partial["upstream_issues"], ())
        first = windows(partial)["a", "width"]
        self.assertEqual(first["pending"][0]["missing"], ("input:observation:stack",))
        self.assertEqual(first["observed_bounds"], {"lower": 100, "upper": None})
        self.assertIsNone(first["effective_range"])
        self.assertIsNone(first["witness"])
        narrowed = rule("tested-upper", interval=rules.Interval(None, 99), selector=region("inner"))
        known = rule_explain.precheck(view(), (minimum, unseen, narrowed))
        inner, outer = (windows(known)[part, "width"] for part in ("a", "b"))
        self.assertEqual(known["upstream_status"], "FAIL")
        self.assertEqual(inner["status"], "CONFLICT")
        self.assertEqual(inner["pending"][0]["rule_id"], "unseen")
        self.assertEqual(inner["witness"]["upper"]["rule_id"], "tested-upper")
        self.assertEqual(outer["status"], "UNKNOWN")

    def test_approved_exception_changes_exact_inner_range_but_expiration_restores_conflict(self):
        fab = rule()
        inner_max = rule("inner-rule", interval=rules.Interval(None, 95), selector=region("inner"))
        outer_max = rule("outer-rule", interval=rules.Interval(None, 130), selector=region("boundary"))
        catalog = (fab, inner_max, outer_max)
        waiver = grant(source="approval:inner/v1")
        pretty = rule_explain.precheck(view(), catalog, exceptions=(waiver,))
        inner, outer = (windows(pretty)[part, "width"] for part in ("a", "b"))
        self.assertEqual((inner["status"], inner["effective_range"]), ("RANGE", {"lower": 90, "upper": 95}))
        self.assertEqual((outer["status"], outer["effective_range"]), ("RANGE", {"lower": 100, "upper": 130}))
        self.assertEqual(outer["exceptions"], ())
        a, = inner["lower_sources"]
        self.assertEqual(a["effective_rule_interval"], {"lower": 90, "upper": None})
        self.assertEqual(a["source"], "source:fab")
        self.assertEqual(a["applied_exceptions"][0]["source"], "approval:inner/v1")
        self.assertTrue(inner["exceptions"][0]["applied"])
        expired = rule_explain.precheck(view("r2"), catalog, exceptions=(waiver,))
        setback = windows(expired)["a", "width"]
        self.assertEqual((setback["status"], setback["witness"]["lower"]["threshold"]), ("CONFLICT", 100))
        self.assertEqual(setback["witness"]["lower"]["applied_exceptions"], ())
        self.assertEqual(setback["exceptions"][0]["reason"], "stale_or_outside_mode")
        self.assertFalse(setback["exceptions"][0]["applied"])

        overlap = rule_explain.precheck(view(), catalog, exceptions=(waiver, grant("second-approval")))
        ambiguous = windows(overlap)["a", "width"]
        self.assertEqual(overlap["upstream_status"], "FAIL")
        self.assertIn("overlapping_exceptions", {i["reason"] for i in overlap["upstream_issues"]})
        self.assertEqual(ambiguous["status"], "UNKNOWN")
        self.assertIsNone(ambiguous["witness"])
        self.assertEqual([r["applied"] for r in ambiguous["exceptions"]], [False, False])

    def test_unknown_exception_geometry_is_not_applied_or_copied_to_other_region(self):
        original = view()
        subject, = original.subjects
        # Unknown region on a separate trace piece prevents approving the waiver's total length.
        altered = replace(subject, length_nm=110,
                          fragments=(*subject.fragments, rules.Fragment("unlocated", None, "top", 10)))
        candidate = replace(original, subjects=(altered,))
        report = rule_explain.precheck(candidate, (rule(),), exceptions=(grant(),))
        inner, outer = (windows(report)[part, "width"] for part in ("a", "b"))
        self.assertEqual(report["upstream_status"], "UNKNOWN")
        self.assertEqual(inner["status"], "UNKNOWN")
        self.assertEqual(inner["observed_bounds"], {"lower": 100, "upper": None})
        self.assertEqual(inner["exceptions"][0]["reason"], "exception_coverage_unknown")
        self.assertFalse(inner["exceptions"][0]["applied"])
        self.assertIsNone(inner["effective_range"])
        self.assertEqual((outer["status"], outer["exceptions"]), ("RANGE", ()))

    def test_known_zero_hits_missing_layer_and_unobserved_collection_are_not_a_range(self):
        only_bottom = rule("on-bottom", selector=rules.Selector(objects=("trace",), layers=("bottom",)))
        miss = rule_explain.precheck(view(), (only_bottom,))
        self.assertEqual(miss["windows"], ())
        self.assertEqual(miss["coverage_gaps"], ())
        self.assertEqual(miss["not_applicable"][0]["reason"], "no_match")
        self.assertEqual(miss["upstream_status"], "FAIL")

        candidate = view()
        subject, = candidate.subjects
        unknown = replace(candidate, subjects=(replace(
            subject, fragments=tuple(replace(piece, layer=None) for piece in subject.fragments)),))
        checked = rule_explain.precheck(unknown, (only_bottom,))
        self.assertEqual(checked["not_applicable"], ())
        self.assertEqual(checked["upstream_status"], "UNKNOWN")
        self.assertEqual({(r["fragment_id"], r["region"], r["layer"], r["missing"])
                          for r in checked["coverage_gaps"]},
                         {("a", "inner", None, ("layer",)), ("b", "boundary", None, ("layer",))})
        self.assertTrue(all(row["witness"] is None and row["effective_range"] is None
                            for row in checked["windows"]))
        off = rule("different-scene", modes=("sleep",))
        population = replace(candidate, missing_collections=("native-inventory",))
        no_population = rule_explain.precheck(population, (only_bottom, off, rule("known")))
        self.assertEqual(no_population["coverage_gaps"][0]["missing"], ("native-inventory",))
        self.assertEqual(no_population["not_applicable"][0]["reason"], "outside_mode")
        self.assertEqual({w["status"] for w in no_population["windows"]}, {"RANGE"})
        self.assertEqual(no_population["upstream_status"], "UNKNOWN")

    def test_compatible_canonical_units_closed_boundary_and_no_mixed_metric_conversion(self):
        lo = rule("width-from-um", interval=rules.Interval(scaled_integer("0.1", "um"), None))
        hi = rule("width-from-mm", interval=rules.Interval(None, scaled_integer("0.0001", "mm")))
        voltage = rule("voltage", metric="level", unit="mV", interval=rules.Interval(100, 700))
        compiled = rule_explain.precheck(view(), (hi, lo, voltage))
        first = windows(compiled)
        self.assertEqual(first["a", "width"]["effective_range"], {"lower": 100, "upper": 100})
        self.assertEqual(first["a", "width"]["unit"], "nm")
        self.assertEqual(first["a", "level"]["unit"], "mV")
        self.assertEqual(first["a", "level"]["effective_range"], {"lower": 100, "upper": 700})
        with self.assertRaisesRegex(ValueError, "不接受混用单位"):
            rule_explain.precheck(view(), (hi, replace(lo, unit="mV")))

    def test_real_normalized_native_entry_and_actual_queue_receipts_do_not_change_gate(self):
        candidate = rule_inputs.project(capture(), mode="run")
        engine = rules.precheck(candidate, policy)
        pending = rule_explain.stage_full(candidate, policy)
        self.assertEqual((pending["entry"], pending["upstream_status"], pending["upstream_gate"]),
                         ("STAGE_FULL", "COMPILED", "BLOCKED"))
        self.assertEqual({g["reason"] for g in pending["receipt_gaps"]}, {"missing_receipt"})
        self.assertEqual({r["status"] for r in pending["windows"]}, {"RANGE"})
        queue = VerificationQueue(candidate.facts, "synthetic observed scene")
        for activation in engine["activations"]:
            queue.request(from_activation(candidate.facts, 1, engine, activation,
                                           owner="measurement", priority=0, budget_micros=8, estimate_micros=1))
        receipts = []
        while (job := queue.claim()) is not None:
            result = CheckResult(candidate.facts.revision, *job.request.key, "COMPLETED", "PASS",
                                 evidence=("synthetic observation",), input_hash=job.request.input_hash)
            self.assertEqual(queue.finish(job.job_id, result), "ACCEPTED")
            receipts.append(result)
        with patch.object(rules, "stage_full", wraps=rules.stage_full) as stage:
            verified = rule_explain.stage_full(candidate, policy, receipts=tuple(receipts))
            stage.assert_called_once_with(candidate, policy, exceptions=(), receipts=tuple(receipts), incremental=None)
        self.assertEqual((verified["upstream_gate"], verified["receipt_gaps"]), ("READY", ()))
        self.assertEqual(verified["windows"], pending["windows"])
        self.assertFalse(verified["authorizes_write"])
