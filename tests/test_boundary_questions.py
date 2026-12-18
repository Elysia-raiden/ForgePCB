"""通过公开合成 R00 动作核对待决项，不用伪造的预检状态。"""
from dataclasses import replace
from unittest import TestCase
from unittest.mock import patch

from forgepcb import boundary as b, boundary_questions as q


SCOPE = b.ActionScope("orchard", "saved-17", "prototype")
PROCESS = ("manufacturing", "process:via_in_pad")
BASIC = b.ProcessCandidate("plain-package", "synthetic:footprint/plain-v3", (), ())
VIA = b.ProcessDrill("pad-01", b.DrillSpan.THROUGH, True, True, False)
DENSE = b.ProcessCandidate("dense-package", "synthetic:footprint/dense-v4", (VIA,), ())
FEES = b.Fees("CNY", "synthetic:fee-date", 20, 10, 2, 3)
QUOTE = b.Quote("CNY", "synthetic:quote-date", 10, ((1, 8), (10, 5)))
ENVELOPE = ("mechanical", "envelope:place-A")
EXPOSURE = ("protection", "exposure:external-port")
DEFENCE = ("protection", "responsibility:external-port:external")
GROUND = ("electrical", "grounding:external-port:external")
SIGNAL = ("electrical", "signal:external-port:external")


def fact(key, value, *, state="confirmed", source="synthetic:current-spec", decider="project-owner"):
    return b.Fact(*key, value, state, source, decider, (SCOPE.mode,), "scope-change", "before-comparison")


def run(facts, *requests):
    return q.project(b.Boundary(SCOPE.project_id, SCOPE.revision, facts), SCOPE, requests)


def package(candidate=BASIC):
    return b.ComparePackage(SCOPE, "place-A", candidate)


def port(name="external-port"):
    return b.ReviewInterface(SCOPE, name)


def cost(basis=True, **changes):
    current_basis = b.CostBasis(SCOPE, BASIC, 4, "CNY", "synthetic:lot-4") if basis is True else basis
    return b.CompareCost(**(dict(scope=SCOPE, candidate=BASIC, basis=current_basis,
                                 demands=(b.Demand("A", "R", 1, loss=1), b.Demand("B", "R", 2)),
                                 inventory={"R": 5}, quotes={"R": QUOTE}, fees=FEES) | changes))


def economics(hard=200, *, state="confirmed"):
    return (fact(("economic", "quantity"), 4), fact(("economic", "currency"), "CNY"),
            fact(("economic", "hard_limit"), hard, state=state), fact(("economic", "target"), 80))


def by_id(report):
    return {row["action_id"]: row for row in report["actions"]}


def questions(report):
    return {row["dependency"]: row for row in report["questions"]}


class BoundaryQuestionTests(TestCase):
    def test_direct_preflight_deduplicates_exact_fact_across_actions_without_global_hold(self):
        internal = ("protection", "exposure:internal-port")
        source = "synthetic:external-review"
        facts = (fact(ENVELOPE, "fit"), fact(internal, "internal"), fact(EXPOSURE, "external"),
                 fact(DEFENCE, "unconfirmed owner's suggestion", state="derived", source=source),
                 fact(GROUND, "confirmed shield", source=source),
                 fact(SIGNAL, "unconfirmed signal strategy", state="pending", source=source),
                 fact(("function", "unrelated"), "irrelevant", state="pending", source="unrelated-source"))
        requests = (
            q.ActionRequest("package", package()),
            q.ActionRequest("internal", port("internal-port")),
            q.ActionRequest("safety-review", port()),
            q.ActionRequest("connector-review", port()),
            q.ActionRequest("electrical-audit", package(), require=(DEFENCE,)),
        )
        with patch.object(b, "preflight", wraps=b.preflight) as upstream:
            result = run(facts, *requests)
            self.assertEqual(upstream.call_count, len(requests))
            for call, req in zip(upstream.call_args_list, sorted(requests, key=lambda row: row.action_id)):
                self.assertEqual(call.args[1], req.action)
                self.assertEqual(call.kwargs, {"require": req.require})
        expected = {req.action_id: b.preflight(b.Boundary(SCOPE.project_id, SCOPE.revision, facts),
                                               req.action, require=req.require)["status"] for req in requests}
        self.assertEqual({name: item["status"] for name, item in by_id(result).items()}, expected)
        self.assertEqual(result["can_continue"], ("internal", "package"))
        self.assertFalse(result["authorizes_execution"])
        self.assertTrue(all(not entry["authorizes_execution"] for entry in result["actions"]))
        due = questions(result)
        # Different decisions stay separate even with the same evidence source.
        self.assertEqual(set(due), {DEFENCE, SIGNAL})
        self.assertEqual(due[DEFENCE]["kind"], "confirm_boundary")
        self.assertEqual(due[DEFENCE]["origin"], dict(source=source, decider="project-owner",
                                                    state="derived", trigger="scope-change",
                                                    confirm_by="before-comparison"))
        self.assertEqual(due[DEFENCE]["affected_actions"], (
            dict(action_id="connector-review", reasons=("external_interface:external-port",)),
            dict(action_id="electrical-audit", reasons=("additional_requirement",)),
            dict(action_id="safety-review", reasons=("external_interface:external-port",)),
        ))
        self.assertNotIn("unconfirmed owner's suggestion", repr(result))
        self.assertNotIn("unrelated-source", repr(result))
        self.assertEqual(result, run(facts[::-1], *requests[::-1]))

    def test_unconfirmed_exposure_is_a_single_first_decision_not_a_guessed_boundary(self):
        requests = (q.ActionRequest("port", port()),)
        for state, flag in (("proposed", "external"), ("derived", "external"), ("proposed", "internal")):
            with self.subTest(state=state, flag=flag):
                result = run((fact(EXPOSURE, flag, state=state),), *requests)
                self.assertEqual(by_id(result)["port"]["status"], "HOLD")
                self.assertEqual(set(questions(result)), {EXPOSURE})
                pending = by_id(result)["port"]["pending_boundaries"]
                self.assertEqual({p["dependency"] for p in pending if p["conditional"]},
                                 {DEFENCE, GROUND, SIGNAL} if flag == "external" else set())
        absent = run((), *requests)
        self.assertEqual(questions(absent)[EXPOSURE]["kind"], "declare_boundary")
        self.assertIsNone(questions(absent)[EXPOSURE]["origin"])
        self.assertEqual(run((fact(EXPOSURE, "internal"),), *requests)["can_continue"], ("port",))
        ext = run((fact(EXPOSURE, "external"),), *requests)
        self.assertEqual(set(questions(ext)), {DEFENCE, GROUND, SIGNAL})
        strict = run((fact(EXPOSURE, "external", state="proposed"),),
                     q.ActionRequest("port", port(), require=(GROUND,)))
        self.assertEqual(set(questions(strict)), {EXPOSURE, GROUND})

    def test_explicit_permissions_and_forbidden_via_do_not_block_an_unrelated_action(self):
        reuse, publish, write = (b.CheckPermission(SCOPE, op) for op in
                                 (b.Operation.REUSE, b.Operation.PUBLISH, b.Operation.WRITE))
        facts = (fact(ENVELOPE, "fit"), fact(PROCESS, "forbidden", source="synthetic:manufacturing"),
                 fact(("permissions", "reuse"), "allowed"),
                 fact(("permissions", "write"), "allowed", state="proposed"))
        extra = ("environment", "extra-dense-review")
        output = run(facts, q.ActionRequest("dense", package(DENSE), require=(extra,)),
                     q.ActionRequest("regular", package()), q.ActionRequest("re-use", reuse),
                     q.ActionRequest("publish", publish), q.ActionRequest("write", write))
        rows = by_id(output)
        self.assertEqual(output["can_continue"], ("re-use", "regular"))
        self.assertEqual(rows["dense"]["status"], "REJECT")
        self.assertEqual(rows["dense"]["blockers"][0]["dependency"], PROCESS)
        self.assertEqual(rows["dense"]["blockers"][0]["reasons"], ("drill:pad-01",))
        self.assertEqual(rows["dense"]["blockers"][0]["origin"]["source"], "synthetic:manufacturing")
        self.assertEqual(rows["dense"]["pending_boundaries"][0]["dependency"], extra)
        self.assertEqual(set(questions(output)), {("permissions", "publish"), ("permissions", "write")})
        self.assertFalse(rows["re-use"]["authorizes_execution"])
        # A prior suggestion isn't allowed, and the same shared decision covers
        # two candidates without erasing either drill's evidence.
        proposed = run((facts[0], replace(facts[1], state="proposed", value="allowed")),
                       q.ActionRequest("first", package(DENSE)),
                       q.ActionRequest("second", package(replace(DENSE, drills=(replace(VIA, name="pad-02"),)))))
        self.assertEqual(set(questions(proposed)), {PROCESS})
        self.assertEqual(questions(proposed)[PROCESS]["affected_actions"],
                         (dict(action_id="first", reasons=("drill:pad-01",)),
                          dict(action_id="second", reasons=("drill:pad-02",))))
        self.assertEqual(proposed["can_continue"], ())

    def test_hard_limit_and_soft_target_follow_real_cost_without_confirming_missing_money(self):
        request = q.ActionRequest("compare-order", cost())
        soft = run(economics(), request)
        row = by_id(soft)["compare-order"]
        self.assertEqual(soft["can_continue"], ("compare-order",))
        self.assertEqual([notice["kind"] for notice in row["notices"]], ["soft_target_exceeded"])
        self.assertEqual(soft["questions"], ())
        self.assertEqual(row["blockers"], ())
        self.assertEqual(row["evidence_needed"], ())
        self.assertEqual(run(economics(hard=85), request)["can_continue"], ("compare-order",))
        self.assertEqual(by_id(run(economics(hard=84), request))["compare-order"]["status"], "REJECT")

        unavailable = q.ActionRequest("compare-order", cost(quotes={}))
        no_price = run(economics(), unavailable)
        row = by_id(no_price)["compare-order"]
        self.assertEqual(row["status"], "HOLD")
        self.assertEqual(row["evidence_needed"],
                         (dict(input="quote:R", reasons=("quote:R",), source="synthetic:lot-4"),))
        self.assertEqual(no_price["questions"], ())
        self.assertEqual(row["notices"], ())
        self.assertNotIn("synthetic:quote-date", repr(no_price))
        # R00 already knows fees alone exceed 34 even though no quote exists.
        strict = run(economics(hard=34), unavailable)
        row = by_id(strict)["compare-order"]
        self.assertEqual(row["status"], "REJECT")
        self.assertEqual(row["evidence_needed"], by_id(no_price)["compare-order"]["evidence_needed"])
        self.assertEqual(strict["evidence_needed"], ())
        self.assertEqual(row["blockers"][0]["kind"], "hard_budget")
        self.assertEqual(row["blockers"][0]["reasons"], ("known_spend_exceeds_hard_limit",))

        proposed = run(economics(hard=34, state="proposed"), request)
        self.assertEqual(by_id(proposed)["compare-order"]["status"], "HOLD")
        self.assertEqual(set(questions(proposed)), {("economic", "hard_limit")})

    def test_missing_and_stale_cost_sources_are_evidence_not_multiple_user_decisions(self):
        original = cost()
        wrong_basis = replace(original.basis, scope=replace(SCOPE, revision="old"), candidate=DENSE,
                              quantity=2, currency="USD", source="synthetic:old-quote")
        result = run(economics(), q.ActionRequest("stale", replace(original, basis=wrong_basis)),
                     q.ActionRequest("current", original),
                     q.ActionRequest("no-basis", replace(original, basis=None)))
        self.assertEqual(result["can_continue"], ("current",))
        self.assertEqual(result["questions"], ())
        rows = by_id(result)
        self.assertEqual(rows["no-basis"]["evidence_needed"],
                         (dict(input="cost_basis", reasons=("cost_basis",), source=None),))
        self.assertEqual(rows["stale"]["evidence_needed"],
                         (dict(input="cost_basis", reasons=("cost_basis:currency", "cost_basis:process",
                                                           "cost_basis:quantity", "cost_basis:scope"),
                               source=None),))
        self.assertNotIn("synthetic:old-quote", repr(result))

    def test_cost_evidence_merges_by_applicable_bound_source_and_exact_input(self):
        first = cost(quotes={})
        second = replace(first, basis=replace(first.basis, source="synthetic:supplier-B"))
        alternate = replace(BASIC, name="other-candidate")
        same_source_other_candidate = replace(first, candidate=alternate,
                                               basis=replace(first.basis, candidate=alternate))
        requests = (q.ActionRequest("first-A", first), q.ActionRequest("B", second),
                    q.ActionRequest("repeat-A", first), q.ActionRequest("other-A", same_source_other_candidate))
        result = run(economics(), *requests)
        self.assertEqual(result, run(economics(), *requests[::-1]))
        self.assertEqual(result["questions"], ())
        self.assertEqual(result["can_continue"], ())
        rows = by_id(result)
        self.assertEqual(rows["first-A"]["evidence_needed"], rows["repeat-A"]["evidence_needed"])
        self.assertNotEqual(rows["first-A"]["evidence_needed"], rows["B"]["evidence_needed"])
        self.assertEqual({(row["input"], row["source"], row["affected_actions"])
                          for row in result["evidence_needed"]},
                         {("quote:R", "synthetic:lot-4", ("first-A", "repeat-A")),
                          ("quote:R", "synthetic:supplier-B", ("B",)),
                          ("quote:R", "synthetic:lot-4", ("other-A",))})

    def test_missing_stock_or_cost_binding_does_not_infer_or_reveal_private_sources(self):
        for action, expected in (
                (cost(inventory={}), "stock:R"),
                (cost(basis=None), "cost_basis"),
                (cost(basis=replace(cost().basis, scope=replace(SCOPE, revision="old"),
                                    source="private-inapplicable-source")), "cost_basis")):
            with self.subTest(expected=expected, basis=action.basis is not None):
                result = run(economics(), q.ActionRequest("a", action), q.ActionRequest("b", action))
                self.assertEqual(tuple((row["input"], row["source"], row["affected_actions"])
                                       for row in result["evidence_needed"]),
                                 ((expected, None, ("a",)), (expected, None, ("b",))))
                self.assertNotIn("private-inapplicable-source", repr(result))
                self.assertNotIn("synthetic:quote-date", repr(result))
                self.assertNotIn("synthetic:lot-4", repr(result))

    def test_cost_fee_and_uncovered_tier_have_distinct_evidence_bindings(self):
        quote = replace(QUOTE, as_of="private-quote-v1", tiers=((20, 123456789),))
        first = cost(quotes={"R": quote}, fees=replace(FEES, board=None))
        other_quote = replace(first, quotes={"R": replace(quote, as_of="private-quote-v2")})
        other_fee = replace(first, fees=replace(first.fees, as_of="private-fee-v2"))
        result = run(economics(), q.ActionRequest("first", first),
                     q.ActionRequest("other-fee", other_fee), q.ActionRequest("other-quote", other_quote))
        self.assertEqual({(row["input"], row["affected_actions"])
                          for row in result["evidence_needed"]},
                         {("fees:board", ("first", "other-quote")), ("fees:board", ("other-fee",)),
                          ("price:R", ("first", "other-fee")), ("price:R", ("other-quote",))})
        self.assertTrue(all(row["source"] == "synthetic:lot-4" for row in result["evidence_needed"]))
        for marker in ("123456789", "private-quote-", "private-fee-"):
            self.assertNotIn(marker, repr(result))

    def test_batch_fails_before_preflight_for_mixed_context_or_repeated_action_identity(self):
        limits = b.Boundary(SCOPE.project_id, SCOPE.revision, (fact(ENVELOPE, "fit"),))
        good = q.ActionRequest("action", package())
        for changed in (replace(SCOPE, project_id="other"), replace(SCOPE, revision="old"),
                        replace(SCOPE, mode="production")):
            other = q.ActionRequest("other", replace(package(), scope=changed))
            with self.subTest(changed=changed), patch.object(b, "preflight") as upstream:
                with self.assertRaises(ValueError):
                    q.project(limits, SCOPE, (good, other))
                upstream.assert_not_called()
        for current, rows in ((SCOPE, (good, good)), (replace(SCOPE, revision="old"), (good,))):
            with patch.object(b, "preflight") as upstream:
                with self.assertRaises(ValueError):
                    q.project(limits, current, rows)
                upstream.assert_not_called()
