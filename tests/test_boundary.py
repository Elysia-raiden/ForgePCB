from dataclasses import replace
import json
import unittest

from forgepcb.boundary import Boundary, Demand, Fact, Fees, Quote, estimate, evaluate
from forgepcb.boundary import (ActionScope, CheckPermission, CompareCost, ComparePackage,
                               CostBasis, DrillSpan, Operation, PriorAction, ProcessCandidate,
                               ProcessDrill, ReviewInterface, ReviewOperatingPoint, preflight)


PROCESS = ("manufacturing", "process:via_in_pad")
MODE = "prototype"


def fact(group, key, value, state="confirmed", modes=(MODE,)):
    return Fact(group, key, value, state, "spec:v1", "owner", modes,
                "requirement_change", "before_selection")


class GateTests(unittest.TestCase):
    def setUp(self):
        self.gate = fact(*PROCESS, "allowed")
        self.exposure = fact("protection", "exposure:J1", "internal")
        self.board = Boundary("project", "v1", (self.gate, self.exposure))

    def test_process_is_local_to_candidate_and_mode(self):
        result = evaluate(self.board, MODE, [PROCESS])
        self.assertEqual(result["status"], "COMPARABLE")
        self.assertEqual(set(result["dimensions"]), {"function", "environment", "electrical",
                         "protection", "mechanical", "manufacturing", "economic"})
        self.assertEqual(result["dimensions"]["manufacturing"][PROCESS[1]]["source"], "spec:v1")
        self.assertEqual(evaluate(self.board, "production", [PROCESS])["status"], "HOLD")
        for state in ("proposed", "pending", "derived"):
            board = replace(self.board, facts=(replace(self.gate, state=state), self.exposure))
            self.assertEqual(evaluate(board, MODE, [PROCESS])["pending"], [PROCESS])
            self.assertEqual(evaluate(board, MODE, [("protection", "exposure:J1")])["status"],
                             "COMPARABLE")
        forbidden = replace(self.board, facts=(replace(self.gate, value="forbidden"),))
        result = evaluate(forbidden, MODE, [PROCESS, ("permissions", "publish")])
        self.assertEqual(result["status"], "REJECT")
        self.assertEqual(result["denied"], [PROCESS])

    def test_exposure_and_permissions(self):
        current = replace(self.board, revision="v2", facts=(
            self.gate, replace(self.exposure, value="external"),
            fact("permissions", "reuse", "allowed")))
        result = evaluate(current, MODE, [("permissions", "publish")], previous=self.board)
        self.assertEqual(result["status"], "HOLD")
        self.assertEqual(result["recheck"], {"exposure:J1": ["protection", "grounding", "signal"]})
        self.assertEqual(result["revision"], "v2")
        self.assertEqual(evaluate(current, MODE, [PROCESS], previous=current)["recheck"], {})
        self.assertEqual(evaluate(current, MODE, [("permissions", "reuse")])["status"], "COMPARABLE")
        json.dumps(result, allow_nan=False)

    def test_conflicting_or_untyped_boundaries_are_not_permissions(self):
        for facts in ((self.gate, self.gate), (replace(self.gate, value=True),),
                      (replace(self.gate, value=None),), (replace(self.gate, state="guess"),)):
            with self.subTest(facts=facts), self.assertRaises(ValueError):
                evaluate(replace(self.board, facts=facts), MODE, [PROCESS])
        with self.assertRaises(ValueError):
            evaluate(self.board, MODE, [])
        with self.assertRaises(ValueError):
            evaluate(self.board, MODE, [PROCESS], previous=replace(self.board, project_id="other"))


class CostTests(unittest.TestCase):
    def setUp(self):
        self.demands = [Demand("A", "R", 1, loss=1), Demand("B", "R", 2)]
        self.quote = Quote("CNY", "2026-01-01", 10, ((1, 8), (10, 5), (20, 4)))
        self.fees = Fees("CNY", "2026-01-01", board=20, assembly=10, stencil=2, one_off=3)

    def cost(self, *, quantity=4, limit=85, state="confirmed", target=80, **changes):
        board = Boundary("project", "v1", (
            fact("economic", "currency", "CNY"),
            fact("economic", "quantity", quantity),
            fact("economic", "hard_limit", limit, state),
            fact("economic", "target", target),
            fact("economic", "reserve", 7),
            fact("economic", "allocation:A", 15)))
        args = dict(demands=self.demands, inventory={"R": 5}, quotes={"R": self.quote},
                    fees=self.fees)
        return estimate(board, MODE, **(args | changes))

    def test_cross_module_inventory_moq_and_target(self):
        result = self.cost()
        # 4 × (1 + 2) + 1 损耗 - 5 库存 = 8；整单一次起购 10，单价 5。
        self.assertEqual(result["status"], "COMPARABLE")
        self.assertEqual(result["per_board_material"], 15)
        self.assertEqual(result["procurement"], 50)
        self.assertEqual(result["total"], 85)
        self.assertTrue(result["target_exceeded"])
        self.assertEqual(result["items"][0]["reused"], 5)
        self.assertEqual(result["items"][0]["buy"], 10)
        self.assertEqual(result["items"][0]["quote"]["as_of"], "2026-01-01")
        self.assertEqual(self.cost(demands=list(reversed(self.demands))), result)
        self.assertEqual(self.cost(limit=84)["status"], "REJECT")
        self.assertFalse(self.cost(target=85)["target_exceeded"])
        self.assertEqual(self.cost(state="proposed")["status"], "UNKNOWN")
        json.dumps(result, allow_nan=False)

    def test_quantity_and_reuse(self):
        result = self.cost(quantity=8)
        self.assertEqual(result["items"][0]["buy"], 20)
        self.assertEqual(result["items"][0]["unit_price"], 4)
        self.assertEqual(result["total"], 115)
        reused = self.cost(inventory={"R": 13})
        self.assertEqual(reused["total"], 35)
        self.assertEqual(reused["procurement"], 0)
        self.assertEqual(reused["per_board_material"], 15)

    def test_missing_data_is_not_free(self):
        for changes in (dict(quotes={}), dict(inventory={}), dict(fees=replace(self.fees, board=None)),
                        dict(quotes={"R": replace(self.quote, tiers=((20, 5),))})):
            with self.subTest(changes=changes):
                result = self.cost(**changes)
                self.assertEqual(result["status"], "UNKNOWN")
                self.assertIsNone(result["total"])
                self.assertTrue(result["pending"])
        self.assertEqual(self.cost(quotes={}, limit=34)["status"], "REJECT")
        self.assertEqual(self.cost(quotes={})["pending"], ["quote:R"])

    def test_reject_invalid_or_double_charges(self):
        for changes in (dict(quantity=True), dict(limit=-1), dict(demands=self.demands * 2),
                        dict(demands=[]), dict(inventory={"R": -1}),
                        dict(fees=replace(self.fees, currency="USD")),
                        dict(quotes={"R": replace(self.quote, tiers=((1, 4), (1, 2)))})):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.cost(**changes)


class ActionPreflightTests(unittest.TestCase):
    def setUp(self):
        self.scope = ActionScope("project", "v1", MODE)
        self.envelope = fact("mechanical", "envelope:U1", "envelope spec")
        self.via = ProcessDrill("via-A1", DrillSpan.THROUGH, True, True, False)
        self.dense = ProcessCandidate("dense", "fixture:dense-v1", (self.via,), ())
        self.plain = replace(self.dense, name="plain", source="fixture:plain-v1",
                             drills=(replace(self.via, in_pad=False),))
        self.package = ComparePackage(self.scope, "U1", self.dense)
        self.base = Boundary("project", "v1", (self.envelope,))

    def test_same_action_only_needs_process_derived_from_candidate_geometry(self):
        for declaration, expected in (("allowed", "COMPARABLE"), ("forbidden", "REJECT"),
                                      (None, "HOLD")):
            with self.subTest(declaration=declaration):
                row = fact(*PROCESS, declaration, "confirmed" if declaration else "pending")
                board = replace(self.base, facts=self.base.facts + (row,))
                result = preflight(board, self.package, require=())
                self.assertEqual(result["status"], expected)
                self.assertFalse(result["authorizes_execution"])
                self.assertEqual(result["candidate"]["required_processes"], ["via_in_pad"])
                dependency = next(d for d in result["dependencies"] if d["key"] == PROCESS[1])
                self.assertEqual(dependency["reasons"], ["drill:via-A1"])
                self.assertEqual(dependency["fact"], dict(
                    group="manufacturing", key="process:via_in_pad", value=declaration,
                    state=row.state, source="spec:v1", decider="owner", modes=(MODE,),
                    trigger="requirement_change", confirm_by="before_selection"))
                plain = preflight(board, replace(self.package, candidate=self.plain))
                self.assertEqual(plain["status"], "COMPARABLE")
                self.assertEqual(plain["candidate"]["required_processes"], [])
                self.assertEqual(len(plain["dependencies"]), 1)
                json.dumps(result, allow_nan=False)

    def test_missing_or_diluted_requirements_cannot_bypass_gate(self):
        forbidden = replace(self.base, facts=self.base.facts + (fact(*PROCESS, "forbidden"),))
        custom = ("environment", "unspecified")
        result = preflight(forbidden, self.package, require=(custom,))
        self.assertEqual(result["status"], "REJECT")
        self.assertEqual(result["pending"], [custom])
        self.assertEqual(result["denied"], [PROCESS])
        self.assertEqual(preflight(self.base, self.package)["pending"], [PROCESS])
        for candidate in (None, replace(self.dense, drills=None),
                          replace(self.dense, extra_features=None),
                          replace(self.dense, drills=(replace(self.via, in_pad=None),))):
            with self.subTest(candidate=candidate), self.assertRaises(ValueError):
                preflight(self.base, replace(self.package, candidate=candidate))

    def test_other_drill_and_extra_processes_each_require_permission(self):
        dual = replace(self.dense, drills=(replace(self.via, span=DrillSpan.BLIND, slot=True),
                                           replace(self.via, name="via-inner", span=DrillSpan.BURIED,
                                                   in_pad=False)),
                       extra_features=("plugged", "via_in_pad"))
        result = preflight(self.base, replace(self.package, candidate=dual))
        self.assertEqual(result["pending"], [("manufacturing", "process:" + f) for f in
                         ("blind", "buried", "plated_slot", "plugged", "via_in_pad")])
        dependency = next(d for d in result["dependencies"] if d["key"] == PROCESS[1])
        self.assertEqual(dependency["reasons"], ["candidate.extra_features", "drill:via-A1"])

    def test_mode_proposed_and_derived_never_confirm(self):
        for state in ("proposed", "derived", "pending"):
            with self.subTest(state=state):
                board = replace(self.base, facts=self.base.facts + (fact(*PROCESS, "allowed", state),))
                self.assertEqual(preflight(board, self.package)["pending"], [PROCESS])
        production = replace(self.scope, mode="production")
        board = replace(self.base, facts=(replace(self.envelope, modes=(MODE, "production")),
                                         fact(*PROCESS, "allowed"),
                                         fact(*PROCESS, "forbidden", modes=("production",))))
        self.assertEqual(preflight(board, self.package)["status"], "COMPARABLE")
        promoted = replace(self.package, scope=production)
        self.assertEqual(preflight(board, promoted)["status"], "REJECT")
        board = replace(board, facts=board.facts[:-1])
        self.assertEqual(preflight(board, promoted)["pending"], [PROCESS])
        with self.assertRaises(ValueError):
            preflight(board, promoted, previous=PriorAction(board, self.package))
        with self.assertRaises(ValueError):
            preflight(board, replace(self.package, scope=replace(self.scope, revision="other")))

    def test_internal_to_external_activates_exact_interface_reviews(self):
        exposure = fact("protection", "exposure:J1", "internal")
        previous = replace(self.base, facts=self.base.facts + (exposure,
                           fact("electrical", "grounding:J1:internal", "reviewed internally")))
        old_action = ReviewInterface(self.scope, "J1")
        self.assertEqual(preflight(previous, old_action)["status"], "COMPARABLE")
        protection = fact("protection", "responsibility:J1:external", "product safety owner",
                          "derived")
        ground = fact("electrical", "grounding:J1:external", "isolated shield", "confirmed")
        new = replace(previous, revision="v2", facts=previous.facts[:-2] + (
            replace(exposure, value="external", source="fixture:external"),
            protection, ground, fact("protection", "exposure:J2", "external")))
        action = replace(old_action, scope=replace(self.scope, revision="v2"))
        result = preflight(new, action, previous=PriorAction(previous, old_action))
        self.assertEqual(result["status"], "HOLD")
        self.assertEqual(result["pending"], [("electrical", "signal:J1:external"),
                                            ("protection", "responsibility:J1:external")])
        self.assertEqual(result["exposure_change"]["before"]["value"], "internal")
        self.assertEqual(result["exposure_change"]["after"]["source"], "fixture:external")
        self.assertEqual(result["recheck"], {"exposure:J1": ["protection", "grounding", "signal"]})
        self.assertEqual(preflight(new, action)["pending"], result["pending"])
        self.assertEqual(preflight(new, replace(self.package, scope=action.scope,
                                                candidate=self.plain))["status"], "COMPARABLE")
        fixed = replace(new, facts=(*new.facts[:2], replace(protection, state="confirmed"),
                                    *new.facts[3:], fact("electrical", "signal:J1:external", "reviewed")))
        self.assertEqual(preflight(fixed, action)["status"], "COMPARABLE")

    def test_unknown_or_wrong_exposure_is_not_internal(self):
        action = ReviewInterface(self.scope, "port")
        self.assertEqual(preflight(self.base, action)["pending"], [("protection", "exposure:port")])
        guessed = fact("protection", "exposure:port", "internal", "proposed")
        board = replace(self.base, facts=(guessed,))
        self.assertEqual(preflight(board, action)["status"], "HOLD")
        with self.assertRaises(ValueError):
            preflight(replace(board, facts=(replace(guessed, value=False),)), action)

    def test_operating_point_does_not_wait_for_the_whole_boundary(self):
        board = replace(self.base, facts=(
            fact("function", "target:idle", "measure current"),
            fact("environment", "profile:idle", "lab ambient"),
            fact("electrical", "limits:idle", "5 V rail", state="proposed"),
            fact("mechanical", "envelope:U1", None, state="pending")))
        action = ReviewOperatingPoint(self.scope, "idle")
        self.assertEqual(preflight(board, action)["pending"], [("electrical", "limits:idle")])
        confirmed = replace(board, facts=(*board.facts[:2], replace(board.facts[2], state="confirmed"),
                                         board.facts[3]))
        self.assertEqual(preflight(confirmed, action)["status"], "COMPARABLE")

    def test_reuse_and_publication_are_independent(self):
        board = replace(self.base, facts=(fact("permissions", "reuse", "allowed"),))
        reuse = CheckPermission(self.scope, Operation.REUSE)
        self.assertEqual(preflight(board, reuse)["status"], "COMPARABLE")
        self.assertFalse(preflight(board, reuse)["authorizes_execution"])
        publish = replace(reuse, operation=Operation.PUBLISH)
        self.assertEqual(preflight(board, publish)["pending"], [("permissions", "publish")])
        board = replace(board, facts=board.facts + (fact("permissions", "publish", "forbidden"),))
        self.assertEqual(preflight(board, publish, require=(("permissions", "reuse"),))["status"],
                         "REJECT")

    def cost_case(self):
        board = replace(self.base, facts=self.base.facts + tuple(
            fact("economic", name, amount) for name, amount in
            (("quantity", 4), ("currency", "CNY"), ("hard_limit", 200), ("target", 80), ("reserve", 7))))
        basis = CostBasis(self.scope, self.plain, 4, "CNY", "fixture:lot-4")
        fees = Fees("CNY", "2026-01-01", board=20, assembly=10, stencil=2, one_off=3)
        action = CompareCost(self.scope, self.plain, basis, (Demand("A", "R", 1, loss=1), Demand("B", "R", 2)),
                             {"R": 5}, {"R": Quote("CNY", "2026-01-01", 10, ((1, 8), (10, 5), (20, 4)))},
                             fees)
        return board, action

    def test_cost_quantity_process_and_quotes_get_specific_recalculation_basis(self):
        board, action = self.cost_case()
        old = preflight(board, action)
        self.assertEqual(old["status"], "COMPARABLE")
        self.assertEqual(old["cost"]["per_board_material"], 15)
        self.assertEqual(old["cost"]["total"], 85)
        self.assertTrue(old["cost"]["target_exceeded"])
        previous = PriorAction(board, action)
        changed = replace(board, facts=tuple(
            replace(f, value=8) if f.group == "economic" and f.key == "quantity" else f
            for f in board.facts))
        stale = preflight(changed, action, previous=previous)
        self.assertEqual(stale["status"], "HOLD")
        self.assertEqual(stale["pending_inputs"], ["cost_basis:quantity"])
        self.assertIsNone(stale["cost"])
        delta = stale["recalculations"][0]
        self.assertEqual((delta["key"], delta["before"]["value"], delta["after"]["value"]),
                         ("economic:quantity", 4, 8))
        self.assertIn("tier", delta["affects"])
        self.assertIn("lot_fees", delta["affects"])
        reissued = replace(action, basis=replace(action.basis, quantity=8, source="fixture:lot-8"))
        current = preflight(changed, reissued, previous=previous)
        self.assertEqual(current["cost"]["total"], 115)
        self.assertEqual(current["cost_basis"]["source"], "fixture:lot-8")

        complex_action = replace(action, candidate=self.dense)
        stale = preflight(board, complex_action, previous=previous)
        self.assertEqual(stale["pending"], [PROCESS])
        self.assertEqual(stale["pending_inputs"], ["cost_basis:process"])
        process_delta = stale["recalculations"][0]
        self.assertEqual(process_delta["key"], "manufacturing:candidate")
        self.assertIn("quote_basis", process_delta["affects"])
        self.assertEqual(process_delta["after"]["required_processes"], ["via_in_pad"])

        quote = replace(action.quotes["R"], as_of="2026-02-01", minimum=20)
        requoted = preflight(board, replace(action, quotes={"R": quote}), previous=previous)
        self.assertEqual(requoted["cost"]["total"], 115)
        quote_delta = requoted["recalculations"][0]
        self.assertEqual((quote_delta["key"], quote_delta["before"]["minimum"],
                          quote_delta["after"]["as_of"]), ("quote:R", 10, "2026-02-01"))
        self.assertIn("per_board_material", quote_delta["affects"])
        json.dumps(requoted, allow_nan=False)

    def test_cost_unknown_stale_scope_and_known_hard_limit_rejection(self):
        board, action = self.cost_case()
        missing_quote = replace(action, quotes={})
        result = preflight(board, missing_quote)
        self.assertEqual(result["status"], "HOLD")
        self.assertEqual(result["cost"]["status"], "UNKNOWN")
        self.assertEqual(result["pending_inputs"], ["quote:R"])
        without_basis = preflight(board, replace(action, basis=None))
        self.assertEqual(without_basis["pending_inputs"], ["cost_basis"])
        wrong_scope = replace(action.basis, scope=replace(self.scope, mode="production"))
        self.assertEqual(preflight(board, replace(action, basis=wrong_scope))["pending_inputs"],
                         ["cost_basis:scope"])
        strict = replace(board, facts=tuple(
            replace(f, value=34) if f.group == "economic" and f.key == "hard_limit" else f
            for f in board.facts))
        result = preflight(strict, missing_quote)
        self.assertEqual(result["status"], "REJECT")
        self.assertEqual(result["cost"]["known_spend"], 35)
        self.assertIsNone(result["cost"]["total"])
