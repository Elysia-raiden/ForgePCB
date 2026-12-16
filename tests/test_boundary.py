from dataclasses import replace
import json
import unittest

from forgepcb.boundary import Boundary, Demand, Fact, Fees, Quote, estimate, evaluate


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
