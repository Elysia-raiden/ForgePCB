"""Cold CLI shows exact margin direction separately from rounded mil text."""
from hashlib import sha256
import json
from unittest import TestCase

import test_a22_native_files_combined as common
import test_a26_clearance_cli as prior
import test_pcb_preflight as preflight


class A27ClearanceMarginCliTests(TestCase):
    def setUp(self):
        self.scene = prior.A26ClearanceCliTests()
        self.scene.setUp()
        self.addCleanup(self.scene.doCleanups)

    def edit(self, key, **values):
        case = self.scene.case

        def replace(rows):
            [row] = [body for head, body in rows if head["id"] == key]
            row.update(values)

        preflight.edit(case.pad.pcb, "PCB", "p-b", replace)
        case.pad.bind_identity()
        case._rules()

    def edge_threshold(self, literal):
        # Author a numeric JSON literal; float and the rendered report would
        # erase the independent 10^-18 mil threshold difference.
        case = self.scene.case
        self.scene.update_threshold(clearance=2, edge="$authorised-exact-threshold")
        raw = case.rule.read_bytes()
        target = b'"$authorised-exact-threshold"'
        self.assertEqual(raw.count(target), 1)
        raw = raw.replace(target, literal.encode("ascii"))
        case.rule.write_bytes(raw)
        evidence = json.loads(case.pad.evidence.read_bytes())
        evidence["clearance_rules"]["sha256"] = sha256(raw).hexdigest()
        case.pad.evidence.write_bytes(common._json(evidence))

    def test_rounded_zero_margin_has_three_distinct_exact_signs(self):
        self.edit("via:0", centerX=16.5)
        for literal, expected, sign, exact in (
            ("4.499999999999999999", (0, "MATCH"), 1, False),
            ("4.5", (0, "MATCH"), 0, True),
            ("4.500000000000000001", (1, "MISMATCH"), -1, False),
        ):
            with self.subTest(literal=literal):
                self.edge_threshold(literal)
                first = []
                for domains in (("saved-clearance", "board-frame"), ("board-frame", "saved-clearance")):
                    code, report, scoped = self.scene.cold(*domains)
                    lane = scoped["saved-clearance"]
                    self.assertEqual((code, lane["state"]), expected)
                    self.assertEqual(scoped["board-frame"]["state"], "MATCH")
                    edge = lane["worst_known"]["edge"]
                    self.assertEqual((edge["measured_mil"], edge["required_mil"], edge["margin_mil"]),
                                     ("4.500000000000", "4.500000000000", "0.000000000000"))
                    self.assertEqual((type(edge["margin_sign"]), edge["margin_sign"],
                                      edge["precision"]["margin_exact"], edge["comparison"],
                                      edge["location"]["object_id"]),
                                     (int, sign, exact, "MINIMUM", "via:0"))
                    summary = report["strict"]["summary"]["first"]
                    if sign >= 0:
                        self.assertIsNone(summary)
                    else:
                        self.assertEqual((summary["reason"], summary["margin_mil"], summary["margin_sign"],
                                          summary["line"], summary["native_object_id"]),
                                         ("COPPER_BOARD_EDGE", edge["margin_mil"], -1,
                                          preflight.location(self.scene.case.pad.pcb, "p-b", "via:0"), "via:0"))
                        first.append(summary)
                if first:
                    self.assertEqual(*first)

    def test_tangent_zero_fails_no_touch_but_zero_via_dimensions_match(self):
        self.edit("track:1", startY=310, endY=310)
        self.scene.update_threshold(edge=4.5, clearance=0)
        code, report, scopes = self.scene.cold("saved-clearance")
        lane = scopes["saved-clearance"]
        self.assertEqual((code, lane["state"], lane["coverage"]["complete"]), (1, "MISMATCH", True))
        pair = lane["worst_known"]["pair"]
        first = report["strict"]["summary"]["first"]
        for row in (pair, first):
            self.assertEqual((row.get("reason") if row is first else row["code"], row["comparison"],
                              row["state"], row["margin_mil"], row["margin_sign"]),
                             ("COPPER_PAIR_SPACING", "MINIMUM_NO_TOUCH", "MISMATCH", "0.000000000000", 0))
        self.assertEqual({obj["source"]["kind"] for obj in pair["objects"]}, {"LINE", "PAD_NET"})
        for name in ("via_diameter", "via_drill"):
            mark = lane["worst_known"][name]
            self.assertEqual((mark["comparison"], mark["state"], mark["margin_sign"]), ("EXACT_VALUE", "MATCH", 0))

    def test_nonzero_signed_via_error_fails_in_either_direction(self):
        self.scene.update_threshold(edge=4.5, clearance=2, diameter=23, drill=13)
        code, report, scopes = self.scene.cold("saved-clearance")
        lane = scopes["saved-clearance"]
        self.assertEqual((code, lane["state"]), (1, "MISMATCH"))
        self.assertEqual({key: (lane["worst_known"][key]["state"], lane["worst_known"][key]["margin_sign"])
                          for key in ("via_diameter", "via_drill")},
                         {"via_diameter": ("MISMATCH", 1), "via_drill": ("MISMATCH", -1)})
        first = report["strict"]["summary"]["first"]
        self.assertEqual((first["reason"], first["comparison"], first["margin_sign"]),
                         ("THROUGH_VIA_DIMENSION", "EXACT_VALUE", 1))
