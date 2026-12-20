"""Actual cold saved-clearance on the established synthetic capture, not DRC."""
import json
from decimal import Decimal
from hashlib import sha256
from unittest import TestCase

import test_a22_native_files_combined as common
import test_a26_f01_shared_rule_sources as sources


class A26ClearanceCliTests(TestCase):
    def setUp(self):
        self.case = sources.A26SharedClearanceRuleSourcesTests()
        self.case.setUp()
        self.addCleanup(self.case.doCleanups)

    def update_threshold(self, **rules):
        document = json.loads(self.case.rule.read_bytes())
        document.update(rules)
        self.case.rule.write_bytes(common._json(document))
        scope = json.loads(self.case.pad.evidence.read_bytes())
        scope["clearance_rules"]["sha256"] = sha256(self.case.rule.read_bytes()).hexdigest()
        self.case.pad.evidence.write_bytes(common._json(scope))

    def cold(self, *names):
        flags = tuple(arg for domain in names for arg in ("--require", domain))
        code, report = self.case._cold("--clearance-rules", self.case.rule, *flags)
        scopes = {row["domain"]: row for row in report["strict"]["domains"]}
        return code, report, scopes

    def test_rules_enable_only_explicit_clearance_not_input_or_connectivity(self):
        self.update_threshold(clearance=2)
        code, report, domains = self.cold("saved-clearance", "clearance-inputs")
        metric = domains["saved-clearance"]
        self.assertEqual((code, report["strict"]["state"], metric["rule_evidence"]["state"]), (0, "MATCH", "BOUND"))
        self.assertEqual((metric["clearance_check"]["state"], metric["clearance_check"]["evaluated"]),
                         ("MATCH", True))
        self.assertFalse(domains["clearance-inputs"]["clearance_check"]["evaluated"])
        self.assertIn("drc", metric["outside_scope"])
        self.assertIn("board_connectivity", metric["outside_scope"])
        pair = metric["worst_known"]["pair"]
        self.assertEqual(Decimal(pair["required_mil"]), Decimal(2))
        self.assertGreater(len(pair["objects"]), 1)
        self.assertTrue(all(item["source"]["path"] == "pcb/generated.epcb2" for item in pair["objects"]))

    def test_known_small_pair_keeps_margin_and_precedes_unrelated_missing_layers(self):
        self.update_threshold(clearance=3)
        # Same inputs and just the independent retained threshold changed.
        runs = []
        for order in (("layer-thickness", "saved-clearance"), ("saved-clearance", "layer-thickness")):
            code, report, domains = self.cold(*order)
            self.assertEqual((code, report["strict"]["state"], domains["layer-thickness"]["state"]),
                             (1, "MISMATCH", "UNVERIFIED"))
            metric = domains["saved-clearance"]
            self.assertEqual((metric["rule_evidence"]["state"], metric["clearance_check"]["evaluated"]),
                             ("BOUND", True))
            pair = metric["worst_known"]["pair"]
            self.assertEqual((pair["state"], Decimal(pair["required_mil"])), ("MISMATCH", Decimal(3)))
            self.assertTrue(pair["margin_mil"].startswith("-"))
            self.assertEqual({entry["source"]["kind"] for entry in pair["objects"]}, {"PAD_NET", "LINE"})
            self.assertTrue(all(entry["source"]["line"] > 0 for entry in pair["objects"]))
            runs.append(report["strict"]["summary"]["first"])
        self.assertEqual(runs[0], runs[1])
        self.assertEqual(runs[0]["domain"], "saved-clearance")

    def test_original_board_dependency_propagates_rule_bound_but_not_evaluated(self):
        # Board witness and rule source independently remain valid documents;
        # alter only the independently stated outline width, not native bytes.
        source = self.case.pad.outline
        spec = json.loads(source.read_bytes())
        spec["width"] -= 3
        source.write_bytes(common._json(spec))
        scope = json.loads(self.case.pad.evidence.read_bytes())
        scope["board_outline"]["sha256"] = sha256(source.read_bytes()).hexdigest()
        self.case.pad.evidence.write_bytes(common._json(scope))
        code, _, scopes = self.cold("saved-clearance")
        lane = scopes["saved-clearance"]
        self.assertEqual((code, lane["state"], lane["rule_evidence"]["state"],
                          lane["clearance_check"]["evaluated"]), (1, "MISMATCH", "BOUND", False))
        issue = lane["issues"][0]
        self.assertEqual((issue["source_domain"], issue["input"], issue["reason"]),
                         ("board-frame", "board_frame", "BOARD_OUTLINE_DIMENSIONS_MISMATCH"))
        self.assertGreater(issue["line"], 0)

    def test_real_unsupported_track_does_not_hide_other_proved_spacing_conflict(self):
        import test_pcb_preflight as old

        def change(rows):
            for index, (h, b) in enumerate(rows):
                if h["type"] == "LINE" and h["id"] == "track:0":
                    rows[index] = h, b | {"layerIdReplacements": {"2": 1}}
                    return
            self.fail("missing actual track:0")

        old.edit(self.case.pad.pcb, "PCB", "p-b", change)
        self.case.pad.bind_identity()
        self.case._rules()
        self.update_threshold(clearance=3)
        code, report, domains = self.cold("layer-thickness", "saved-clearance")
        lane = domains["saved-clearance"]
        self.assertEqual((code, report["strict"]["state"], lane["clearance_check"]["evaluated"],
                          lane["coverage"]["complete"]), (1, "MISMATCH", True, False))
        self.assertEqual(lane["worst_known"]["pair"]["state"], "MISMATCH")
        self.assertTrue(any(i["state"] == "UNVERIFIED" and i.get("native_object_id") == "track:0"
                            for i in lane["issues"]))

    def test_actual_outside_via_is_a_signed_numeric_board_edge_conflict(self):
        import test_pcb_preflight as old

        def move(rows):
            for index, (h, b) in enumerate(rows):
                if h["type"] == "VIA" and h["id"] == "via:0":
                    rows[index] = h, b | {"centerX": -1}
                    return
            self.fail("missing actual via:0")

        old.edit(self.case.pad.pcb, "PCB", "p-b", move)
        self.case.pad.bind_identity()
        self.case._rules()
        self.update_threshold(edge=0, clearance=2)
        code, _, domains = self.cold("saved-clearance", "clearance-inputs")
        lane = domains["saved-clearance"]
        self.assertEqual((code, lane["state"], lane["clearance_check"]["evaluated"]), (1, "MISMATCH", True))
        self.assertEqual(domains["clearance-inputs"]["state"], "UNVERIFIED")
        via = lane["worst_known"]["edge"]
        self.assertEqual((via["state"], Decimal(via["measured_mil"]), via["objects"][0]["source"]["kind"]),
                         ("MISMATCH", Decimal(-13), "VIA"))
        self.assertGreater(via["objects"][0]["source"]["line"], 0)

    def test_bounded_summary_does_not_drop_exact_worst_or_hard_failure(self):
        self.update_threshold(edge=250, clearance=200)
        checked = []
        for order in (("saved-clearance", "layer-thickness"), ("layer-thickness", "saved-clearance")):
            code, report, domains = self.cold(*order)
            lane = domains["saved-clearance"]
            self.assertEqual((code, report["strict"]["state"], lane["coverage"]["complete"]),
                             (1, "MISMATCH", True))
            self.assertGreater(lane["total"], 4)
            self.assertEqual(lane["omitted"], lane["total"] - len(lane["issues"]))
            self.assertGreater(lane["omitted"], 0)
            best = lane["worst_known"]["pair"]
            self.assertEqual((best["state"], Decimal(best["required_mil"])), ("MISMATCH", Decimal(200)))
            self.assertTrue(all(row["source"]["line"] > 0 for row in best["objects"]))
            checked.append((report["strict"]["summary"]["first"], lane["worst_known"], lane["coverage"]))
        self.assertEqual(*checked)
