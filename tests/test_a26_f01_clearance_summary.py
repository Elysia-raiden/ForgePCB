"""F01 cold CLI checks using the existing small public saved-file fragment."""

from unittest import TestCase

import test_a25_geometry_stack_cli as existing
import test_pcb_preflight as preflight


class A26F01ClearanceSummaryTests(TestCase):
    def setUp(self):
        self.scene = existing.A25GeometryAndCrossCliTests()
        self.scene.setUp()
        self.addCleanup(self.scene.doCleanups)

    def _strict(self, order, expected):
        code, report, domains = self.scene.cold(order, use_outline=True)
        self.assertEqual((code, report["identity_state"], report["strict"]["state"]), (1, "MATCH", expected))
        self.assertEqual(list(domains), list(order))
        return report["strict"]["summary"], domains

    def _short_outline(self):
        self.scene.set_outline(width=preflight.edge.BOARD["width"] - 3)

    def _zero_length_track(self):
        def edit(rows):
            [(index, (head, body))] = [(i, pair) for i, pair in enumerate(rows)
                                      if pair[0]["id"] == "track:0" and pair[0]["type"] == "LINE"]
            self.assertNotEqual((body["startX"], body["startY"]), (body["endX"], body["endY"]))
            rows[index] = head, body | dict(endX=body["startX"], endY=body["startY"])

        preflight.edit(self.scene.pad.pcb, "PCB", "p-b", edit)
        self.scene.pad.bind_identity()
        self.scene.set_outline()

    def _line(self, key):
        return preflight.location(self.scene.pad.pcb, "p-b", key)

    def _frame_issue(self, row):
        self.assertEqual((row["state"], row["reason"], row["input"], row["file"], row["line"],
                          row["native_object_id"], row["next_step"]),
                         ("MISMATCH", "BOARD_OUTLINE_DIMENSIONS_MISMATCH", "board_frame",
                          "pcb/generated.epcb2", self._line("frame"), "frame",
                          "check_same_cut_saved_and_retained_geometry"))

    def test_shared_frame_cause_prefers_direct_scope_in_both_orders(self):
        self._short_outline()
        order = ("board-frame", "rectangular-copper", "embedded-pads", "clearance-inputs",
                 "endpoint-pad-crosscheck", "layer-thickness")
        direct, forward = self._strict(order, "MISMATCH")
        reverse, backward = self._strict(order[::-1], "MISMATCH")
        self.assertEqual(direct, reverse)
        self.assertEqual(forward, backward)
        self.assertEqual(direct["first"]["domain"], "board-frame")
        self._frame_issue(direct["first"])
        self.assertEqual(direct["by_state"]["MISMATCH"], 2)  # neither scoped issue gets filtered
        derived, = forward["clearance-inputs"]["issues"]
        self._frame_issue(derived)
        self.assertEqual(derived["source_domain"], "board-frame")
        self.assertEqual((forward["embedded-pads"]["state"], forward["embedded-pads"]["association_count"]),
                         ("MATCH", 8))
        self.assertEqual((forward["rectangular-copper"]["state"], forward["layer-thickness"]["state"]),
                         ("UNVERIFIED", "UNVERIFIED"))

    def test_clearance_inputs_alone_points_to_original_frame_not_copper(self):
        self._short_outline()
        summary, domains = self._strict(("clearance-inputs",), "MISMATCH")
        self.assertEqual(summary["first"]["domain"], "clearance-inputs")
        self._frame_issue(summary["first"])
        self.assertEqual(summary["first"]["source_domain"], "board-frame")
        scope = domains["clearance-inputs"]
        self.assertEqual((scope["board_frame"]["state"], scope["input_coverage"]["total"],
                          scope["clearance_check"]["state"], scope["clearance_check"]["evaluated"]),
                         ("MISMATCH", 0, "UNVERIFIED", False))

    def test_actual_copper_input_error_keeps_track_source_and_is_not_a_rule_failure(self):
        self._zero_length_track()
        summary, domains = self._strict(("clearance-inputs",), "UNVERIFIED")
        row = summary["first"]
        self.assertEqual((row["reason"], row["input"], row["file"], row["line"], row["native_object_id"]),
                         ("COPPER_GEOMETRY", "saved_pcb_copper_input", "pcb/generated.epcb2",
                          self._line("track:0"), "track:0"))
        self.assertNotEqual(row["next_step"], "check_same_cut_saved_and_retained_geometry")
        scope = domains["clearance-inputs"]
        self.assertEqual((scope["board_frame"]["state"], scope["input_coverage"]["total"],
                          scope["clearance_check"]["state"], scope["clearance_check"]["evaluated"]),
                         ("MATCH", 0, "UNVERIFIED", False))

    def test_different_tied_causes_preserve_both_domains_and_have_stable_summary(self):
        self._zero_length_track()
        order = ("layer-thickness", "clearance-inputs")
        first, forward = self._strict(order, "UNVERIFIED")
        second, backward = self._strict(order[::-1], "UNVERIFIED")
        self.assertEqual(first, second)
        self.assertEqual(forward, backward)
        self.assertEqual([row["reason"] for row in forward["clearance-inputs"]["issues"]], ["COPPER_GEOMETRY"])
        layer_issues = forward["layer-thickness"]["issues"]
        self.assertEqual({row["reason"] for row in layer_issues}, {"missing_layer_thickness"})
        self.assertEqual({row["native_layer"] for row in layer_issues}, {"1", "2"})
        self.assertEqual(first["by_state"], dict(MISMATCH=0, UNVERIFIED=3, MATCH=0))
