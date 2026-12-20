"""Keep one directly relevant native LINE when a frame shrinks the evidence."""

from unittest import TestCase

import test_a27_saved_copper_path_cli as previous
import test_pcb_preflight as preflight


class A28CopperPathFrameFocusTests(TestCase):
    def test_actual_shrunk_frame_reports_related_line_without_expanding_issue_budget(self):
        case = previous.A27SavedCopperPathCliTests()
        case.setUp()
        self.addCleanup(case.doCleanups)

        def shorten(rows):
            [row] = [raw for head, raw in rows if head["id"] == "frame" and raw.get("polyType") == "BOARD_OUTLINE"]
            row["path"] = ["R", 0, 100, 600, 100, 0, 0]

        preflight.edit(case.pad.pcb, "PCB", "p-b", shorten)
        case.pad.bind_identity()
        case.scene._rules()
        case.declaration()
        same = []
        order = ("saved-copper-path", "embedded-pads")
        for selected in (order, order[::-1]):
            code, body, scopes = case.cold(selected)
            lane = scopes["saved-copper-path"]
            self.assertEqual((code, lane["state"], lane["copper_path"]["state"], scopes["embedded-pads"]["state"]),
                             (1, "UNVERIFIED", "UNKNOWN", "MATCH"))
            self.assertEqual((lane["total"], len(lane["issues"]), lane["omitted"]), (13, 4, 9))
            # An unrelated actual top-face LINE has the same raw saved A
            # label. It must not be chosen by a label or first-line heuristic.
            focused = [row for row in lane["issues"] if row.get("native_object_id") == "track:0"]
            self.assertEqual(len(focused), 1)
            row = focused[0]
            self.assertEqual(row["line"], preflight.location(case.pad.pcb, "p-b", "track:0"))
            self.assertIn(row["reason"], {"SAVED_COPPER_PROJECTION_OUTSIDE_FRAME",
                                         "SAVED_COPPER_PROJECTION_NOT_CONTAINED"})
            frame, = [src for src in row["related"] if src["kind"] == "POLY"]
            self.assertEqual((frame["object_id"], frame["line"]),
                             ("frame", preflight.location(case.pad.pcb, "p-b", "frame")))
            self.assertEqual({issue["native_object_id"] for issue in lane["issues"]
                              if issue.get("pair_related_frame_line")}, {"track:0"})
            same.append((lane, body["strict"]["summary"]["first"]))
        self.assertEqual(*same)
