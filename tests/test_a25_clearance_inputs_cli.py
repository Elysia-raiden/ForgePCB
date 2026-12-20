"""Only original saved LINE/VIA inputs; never compute a clearance verdict."""
import json
from unittest import TestCase

import test_a25_geometry_stack_cli as preceding


class A25ClearanceInputsCliTests(TestCase):
    def setUp(self):
        self.fixture = preceding.A25GeometryAndCrossCliTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)

    def test_same_current_cut_reads_original_line_via_without_a_drc_result(self):
        self.fixture.set_outline()
        code, body, lanes = self.fixture.cold(("clearance-inputs", "board-frame"), use_outline=True)
        got = lanes["clearance-inputs"]
        self.assertEqual((code, body["strict"]["state"], got["board_frame"]["state"]), (0, "MATCH", "MATCH"))
        self.assertEqual(got["input_coverage"], dict(lines=2, vias=1, total=3, omitted=0))
        self.assertEqual(got["clearance_check"],
                         dict(state="UNVERIFIED", reason="independent_same_cut_clearance_rules_missing", evaluated=False))
        self.assertIn("drc", got["outside_scope"])
        rows = {row["object_id"]: row for row in got["input_preview"]}
        self.assertEqual((rows["track:0"]["kind"], rows["track:0"]["width_mil"], rows["track:0"]["native_layer"]),
                         ("LINE", "10", 2))
        self.assertEqual(rows["track:0"]["points_mil"], [["200", "60"], ["200", "90"]])
        via = rows["via:0"]
        self.assertEqual((via["kind"], via["drill_diameter_mil"], via["outer_diameter_mil"]), ("VIA", "12", "24"))
        for row in rows.values():
            self.assertEqual(row["source"]["path"], "pcb/generated.epcb2")
            self.assertGreater(row["source"]["line"], 0)
            self.assertTrue(row["net_witnesses"])

    def test_without_current_independent_frame_no_line_or_via_is_promoted(self):
        self.fixture.set_outline()
        data = json.loads(self.fixture.pad.evidence.read_bytes())
        data["revision"] = "previous-cut"
        self.fixture.pad.evidence.write_text(json.dumps(data), encoding="utf-8")
        code, _, lanes = self.fixture.cold(("embedded-pads", "clearance-inputs"), use_outline=True)
        row = lanes["clearance-inputs"]
        self.assertEqual((code, lanes["embedded-pads"]["state"], row["state"],
                          row["clearance_check"]["evaluated"]), (1, "MATCH", "UNVERIFIED", False))
        self.assertEqual(row["input_preview"], [])
        self.assertIn("board_outline_evidence_scope_unverified", {g["reason"] for g in row["issues"]})

    def test_unsupported_saved_line_override_has_own_original_row_and_no_clearance(self):
        import test_pcb_preflight as raw

        def override(rows):
            for index, (head, body) in enumerate(rows):
                if head["type"] == "LINE" and head["id"] == "track:0":
                    rows[index] = head, body | {"layerIdReplacements": {"2": 1}}
                    return
            self.fail("fixture original track:0 missing")

        raw.edit(self.fixture.pad.pcb, "PCB", "p-b", override)
        self.fixture.pad.bind_identity()
        self.fixture.set_outline()
        code, body, lanes = self.fixture.cold(("board-frame", "clearance-inputs"), use_outline=True)
        self.assertEqual((code, body["strict"]["state"], lanes["board-frame"]["state"]),
                         (1, "UNVERIFIED", "MATCH"))
        lane = lanes["clearance-inputs"]
        self.assertEqual((lane["clearance_check"]["evaluated"], lane["input_preview"]), (False, []))
        issue = next(item for item in lane["issues"] if item["reason"] == "COPPER_INPUT_FIELDS_UNVERIFIED")
        self.assertEqual((issue["file"], issue["native_object_id"]), ("pcb/generated.epcb2", "track:0"))
        self.assertGreater(issue["line"], 0)
