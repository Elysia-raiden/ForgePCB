from collections import Counter
from copy import deepcopy
from hashlib import sha256
from unittest import TestCase
from unittest.mock import patch

from forgepcb import single_board_archive_reference as ref


def fixture():
    # Only the observer backends are replaced. The bundle policies and pins
    # run exactly as in the CLI. Native parsers have their own real replays.
    paths = {"entry": "design.eprj3", "schematic": "sch/Page.esch2", "config": "sch/page.ecfg",
             "pcb": "pcb/Board.epcb2", "panel": "panel/p.epan2"}
    members = {name: name.encode() for name in paths.values()}
    caps = {name: name.encode() for name in ref.assembly._CAPTURE}
    gerber = b"one archived output"
    pin = lambda v: {"bytes": len(v), "sha256": sha256(v).hexdigest()}
    pcb_hash = pin(members[paths["pcb"]])["sha256"]
    zip_hash = pin(gerber)["sha256"]
    args = {"members": members, "captures": caps, "gerber": gerber,
            "assembly_pin": {"schema": ref.assembly._SCHEMA, "files": {
                role: {"path": name, **pin(members[name])} for role, name in paths.items()},
                "captures": {n: pin(v) for n, v in caps.items()}},
            "artwork_pin": {"pcb_sha256": pcb_hash, "gerber_sha256": zip_hash},
            "drill_pin": {"pcb_sha256": pcb_hash, "zip_sha256": zip_hash}}
    side = {"literal_matches": 4, "literal_conflicts": [], "one_side_has_literal": [], "neither_side_has_literal": []}
    a = {"status": "REFERENCE_ONLY", "identity": "UNBOUND", "counts": {"saved": 2, "bom_groups": 1, "bom_quantity": 2, "pick_place": 2},
         "coverage": {"missing_bom_refs": [], "extra_bom_refs": []}, "placement": {"compared_refs": 2,
             "missing_workbook_refs": [], "extra_workbook_refs": [], "coordinate_conflicts": [],
             "face_conflicts": [], "angle_conflicts": [], "midpoint_not_used": [{"ref": "R1"}]},
         "part_numbers": {"schematic": deepcopy(side), "pcb": deepcopy(side)}}
    return args, a


class ArchiveReferenceTests(TestCase):
    def setUp(self):
        self.args, self.assembly = fixture()
        self.artwork = {"state": "OBSERVED"}
        self.drill = {"state": "OBSERVED", "unique_verified_holes": 4}

    def replay(self):
        with (
            patch.object(ref.assembly, "inspect", return_value=self.assembly) as a,
            patch.object(ref.cam_artwork, "inspect", return_value=self.artwork) as g,
            patch.object(ref.cam_drill, "inspect", return_value=self.drill) as d,
        ):
            out = ref.inspect(**self.args)
        return out, a, g, d

    def test_agreeing_readers_share_the_originals_and_never_grant_release(self):
        result, a, g, d = self.replay()
        self.assertEqual(result["state"], "OBSERVED")
        self.assertEqual(result["binding"]["same_native_session"], "NOT_ASSERTED")
        self.assertIs(a.call_args.kwargs["members"], self.args["members"])
        self.assertIs(g.call_args.args[0], d.call_args.args[0])
        self.assertIs(g.call_args.args[1], self.args["members"]["pcb/Board.epcb2"])
        self.assertIs(g.call_args.args[1], d.call_args.args[1])
        self.assertFalse(any(result[k] for k in ("engineering_approval", "authorizes_write", "authorizes_dispatch",
                         "authorizes_fabrication", "authorizes_release")))
        self.assertEqual(result["sources"], "UNVERIFIED")

    def test_mixed_pcb_and_mixed_gerber_fail_before_producing_sections(self):
        for role, field, message in (("artwork_pin", "pcb_sha256", "same saved PCB"),
                                     ("drill_pin", "zip_sha256", "same CAM archive")):
            with self.subTest(role=role):
                args, _ = fixture()
                args[role][field] = "0" * 64
                with (patch.object(ref.assembly, "inspect") as a, patch.object(ref.cam_artwork, "inspect") as g,
                      patch.object(ref.cam_drill, "inspect") as d):
                    with self.assertRaisesRegex(ValueError, message):
                        ref.inspect(**args)
                    for reader in (a, g, d):
                        reader.assert_not_called()

    def test_invalid_assembly_never_yields_a_partial_cam_report(self):
        with (patch.object(ref.assembly, "inspect", side_effect=ValueError("assembly_capture_cut_mismatch")),
              patch.object(ref.cam_artwork, "inspect") as g, patch.object(ref.cam_drill, "inspect") as d):
            with self.assertRaisesRegex(ValueError, "assembly_capture_cut_mismatch"):
                ref.inspect(**self.args)
            g.assert_not_called()
            d.assert_not_called()

    def test_part_and_placement_differences_remain_visible_in_the_joint_verdict(self):
        self.assembly["part_numbers"]["pcb"]["literal_conflicts"].append({"ref": "R1"})
        self.assembly["part_numbers"]["pcb"]["literal_matches"] -= 1
        self.assembly["placement"]["face_conflicts"].append({"ref": "C1"})
        result, *_ = self.replay()
        self.assertEqual(result["state"], "HOLD")
        self.assertCountEqual(result["holds"], ["PART_LITERALS_DIFFER_OR_UNVERIFIED", "PLACEMENT_LITERAL_DIFFERENCE"])
        self.assertEqual(result["assembly"]["placement"]["face_conflicts"], [{"ref": "C1"}])

    def test_missing_or_unverified_domains_cannot_be_hidden_by_other_observers(self):
        self.assembly["coverage"]["missing_bom_refs"].append("R2")
        self.assembly["part_numbers"]["schematic"]["neither_side_has_literal"].append({"ref": "R1"})
        self.artwork["state"] = "HOLD"
        self.drill["state"] = "HOLD"
        self.drill["unique_verified_holes"] = None
        result, *_ = self.replay()
        self.assertEqual(result["state"], "HOLD")
        self.assertEqual(Counter(result["holds"]), Counter(("ASSEMBLY_COVERAGE_INCOMPLETE",
            "PART_LITERALS_DIFFER_OR_UNVERIFIED", "SELECTED_ARTWORK_UNRESOLVED", "DRILL_REFERENCE_UNRESOLVED")))
        self.assertIsNone(result["drill"]["unique_verified_holes"])
