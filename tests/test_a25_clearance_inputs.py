"""Same-cut original tracks/vias only; no rule inference or distance check."""

from dataclasses import replace
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from forgepcb import board, build_routing, clearance, pcb_preflight, project
from forgepcb.native_file_clearance import read_clearance_inputs
import test_a24_native_file_pads as saved
import test_pcb_preflight as public


class A25ClearanceInputsTests(unittest.TestCase):
    def setUp(self):
        self.held = saved.CapturedPadTests()
        self.held.setUp()
        self.addCleanup(self.held.doCleanups)

    def capture(self, root, files, outline=True):
        snapshot, fingerprint = self.held.capture(root, files)
        return snapshot, self.held.outline(fingerprint) if outline else None

    def read(self, snapshot, outline):
        with (patch.object(Path, "open", side_effect=AssertionError("original reopened")),
              patch.object(project, "snapshot", side_effect=AssertionError("directory scan")),
              patch.object(pcb_preflight, "_read", side_effect=AssertionError("stage reopened")),
              patch.object(build_routing, "verify_saved", side_effect=AssertionError("whole saved check")),
              patch.object(build_routing, "_saved_clearance", side_effect=AssertionError("numerical saved check")),
              patch.object(clearance, "verify", side_effect=AssertionError("clearance or connectivity check"))):
            result = read_clearance_inputs(snapshot, outline=outline)
        self.assertEqual(result["clearance_check"], {
            "state": "UNVERIFIED", "evaluated": False,
            "reason": "independent_same_cut_clearance_rules_missing"})
        return result

    def edit(self, files, key, adjust):
        def change(doc):
            adjust(next(body for head, body in doc if head["id"] == key))
        public.edit(files.pcb, "PCB", "p-b", change)

    def assert_empty(self, got):
        self.assertEqual(got["inputs"], {
            "state": "UNVERIFIED", "items": [], "counts": {"lines": 0, "vias": 0}})

    def test_both_public_pressings_keep_three_exact_inputs_and_named_originals(self):
        for placed_first in (True, False):
            with self.subTest(library_first=placed_first):
                root, files = self.held.make_files(library_first=placed_first)
                snapshot, outline = self.capture(root, files)
                before = project.snapshot(root)
                got = self.read(snapshot, outline)
                self.assertEqual(got["board_frame"]["state"], "MATCH", got)
                self.assertEqual(got["board_frame"]["source"], dict(
                    source_id="independent-frame", locator="retained-frame.json", sha256=outline.expected_sha256))
                self.assertEqual(got["board_frame"]["location"]["line"], public.location(files.pcb, "p-b", "frame"))
                self.assertEqual((got["inputs"]["state"], got["inputs"]["counts"]),
                                 ("OBSERVED", {"lines": 2, "vias": 1}), got)
                first, second, via = got["inputs"]["items"]
                self.assertEqual((first["object_id"], first["net_name"], first["native_layer"],
                                  first["points_mil"], first["width_mil"]),
                                 ("track:0", "B", 2, [["200", "60"], ["200", "90"]], "10"))
                self.assertEqual((second["object_id"], second["net_name"], second["native_layer"],
                                  second["points_mil"], second["width_mil"]),
                                 ("track:1", "A", 1, [["400", "300"], ["420", "300"]], "10"))
                self.assertEqual((via["object_id"], via["net_name"], via["native_layers"], via["at_mil"],
                                  via["drill_diameter_mil"], via["outer_diameter_mil"]),
                                 ("via:0", "A", [1, 2], ["400", "310"], "12", "24"))
                for row, native_key, kind, owner, pin, pad_key in (
                    (first, "track:0", "LINE", "local:uid-1", "007", "e8"),
                    (second, "track:1", "LINE", "local:uid-b", "1", "e8"),
                    (via, "via:0", "VIA", "local:uid-b", "1", "e8"),
                ):
                    pad = board.normalized(json.dumps(["PAD_NET", owner, pin, pad_key]))
                    self.assertEqual(row["source"], dict(
                        path="pcb/generated.epcb2", line=public.location(files.pcb, "p-b", native_key),
                        document="p-b", domain="PCB", kind=kind, object_id=native_key))
                    self.assertEqual(row["net_witnesses"], [dict(
                        path="pcb/generated.epcb2", line=public.location(files.pcb, "p-b", pad),
                        document="p-b", domain="PCB", kind="PAD_NET", object_id=pad)])
                self.assertEqual(got["gaps"], [])
                self.assertEqual(project.snapshot(root), before)

    def test_unbound_stale_and_independently_matched_rotated_outline_are_not_inputs(self):
        root, files = self.held.make_files()
        snapshot, outline = self.capture(root, files)
        for cut, evidence, code in (
            (snapshot, None, "INDEPENDENT_OUTLINE_MISSING"),
            (snapshot, replace(outline, revision="older"), "INDEPENDENT_OUTLINE_CUT_UNVERIFIED"),
            (replace(snapshot, matched_identity=None), outline, "INDEPENDENT_NATIVE_IDENTITY_REQUIRED"),
        ):
            with self.subTest(code=code):
                got = self.read(cut, evidence)
                self.assert_empty(got)
                self.assertEqual((got["board_frame"]["state"], got["gaps"][0]["code"]), ("UNVERIFIED", code))

        self.edit(files, "frame", lambda body: body["path"].__setitem__(5, 45))
        turned, independently_same_cut = self.capture(root, files)
        got = self.read(turned, independently_same_cut)
        self.assert_empty(got)
        self.assertEqual(got["board_frame"]["state"], "UNVERIFIED")
        gap, = got["gaps"]
        self.assertEqual((gap["scope"], gap["code"], gap["location"]["line"]),
                         ("board_frame", "BOARD_OUTLINE", public.location(files.pcb, "p-b", "frame")))

    def test_inputs_withhold_all_rows_on_malformed_geometry_or_missing_named_evidence(self):
        for key, added, issue in (
            ("track:0", {"width": 0}, "COPPER_GEOMETRY"),
            ("via:0", {"holeDiameter": 24}, "COPPER_GEOMETRY"),
            ("via:0", {"netName": "unregistered-synthetic-name"}, "COPPER_NET_UNPROVEN"),
            ("via:0", {"startLayer": 1, "endLayer": 1}, "PCB_OBJECT_UNKNOWN"),
        ):
            with self.subTest(key=key, issue=issue, added=added):
                root, files = self.held.make_files()
                self.edit(files, key, lambda body: body.update(added))
                snapshot, outline = self.capture(root, files)
                got = self.read(snapshot, outline)
                self.assert_empty(got)
                self.assertEqual(got["board_frame"]["state"], "MATCH")
                gap, = got["gaps"]
                self.assertEqual((gap["scope"], gap["code"], gap["location"]["object_id"], gap["location"]["line"]),
                                 ("inputs", issue, key, public.location(files.pcb, "p-b", key)))

    def test_distinct_net_declaration_is_not_substituted_by_line_or_pad_display_names(self):
        root, files = self.held.make_files()
        self.edit(files, "via:0", lambda body: body.update(netName="专用 名称"))
        def net_row(doc):
            doc.append(public.record("NET", ["NET", "专用 名称"], {"retLine": True}))
        public.edit(files.pcb, "PCB", "p-b", net_row)
        snapshot, outline = self.capture(root, files)
        got = self.read(snapshot, outline)
        self.assertEqual(got["inputs"]["state"], "OBSERVED")
        via, = (row for row in got["inputs"]["items"] if row["kind"] == "VIA")
        key = board.normalized(json.dumps(["NET", "专用 名称"], ensure_ascii=False))
        self.assertEqual(via["net_witnesses"], [dict(path="pcb/generated.epcb2", document="p-b", domain="PCB",
            kind="NET", object_id=key, line=public.location(files.pcb, "p-b", key))])

    def test_captured_rows_with_unproven_overrides_are_not_normalized(self):
        for key, added, kind in (
            ("track:0", {"layerIdReplacements": {"2": 1}}, "LINE"),
            ("track:0", {"groupId": "local-group"}, "LINE"),
            ("track:0", {"path": ["R", 4, 4, 8, 8, 0, 0]}, "LINE"),
            ("via:0", {"slotWidth": 8}, "VIA"),
        ):
            with self.subTest(key=key, added=added):
                root, files = self.held.make_files()
                self.edit(files, key, lambda body: body.update(added))
                snapshot, outline = self.capture(root, files)
                got = self.read(snapshot, outline)
                self.assert_empty(got)
                self.assertEqual(got["board_frame"]["state"], "MATCH")
                issue, = got["gaps"]
                self.assertEqual((issue["scope"], issue["code"], issue["location"]["path"],
                                  issue["location"]["kind"], issue["location"]["object_id"],
                                  issue["location"]["line"]),
                                 ("inputs", "COPPER_INPUT_FIELDS_UNVERIFIED", "pcb/generated.epcb2",
                                  kind, key, public.location(files.pcb, "p-b", key)))
                # The old native stage still supplies only local name witnesses.
                old = pcb_preflight.preflight(root, outline=public.edge.BOARD)
                self.assertEqual(old["status"], "SUPPORTED", old)
                self.assertNotIn("inputs", old)

    def test_nominal_silk_with_unknown_layer_override_is_not_silently_discarded(self):
        root, files = self.held.make_files()
        def append_silk(doc):
            doc.append(public.record("LAYER", ["LAYER", 4], dict(layerId=4, layerType="BOT_SILK", use=True)))
            doc.append(public.record("LINE", "silk-source", dict(layerId=4, width=5, startX=1, startY=2,
                endX=3, endY=4)))
        public.edit(files.pcb, "PCB", "p-b", append_silk)
        snapshot, outline = self.capture(root, files)
        ordinary = self.read(snapshot, outline)
        self.assertEqual((ordinary["inputs"]["state"], ordinary["inputs"]["counts"]),
                         ("OBSERVED", {"lines": 2, "vias": 1}))
        self.edit(files, "silk-source", lambda body: body.update(layerIdReplacements={"4": 2}))
        snapshot, outline = self.capture(root, files)
        got = self.read(snapshot, outline)
        self.assert_empty(got)
        issue, = got["gaps"]
        self.assertEqual((issue["code"], issue["location"]["object_id"], issue["location"]["line"]),
                         ("COPPER_INPUT_FIELDS_UNVERIFIED", "silk-source",
                          public.location(files.pcb, "p-b", "silk-source")))

    def test_documented_ordinary_line_and_via_metadata_leave_dimensions_intact(self):
        root, files = self.held.make_files()
        baseline, before = self.capture(root, files)
        expected = self.read(baseline, before)
        self.edit(files, "track:0", lambda body: body.update(locked=True, zIndex=155, groupId="0", partitionId=""))
        self.edit(files, "via:0", lambda body: body.update(locked=False, zIndex=None, groupId=0,
            partitionId=None, ruleName="", unusedInnerLayers=[], propagationDelay=4,
            topSolderExpansion=1, bottomSolderExpansion=None))
        snapshot, outline = self.capture(root, files)
        low = self.read(snapshot, outline)
        self.assertEqual(low["inputs"], expected["inputs"])
        self.assertEqual(low["gaps"], [])

    def test_legacy_stage_stays_exact_and_empty_inputs_are_not_observed(self):
        root, files = self.held.make_files()
        old = pcb_preflight.preflight(root, outline=public.edge.BOARD)
        self.assertEqual((old["status"], old["scope"]), ("SUPPORTED", "native_pcb_stage"))
        self.assertEqual(old["coverage"], {"components": 4, "linked_pads": 8, "library_footprints": 4})
        self.assertEqual([row["net_name"] for row in old["copper_net_evidence"]], ["A", "B"])
        self.assertEqual(set(old), {"status", "scope", "unverified", "sources", "ground",
                                    "coverage", "copper_net_evidence"})
        def drop(doc):
            doc[:] = [(head, body) for head, body in doc if head["type"] not in {"LINE", "VIA"}]
        public.edit(files.pcb, "PCB", "p-b", drop)
        snapshot, outline = self.capture(root, files)
        held = self.read(snapshot, outline)
        self.assert_empty(held)
        self.assertEqual(held["gaps"][0]["code"], "NO_SAVED_LINE_VIA_INPUTS")


if __name__ == "__main__":
    unittest.main()
