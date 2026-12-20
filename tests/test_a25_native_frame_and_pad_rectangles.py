"""Two separate read-only conclusions on an existing captured pad fragment."""

from dataclasses import replace
from decimal import Decimal
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from forgepcb import native_file_pads, pcb_preflight
import test_a24_native_file_pads as retained
import test_pcb_preflight as originals


FRAME = "board_frame"
COPPER = "rectangular_copper"


class NativeFrameAndPadRectanglesTests(unittest.TestCase):
    def setUp(self):
        helpers = retained.CapturedPadTests()
        helpers.setUp()
        self.addCleanup(helpers.doCleanups)
        self.held = helpers

    def inspect(self, root, files, *, outline=None, compare=(FRAME, COPPER), partial_assignments=False):
        snapshot, fingerprint = self.held.capture(root, files)
        if outline is None:
            outline = self.held.outline(fingerprint)
        elif callable(outline):
            outline = outline(fingerprint)
        before = self.hashable_native_bytes(root)
        with (patch.object(Path, "open", side_effect=AssertionError("captures must not reopen paths")),
              patch.object(pcb_preflight, "_read", side_effect=AssertionError("stage must not reopen"))):
            got = native_file_pads.inspect(snapshot, outline=outline, compare=compare,
                                           partial_assignments=partial_assignments)
        self.assertEqual(self.hashable_native_bytes(root), before)
        return got

    @staticmethod
    def hashable_native_bytes(root):
        return {p.relative_to(root).as_posix(): (p.read_bytes(), p.stat().st_mtime_ns)
                for p in root.rglob("*") if p.is_file()}

    def update_owner(self, pcb, owner, **values):
        def change(doc):
            next(body for head, body in doc if head.get("id") == owner).update(values)
        originals.edit(pcb, "PCB", "p-b", change)

    def test_both_document_orders_use_exact_original_frame_and_bottom_270_rectangles(self):
        for library_first in (True, False):
            with self.subTest(library_first=library_first):
                root, files = self.held.make_files(library_first=library_first)
                report = self.inspect(root, files)
                frame, copper = (report["comparisons"][name] for name in (FRAME, COPPER))
                self.assertEqual((frame["state"], copper["state"]), ("MATCH", "MATCH"), report)
                self.assertEqual(frame["observed_bounds_mil"], ("0", "0", "600", "450"))
                self.assertEqual((frame["expected_size_mil"], frame["observed_size_mil"]),
                                 (("600", "450"), ("600", "450")))
                self.assertNotIn("expected_bounds_mil", frame)
                self.assertEqual((frame["location"]["object_id"], frame["location"]["line"]),
                                 ("frame", originals.location(files.pcb, "p-b", "frame")))
                self.assertEqual(copper["coverage"], dict(total=8, checked=8, inside=8, outside=0, unverified=0))
                item = self.held.item(copper, originals.PAD_OWNER, "1")
                self.assertEqual((item["uid"], item["local_pad_id"], item["native_layer"]), ("uid-b", "e8", 2))
                self.assertEqual(tuple(map(Decimal, item["bounds_mil"])), (45, 145, 75, 175))
                self.assertEqual((item["nearest_edge"], Decimal(item["minimum_margin_mil"])), ("left", 45))
                self.assertEqual(report["thickness"]["state"], "UNVERIFIED")
                self.assertEqual(report["process"]["state"], "UNVERIFIED")

    def test_exact_frame_mismatch_has_two_extents_but_no_copper_claim(self):
        root, files = self.held.make_files()
        made = lambda fp: self.held.outline(fp, b'{"unit":"mil","width":599,"height":450}')
        report = self.inspect(root, files, outline=made)
        frame, copper = (report["comparisons"][name] for name in (FRAME, COPPER))
        self.assertEqual((frame["state"], copper["state"]), ("MISMATCH", "UNVERIFIED"))
        self.assertEqual(frame["expected_size_mil"], ("599", "450"))
        self.assertEqual(frame["observed_size_mil"], ("600", "450"))
        self.assertNotIn("expected_bounds_mil", frame)
        self.assertEqual(frame["observed_bounds_mil"], ("0", "0", "600", "450"))
        issue, = frame["issues"]
        self.assertEqual((issue["state"], issue["code"], issue["location"]["line"]),
                         ("MISMATCH", "BOARD_OUTLINE_DIMENSIONS_MISMATCH",
                          originals.location(files.pcb, "p-b", "frame")))
        self.assertFalse(copper["items"])
        only_frame = self.inspect(root, files, outline=made, compare=(FRAME,))
        self.assertEqual(only_frame["comparisons"], {FRAME: frame})
        only_copper = self.inspect(root, files, outline=made, compare=(COPPER,))
        self.assertEqual(list(only_copper["comparisons"]), [COPPER])
        self.assertEqual(only_copper["comparisons"][COPPER]["state"], "UNVERIFIED")
        cause, = only_copper["comparisons"][COPPER]["issues"]
        self.assertEqual((cause["state"], cause["frame_cause"], cause["location"]["object_id"]),
                         ("UNVERIFIED", "BOARD_OUTLINE_DIMENSIONS_MISMATCH", "frame"))

    def test_same_size_shift_has_no_independent_origin_and_never_claims_bad_dimensions(self):
        for shift in (10, -10):
            with self.subTest(shift=shift):
                root, files = self.held.make_files()

                def move_frame(doc):
                    edge = next(body for head, body in doc if head["id"] == "frame")
                    edge["path"][1] = shift
                originals.edit(files.pcb, "PCB", "p-b", move_frame)
                report = self.inspect(root, files)
                frame, copper = (report["comparisons"][name] for name in (FRAME, COPPER))
                self.assertEqual((frame["state"], copper["state"]), ("UNVERIFIED", "UNVERIFIED"))
                self.assertEqual(frame["observed_bounds_mil"], (str(shift), "0", str(600+shift), "450"))
                self.assertEqual((frame["observed_size_mil"], frame["expected_size_mil"]),
                                 (("600", "450"), ("600", "450")))
                self.assertNotIn("expected_bounds_mil", frame)
                issue, = frame["issues"]
                self.assertEqual((issue["code"], issue["location"]["line"]),
                                 ("BOARD_OUTLINE_ORIGIN_UNVERIFIED", originals.location(files.pcb, "p-b", "frame")))
                self.assertEqual(frame["source"]["locator"], "retained-frame.json")
                self.assertFalse(copper["items"])
                blockage, = copper["issues"]
                self.assertEqual(blockage["frame_cause"], "BOARD_OUTLINE_ORIGIN_UNVERIFIED")
                self.assertEqual(len(report["assignments"]["items"]), 8)

    def test_bad_units_retained_version_and_missing_source_location_are_not_mismatches(self):
        root, files = self.held.make_files()
        for provided, code, locator in (
            (lambda fp: self.held.outline(fp, b'{"unit":"mm","width":600,"height":450}'),
             "INDEPENDENT_OUTLINE_UNIT_UNVERIFIED", "retained-frame.json"),
            (lambda fp: replace(self.held.outline(fp), revision="previous"),
             "INDEPENDENT_OUTLINE_CUT_UNVERIFIED", "retained-frame.json"),
            (lambda fp: replace(self.held.outline(fp), locator=""),
             "INDEPENDENT_OUTLINE_LOCATOR_REQUIRED", "pcb/generated.epcb2"),
        ):
            with self.subTest(code=code):
                report = self.inspect(root, files, outline=provided)
                for domain in (FRAME, COPPER):
                    proof = report["comparisons"][domain]
                    self.assertEqual(proof["state"], "UNVERIFIED")
                    issue = next(r for r in proof["issues"] if r["code"] == code)
                    self.assertEqual((issue["state"], issue["location"]["path"]), ("UNVERIFIED", locator))
                self.assertEqual(len(report["assignments"]["items"]), 8)

    def test_missing_pad_net_and_outside_sibling_keep_separate_exact_rows(self):
        root, files = self.held.make_files()
        pad_key = json.dumps(["PAD_NET", originals.PAD_OWNER, "01", "e6"])

        def remove(doc):
            doc[:] = [(head, body) for head, body in doc if head["id"] != pad_key]
        originals.edit(files.pcb, "PCB", "p-b", remove)
        self.update_owner(files.pcb, "local:uid-01", x=5)
        report = self.inspect(root, files)
        frame, copper = (report["comparisons"][name] for name in (FRAME, COPPER))
        self.assertEqual((frame["state"], copper["state"]), ("MATCH", "MISMATCH"))
        self.assertEqual(copper["coverage"], dict(total=8, checked=7, inside=6, outside=1, unverified=1))
        self.assertEqual(report["assignments"], {"state": "UNVERIFIED", "items": []})
        legacy = self.inspect(root, files, compare=())
        self.assertEqual(report["assignments"], legacy["assignments"])
        for selected in ((), (FRAME,), (COPPER,)):
            partial = self.inspect(root, files, compare=selected, partial_assignments=True)
            self.assertEqual((partial["assignments"]["state"], len(partial["assignments"]["items"])),
                             ("UNVERIFIED", 7))
            proof, = partial["assignments"]["issues"]
            self.assertEqual((proof["state"], proof["code"], proof["owner_id"], proof["pin"]),
                             ("UNVERIFIED", "PAD_NET_COVERAGE", originals.PAD_OWNER, "01"))
            self.assertEqual(partial["assignments"]["issues"][0]["location"]["line"],
                             originals.location(files.pcb, "p-b", originals.PAD_OWNER))
            if selected == ():
                standalone = partial["assignments"]
            else:
                self.assertEqual(partial["assignments"], standalone)
        self.assertEqual(partial["comparisons"][COPPER], copper)
        missing, crossed = copper["issues"]
        self.assertEqual((missing["state"], missing["owner_id"], missing["pin"], missing["local_pad_id"]),
                         ("UNVERIFIED", originals.PAD_OWNER, "01", "e6"))
        self.assertEqual(missing["related"][0]["line"], originals.location(files.pcb, originals.BOTTOM, "e6"))
        self.assertEqual((crossed["state"], crossed["code"], crossed["uid"], crossed["nearest_edge"]),
                         ("MISMATCH", "PAD_RECTANGLE_OUTSIDE_FRAME", "uid-01", "left"))
        self.assertEqual(Decimal(crossed["minimum_margin_mil"]), -10)
        self.assertEqual(copper["worst_known"]["uid"], "uid-01")
        self.assertEqual(copper["worst_known"]["state"], "MISMATCH")
        self.assertEqual(crossed["location"], copper["worst_known"]["pad_source"])

    def test_finite_45_and_unsupported_shape_only_withhold_affected_pads(self):
        for nonquarter in (True, False):
            with self.subTest(nonquarter=nonquarter):
                root, files = self.held.make_files()
                if nonquarter:
                    self.update_owner(files.pcb, originals.PAD_OWNER, angle=45)
                    code, count = "PAD_PLACEMENT_ROTATION_UNVERIFIED", 3
                    original_doc, original_key = "p-b", originals.PAD_OWNER
                else:
                    def ellipse(doc):
                        next(body for head, body in doc if head["id"] == "e6")["defaultPad"]["padType"] = "ELLIPSE"
                    originals.edit(files.pcb, "FOOTPRINT", originals.BOTTOM, ellipse)
                    code, count = "FOOTPRINT_PAD", 1
                    original_doc, original_key = originals.BOTTOM, "e6"
                report = self.inspect(root, files)
                frame, copper = (report["comparisons"][name] for name in (FRAME, COPPER))
                self.assertEqual((frame["state"], copper["state"], report["assignments"]["state"]),
                                 ("MATCH", "UNVERIFIED", "OBSERVED"))
                self.assertEqual(copper["coverage"], dict(total=8, checked=8-count,
                                                         inside=8-count, outside=0, unverified=count))
                for issue in copper["issues"]:
                    self.assertEqual((issue["code"], issue["state"], issue["location"]["line"]),
                                     (code, "UNVERIFIED", originals.location(files.pcb, original_doc, original_key)))
                self.assertEqual(len(copper["issues"]), count)
                self.assertTrue(all(row["state"] == "MATCH" for row in copper["items"]))
                self.assertIsNotNone(copper["worst_known"])
