"""Actual saved public fragments and independently authored synthetic limits."""

from copy import deepcopy
from fractions import Fraction
from hashlib import sha256
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from forgepcb import build_routing, clearance, native_file_clearance_check as check, pcb_preflight, project
from forgepcb.native_file_clearance_rules import PinnedClearanceRules, RULES_FORMAT, read_rules
import test_a24_native_file_pads as retained
import test_pcb_preflight as fixture


def rule(snapshot, *, edge=14, spacing=2, diameter=24, drill=12):
    identity = snapshot.matched_identity
    original = dict(format=RULES_FORMAT, source_id="a26-independent-test-constraints",
                    project_id=identity.project_id, revision=identity.revision,
                    native_fingerprint=snapshot.observed_fingerprint, native_layers={"T": 1, "B": 2}, unit="mil",
                    edge=edge, clearance=spacing, diameter=diameter, drill=drill)
    raw = json.dumps(original, sort_keys=True).encode()
    return PinnedClearanceRules(original["source_id"], "retained/rules.json", raw, sha256(raw).hexdigest(),
                                identity.project_id, identity.revision, snapshot.observed_fingerprint)


class FiniteClearanceTests(unittest.TestCase):
    def setUp(self):
        self.held = retained.CapturedPadTests()
        self.held.setUp()
        self.addCleanup(self.held.doCleanups)

    def captures(self, root, files, **values):
        snapshot, fingerprint = self.held.capture(root, files)
        outline = self.held.outline(fingerprint)
        actual_rules, source = read_rules(snapshot, supplied=rule(snapshot, **values))
        self.assertEqual(source["state"], "BOUND", source)
        return snapshot, outline, actual_rules

    def evaluate(self, snapshot, outline, actual_rules):
        with (patch.object(Path, "open", side_effect=AssertionError("must not reopen paths")),
              patch.object(project, "snapshot", side_effect=AssertionError("must not scan directories")),
              patch.object(pcb_preflight, "_read", side_effect=AssertionError("stage reopen")),
              patch.object(build_routing, "verify_saved", side_effect=AssertionError("whole board check")),
              patch.object(clearance, "verify", side_effect=AssertionError("connectivity / DRC is not this scope"))):
            return check.check(snapshot, outline=outline, thresholds=actual_rules)

    def edit(self, files, key, **values):
        def update(rows):
            next(body for head, body in rows if head["id"] == key).update(values)
        fixture.edit(files.pcb, "PCB", "p-b", update)

    def literal(self, files, key, field, old, new):
        raw = files.pcb.read_bytes()
        lines = raw.splitlines(keepends=True)
        match = f'"{field}":{old}'.encode()
        replacement = f'"{field}":{new}'.encode()
        for i, line in enumerate(lines):
            if json.loads(line.split(b"||", 1)[0]).get("id") == key:
                self.assertEqual(line.count(match), 1)
                lines[i] = line.replace(match, replacement)
                files.pcb.write_bytes(b"".join(lines))
                return
        self.fail(key)

    def test_actual_full_saved_capture_exact_worst_and_source_rows(self):
        for first in (True, False):
            with self.subTest(library_first=first):
                root, files = self.held.make_files(library_first=first)
                before = project.snapshot(root)
                got = self.evaluate(*self.captures(root, files))
                self.assertEqual((got["state"], got["coverage"]["complete"], got["evaluated"]), ("MATCH", True, True), got)
                self.assertEqual(got["coverage"]["inputs"], {
                    "pad": {"expected": 8, "admitted": 8}, "line": {"expected": 2, "admitted": 2},
                    "via": {"expected": 1, "admitted": 1}})
                self.assertEqual((got["coverage"]["edge_checked"], got["coverage"]["vias_checked"]), (11, 1))
                pair = got["worst_known"]["pair"]
                self.assertEqual(pair["exact"], dict(distance_squared_mil2="50", subtracted_mil="5",
                    required_mil="2", margin=dict(distance_squared_mil2="50", subtracted_mil="7")))
                self.assertEqual((pair["measured_mil"], pair["required_mil"], pair["margin_mil"]),
                                 ("2.071067811865", "2.000000000000", "0.071067811865"))
                self.assertFalse(pair["precision"]["measured_exact"])
                self.assertEqual((pair["native_layers"], pair["location"]["object_id"]), ([1], "track:1"))
                self.assertEqual(pair["location"]["line"], fixture.location(files.pcb, "p-b", "track:1"))
                self.assertEqual({row["kind"] for row in pair["objects"]}, {"LINE", "PAD"})
                self.assertTrue(all(row["net_witnesses"] for row in pair["objects"]))
                self.assertEqual(project.snapshot(root), before)

    def test_exact_spacing_equality_and_both_sides_of_visible_value(self):
        for x, status in (
            ("417.999999999999999999", "MATCH"),
            ("418", "MATCH"),
            ("418.000000000000000001", "MISMATCH"),
        ):
            with self.subTest(x=x):
                root, files = self.held.make_files()
                self.edit(files, "track:1", startY=310, endY=310, endX=418)
                self.literal(files, "track:1", "endX", 418, x)
                got = self.evaluate(*self.captures(root, files))
                self.assertEqual(got["state"], status, got)
                pair = got["worst_known"]["pair"]
                self.assertEqual((pair["measured_mil"], pair["margin_mil"]), ("2.000000000000", "0.000000000000"))
                self.assertEqual(pair["precision"]["measured_exact"], x == "418")

    def test_edge_equality_and_diameter_and_drill_exact_not_minima(self):
        for x, status in (("19", "MATCH"), ("18.999999999999999999", "MISMATCH")):
            with self.subTest(x=x):
                root, files = self.held.make_files()
                self.edit(files, "track:0", startX=19, startY=80, endX=19, endY=110)
                for axis in ("startX", "endX"):
                    self.literal(files, "track:0", axis, 19, x)
                got = self.evaluate(*self.captures(root, files))
                self.assertEqual(got["state"], status, got)
                self.assertEqual((got["worst_known"]["edge"]["edge"], got["worst_known"]["edge"]["required_mil"]),
                                 ("left", "14.000000000000"))
        got = self.evaluate(*self.captures(root, files, diameter=23, drill=13))
        measures = {row["dimension"]: row for row in got["issues"] if row["input"] == "via_dimensions"}
        self.assertEqual({name: value["margin_mil"] for name, value in measures.items()},
                         {"diameter": "1.000000000000", "drill": "-1.000000000000"})

    def test_via_reaches_both_faces_and_same_net_pad_via_is_not_exempt(self):
        root, files = self.held.make_files()
        self.edit(files, "local:uid-01", x=200, y=86)
        self.edit(files, "via:0", centerX=200, centerY=73)
        got = self.evaluate(*self.captures(root, files))
        required = [row for row in got["issues"] if row["input"] == "pairwise"]
        via_pad = [row for row in required if {obj["kind"] for obj in row["objects"]} == {"PAD", "VIA"}]
        self.assertEqual({tuple(row["native_layers"]) for row in via_pad}, {(1,), (2,)})
        self.assertFalse(any(all(obj["kind"] == "PAD" for obj in row["objects"]) for row in required), got)
        self.edit(files, "via:0", centerX=60, centerY=160)
        got = self.evaluate(*self.captures(root, files))
        same = [row for row in got["issues"] if row["input"] == "pairwise"
                and {obj["kind"] for obj in row["objects"]} == {"PAD", "VIA"}
                and {obj["net_name"] for obj in row["objects"]} == {"A"}]
        self.assertEqual([row["native_layers"] for row in same], [[2]])

    def test_preview_omitting_last_object_never_complete_and_order_does_not_change_result(self):
        root, files = self.held.make_files()
        snapshot, held_frame, held_rules = self.captures(root, files)
        saw = check._numeric_routes(check._Sources(snapshot), {"width": 600, "height": 450},
                                    tuple(map(Fraction, (0, 0, 600, 450))))
        pad_read = check.native_file_pads.inspect(
            snapshot, outline=held_frame, compare=("board_frame", "rectangular_copper"), partial_assignments=True)
        complete = self.evaluate(snapshot, held_frame, held_rules)
        reverse = deepcopy(saw)
        reverse["items"].reverse()
        pad_read["assignments"]["items"].reverse()
        pad_read["comparisons"]["rectangular_copper"]["items"].reverse()
        # This tests the comparer against an internal projection accidentally
        # being replaced by a UI slice. The public API only takes the snapshot.
        with (patch.object(check, "_numeric_routes", return_value=reverse),
              patch.object(check.native_file_pads, "inspect", return_value=pad_read)):
            self.assertEqual(self.evaluate(snapshot, held_frame, held_rules), complete)
        saw["items"].pop()
        saw["counts"]["vias"] = 0
        with patch.object(check, "_numeric_routes", return_value=saw):
            held = self.evaluate(snapshot, held_frame, held_rules)
        self.assertEqual((held["state"], held["coverage"]["complete"], held["evaluated"]),
                         ("UNVERIFIED", False, True))
        self.assertEqual(held["coverage"]["inputs"]["via"], {"expected": 1, "admitted": 0})

    def test_unknown_shape_or_precision_does_not_erase_known_conflict(self):
        root, files = self.held.make_files()
        self.edit(files, "local:uid-01", x=15)
        def replace_shape(doc):
            next(body for head, body in doc if head["id"] == "e6")[
                "defaultPad"]["padType"] = "ELLIPSE"
        fixture.edit(files.pcb, "FOOTPRINT", fixture.BOTTOM, replace_shape)
        got = self.evaluate(*self.captures(root, files))
        self.assertEqual((got["state"], got["coverage"]["complete"]), ("MISMATCH", False))
        self.assertIn(("MISMATCH", "board_edge"), {(i["state"], i["input"]) for i in got["issues"]})
        self.assertIn(("UNVERIFIED", "coverage"), {(i["state"], i["input"]) for i in got["issues"]})
        self.assertEqual(got["coverage"]["inputs"]["pad"], {"expected": 8, "admitted": 7})

        root, files = self.held.make_files()
        self.literal(files, "track:0", "endY", 90, "90.0000000000000000000000001")
        got = self.evaluate(*self.captures(root, files, spacing=3))
        self.assertEqual((got["state"], got["coverage"]["complete"]), ("MISMATCH", False))
        self.assertEqual(got["coverage"]["inputs"]["line"], {"expected": 2, "admitted": 1})
        self.assertTrue(any(i["code"] == "SAVED_COPPER_PRECISION_UNVERIFIED"
                            and i["location"]["object_id"] == "track:0" for i in got["issues"]))
        self.assertIn(("MISMATCH", "pairwise"), {(i["state"], i["input"]) for i in got["issues"]})

    def test_same_display_name_different_saved_keys_and_explicit_no_rule(self):
        root, files = self.held.make_files()
        snapshot, outline, limits = self.captures(root, files)
        base = self.evaluate(snapshot, outline, limits)
        different = {"local:uid-01:Designator", "local:uid-1:Designator"}
        def same_label(doc):
            for header, body in doc:
                if header["id"] in different:
                    body["value"] = "North same label"
        fixture.edit(files.pcb, "PCB", "p-b", same_label)
        current, outline, limits = self.captures(root, files)
        got = self.evaluate(current, outline, limits)
        self.assertEqual(got["observed_fingerprint"], current.observed_fingerprint)
        self.assertEqual(base["observed_fingerprint"], snapshot.observed_fingerprint)
        self.assertNotEqual(got["observed_fingerprint"], base["observed_fingerprint"])
        self.assertEqual({k: v for k, v in got.items() if k != "observed_fingerprint"},
                         {k: v for k, v in base.items() if k != "observed_fingerprint"})
        held = self.evaluate(current, outline, None)
        self.assertEqual((held["state"], held["evaluated"], held["worst_known"], held["issues"][0]["input"]),
                         ("UNVERIFIED", False, {}, "clearance_rules"))

    def test_local_track_override_does_not_erase_another_tracks_proven_conflict(self):
        from forgepcb.native_file_clearance import read_clearance_inputs
        root, files = self.held.make_files()
        self.edit(files, "track:0", layerIdReplacements={"2": 1})
        snapshot, outline, limits = self.captures(root, files, spacing=3)
        legacy_input = read_clearance_inputs(snapshot, outline=outline)
        self.assertEqual((legacy_input["inputs"]["state"], legacy_input["inputs"]["items"]), ("UNVERIFIED", []))
        self.assertEqual(legacy_input["gaps"][0]["code"], "COPPER_INPUT_FIELDS_UNVERIFIED")
        got = self.evaluate(snapshot, outline, limits)
        self.assertEqual((got["state"], got["evaluated"], got["coverage"]["complete"]), ("MISMATCH", True, False), got)
        self.assertEqual(got["coverage"]["inputs"]["line"], {"expected": 2, "admitted": 1})
        self.assertTrue(any(row["state"] == "UNVERIFIED" and row["code"] == "COPPER_INPUT_FIELDS_UNVERIFIED"
                            and row["location"]["object_id"] == "track:0" for row in got["issues"]))
        pair = got["worst_known"]["pair"]
        self.assertEqual((pair["state"], pair["location"]["object_id"], pair["measured_mil"]),
                         ("MISMATCH", "track:1", "2.071067811865"))
        self.assertEqual(pair["location"]["line"], fixture.location(files.pcb, "p-b", "track:1"))

    def test_outside_finite_original_center_or_endpoint_is_a_numeric_edge_deficit(self):
        from forgepcb.native_file_clearance import read_clearance_inputs
        for key, field, actual, margin in (
            ("via:0", "centerX", "-13.000000000000", "-27.000000000000"),
            ("track:0", "startX", "-6.000000000000", "-20.000000000000"),
        ):
            with self.subTest(key=key):
                root, files = self.held.make_files()
                self.edit(files, key, **{field: -1})
                snapshot, outline, limits = self.captures(root, files)
                legacy_input = read_clearance_inputs(snapshot, outline=outline)
                self.assertEqual((legacy_input["inputs"]["state"], legacy_input["inputs"]["items"]),
                                 ("UNVERIFIED", []))
                self.assertEqual(legacy_input["gaps"][0]["code"], "COPPER_BOUNDARY")
                got = self.evaluate(snapshot, outline, limits)
                self.assertEqual((got["state"], got["evaluated"], got["coverage"]["complete"]),
                                 ("MISMATCH", True, True))
                edge = got["worst_known"]["edge"]
                self.assertEqual((edge["state"], edge["location"]["object_id"], edge["edge"],
                                  edge["measured_mil"], edge["margin_mil"]),
                                 ("MISMATCH", key, "left", actual, margin))
                self.assertEqual(edge["location"]["line"], fixture.location(files.pcb, "p-b", key))

    def test_ambiguous_saved_replay_never_uses_an_outside_coordinate(self):
        root, files = self.held.make_files()
        self.edit(files, "track:0", startX=-1)
        def duplicate(doc):
            old, = ((h, b) for h, b in doc if h["id"] == "track:0")
            doc.append(old)
        fixture.edit(files.pcb, "PCB", "p-b", duplicate)
        snapshot, outline, limits = self.captures(root, files)
        got = self.evaluate(snapshot, outline, limits)
        self.assertEqual((got["state"], got["evaluated"], got["worst_known"]), ("UNVERIFIED", False, {}))
        self.assertTrue(any(row["code"] == "NATIVE_RECORD" for row in got["issues"]))

    def test_same_cut_outline_width_contradiction_is_at_original_frame_without_numeric_check(self):
        root, files = self.held.make_files()
        snapshot, _, actual_rules = self.captures(root, files)
        narrow = self.held.outline(snapshot.observed_fingerprint, b'{"unit":"mil","width":597,"height":450}')
        got = self.evaluate(snapshot, narrow, actual_rules)
        self.assertEqual((got["state"], got["evaluated"], got["worst_known"]), ("MISMATCH", False, {}))
        self.assertEqual(got["coverage"]["edge_checked"], 0)
        issue, = got["issues"]
        self.assertEqual((issue["state"], issue["input"], issue["code"], issue["location"]["object_id"],
                          issue["location"]["line"], issue["observed_size_mil"], issue["expected_size_mil"]),
                         ("MISMATCH", "board_frame", "BOARD_OUTLINE_DIMENSIONS_MISMATCH", "frame",
                          fixture.location(files.pcb, "p-b", "frame"), ("600", "450"), ("597", "450")))

    def test_bounded_object_count_does_not_report_clearance(self):
        root, files = self.held.make_files()
        capture = self.captures(root, files)
        with patch.object(check, "_MAX_OBJECTS", 10):
            got = self.evaluate(*capture)
        self.assertEqual((got["state"], got["evaluated"], got["coverage"]["complete"], got["coverage"]["edge_checked"],
                          got["worst_known"]), ("UNVERIFIED", False, False, 0, {}))
        self.assertEqual(got["issues"][0]["code"], "CLEARANCE_OBJECT_LIMIT")

    def test_radical_order_with_different_radii_and_zero_contact_rule(self):
        radical = check._Distance(Fraction(8), Fraction(1))
        smaller = check._Distance(Fraction(15), Fraction(9, 4))
        self.assertGreater(radical.compare(smaller), 0)
        self.assertLess(smaller.compare(radical), 0)
        self.assertEqual(check._Distance(Fraction(16), Fraction(2)).compare(
            check._Distance(Fraction(9), Fraction(1))), 0)
        zero = check._Distance(Fraction(1), Fraction(1))
        obj = check._Object(clearance.Copper("A", 1, "a", ((Fraction(0), Fraction(0)),), Fraction(1)),
                            "PAD", {"object_id": "a"}, (), ())
        row = check._comparison("pairwise", "COPPER_PAIR_SPACING", "test", zero, Fraction(0), (obj,),
                                no_touch=True)
        self.assertEqual((row["state"], row["margin_mil"]), ("MISMATCH", "0.000000000000"))


if __name__ == "__main__":
    unittest.main()
