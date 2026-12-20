"""Existing saved public fragments: bare geometrical contact, not DRC."""

from fractions import Fraction
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from forgepcb import build_routing, clearance, copper_paths, native_file_copper_paths as native, pcb_preflight, project
import test_a24_native_file_pads as held
import test_pcb_preflight as fixture


LEFT = '["PAD_NET","local:uid-b","1","e8"]'
RIGHT = '["PAD_NET","local:uid-d","1","e6"]'
TOP = '["PAD_NET","local:uid-1","1","e6"]'


class SavedCopperContactTests(unittest.TestCase):
    def setUp(self):
        self.held = held.CapturedPadTests()
        self.held.setUp()
        self.addCleanup(self.held.doCleanups)

    def edit(self, files, key, **values):
        def change(doc):
            next(body for header, body in doc if header["id"] == key).update(values)
        fixture.edit(files.pcb, "PCB", "p-b", change)

    def capture(self, root, files):
        snapshot, _ = self.held.capture(root, files)
        before = project.snapshot(root)
        with (patch.object(Path, "open", side_effect=AssertionError("a captured path was reopened")),
              patch.object(project, "snapshot", side_effect=AssertionError("directory was scanned")),
              patch.object(pcb_preflight, "_read", side_effect=AssertionError("stage was reopened")),
              patch.object(build_routing, "verify_saved", side_effect=AssertionError("whole board check")),
              patch.object(clearance, "verify", side_effect=AssertionError("not numerical clearance/DRC"))):
            result = native.capture(snapshot)
        self.assertEqual(project.snapshot(root), before)
        return result

    def read(self, root, files, left=LEFT, right=RIGHT):
        captured = self.capture(root, files)
        return captured, native.analyze_pair(captured, start_pad_net_id=left, end_pad_net_id=right)

    def put_bottom_trace(self, files, end, *, layer=2, name="A"):
        self.edit(files, "track:0", startX=60, startY=160, endX=end, endY=160, layerId=layer, netName=name)

    def pair(self, captured, left, other_id):
        return next(row for row in captured.report["contacts"]
                    if {source["object_id"] for source in row["sources"]} == {left, other_id})

    def test_same_exact_endpoints_overlap_tangent_and_separate(self):
        for endpoint, relation, verdict in (
            (360, "OVERLAP", "CONNECTED"),
            (340, "TANGENT", "UNKNOWN"),
            (339, "SEPARATED", "DISCONNECTED"),
        ):
            for first in (True, False):
                with self.subTest(endpoint=endpoint, library_first=first):
                    root, files = self.held.make_files(library_first=first)
                    self.put_bottom_trace(files, endpoint)
                    capture, result = self.read(root, files)
                    self.assertEqual(result["state"], verdict, result)
                    self.assertTrue(capture.report["coverage"]["complete"])
                    self.assertFalse(capture.report["coverage"]["contacts_fully_confirmed"])
                    # The unchanged upper VIA drill reaches upper track:1.
                    # Its possible interruption is not on this bottom route.
                    unrelated = [row for row in capture.report["issues"]
                                 if row["code"] == "SAVED_COPPER_DRILL_INTERRUPTION_UNVERIFIED"]
                    self.assertEqual([row["location"]["object_id"] for row in unrelated], ["track:1"])
                    self.assertEqual(unrelated[0]["related"][0]["object_id"], "via:0")
                    face_contact = self.pair(capture, RIGHT, "track:0")
                    self.assertEqual((face_contact["native_layer"], face_contact["relation"], face_contact["touches"]),
                                     (2, relation, {"OVERLAP": True, "TANGENT": None, "SEPARATED": False}[relation]))
                    if verdict == "CONNECTED":
                        self.assertEqual(len(result["witness"]), 2)
                        self.assertEqual({source["object_id"] for row in result["witness"] for source in row["sources"]},
                                         {LEFT, RIGHT, "track:0"})
                        for row in result["witness"]:
                            self.assertEqual(row["relation"], "OVERLAP")
                            for loc in row["sources"]:
                                self.assertEqual((loc["path"], loc["document"], loc["line"]),
                                    ("pcb/generated.epcb2", "p-b", fixture.location(files.pcb, "p-b", loc["object_id"])))
                    else:
                        self.assertFalse(result["witness"])

    def test_exact_native_frame_must_contain_both_ends_and_contact_material(self):
        for first in (True, False):
            with self.subTest(library_first=first):
                root, files = self.held.make_files(library_first=first)
                self.put_bottom_trace(files, 360)
                old, initial = self.read(root, files)
                self.assertEqual((initial["state"], old.report["coverage"]["complete"]), ("CONNECTED", True))

                self.edit(files, "frame", path=["R", 0, 100, 600, 100, 0, 0])
                captured, result = self.read(root, files)
                self.assertEqual((result["state"], result["witness"], captured.report["coverage"]["complete"]),
                                 ("UNKNOWN", (), False))
                frame = captured.report["board_frame"]
                self.assertEqual((frame["state"], frame["bounds_mil"]), ("SUPPORTED", ("0", "0", "600", "100")))
                self.assertEqual((frame["source"]["object_id"], frame["source"]["line"]),
                                 ("frame", fixture.location(files.pcb, "p-b", "frame")))
                overlap = self.pair(captured, "track:0", RIGHT)
                self.assertEqual((overlap["relation"], overlap["touches"]), ("OVERLAP", None))
                self.assertEqual(overlap["frame_source"], frame["source"])
                for key in (LEFT, RIGHT, "track:0"):
                    issue, = (i for i in result["issues"] if i["code"] == "SAVED_COPPER_PROJECTION_OUTSIDE_FRAME"
                              and i["location"]["object_id"] == key)
                    self.assertEqual(issue["location"]["line"], fixture.location(files.pcb, "p-b", key))
                    self.assertEqual(issue["related"][0], frame["source"])

    def test_uncertain_projections_do_not_erase_a_full_inside_path(self):
        for end, variant in ((596, "other"), (596, "path"), (595, "exact boundary")):
            with self.subTest(end=end, variant=variant):
                root, files = self.held.make_files()
                self.put_bottom_trace(files, 360)
                if variant == "other":
                    self.edit(files, "track:1", startX=500, startY=350, endX=end, endY=350)
                else:
                    self.put_bottom_trace(files, end)
                captured, result = self.read(root, files)
                self.assertEqual(result["state"], "UNKNOWN" if variant == "path" else "CONNECTED")
                self.assertEqual(captured.report["coverage"]["complete"], variant == "exact boundary")
                position = "WITHIN" if variant == "exact boundary" else "PROJECTION_NOT_CONTAINED"
                key = "track:1" if variant == "other" else "track:0"
                shape, = (node for node in captured.report["nodes"] if node["source"]["object_id"] == key)
                self.assertEqual(shape["frame_position"], position)
                if result["witness"]:
                    self.assertTrue(all(row["frame_source"]["object_id"] == "frame"
                                        and not row["frame_withheld_nodes"] for row in result["witness"]))

    def test_ambiguous_or_missing_saved_frame_cannot_confirm_a_path(self):
        for variant in ("missing", "two outlines", "unsupported rotation", "cross-kind", "same-kind tombstone"):
            with self.subTest(variant=variant):
                root, files = self.held.make_files()
                self.put_bottom_trace(files, 360)
                def alter(doc):
                    index = next(i for i, (h, _) in enumerate(doc) if h["id"] == "frame")
                    head, body = doc[index]
                    if variant == "missing":
                        doc.pop(index)
                    elif variant == "two outlines":
                        doc.append(fixture.record("POLY", "other-frame", dict(body)))
                    elif variant == "unsupported rotation":
                        body["path"][5] = 45
                    else:
                        latest = {**head, "ticket": 20000}
                        previous = ({**head, "type": "ARC"}, {"layerId": 11}) if variant == "cross-kind" else (head, None)
                        doc[index] = previous
                        doc.append((latest, body))
                fixture.edit(files.pcb, "PCB", "p-b", alter)
                captured, result = self.read(root, files)
                self.assertEqual((result["state"], result["witness"], captured.report["coverage"]["complete"]),
                                 ("UNKNOWN", (), False))
                self.assertEqual(captured.report["board_frame"]["state"], "UNKNOWN")
                frame, = (i for i in result["issues"] if i["code"] == "SAVED_COPPER_BOARD_FRAME_UNVERIFIED")
                if variant == "missing":
                    self.assertEqual(frame["location"]["kind"], "DOCHEAD")
                elif variant == "two outlines":
                    self.assertEqual({i["object_id"] for i in frame["related"]}, {"frame", "other-frame"})
                else:
                    self.assertEqual(frame["location"]["object_id"], "frame")
                overlap = self.pair(captured, "track:0", RIGHT)
                self.assertEqual((overlap["relation"], overlap["touches"]), ("OVERLAP", None))

    def test_different_face_same_xy_has_no_direct_saved_path(self):
        root, files = self.held.make_files()
        self.put_bottom_trace(files, 360, layer=1)
        captured, result = self.read(root, files)
        self.assertEqual(result["state"], "DISCONNECTED")
        self.assertTrue(captured.report["coverage"]["cross_face_excluded"])
        self.assertFalse(any({source["object_id"] for source in row["sources"]} in ({LEFT, "track:0"}, {RIGHT, "track:0"})
                             for row in captured.report["contacts"]))

    def test_unlike_net_contact_stays_a_path_and_advisory(self):
        root, files = self.held.make_files()
        self.put_bottom_trace(files, 360, name="B")
        captured, result = self.read(root, files)
        self.assertEqual(result["state"], "CONNECTED")
        mismatch = [row for row in captured.report["incompatible_contacts"]
                    if {source["object_id"] for source in row["sources"]} & {"track:0"}]
        self.assertEqual(len(mismatch), 2)
        self.assertTrue(all(row["code"] == "UNLIKE_SAVED_NET_CONTACT" and row["labels_witnessed"] == (True, True)
                            for row in mismatch))
        self.assertEqual(captured.report["coverage"]["incompatible_contacts"], len(captured.report["incompatible_contacts"]))
        self.assertEqual({row["edge_id"] for row in result["witness"]}, {row["edge_id"] for row in mismatch})

    def test_unwitnessed_saved_net_label_does_not_erase_independent_geometry(self):
        root, files = self.held.make_files()
        self.put_bottom_trace(files, 360, name="not-in-any-name-witness")
        captured, result = self.read(root, files)
        self.assertEqual(result["state"], "CONNECTED")
        trace, = (n for n in captured.report["nodes"] if n["source"]["object_id"] == "track:0")
        self.assertEqual(trace["saved_net_label"], "not-in-any-name-witness")
        self.assertIsNone(trace["net_label_source"])
        self.assertTrue(captured.report["coverage"]["complete"])

    def test_unknown_alternate_shape_prevents_no_path_but_keeps_a_known_path(self):
        for endpoint, verdict in ((339, "UNKNOWN"), (360, "CONNECTED")):
            with self.subTest(endpoint=endpoint):
                root, files = self.held.make_files()
                self.put_bottom_trace(files, endpoint)
                # Existing plain LINE vocabulary cannot describe a cut.
                # Its degenerate centerline is still unadmitted.
                self.edit(files, "track:1", endX=400, endY=300)
                captured, result = self.read(root, files)
                self.assertEqual(result["state"], verdict)
                self.assertFalse(captured.report["coverage"]["complete"])
                self.assertTrue(any(row["blocks_coverage"] and row["location"]["object_id"] == "track:1"
                                    for row in captured.report["issues"]))

    def test_via_face_contacts_do_not_prove_barrel_or_cross_layer_path(self):
        root, files = self.held.make_files()
        self.put_bottom_trace(files, 200)
        self.edit(files, "track:1", startX=220, startY=160, endX=440, endY=320, layerId=1, netName="A")
        self.edit(files, "via:0", centerX=210, centerY=160)
        captured, result = self.read(root, files, right=TOP)
        self.assertEqual(result["state"], "UNKNOWN", result)
        self.assertFalse(result["witness"])
        via, = captured.report["vias"]
        self.assertEqual((via["span"], via["plated"]), ([1, 2], None))
        self.assertEqual([(face["native_layer"], face["inner_radius_mil"], face["outer_radius_mil"],
                          face["touches_barrel"]) for face in via["faces"]], [(1, "6", "12", None), (2, "6", "12", None)])
        known = [row for row in captured.report["contacts"] if row["relation"] == "OVERLAP"
                 and any(source["object_id"] == "via:0" for source in row["sources"])]
        self.assertEqual({row["native_layer"] for row in known}, {1, 2})
        a, b = captured.model.vias[0].contacts
        self.assertIsNone(a.touches_barrel)
        self.assertIsNone(b.touches_barrel)
        self.assertIsNone(captured.model.vias[0].plated)
        self.assertTrue(any(key[0] == "barrel" for key in result["path"]["possible_only_edges"]))

    def test_trace_inside_drill_hole_is_not_contact_with_a_solid_outer_disk(self):
        root, files = self.held.make_files()
        self.edit(files, "via:0", centerX=210, centerY=160)
        self.edit(files, "track:0", startX=209, startY=160, endX=212, endY=160, width=1, layerId=2, netName="A")
        captured = self.capture(root, files)
        row = self.pair(captured, "track:0", "via:0")
        self.assertEqual((row["native_layer"], row["relation"], row["touches"]),
                         (2, "SEPARATED", False))

    def test_saved_drill_can_interrupt_other_raw_overlapping_copper(self):
        root, files = self.held.make_files()
        self.put_bottom_trace(files, 360)
        self.edit(files, "via:0", centerX=345, centerY=160, holeDiameter=20, viaDiameter=24)
        captured, result = self.read(root, files)
        right = self.pair(captured, "track:0", RIGHT)
        self.assertEqual((right["relation"], right["touches"], result["state"], result["witness"]),
                         ("OVERLAP", None, "UNKNOWN", ()))
        self.assertTrue(captured.report["coverage"]["complete"])
        self.assertFalse(captured.report["coverage"]["contacts_fully_confirmed"])
        cause, = right["drill_interruptions"]
        self.assertEqual((cause["object_id"], cause["line"]),
                         ("via:0", fixture.location(files.pcb, "p-b", "via:0")))

    def test_unsupported_via_override_keeps_finite_drill_in_both_document_orders(self):
        for first in (True, False):
            for x, y, verdict in ((345, 160, "UNKNOWN"), (400, 310, "CONNECTED")):
                with self.subTest(library_first=first, x=x, y=y):
                    root, files = self.held.make_files(library_first=first)
                    self.put_bottom_trace(files, 360)
                    self.edit(files, "via:0", centerX=x, centerY=y, holeDiameter=20, viaDiameter=24)
                    original, initial = self.read(root, files)
                    self.assertEqual(initial["state"], verdict)
                    self.assertEqual(original.report["coverage"]["inputs"]["via"]["admitted"], 1)

                    self.edit(files, "via:0", layerIdReplacements={"1": 2})
                    captured, result = self.read(root, files)
                    self.assertEqual((result["state"], bool(result["witness"])), (verdict, verdict == "CONNECTED"))
                    self.assertEqual(captured.report["vias"], [])
                    self.assertFalse(captured.report["coverage"]["complete"])
                    self.assertEqual(captured.report["coverage"]["inputs"]["via"]["admitted"], 0)
                    bound, = (i for i in result["issues"] if i["code"] == "SAVED_VIA_DRILL_ENVELOPE_ONLY")
                    self.assertEqual(bound["location"]["line"], fixture.location(files.pcb, "p-b", "via:0"))
                    right = self.pair(captured, "track:0", RIGHT)
                    self.assertEqual((right["relation"], right["touches"]), ("OVERLAP", True if verdict == "CONNECTED" else None))
                    origin = right["drill_interruptions"]
                    self.assertEqual([r["object_id"] for r in origin], ["via:0"] if verdict == "UNKNOWN" else [])

    def test_unusable_via_outer_size_does_not_turn_a_bounded_drill_into_copper_or_global_cut(self):
        for (x, y), expected in (((345, 160), "UNKNOWN"), ((400, 310), "CONNECTED")):
            with self.subTest(x=x, y=y):
                root, files = self.held.make_files()
                self.put_bottom_trace(files, 360)
                self.edit(files, "via:0", centerX=x, centerY=y, holeDiameter=20, viaDiameter=None)
                captured, result = self.read(root, files)
                self.assertEqual(result["state"], expected)
                self.assertEqual(captured.report["vias"], [])
                envelope, = captured.report["material_removals"]
                self.assertEqual((envelope["scope"], envelope["center_mil"], envelope["radius_mil"]),
                                 ("BOTH_FACES_POSSIBLE", (str(x), str(y)), "10"))
                self.assertEqual(envelope["source"]["line"], fixture.location(files.pcb, "p-b", "via:0"))

    def test_malformed_via_and_unclassified_material_sources_cannot_confirm(self):
        for kind, update in (
            ("VIA", {"centerX": "unbounded"}),
            ("VIA", {"holeDiameter": None}),
            ("VIA", {"centerX": 400, "centerY": 310, "layerIdReplacements": {"1": "malformed"}}),
            ("SHELLCUT", {"layerId": 11}),
            ("ARC", {"layerId": 2, "netName": "A"}),
        ):
            with self.subTest(kind=kind, update=update):
                root, files = self.held.make_files()
                self.put_bottom_trace(files, 360)
                key = "via:0" if kind == "VIA" else "unsupported-native-row"
                if kind == "VIA":
                    self.edit(files, key, **update)
                else:
                    fixture.edit(files.pcb, "PCB", "p-b", lambda doc: doc.append(fixture.record(kind, key, update)))
                captured, result = self.read(root, files)
                self.assertEqual((result["state"], result["witness"]), ("UNKNOWN", ()))
                recorded, = (i for i in result["issues"] if i["code"] == "SAVED_COPPER_REMOVAL_SCOPE_UNVERIFIED")
                self.assertEqual(recorded["location"]["object_id"], key)
                self.assertEqual(recorded["location"]["line"], fixture.location(files.pcb, "p-b", key))
                overlap = self.pair(captured, "track:0", RIGHT)
                self.assertEqual((overlap["relation"], overlap["touches"]), ("OVERLAP", None))
                self.assertIn(key, [r["object_id"] for r in overlap["material_interruptions"]])
                self.assertEqual(bool(overlap["drill_interruptions"]), kind == "VIA")

    def test_embedded_named_hole_is_not_assumed_unrelated(self):
        root, files = self.held.make_files()
        self.put_bottom_trace(files, 360)
        def drill(doc):
            body = next(b for h, b in doc if h["id"] == "e6")
            body["hole"] = {"diameter": 10}  # Unsupported even with a nominal size; not decoded.
        fixture.edit(files.pcb, "FOOTPRINT", fixture.BOTTOM, drill)
        _, result = self.read(root, files)
        self.assertEqual((result["state"], result["witness"]), ("UNKNOWN", ()))
        recorded, = (i for i in result["issues"] if i["code"] == "SAVED_COPPER_REMOVAL_SCOPE_UNVERIFIED")
        self.assertEqual((recorded["location"]["object_id"], recorded["location"]["document"]), ("e6", fixture.BOTTOM))
        self.assertEqual(recorded["location"]["line"], fixture.location(files.pcb, fixture.BOTTOM, "e6"))

    def test_unsupported_finite_span_and_coverage_caps_do_not_sign_an_absence(self):
        root, files = self.held.make_files()
        self.put_bottom_trace(files, 339)
        self.edit(files, "via:0", layerIdReplacements={"1": 2})
        captured, result = self.read(root, files)
        self.assertFalse(captured.report["coverage"]["complete"])
        self.assertEqual((result["state"], captured.report["coverage"]["inputs"]["via"]["admitted"]),
                         ("UNKNOWN", 0))
        with patch.object(native, "_MAX_SURFACES", 1):
            captured, result = self.read(root, files)
        self.assertEqual((captured.model, result["state"], result["evaluated"]), (None, "UNKNOWN", False))
        self.assertTrue(any(row["code"] == "COPPER_CONTACT_SURFACE_LIMIT" for row in captured.report["issues"]))

    def test_positive_bfs_without_bounded_complete_witness_is_not_reported_as_proved(self):
        root, files = self.held.make_files()
        self.put_bottom_trace(files, 360)
        captured = self.capture(root, files)
        actual = copper_paths.analyze
        def bounded(model, start, end, **kw):
            return actual(model, start, end, walk_limit=1, **kw)
        with patch.object(native.copper_paths, "analyze", bounded):
            result = native.analyze_pair(captured, start_pad_net_id=LEFT, end_pad_net_id=RIGHT)
        self.assertEqual((result["state"], result["witness"]), ("UNKNOWN", ()))
        self.assertTrue(any(row["code"] == "CONFIRMED_PATH_WITNESS_UNVERIFIED" for row in result["issues"]))

    def test_exact_ring_pair_tangent_and_overlapping_inner_ranges(self):
        loc = pcb_preflight._At()
        def annulus(x, inner, outer):
            circle = clearance.Copper("n", 1, str(x), ((Fraction(x), Fraction(0)),), Fraction(outer))
            return native._Surface(str(x), "annulus", circle, loc, inner=Fraction(inner))
        for a, b, relation in (
            (annulus(0, 6, 9), annulus(0, 2, 5), "SEPARATED"),
            (annulus(0, 6, 9), annulus(0, 2, 6), "TANGENT"),
            (annulus(0, 6, 9), annulus(0, 2, 7), "OVERLAP"),
            (annulus(0, 6, 9), annulus(15, 2, 6), "TANGENT"),
            (annulus(0, 6, 9), annulus(16, 2, 6), "SEPARATED"),
        ):
            with self.subTest(expected=relation, first=a.copper.name, second=b.copper.name):
                self.assertEqual(native._contact_measure(a, b)[0], relation)


if __name__ == "__main__":
    unittest.main()
