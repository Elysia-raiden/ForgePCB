"""Bound native LINE subdivisions from the common real saved fixture."""

from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

from forgepcb import board, native_file_copper_paths as copper, native_file_residual as residual
import a28_residual_fixture as held
import test_pcb_preflight as pcb


class A28NativeResidualPiecesTests(TestCase):
    def setUp(self):
        self.fixture = held.ResidualFixture(self)

    def edited(self, cut, action, *, document=held.PCB, kind="PCB"):
        pcb.edit(cut.files.pcb, kind, document, action)
        return self.fixture.repin(cut.root, cut.files, cut.identity.revision).capture()

    def trace(self, rows, key="track:1"):
        return next(b for h, b in rows if board.normalized(h["id"]) == key)

    def test_actual_T_native_direction_intersection_and_exact_integer_spans(self):
        for first in (False, True):
            for reverse in (False, True):
                with self.subTest(first=first, reverse=reverse):
                    cut = self.fixture.make("r1", middle=True, reverse=reverse, library_first=first)
                    snapshot = cut.capture()
                    saved = cut.files.pcb.read_bytes()
                    with patch.object(Path, "open", side_effect=AssertionError("must stay on captured bytes")):
                        out = residual.read_pieces(snapshot, native_layer=2, net_id="A")
                    self.assertEqual((out.report["state"], len(out.pieces)), ("OBSERVED", 3))
                    self.assertEqual(cut.files.pcb.read_bytes(), saved)
                    main = [row for row in out.report["pieces"] if row["object_id"] == "track:0"]
                    self.assertEqual([r["span_nm"] for r in main],
                                     [(0, 3048000), (3048000, 10668000)] if reverse else
                                     [(0, 7620000), (7620000, 10668000)])
                    self.assertEqual(main[0]["original_start_nm"], (12192000, 4064000) if reverse else (1524000, 4064000))
                    self.assertEqual(main[0]["end_nm"], (9144000, 4064000))
                    self.assertEqual(main[1]["start_nm"], (9144000, 4064000))
                    self.assertTrue(all(row["source"]["line"] == pcb.location(cut.files.pcb, held.PCB, "track:0")
                                        and row["native_layer"] == 2 for row in main))
                    node, = (row for row in out.report["junctions"] if row["point_nm"] == (9144000, 4064000))
                    self.assertEqual({it["object_id"] for it in node["sources"]}, {"track:0", "track:1"})
                    self.assertNotEqual(node["junction_id"], dict(out.pad_sites)[held.B])
                    self.assertEqual(json_point(dict(out.pad_sites)[held.B]), (9144000, 5588000))

    def test_real_pad_mid_interval_is_not_a_native_junction(self):
        cut = self.fixture.make("r1", middle=True)
        raw = self.edited(cut, lambda rows: self.trace(rows, "e6").update(centerX=0, centerY=0),
                          document=pcb.edge.PACKAGES[3], kind="FOOTPRINT")
        result = residual.read_pieces(raw, native_layer=2, net_id="A")
        self.assertEqual((result.report["state"], result.pieces), ("UNKNOWN", ()))
        self.assertIn("RESIDUAL_JUNCTION_UNVERIFIED", {r["code"] for r in result.report["issues"]})
        self.assertEqual(copper.analyze_pair(copper.capture(raw), start_pad_net_id=held.A,
                                            end_pad_net_id=held.B)["state"], "CONNECTED")

    def test_tangent_overlap_subnanometer_and_cut_cannot_be_confirmed_pieces(self):
        for edit, code in (
            (lambda rows: self.trace(rows).update(startX=370), "RESIDUAL_JUNCTION_UNVERIFIED"),
            (lambda rows: self.trace(rows).update(startX=355), "RESIDUAL_JUNCTION_UNVERIFIED"),
            (lambda rows: self.trace(rows).update(endX=480.000001), "RESIDUAL_TRACE_SPAN_UNVERIFIED"),
            (lambda rows: self.trace(rows, "via:0").update(centerX=345, centerY=160,
                holeDiameter=20, viaDiameter=24), "RESIDUAL_JUNCTION_UNVERIFIED"),
            (lambda rows: rows.append(pcb.record("SHELLCUT", "unclassified-cut", {"layerId": 11})),
             "RESIDUAL_NATIVE_INVENTORY_UNVERIFIED"),
            (lambda rows: rows.append(pcb.record("POUR", "unproved-fill", {"layerId": 2, "netName": "A"})),
             "RESIDUAL_NATIVE_INVENTORY_UNVERIFIED"),
        ):
            with self.subTest(code=code):
                cut = self.fixture.make("r1")
                result = residual.read_pieces(self.edited(cut, edit), native_layer=2, net_id="A")
                self.assertEqual((result.report["state"], result.pieces), ("UNKNOWN", ()))
                self.assertIn(code, {r["code"] for r in result.report["issues"]})

    def test_real_same_scope_piece_budget_does_not_return_a_partial_positive(self):
        raw = self.fixture.make("r1", middle=True).capture()
        with patch.object(residual, "_MAX_PIECES", 2):
            result = residual.read_pieces(raw, native_layer=2, net_id="A")
        self.assertEqual((result.report["state"], result.pieces), ("UNKNOWN", ()))
        self.assertIn("RESIDUAL_PIECE_LIMIT", {r["code"] for r in result.report["issues"]})


def json_point(junction):
    import json
    return tuple(json.loads(junction)[2:])
