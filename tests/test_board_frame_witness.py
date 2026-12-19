"""Independent mark/axis evidence on actual native static rectangle captures."""
from dataclasses import replace
from hashlib import sha256
import json
import unittest
from unittest.mock import patch

from forgepcb import (adapters, board_delta, board_frame_witness as witness, frame_audit,
                      jlc_adapter, original_index, source_locator)

if __package__:
    from . import test_jlc_adapter as fixture
else:
    import test_jlc_adapter as fixture


ID = witness.Axes((1, 0), (0, 1))
TURN = witness.Axes((0, 1), (-1, 0))
MIRROR = witness.Axes((-1, 0), (0, 1))
FRONT = adapters.Frame((0, 0), (1, 0), (0, 1), "front")
RECT = ("R", 0, 60, 100, 60, 0, 0)
SQUARE = ("R", 0, 100, 100, 100, 0, 0)
SCOPE = witness.Scope(fixture.PROJECT, "independent-stable-board", "separately fixed reference frame", "p1", "p2")
ONE = witness.Scale(adapters.Quantity("100", "mil"), adapters.Quantity("2.54", "mm"))
TWO = witness.Scale(adapters.Quantity("100", "mil"), adapters.Quantity("5.08", "mm"))
TOP = witness.LayerPair("1", "1", "TOP")
BOTTOM = witness.LayerPair("2", "2", "BOTTOM")


def xy(x, y, units=("mil", "mil")):
    return adapters.Quantity(str(x), units[0]), adapters.Quantity(str(y), units[1])


MARKS = (
    witness.Reference("registration-a", xy(254000, "0.4318", ("nm", "mm")), xy(10, 17)),
    witness.Reference("registration-b", xy(81, 43), xy(81, 43)),
)


class BoardFrameWitnessTests(unittest.TestCase):
    def native(self, revision, *, frame=FRONT, path=RECT, layers=(1, 16, 2), pcb_canvas=fixture.PCB_CANVAS,
               native_id="board-id"):
        originals = list(fixture.files(path=path, layers=layers, pcb_canvas=pcb_canvas))
        if native_id != "board-id":
            previous = json.loads(originals[0].raw)
            previous["profile"]["pcbs"] = {native_id: {}}
            originals[0] = jlc_adapter.artifact(json.dumps(previous).encode(), location=originals[0].location)
            originals[1] = jlc_adapter.artifact(originals[1].raw.replace(b'"board-id"', json.dumps(native_id).encode(), 1),
                                               location=originals[1].location)
        # Fixed originals and source frame exist before reading the view.
        binding = fixture.bind(tuple(originals), revision, frame, pins=None)
        entries = tuple(source_locator.Entry(a.location, original_index.OriginalBinding(
            SCOPE.project_id, revision, f"private-original-{i}", sha256(a.raw).hexdigest()))
                        for i, a in enumerate(originals))
        control = board_delta.SourceReview(binding, SCOPE.frame_scope, entries)
        observed = adapters.read(jlc_adapter.StaticJLC(binding, tuple(originals[1:])),
                                 originals[0], jlc_adapter.GEOMETRY,
                                 project_id=SCOPE.project_id, revision=revision)
        return observed, control

    def pair(self, *, old=None, new=None, scope=SCOPE, **declarations):
        before, first = self.native("p1") if old is None else old
        after, second = self.native("p2") if new is None else new
        facts = dict(native_board_ids=("board-id", "board-id"), layers=(TOP, BOTTOM),
                     axes=(ID,), references=MARKS, scale=ONE) | declarations
        return before, after, witness.Review(scope, first, second, **facts)

    def compare(self, states, *, authorize=None, scope=SCOPE):
        a, b, review = states
        if authorize is None:
            authorize = lambda requested: review if requested == scope else None
        originals = [item for view in (a, b) for item in (view.artifact, *view.related)]
        fixed = [(item.raw, item.sha256) for item in originals]
        answer = witness.compare(a, b, scope=scope, authorize=authorize)
        self.assertEqual([(item.raw, item.sha256) for item in originals], fixed)
        self.assertFalse(answer["authorizes_write"])
        for private in (str(SCOPE.project_id), SCOPE.board_id, "registration-a", "board-id", "图 .epcb2",
                        *(item.sha256 for item in originals)):
            self.assertNotIn(private, json.dumps(answer, ensure_ascii=False))
        return answer

    def single(self, states, changes, *, angle=0, mirror=False, scale=(1, 1), origin=(0, 0)):
        got = self.compare(states)
        self.assertEqual(got["status"], "EXPLAINED" if changes else "MATCH")
        self.assertIsNone(got["reason"])
        one, = got["candidates"]
        self.assertEqual((one["differences"], one["rotation_degrees"], one["mirror"],
                          one["uniform_scale"], one["origin_shift_nm"]), (changes, angle, mirror, scale, origin))
        self.assertFalse(got["indistinguishable"])
        return one

    def test_canvas_display_and_ring_reorder_do_not_imply_transform(self):
        left = self.native("p1")
        moved_ring = (100, 0, "L", 100, 60, 0, 60, 0, 0, 100, 0)
        right = self.native("p2", path=moved_ring, frame=replace(FRONT, observed_face="back"),
                            pcb_canvas=fixture.PCB_CANVAS | {"unit": "mil", "originX": 300, "originY": -45})
        for side, _ in (left, right):
            self.assertEqual(frame_audit.audit(side)["status"], "MATCH")
        self.assertNotEqual(left[0].outline.outer_nm, right[0].outline.outer_nm)
        result = self.single(self.pair(old=left, new=right), ())
        self.assertEqual((result["x_basis"], result["y_basis"]), (ID.x, ID.y))

    def test_signed_basis_witnesses_quarter_turn_and_reflection_without_using_view_face(self):
        for axes, changes, angle in ((TURN, ("rotation",), 90), (MIRROR, ("mirror",), None)):
            with self.subTest(axes=axes):
                after = self.native("p2", frame=adapters.Frame((0, 0), axes.x, axes.y, "front"))
                shape = self.single(self.pair(new=after, axes=(ID, axes)), changes,
                                    angle=angle, mirror=axes == MIRROR)
                self.assertEqual((shape["x_basis"], shape["y_basis"]), (axes.x, axes.y))

    def test_measurement_scale_and_origin_are_independent_of_rectangle_extents(self):
        shifted = self.native("p2", frame=replace(FRONT, origin_nm=(2_600_000, -200_000)))
        self.single(self.pair(new=shifted), ("origin",), origin=(2_600_000, -200_000))

        novel = self.native("p2", path=("R", 0, 120, 200, 120, 0, 0))
        doubled = (replace(MARKS[0], after=xy(20, 34)), replace(MARKS[1], after=xy(162, 86)))
        self.single(self.pair(new=novel, scale=TWO, references=doubled), ("uniform_scale",), scale=(2, 1))
        wrong_size = self.compare(self.pair(new=novel, references=doubled))
        self.assertEqual((wrong_size["status"], wrong_size["reason"], wrong_size["candidates"]),
                         ("MISMATCH", "no_declared_transform_matches", ()))

        # If the independent registration marks did not move, a translated
        # rectangle alone cannot certify an origin shift.
        outline_only = self.native("p2", path=("R", 1, 60, 100, 60, 0, 0))
        self.assertEqual(self.compare(self.pair(new=outline_only))["status"], "MISMATCH")

    def test_combined_transform_verifies_all_four_corners_and_both_reference_points(self):
        # Independent reference lengths and marks are measured on their own
        # native axes. The real adapter then maps the second capture once.
        rotated_scaled = self.native(
            "p2", path=("R", 0, 120, 200, 120, 0, 0),
            frame=adapters.Frame((257, -7812), TURN.x, TURN.y, "back"))
        doubled = (replace(MARKS[0], after=xy(20, 34)), replace(MARKS[1], after=xy(162, 86)))
        self.single(self.pair(new=rotated_scaled, axes=(TURN,), scale=TWO, references=doubled),
                    ("rotation", "uniform_scale", "origin"), angle=90, scale=(2, 1), origin=(257, -7812))

    def test_symmetric_marks_keep_both_candidates_until_disambiguating_mark(self):
        old, new = self.native("p1", path=SQUARE), self.native("p2", path=SQUARE)
        center = witness.Reference("center", xy(50, 50), xy(50, 50))
        args = dict(old=old, new=new, references=(center,))
        ambiguous = self.compare(self.pair(**args, axes=(ID, TURN)))
        self.assertEqual((ambiguous["status"], ambiguous["indistinguishable"]),
                         ("AMBIGUOUS", ("axes", "origin")))
        self.assertEqual({c["origin_shift_nm"] for c in ambiguous["candidates"]}, {(0, 0), (2_540_000, 0)})
        self.assertEqual(ambiguous, self.compare(self.pair(**args, axes=(TURN, ID))))
        off_center = args | {"references": (center, MARKS[0])}
        self.single(self.pair(**off_center, axes=(TURN, ID)), ())
        inconsistent = replace(MARKS[0], after=xy(73, 17))
        refused = self.compare(self.pair(old=old, new=new, axes=(ID, TURN), references=(center, inconsistent)))
        self.assertEqual((refused["status"], refused["candidates"]), ("MISMATCH", ()))

    def test_missing_scale_mark_units_or_axes_do_not_turn_into_default_fits(self):
        with patch.object(board_delta, "_admitted_capture", wraps=board_delta._admitted_capture) as raw:
            for changed, why in (({"scale": None}, "reference_scale_units_unverified"),
                                 ({"scale": replace(ONE, after=adapters.Quantity("1", "pixels"))},
                                  "reference_scale_units_unverified"),
                                 ({"axes": ()}, "independent_axes_missing"),
                                 ({"layers": ()}, "independent_layer_pairs_missing"),
                                 ({"references": ()}, "independent_reference_pairs_missing")):
                with self.subTest(changed=changed):
                    got = self.compare(self.pair(**changed))
                    self.assertEqual((got["status"], got["reason"], got["candidates"]), ("UNKNOWN", why, ()))
            raw.assert_not_called()
        bad_mark = replace(MARKS[0], after=xy(10, 17, ("sheet", "mil")))
        result = self.compare(self.pair(references=(bad_mark,)))
        self.assertEqual((result["status"], result["reason"]), ("UNKNOWN", "reference_coordinates_or_units_unverified"))

    def test_real_layers_are_cross_checked_not_paired_by_native_number_or_mirror(self):
        other = self.native("p2", layers=(6, 16, 9))
        self.single(self.pair(new=other, layers=(witness.LayerPair("1", "6", "TOP"),
                                                 witness.LayerPair("2", "9", "BOTTOM"))), ())
        missing = self.compare(self.pair(new=other, layers=(TOP,)))
        self.assertEqual((missing["status"], missing["reason"]), ("UNKNOWN", "unverified_physical_layer_pair"))
        cross = self.compare(self.pair(new=other, layers=(witness.LayerPair("1", "9", "TOP"),),
                                      axes=(ID, MIRROR)))
        self.assertEqual((cross["status"], cross["reason"], cross["candidates"]),
                         ("MISMATCH", "physical_layer_pair_conflict", ()))

    def test_read_authority_and_both_retained_source_bindings_are_independent(self):
        a, b, reviewed = self.pair()
        with patch.object(board_delta, "_admitted_capture", wraps=board_delta._admitted_capture) as raw:
            none = self.compare((a, b, reviewed), authorize=lambda _: None)
            self.assertEqual(none["reason"], "independent_authority_required")
            raw.assert_not_called()
        with patch.object(board_delta, "_admitted_capture", wraps=board_delta._admitted_capture) as raw:
            access = iter((reviewed, None))
            withdrew = self.compare((a, b, reviewed), authorize=lambda _: next(access))
            self.assertEqual((withdrew["reason"], withdrew["candidates"]), ("authorization_changed", ()))
            raw.assert_called_once_with(a, reviewed.before)
        wrong = replace(b, revision="past")
        self.assertEqual(self.compare((a, wrong, reviewed))["reason"], "after_rectangle_unverified")
        stale = self.native("p2", native_id="wrong-board-with-same-shape")
        self.assertEqual(self.compare(self.pair(new=stale))["reason"], "after_rectangle_unverified")
        blurred = self.native("p2", path=("R", 0, 60, 100, 60, 0, 1))
        self.assertIsNotNone(frame_audit.audit(blurred[0]).get("issue"))
        self.assertEqual(self.compare(self.pair(new=blurred))["reason"], "after_rectangle_unverified")
        supplant = replace(b, outline=replace(b.outline, outer_nm=tuple((x + 1, y) for x, y in b.outline.outer_nm)))
        self.assertEqual(self.compare((a, supplant, reviewed))["reason"], "after_rectangle_unverified")

    def test_changed_authority_at_release_does_not_disclose_a_proved_candidate(self):
        view = self.native("p2", frame=replace(FRONT, origin_nm=(71, -345)))
        a, b, granted = self.pair(new=view)
        self.single((a, b, granted), ("origin",), origin=(71, -345))
        changed = replace(granted, references=(MARKS[0],))
        access = iter((granted, granted, changed))
        with patch.object(board_delta, "_admitted_capture", wraps=board_delta._admitted_capture) as read:
            lost = self.compare((a, b, granted), authorize=lambda _: next(access))
        self.assertEqual(read.call_count, 2)
        self.assertEqual((lost["status"], lost["reason"], lost["candidates"]),
                         ("UNKNOWN", "authorization_changed", ()))

    def test_compatible_but_unrepresentable_origin_is_not_returned(self):
        left = self.native("p1", frame=replace(FRONT, origin_nm=(-2**63 + 10_000_000, 0)))
        right = self.native("p2", frame=replace(FRONT, origin_nm=(2**63 - 20_000_000, 0)))
        quotient = self.compare(self.pair(old=left, new=right))
        self.assertEqual((quotient["status"], quotient["reason"], quotient["candidates"]),
                         ("UNKNOWN", "compatible_transform_outside_exact_range", ()))
