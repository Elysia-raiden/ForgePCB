"""Q66-A12: saved native instance identity and independently supplied pad observations."""
from dataclasses import replace
import unittest

from forgepcb import adapters, pad_frame_residual as audit, pose_delta

if __package__:
    from . import test_pose_delta as actual
else:
    import test_pose_delta as actual


def Q(value, unit):
    return adapters.Quantity(str(value), unit)


BASE = audit.Scope(actual.native.PROJECT, "v4", actual.BOARD, actual.DATUM, "A", "pkg-r2")
POSE = pose_delta.Scope(BASE.project_id, BASE.board_id, BASE.datum, (BASE.instance_id,))
FRAME = adapters.Frame((254_000, 508_000), (1, 0), (0, 1), "front")
MIXED_LOCAL = (
    audit.LocalPad("01", (Q(2, "mil"), Q(3, "mil"))),
    audit.LocalPad("1", (Q("-0.25", "mm"), Q("0.1", "mm"))),
    audit.LocalPad("S", (Q(40, "um"), Q(-20, "um"))),
)
MIXED_WORLD = (
    audit.WorldPad("01", (Q("0.3048", "mm"), Q("584.2", "um")), 0),
    audit.WorldPad("1", (Q(4, "um"), Q("0.608", "mm")), 0),
    audit.WorldPad("S", (Q(294_000, "nm"), Q(488, "um")), 0),
)


def nm_rows(values, kind=audit.WorldPad, layer=0):
    def row(pin, x, y):
        point = (Q(x, "nm"), Q(y, "nm"))
        return kind(pin, point, layer) if kind is audit.WorldPad else kind(pin, point)
    return tuple(row(*record) for record in values)


LOCAL = nm_rows((("01", 50_800, 76_200), ("1", -250_000, 100_000), ("S", 40_000, -20_000)),
                audit.LocalPad)
WORLD = nm_rows((("01", 304_800, 584_200), ("1", 4_000, 608_000), ("S", 294_000, 488_000)))


class PadFrameResidualTests(unittest.TestCase):
    def setUp(self):
        (self.observed, self.pose, self.original) = self.capture()
        self.saved_bytes = self.original.raw

    def capture(self, revision=BASE.revision, **kwargs):
        return actual.PoseDeltaTests().capture(revision, scope=POSE, line=False, **kwargs)

    def grant(self, *, scope=BASE, local=LOCAL, world=WORLD, error=Q("0.05", "um"), pose=None):
        return audit.Grant(scope, self.pose if pose is None else pose,
                           audit.LocalDeclaration(scope, "independent-drawing", local),
                           audit.WorldMeasurement(scope, "independent-measurement", world), error)

    def check(self, *, observation=None, scope=BASE, grant=None, candidate=None):
        result = audit.review(self.observed if observation is None else observation, scope,
                              audit.Candidate(FRAME, 0) if candidate is None else candidate,
                              authorize=lambda request: grant if grant is not None else self.grant())
        self.assertFalse(result.authorizes_write)
        self.assertEqual(self.saved_bytes, self.original.raw)
        return result

    def neutral(self, result, reason=None):
        self.assertEqual((result.status, result.planar, result.layer), ("UNKNOWN", "UNKNOWN", "UNKNOWN"))
        self.assertEqual(result.residuals, ())
        self.assertIsNone(result.compatible_bases)
        self.assertIsNone(result.tolerance_nm)
        self.assertIsNone(result.candidate_within_error)
        if reason:
            self.assertEqual(result.reason, reason)

    def test_saved_instance_and_independent_homogeneous_points_match_exactly(self):
        report = self.check()
        self.assertEqual((report.status, report.planar, report.layer), ("MATCH", "MATCH", "MATCH"))
        self.assertEqual(report.residuals, tuple(audit.Residual(pin, 0, 0) for pin in ("01", "1", "S")))
        self.assertEqual((report.tolerance_nm, report.compatible_bases, report.candidate_within_error), (50, 1, True))
        self.assertEqual((report.offset_x_nm, report.offset_y_nm), ((-50, 50), (-50, 50)))
        self.assertEqual(self.check(grant=self.grant(local=LOCAL[::-1], world=WORLD[::-1])), report)

    def test_independent_exact_mixed_coordinates_return_only_range(self):
        ordinary = self.check()
        for local, world in ((MIXED_LOCAL, WORLD), (LOCAL, MIXED_WORLD), (MIXED_LOCAL, MIXED_WORLD)):
            with self.subTest(local=local, world=world):
                report = self.check(grant=self.grant(local=local, world=world))
                self.assertEqual(report, replace(ordinary, status="RANGE_ONLY",
                                                 reason="mixed_coordinate_units_range_only"))
        uniform_um = tuple(audit.LocalPad(row.pin, (Q(x, "um"), Q(y, "um"))) for row, x, y in
                           zip(LOCAL, ("50.8", "-250", "40"), ("76.2", "100", "-20"), strict=True))
        # Mixing declared scales only across the two inputs still cannot MATCH.
        self.assertEqual(self.check(grant=self.grant(local=uniform_um)).status, "RANGE_ONLY")
        # The error's own explicit dimensional unit is not a pad coordinate.
        self.assertEqual(self.check(grant=self.grant(error=Q(50, "nm"))), ordinary)
        bad_layer = (replace(MIXED_WORLD[0], physical_layer=1), *MIXED_WORLD[1:])
        report = self.check(grant=self.grant(local=MIXED_LOCAL, world=bad_layer))
        self.assertEqual((report.status, report.planar, report.layer), ("MISMATCH", "MATCH", "MISMATCH"))

    def test_math_only_origin_cannot_count_as_an_alternate_frame(self):
        high = 2**63 - 1
        origin = high - 3000
        local = nm_rows((("01", origin, 0), ("1", origin+100, 20), ("S", origin+70, 111)), audit.LocalPad)
        measured = nm_rows((("01", -origin, 0), ("1", -origin+100, 20), ("S", -origin+70, 111)))
        basis = adapters.Frame((0, 0), (-1, 0), (0, 1), "front")
        report = self.check(candidate=audit.Candidate(basis, 0),
                            grant=self.grant(local=local, world=measured, error=Q(0, "nm")))
        self.assertEqual((report.status, report.planar, report.compatible_bases),
                         ("MISMATCH", "NO_SUPPORTED_BASIS", 0))
        self.assertFalse(report.candidate_within_error)

    def test_unused_zero_origin_overflow_does_not_hide_a_true_bounded_frame(self):
        low = -(2**63)
        local = nm_rows((("01", low, 0), ("1", low+100, 20), ("S", low+70, 111)), audit.LocalPad)
        measured = nm_rows((("01", low+10, 20), ("1", low+110, 40), ("S", low+80, 131)))
        for frame, points in (
            (adapters.Frame((10, 20), (1, 0), (0, 1), "front"), measured),
            # Here negating INT64_MIN is a valid intermediate offset,
            # because the actual origin -1 makes the final point legal.
            (adapters.Frame((-1, 20), (-1, 0), (0, 1), "front"),
             nm_rows((("01", 2**63-1, 20), ("1", 2**63-101, 40), ("S", 2**63-71, 131)))),
        ):
            with self.subTest(frame=frame):
                report = self.check(candidate=audit.Candidate(frame, 0),
                                    grant=self.grant(local=local, world=points, error=Q(0, "nm")))
                self.assertEqual((report.status, report.planar, report.compatible_bases), ("MATCH", "MATCH", 1))
                self.assertTrue(report.candidate_within_error)
                self.assertEqual((report.offset_x_nm, report.offset_y_nm), ((0, 0), (0, 0)))

    def test_tolerance_can_reach_legal_origin_limit_but_not_include_outside_points(self):
        high = 2**63 - 1
        local = nm_rows((("01", -50, 0), ("1", -150, 50), ("S", -93, 119)), audit.LocalPad)
        measured = nm_rows((("01", high-45, 0), ("1", high-145, 50), ("S", high-88, 119)))
        candidate = audit.Candidate(adapters.Frame((high, 0), (1, 0), (0, 1), "front"), 0)
        grant = self.grant(local=local, world=measured, error=Q(5, "nm"))
        report = self.check(candidate=candidate, grant=grant)
        self.assertEqual((report.status, report.offset_x_nm, report.offset_y_nm), ("MATCH", (0, 0), (-5, 5)))
        report = self.check(candidate=candidate, grant=replace(grant, tolerance=Q(4, "nm")))
        self.assertEqual((report.status, report.planar, report.compatible_bases),
                         ("MISMATCH", "NO_SUPPORTED_BASIS", 0))
        near = nm_rows((("01", 0, 0), ("1", 100, 20), ("S", 31, 91)), audit.LocalPad)
        legal = nm_rows((("01", high-100, 0), ("1", high, 20), ("S", high-69, 91)))
        report = self.check(candidate=candidate, grant=self.grant(local=near, world=legal, error=Q(0, "nm")))
        self.assertEqual((report.status, report.planar, report.compatible_bases, report.candidate_within_error),
                         ("MISMATCH", "OFFSET", 1, False))
        self.assertEqual((report.residuals, report.offset_x_nm, report.reason),
                         ((), (-100, -100), "candidate_projection_outside_coordinate_domain"))

    def test_single_candidate_origin_change_has_exact_signed_offset_interval(self):
        candidate = audit.Candidate(replace(FRAME, origin_nm=(253_500, 508_200)), 0)
        report = self.check(candidate=candidate)
        self.assertEqual((report.status, report.planar, report.layer), ("MISMATCH", "OFFSET", "MATCH"))
        self.assertEqual(report.residuals, tuple(audit.Residual(pin, 500, -200) for pin in ("01", "1", "S")))
        self.assertEqual((report.offset_x_nm, report.offset_y_nm), ((450, 550), (-250, -150)))
        self.assertFalse(report.candidate_within_error)

    def test_inclusive_coordinate_error_bound_and_nonuniform_shift_interval(self):
        world = nm_rows((("01", 304_850, 584_150), ("1", 3_950, 608_050), ("S", 294_000, 488_000)))
        report = self.check(grant=self.grant(world=world))
        self.assertEqual((report.status, report.offset_x_nm, report.offset_y_nm), ("MATCH", (0, 0), (0, 0)))
        bad = nm_rows((("01", 304_851, 584_150), ("1", 3_950, 608_050), ("S", 294_000, 488_000)))
        report = self.check(grant=self.grant(world=bad))
        self.assertEqual((report.status, report.planar, report.compatible_bases), ("MISMATCH", "NO_SUPPORTED_BASIS", 0))
        self.assertFalse(report.candidate_within_error)

    def test_measured_mirror_and_rotation_are_not_interchangeable(self):
        mirror = nm_rows((("01", 203_200, 584_200), ("1", 504_000, 608_000), ("S", 214_000, 488_000)))
        quarter = nm_rows((("01", 177_800, 558_800), ("1", 154_000, 258_000), ("S", 274_000, 548_000)))
        for points, expected in ((mirror, "MIRROR"), (quarter, "ROTATED_AXES")):
            with self.subTest(expected=expected):
                report = self.check(grant=self.grant(world=points))
                self.assertEqual((report.status, report.planar, report.layer), ("MISMATCH", expected, "MATCH"))
                self.assertEqual(report.compatible_bases, 1)
                self.assertIsNone(report.offset_x_nm)
                self.assertIsNone(report.offset_y_nm)
        candidate = audit.Candidate(adapters.Frame(FRAME.origin_nm, (-1, 0), (0, 1), "front"), 0)
        self.assertEqual(self.check(grant=self.grant(world=mirror), candidate=candidate).status, "MATCH")

    def test_world_layer_separate_from_view_and_missing_layer_is_range_only(self):
        view_only = audit.Candidate(replace(FRAME, observed_face="back"), 0)
        self.assertEqual(self.check(candidate=view_only), self.check())
        bottom = (actual.ROWS[0][:6] + (2, actual.ROWS[0][7]), *actual.ROWS[1:])
        observed, pose, _ = self.capture(rows=bottom)
        grant = self.grant(pose=pose, world=tuple(replace(row, physical_layer=1) for row in WORLD))
        verified = self.check(observation=observed, grant=grant, candidate=replace(view_only, physical_layer=1))
        self.assertEqual((verified.status, verified.planar, verified.layer), ("MATCH", "MATCH", "MATCH"))
        report = self.check(observation=observed, grant=grant, candidate=view_only)
        self.assertEqual((report.status, report.planar, report.layer), ("MISMATCH", "MATCH", "MISMATCH"))
        for variant, candidate in (
            (self.grant(world=(*WORLD[:-1], replace(WORLD[-1], physical_layer=None))), audit.Candidate(FRAME, 0)),
            (self.grant(), audit.Candidate(FRAME, None)),
        ):
            with self.subTest(variant=variant, candidate=candidate):
                report = self.check(grant=variant, candidate=candidate)
                self.assertEqual((report.status, report.planar, report.layer), ("RANGE_ONLY", "MATCH", "UNKNOWN"))
                self.assertTrue(report.candidate_within_error)
        mixed = (replace(WORLD[0], physical_layer=None), replace(WORLD[1], physical_layer=1), WORLD[2])
        self.assertEqual(self.check(grant=self.grant(world=mixed)).layer, "MISMATCH")

    def test_collinear_and_in_tolerance_symmetric_never_certify_a_frame(self):
        line = (("01", -10, 0), ("1", 0, 0), ("S", 30, 0))
        world = (("01", 253_990, 508_000), ("1", 254_000, 508_000), ("S", 254_030, 508_000))
        report = self.check(grant=self.grant(local=nm_rows(line, audit.LocalPad), world=nm_rows(world),
                                             error=Q(0, "nm")))
        self.assertEqual((report.status, report.planar, report.compatible_bases), ("RANGE_ONLY", "DEGENERATE", 2))
        square = (("01", -10, -10), ("1", 10, -10), ("S", 10, 10), ("T", -10, 10))
        view = (("01", 253_990, 507_990), ("1", 254_010, 507_990),
                ("S", 254_010, 508_010), ("T", 253_990, 508_010))
        grant = self.grant(local=nm_rows(square, audit.LocalPad), world=nm_rows(view), error=Q(20, "nm"))
        report = self.check(grant=grant)
        self.assertEqual((report.status, report.planar, report.compatible_bases), ("RANGE_ONLY", "AMBIGUOUS", 8))
        self.assertTrue(report.candidate_within_error)
        self.assertEqual(self.check(grant=replace(grant, tolerance=Q(0, "nm"))).status, "MATCH")

    def test_literal_pad_identity_even_when_count_and_unordered_points_agree(self):
        wrong = (replace(WORLD[0], pin="1"), replace(WORLD[1], pin="01"), WORLD[2])
        report = self.check(grant=self.grant(world=wrong))
        self.assertEqual(report.status, "MISMATCH")
        self.assertEqual((report.residuals[0].pin, report.residuals[0].dx_nm), ("01", -300_800))
        self.neutral(self.check(grant=self.grant(world=WORLD[:-1])), "literal_pad_sets_differ")
        self.neutral(self.check(grant=self.grant(world=(*WORLD[:-1], WORLD[0]))),
                     "unknown_or_ambiguous_pad_identity")

    def test_unknown_scale_sub_nm_or_layer_of_wrong_type_do_not_establish_match(self):
        for quantity in (Q(2, "px"), Q("0.0000001", "mm")):
            with self.subTest(quantity=quantity):
                local = (replace(LOCAL[0], position=(quantity, LOCAL[0].position[1])), *LOCAL[1:])
                self.neutral(self.check(grant=self.grant(local=local)), "unsupported_units_or_exact_coordinates")
        self.neutral(self.check(grant=self.grant(error=Q(-1, "nm"))), "error_bound_unproved")
        self.neutral(self.check(candidate=audit.Candidate(FRAME, False)), "candidate_world_layer_unproved")

    def test_unchanged_own_instance_with_different_peer_order_and_placement(self):
        moved_peer = actual.ROWS[1][:3] + (9999, 55, 70, 2, "own-peers-can-change")
        changed, pose, original = self.capture(rows=(moved_peer, actual.ROWS[2], actual.ROWS[0]), composite=True)
        self.assertNotEqual(original.raw, self.saved_bytes)
        self.assertEqual(self.check(observation=changed, grant=self.grant(pose=pose)), self.check())

    def test_wrong_version_other_document_recreated_instance_and_retired_binding_fail_closed(self):
        changed, _, _ = self.capture("v5")
        self.neutral(self.check(observation=changed), "native_scope_or_revision_unproved")
        alien, pose, _ = self.capture(actual_board="other-board", reviewed_board="other-board")
        self.neutral(self.check(observation=alien, grant=self.grant(pose=pose)), "native_scope_or_revision_unproved")
        recycled, pose, _ = self.capture(tombstones=("A",))
        self.neutral(self.check(observation=recycled, grant=self.grant(pose=pose)))
        self.neutral(self.check(grant=self.grant(pose=replace(self.pose, instances=()))),
                     "independent_instance_link_unproved")
        for different in (replace(BASE, datum="another-observation-coordinate"),
                          replace(BASE, footprint_revision="old-package-geometry"),
                          replace(BASE, instance_id="other-stable-object")):
            with self.subTest(different=different):
                old = replace(self.grant().world, scope=different)
                self.neutral(self.check(grant=replace(self.grant(), world=old)),
                             "independent_local_or_world_scope_unproved")
        # Same version label and instance key, but bytes different from the
        # independently pinned original are not current measurement evidence.
        rows = (actual.ROWS[0][:3] + (11, *actual.ROWS[0][4:]), *actual.ROWS[1:])
        changed, _, _ = self.capture(rows=rows)
        self.neutral(self.check(observation=changed))

    def test_missing_independent_source_and_retracted_grant_disclose_no_residual(self):
        evidence = self.grant()
        self.neutral(self.check(grant=replace(evidence, world=replace(evidence.world, source_id=evidence.local.source_id))),
                     "independent_local_or_world_scope_unproved")
        self.neutral(audit.review(self.observed, BASE, audit.Candidate(FRAME, 0), authorize=lambda _: None),
                     "authorization_unavailable")
        approvals = iter((evidence, None))
        self.neutral(audit.review(self.observed, BASE, audit.Candidate(FRAME, 0), authorize=lambda _: next(approvals)),
                     "authorization_unavailable")
        replaced_grant = iter((evidence, self.grant(error=Q(1000, "nm"))))
        self.neutral(audit.review(self.observed, BASE, audit.Candidate(FRAME, 0),
                                  authorize=lambda _: next(replaced_grant)), "authorization_unavailable")
