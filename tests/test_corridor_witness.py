"""Existing native/box types, true local reservation arithmetic and real budget preflight."""
from dataclasses import asdict, replace
from hashlib import sha256
import json
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

from forgepcb import context_budget as budget, corridor_witness as witness, placement_review, route_review
from forgepcb.placement_review import Rect
from forgepcb.project import canonical
from forgepcb.source_checks import Source


PROJECT, REV = "synthetic-corridor", "saved-parent"
FRAME, STACK = "fixture-current-nm", "fixture-known-L1-L2"
NEIGHBOR, NET = "stable-neighbor-net", "stable-current-route-net"
ID_A, ID_B = "local-A", "local-B"
ENTRY, EXIT = "input-section", "output-section"
SECRET = "fixture-only://private/archive/path"
PARENT_OBJECT = route_review.Shape("pre", NET, "trace", ("L1",), Rect(1, 1, 4, 4), "approved pre")
PARENT = route_review.Native(PROJECT, REV, FRAME, STACK, (PARENT_OBJECT,), True)
SCOPE = witness.Scope(PROJECT, REV, PARENT.fingerprint, "short-band review", FRAME, STACK,
                      ("L1", "L2"), Rect(0, 0, 100, 100))
NEED = Source(SECRET + "/independent-rule", REV, sha256(b"fixture entrance and exit group").hexdigest())
IN = witness.Aperture(ENTRY, NEIGHBOR, "entry", "L1", Rect(15, 15, 25, 45), "x", 12, 2, NEED)
OUT = witness.Aperture(EXIT, NEIGHBOR, "exit", "L1", Rect(60, 70, 90, 80), "y", 16, 2, NEED)

# Independent measured fixture: A consumes the midpoint of the entry's
# perpendicular interval, B consumes the midpoint of the perpendicular exit.
# OTHER is a real matching projection on the wrong layer. EDGE's 2 nm halo
# ends exactly at the entry slab boundary and consumes no positive width.
TRACE_A = route_review.Shape("entry-operand", NET, "trace", ("L1",), Rect(16, 27, 22, 33), "approved A")
TRACE_B = route_review.Shape("exit-operand", NET, "trace", ("L1",), Rect(72, 72, 78, 78), "approved B")
OTHER = route_review.Shape("unrelated-other-layer", NEIGHBOR, "trace", ("L2",), TRACE_A.envelope, "board offset")
EDGE = route_review.Shape("at-exact-clearance", NET, "trace", ("L1",), Rect(27, 20, 32, 25), "clearance control")


class Fixture:
    def __init__(self, *, apertures=(IN, OUT), scope=SCOPE):
        self.scope = scope
        self.apertures = apertures
        self.loaded = []
        self.captures = {}
        self.permits = {}
        self.after_load = lambda _: None
        self.prepare(ID_A, (TRACE_A, OTHER, EDGE))
        self.prepare(ID_B, (TRACE_B, OTHER, EDGE))

    def prepare(self, label, shapes, *, native_complete=True, complete=True, **edits):
        values = dict(project_id=self.scope.project_id, revision="saved:" + label,
                      coordinate_ref=self.scope.coordinate_ref, stackup_ref=self.scope.stackup_ref,
                      shapes=shapes, complete=native_complete)
        native = route_review.Native(**(values | edits))
        proof = Source(SECRET + "/" + label, native.revision,
                       witness.capture_fingerprint(self.scope, label, native))
        self.captures[label] = native
        self.permits[label] = witness.Permit(label, proof, tuple(s.object_id for s in native.shapes),
                                              complete, "scope-receipt:" + label)

    def authority(self):
        return witness.Authority(self.scope, self.apertures, tuple(self.permits.values()))

    def load(self, permit):
        if self.permits.get(permit.candidate) != permit:
            raise AssertionError("no effective permit for local archive")
        self.loaded.append(permit.candidate)
        value = self.captures[permit.candidate]
        self.after_load(permit.candidate)
        return value

    def compare(self, *, keys=(ID_A, ID_B), sections=(ENTRY, EXIT), current=None, scope=None):
        bound = self.scope if scope is None else scope
        return witness.compare(witness.Query(bound, keys, sections),
                               current=current or self.authority, load=self.load)


def rows(result):
    return {candidate.candidate: {row.aperture: row for row in candidate.sections}
            for candidate in result.candidates}


class CorridorWitnessTests(TestCase):
    def test_actual_geometry_and_disjoint_reservation_prove_opposite_local_blockers(self):
        fixture = Fixture()
        old = dict(fixture.captures), dict(fixture.permits)
        with (patch.object(placement_review, "_gap", wraps=placement_review._gap) as gap,
              patch.object(Path, "open", side_effect=AssertionError("no file read"))):
            result = fixture.compare()
        self.assertGreater(gap.call_count, 0)
        self.assertEqual((fixture.captures, fixture.permits), old)
        self.assertEqual((result.status, result.outside_window), ("OBSERVED", "UNKNOWN"))
        claims = rows(result)
        a, b = claims[ID_A], claims[ID_B]
        self.assertEqual((a[ENTRY].state, a[ENTRY].axis, a[ENTRY].retained_width_nm),
                         ("BLOCKED_IN_ENVELOPE", "y", 10))
        self.assertEqual(a[ENTRY].axis_span_nm, (15, 45))
        self.assertEqual(a[ENTRY].free_intervals_nm, ((15, 25), (35, 45)))
        self.assertEqual(a[ENTRY].obstacles, (witness.Obstacle(TRACE_A.object_id, (25, 35)),))
        self.assertEqual((a[EXIT].state, a[EXIT].retained_width_nm, a[EXIT].axis),
                         ("AVAILABLE_IN_ENVELOPE", 30, "x"))
        self.assertEqual((b[ENTRY].state, b[ENTRY].retained_width_nm), ("AVAILABLE_IN_ENVELOPE", 30))
        self.assertEqual((b[EXIT].state, b[EXIT].retained_width_nm), ("BLOCKED_IN_ENVELOPE", 10))
        self.assertEqual(b[EXIT].obstacles, (witness.Obstacle(TRACE_B.object_id, (70, 80)),))
        # 20 nm summed width is not a 12 nm consecutive passage. The
        # real result has both sides and no right to join the entry/exit.
        self.assertNotEqual(sum(hi-lo for lo, hi in a[ENTRY].free_intervals_nm),
                            a[ENTRY].retained_width_nm)
        self.assertEqual(rows(fixture.compare(keys=(ID_B, ID_A))), claims)
        raw = canonical(asdict(result))
        for not_authorized in (SECRET, OTHER.object_id, EDGE.object_id, PARENT.fingerprint, "scope-receipt:"):
            self.assertNotIn(not_authorized, raw)

        # Real local preflight accepts exactly a scoped software report, not
        # place-and-route, an engineering verdict or electrical proof.
        recipient = budget.Target("design", "local_model", "fixture recipient", "never called", "1")
        controls = budget.Scope(PROJECT, REV, SCOPE.parent_sha256, "aperture review")
        req = budget.Request(controls, recipient, ("apertures",), ("witness",), ("witness",), True, 0)
        permit = budget.Grant(controls, recipient, req.objects, req.facts, ("public",), 16000, 0, 16000)
        content = budget.Fragment("witness", controls, req.objects, "fact", "public",
            Source("local section witness", REV, sha256(raw.encode()).hexdigest()), "local review",
            raw, True, "partial")
        result = budget.assess(req, permit, (content,), token_count=lambda _, wire: len(wire.encode()) + 1)
        self.assertTrue(result.admitted, result.reason)
        self.assertEqual(json.loads(result.payload)["fragments"][0]["text"], raw)
        self.assertEqual(json.loads(result.payload)["coverage"]["verdict"], "UNKNOWN")

    def test_overlapping_occupations_cut_union_and_exact_width_equality_is_available(self):
        fixture = Fixture(apertures=(replace(IN, required_nm=10), OUT))
        join = replace(TRACE_A, object_id="overlapping-second", envelope=Rect(16, 30, 22, 34))
        fixture.prepare(ID_A, (TRACE_A, join, OTHER, EDGE))
        a = rows(fixture.compare())[ID_A][ENTRY]
        self.assertEqual(a.free_intervals_nm, ((15, 25), (36, 45)))
        self.assertEqual(a.obstacles, (witness.Obstacle(TRACE_A.object_id, (25, 35)),
                                       witness.Obstacle(join.object_id, (28, 36))))
        self.assertEqual((a.retained_width_nm, a.required_nm, a.state), (10, 10, "AVAILABLE_IN_ENVELOPE"))
        blank = replace(TRACE_A, object_id="crosses-entire-section", envelope=Rect(16, 15, 22, 45))
        fixture.prepare(ID_A, (blank, OTHER, EDGE))
        a = rows(fixture.compare())[ID_A][ENTRY]
        self.assertEqual((a.state, a.free_intervals_nm, a.retained_width_nm), ("BLOCKED_IN_ENVELOPE", (), 0))

    def test_no_net_name_exemption_and_no_effect_from_unrelated_geometry(self):
        fixture = Fixture()
        base = fixture.compare()
        extra = replace(TRACE_A, object_id="unrelated-far-but-same-net", envelope=Rect(75, 21, 90, 40))
        fixture.prepare(ID_A, (TRACE_A, extra, OTHER, EDGE))
        self.assertEqual(fixture.compare(), base)
        # An explicitly selected occupying envelope consumes the same local
        # reservation even if it shares a displayed net. No contact exemption.
        fixture.prepare(ID_A, (replace(TRACE_A, net=NEIGHBOR), extra, OTHER, EDGE))
        self.assertEqual(fixture.compare(), base)
        # An unrelated independently approved aperture isn't implicitly queried.
        fixture.apertures = (*fixture.apertures, replace(IN, id="other-approved-section", source=NEED))
        self.assertEqual(fixture.compare(), base)

    def test_incomplete_geometry_never_supplies_width_but_retains_known_local_obstacle(self):
        for incomplete in (dict(complete=False), dict(native_complete=False)):
            with self.subTest(incomplete=incomplete):
                fixture = Fixture()
                fixture.prepare(ID_A, (TRACE_A, OTHER, EDGE), **incomplete)
                result = fixture.compare()
                a, b = rows(result)[ID_A], rows(result)[ID_B]
                self.assertEqual(result.status, "INCOMPLETE")
                self.assertEqual((a[ENTRY].state, a[ENTRY].retained_width_nm, a[ENTRY].free_intervals_nm),
                                 ("UNKNOWN", None, ()))
                self.assertEqual(a[ENTRY].obstacles, (witness.Obstacle(TRACE_A.object_id, (25, 35)),))
                self.assertEqual((b[ENTRY].state, b[ENTRY].retained_width_nm), ("AVAILABLE_IN_ENVELOPE", 30))

    def test_window_boundary_needs_clearance_support_and_out_of_window_candidate_does_not_clip(self):
        boundary = replace(IN, section=Rect(1, 15, 9, 45))
        fixture = Fixture(apertures=(boundary, OUT))
        partial = fixture.compare()
        b = rows(partial)[ID_B]
        self.assertEqual((b[ENTRY].state, b[ENTRY].reason, b[ENTRY].retained_width_nm, b[ENTRY].obstacles),
                         ("UNKNOWN", "section_support_outside_window", None, ()))
        self.assertEqual(b[EXIT].state, "BLOCKED_IN_ENVELOPE")

        fixture = Fixture()
        outside = replace(TRACE_A, envelope=Rect(-1, 20, 4, 32))
        fixture.prepare(ID_A, (outside, OTHER, EDGE))
        with patch.object(witness, "capture_fingerprint", wraps=witness.capture_fingerprint) as pin:
            result = fixture.compare()
        pin.assert_called_once()
        self.assertEqual(result.status, "INCOMPLETE")
        self.assertEqual(tuple(rows(result)), (ID_B,))
        self.assertNotIn(TRACE_A.object_id, canonical(asdict(result)))

    def test_scope_capture_revision_and_permission_bind_without_exporting_hidden_changes(self):
        fixture = Fixture()
        ordinary = fixture.compare()
        self.assertEqual(fixture.compare(scope=replace(SCOPE, parent_revision="wrong-version",
                                                     parent_sha256="c"*64)), witness.Report("UNKNOWN"))
        pages = dict(fixture.captures)
        fixture.captures[ID_A] = replace(pages[ID_A], project_id="other")
        self.assertEqual(tuple(rows(fixture.compare())), (ID_B,))
        fixture.captures[ID_A] = replace(pages[ID_A], revision="substituted revision")
        self.assertEqual(tuple(rows(fixture.compare())), (ID_B,))
        fixture.captures[ID_A] = replace(pages[ID_A], shapes=(replace(TRACE_A, envelope=Rect(16, 26, 22, 33)),
                                                              OTHER, EDGE))
        self.assertEqual(tuple(rows(fixture.compare())), (ID_B,))

        fixture.permits.pop(ID_A)
        fixture.loaded.clear()
        narrowed = fixture.compare()
        fixture.loaded.clear()
        fixture.captures[ID_A] = replace(pages[ID_A], shapes=(replace(TRACE_A, object_id="private-new-shape"),
                                                              OTHER, EDGE))
        self.assertEqual(fixture.compare(), narrowed)
        self.assertEqual(fixture.loaded, [ID_B])
        self.assertNotIn("private-new-shape", canonical(asdict(narrowed)))
        self.assertEqual(rows(narrowed)[ID_B], rows(ordinary)[ID_B])
        self.assertEqual(fixture.compare(sections=(ENTRY, "unapproved others")), witness.Report("UNKNOWN"))

    def test_revocation_of_either_arm_during_read_keeps_other_only(self):
        for withheld in (ID_A, ID_B):
            with self.subTest(withheld=withheld):
                fixture = Fixture()
                fixture.after_load = lambda key: fixture.permits.pop(key) if key == withheld else None
                self.assertEqual(tuple(rows(fixture.compare())), (ID_B if withheld == ID_A else ID_A,))

        fixture = Fixture()
        # Revoking the independent neighbor constraints invalidates either
        # geometry arm, not a statement that it has zero remaining width.
        fixture.after_load = lambda _: setattr(fixture, "apertures", ())
        self.assertEqual(fixture.compare(), witness.Report("UNKNOWN"))
        # A geometry list isn't a grant. No current authority means zero opens.
        fixture.loaded.clear()
        self.assertEqual(fixture.compare(current=lambda: None), witness.Report("UNKNOWN"))
        self.assertEqual(fixture.loaded, [])

    def test_load_errors_are_neutral_and_do_not_poison_independent_candidate(self):
        fixture = Fixture()
        def fail_one(key):
            if key == ID_A:
                raise LookupError("unapproved root/archive connector path")
        fixture.after_load = fail_one
        report = fixture.compare()
        self.assertEqual(tuple(rows(report)), (ID_B,))
        self.assertNotIn("unapproved", canonical(asdict(report)))
