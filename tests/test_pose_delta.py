"""Real saved JLC originals, separately fixed physical datum and instance links."""

from dataclasses import replace
from hashlib import sha256
import json
import unittest
from unittest.mock import patch

from forgepcb import adapters, board_delta, frame_audit, jlc_adapter, original_index, pose_delta, source_locator

if __package__:
    from . import test_jlc_adapter as native
else:
    import test_jlc_adapter as native


BOARD, DATUM = "board-id", "retained mounting datum: chosen axes"
BASE_FRAME = adapters.Frame((0, 0), (1, 0), (0, 1), "front")
SHIFT = adapters.Frame((2 * 25_400, -3 * 25_400), (1, 0), (0, 1), "front")
EXCHANGE = adapters.Frame((2 * 25_400, -3 * 25_400), (0, 1), (1, 0), "back")
RECT = ["R", 0, 80, 100, 80, 0, 0]
ROWS = (
    ("A", "raw-1", "uid-01", 10, 20, 350, 1, "R1"),
    ("B", "raw-2", "uid-02", 30, 40, 90, 2, "U3"),
    ("C", "raw-3", "uid-03", 60, 70, 10, 1, "R5"),
)
SCOPE = pose_delta.Scope(native.PROJECT, BOARD, DATUM, ("A", "B", "C"))


class PoseDeltaTests(unittest.TestCase):
    def capture(self, version, *, frame=BASE_FRAME, rows=ROWS, path=RECT, actual_board=BOARD,
                reviewed_board=BOARD, frame_scope=DATUM, line=True, scope=SCOPE, composite=False,
                embedded=(), tombstones=(), max_lines=100, extra="", outline_fields=None, layer_prefix=""):
        entry, _, sheet = native.files()
        if actual_board != BOARD:
            config = json.loads(entry.text())
            config["profile"]["pcbs"] = {actual_board: {}}
            entry = jlc_adapter.artifact(native.encode(config).encode(), location=entry.location)
        raw = native.doc("PCB", actual_board) + layer_prefix
        for layer, role in ((1, "TOP"), (2, "BOTTOM"), (11, "OUTLINE")):
            raw += native.row("LAYER", ["LAYER", layer], dict(layerType=role, use=True, layerId=layer))
            if layer != 11:
                raw += native.row("LAYER_PHYS", ["LAYER_PHYS", layer], dict(zIndex=layer, thickness=0.35))
        raw += native.row("POLY", "outline",
                          dict(layerId=11, path=path, polyType="BOARD_OUTLINE") | (outline_fields or {}))
        for obj, key, uid, x, y, angle, layer_id, ref in rows:
            body = dict(x=x, y=y, angle=angle, layerId=layer_id, attrs={"Unique ID": uid})
            if obj in embedded and ref is not None:
                body["attrs"]["Designator"] = ref
            if obj in tombstones:
                raw += native.row("COMPONENT", key, body | {"x": x - 1}, 8)
                raw += native.row("COMPONENT", key, None, 9)
            raw += native.row("COMPONENT", key, body, 10)
            if obj not in embedded and ref is not None:
                raw += native.attr(key, "Designator", ref, 11)
        raw += extra
        if composite:
            raw = (native.doc("DEVICE", "otherwise unrelated") +
                   native.row("META", "META", dict(title="synthetic device", attributes={"Name": "x"}))) + raw
        original = jlc_adapter.artifact(raw.encode("utf-16"), location=f"C:\\synth-private\\{version}#/原件:byte")
        originals = (entry, original, sheet)
        # Separate, predetermined fixture approval and mapping; do not use any
        # result of adapters.read to derive the expected frame or membership.
        binding = jlc_adapter.Binding(native.PROJECT, version, "4.1.128",
                                      tuple((a.location, a.sha256) for a in originals), frame)
        entries = tuple(source_locator.Entry(a.location, original_index.OriginalBinding(
            native.PROJECT, version, f"/synth-grants/{version}/{i}", a.sha256)) for i, a in enumerate(originals))
        manifest = source_locator.Manifest(native.PROJECT, version, entries)
        grants = {e.binding.artifact_id: original_index.OriginalGrant(e.binding, 1, 300, max_lines, 1_000_000)
                  for e in entries} if line else {}
        reviewed = board_delta.SourceReview(binding, frame_scope, entries, manifest, grants)
        links = tuple(pose_delta.InstanceLink(obj, uid, key) for obj, key, uid, *_ in rows if obj in scope.objects)
        Reader = jlc_adapter.CompositeJLC if composite else jlc_adapter.StaticJLC
        observed = adapters.read(Reader(binding, originals[1:]), originals[0], jlc_adapter.GEOMETRY,
                                 project_id=native.PROJECT, revision=version)
        return observed, pose_delta.VersionReview(reviewed, reviewed_board, links), original

    def run_delta(self, before, after, scope=SCOPE):
        result = pose_delta.compare(before[0], after[0], scope=scope, before_review=before[1], after_review=after[1])
        self.assertFalse(result["write_authorized"])
        self.assertIn("placement_fit_and_assembly", result["not_covered"])
        encoded = json.dumps(result)
        for text in ("synth-private", "synth-grants", '"locator":', '"native_id":', '"offset":'):
            self.assertNotIn(text, encoded)
        return result

    def test_independent_origin_or_axis_exchange_with_top_and_bottom_does_not_move_anything(self):
        old = self.capture("before")
        shift = (
            ("B", "raw-2", "uid-02", 28, 43, 90, 2, "U3"),
            ("C", "raw-3", "uid-03", 58, 73, 10, 1, "R5"),
            ("A", "raw-1", "uid-01", 8, 23, -10, 1, "R1"),
        )
        exchanged = (
            ("C", "raw-3", "uid-03", 73, 58, 80, 1, "R5"),
            ("A", "raw-1", "uid-01", 23, 8, -260, 1, "R1"),
            ("B", "raw-2", "uid-02", 43, 28, 0, 2, "U3"),
        )
        for f, rows, rect, view in ((SHIFT, shift, ["R", -2, 83, 100, 80, 0, 0], "MATCH"),
                                    (EXCHANGE, exchanged, ["R", 3, 98, 80, 100, 0, 0], "CHANGED")):
            with self.subTest(frame=f):
                new = self.capture("after", frame=f, rows=rows, path=rect, composite=True)
                before_bytes, after_bytes = old[2].raw, new[2].raw
                with patch.object(frame_audit, "audit", wraps=frame_audit.audit) as actual:
                    report = self.run_delta(old, new)
                self.assertEqual([c.args[0] for c in actual.call_args_list], [old[0], new[0]])
                self.assertEqual((old[2].raw, new[2].raw), (before_bytes, after_bytes))
                self.assertEqual((report["status"], report["basis_status"], report["observation_view_status"]),
                                 ("MATCH", "CHANGED", view))
                self.assertTrue(all(row["fields"] == [] and row["before"] == row["after"]
                                    for row in report["instances"]))
                bottom = report["instances"][1]
                self.assertEqual((bottom["before"]["face"], bottom["after"]["face"]), ("back", "back"))

    def test_original_designator_changes_are_not_pose_or_identity_changes(self):
        first = self.capture("before")
        new = (ROWS[0][:-1] + ("display-only-renumber",), *ROWS[1:])
        after = self.capture("after", rows=new, embedded=("A",))
        result = self.run_delta(first, after)
        self.assertEqual(result["status"], "MATCH")
        a = result["instances"][0]
        self.assertEqual((a["status"], a["display_ref_status"]), ("MATCH", "CHANGED"))
        self.assertNotIn("display-only-renumber", json.dumps(result))
        for side, item, fields in (("before", first, ["/parentId", "/key", "/value"]),
                                   ("after", after, ["/attrs/Designator"])):
            proof = a["display_ref_evidence"][side]
            self.assertEqual(proof["subkeys"], fields)
            original = item[2].text().splitlines(keepends=True)[proof["line"] - 1]
            self.assertIn("Designator", original)
            self.assertEqual(proof["fragment_sha256"], sha256(original.encode("utf-16-le")).hexdigest())
        unknown = self.capture("after", rows=(ROWS[0][:-1] + (None,), *ROWS[1:]))
        a = self.run_delta(first, unknown)["instances"][0]
        self.assertEqual((a["status"], a["display_ref_status"]), ("MATCH", "UNKNOWN"))

    def test_physical_face_switch_at_same_point_and_circular_rotation_are_exact_and_separate(self):
        old = self.capture("before", rows=(ROWS[0][:5] + (359, *ROWS[0][6:]), *ROWS[1:]))
        after_rows = (ROWS[0][:5] + (1, *ROWS[0][6:]),
                      ROWS[1][:6] + (1, ROWS[1][-1]), ROWS[2][:5] + (370, *ROWS[2][6:]))
        report = self.run_delta(old, self.capture("after", rows=after_rows, line=False))
        a, b, c = report["instances"]
        self.assertEqual((report["status"], report["basis_status"], report["observation_view_status"]),
                         ("CHANGED", "MATCH", "MATCH"))
        self.assertEqual((a["fields"], a["angle_distance_mdeg"]), (["angle_mdeg"], 2000))
        self.assertEqual((b["fields"], b["angle_distance_mdeg"], b["before"]["face"], b["after"]["face"]),
                         (["face"], 0, "back", "front"))
        self.assertEqual((c["status"], c["angle_distance_mdeg"]), ("MATCH", 0))
        self.assertTrue(all(row["evidence"]["after"] == {"status": "UNKNOWN", "reason": "not_authorized"}
                            for row in report["instances"]))

    def test_swapped_positions_do_not_match_by_distance_count_or_display_ref(self):
        a, b, c = ROWS
        old_rows = (a[:5] + (90, 1, "X1"), b[:5] + (90, 1, "X2"), c)
        new_rows = (b[:3] + (10, 20, 90, 1, "X1"), c, a[:3] + (30, 40, 90, 1, "X2"))
        before = self.capture("before", rows=old_rows)
        after = self.capture("after", rows=new_rows)
        asked = self.run_delta(before, after)
        rows = {r["object_id"]: r for r in asked["instances"]}
        for key, x, y in (("A", 10, 30), ("B", 30, 10)):
            got = rows[key]
            self.assertEqual((got["status"], got["fields"], got["display_ref_status"]),
                             ("CHANGED", ["x_nm", "y_nm"], "CHANGED"))
            self.assertEqual((got["before"]["x_nm"], got["after"]["x_nm"]), (x * 25400, y * 25400))
        self.assertEqual(rows["C"]["status"], "MATCH")

    def test_partial_ambiguous_and_competing_live_review_does_not_erase_other_motion(self):
        before = self.capture("before")
        live = (ROWS[0][:3] + (11, *ROWS[0][4:]), *ROWS[1:])
        after = self.capture("after", rows=live)
        obs, review, raw = after
        a, b, c = review.instances
        alternatives = ((a, b), (a, b, c, replace(c, native_id="another", component_key="other-key")),
                        (a, b, replace(c, component_key="wrong-row")))
        for mapping in alternatives:
            with self.subTest(mapping=mapping):
                result = self.run_delta(before, (obs, replace(review, instances=mapping), raw))
                self.assertEqual([r["status"] for r in result["instances"]], ["CHANGED", "MATCH", "UNKNOWN"])
                self.assertEqual(result["status"], "CHANGED")
                self.assertNotIn("after", result["instances"][2])
        crossed = (replace(a, native_id=b.native_id, component_key=b.component_key),
                   replace(b, native_id=a.native_id, component_key=a.component_key), c)
        report = self.run_delta(before, (obs, replace(review, instances=crossed), raw))
        self.assertEqual([r["status"] for r in report["instances"]], ["UNKNOWN", "UNKNOWN", "MATCH"])
        self.assertEqual(report["instances"][0]["issues"], [{"code": "competing_live_native_identity"}])

    def test_reviewed_rekey_and_same_raw_uid_tombstone_are_not_the_same(self):
        before = self.capture("before", embedded=("A", "C"))
        changed = (("A", "new-key", "new-uid", *ROWS[0][3:]), *ROWS[1:])
        moved_key = self.capture("after", rows=changed, embedded=("A", "C"))
        self.assertEqual(self.run_delta(before, moved_key)["status"], "MATCH")
        restarted = self.capture("after", embedded=("A", "C"), tombstones=("C",))
        self.assertEqual(frame_audit.audit(restarted[0])["status"], "MATCH")
        result = self.run_delta(before, restarted)
        a, b, c = result["instances"]
        self.assertEqual((a["status"], b["status"], c["status"]), ("MATCH", "MATCH", "UNKNOWN"))
        self.assertEqual(c["issues"], [{"side": "after", "code": "component_generation_unproved"}])

    def test_wrong_authority_old_original_or_coordinated_numerical_forgery_cannot_compare(self):
        before = self.capture("before")
        after = self.capture("after", rows=(ROWS[0], ROWS[1][:-1] + ("display differs this revision",), ROWS[2]))
        observed, pins, original = after
        # An altered retained source and canonical number still satisfy the
        # upstream numeric inverse check but do not exist in the pinned bytes.
        first, *rest = observed.placements
        fake_source = replace(first.source, position=(adapters.Quantity("11", "mil"), first.source.position[1]))
        forged = replace(observed, placements=(replace(first, source=fake_source,
                                                       pose=replace(first.pose, x_nm=11 * 25400)), *rest))
        self.assertEqual(frame_audit.audit(forged)["status"], "MATCH")
        old_under_current_label = replace(before[2], location=original.location)
        self.assertNotEqual(old_under_current_label.sha256, original.sha256)
        reprojection = self.capture("after", frame=SHIFT,
                                    rows=(ROWS[0], ROWS[1][:-1] + ("display differs this revision",), ROWS[2]))
        self.assertEqual(frame_audit.audit(reprojection[0])["status"], "MATCH")
        spoil = (
            ((forged, pins, original), "unproven_native_record_ownership"),
            ((replace(observed, related=(old_under_current_label, observed.related[1])), pins, old_under_current_label),
             "original_digest_or_scope_mismatch"),
            ((reprojection[0], pins, original), "review_frame_mismatch"),
            ((observed, replace(pins, source=replace(pins.source, whole_read=())), original), "original_read_not_authorized"),
            ((observed, replace(pins, source=replace(pins.source, frame_scope="unrelated datum")), original),
             "project_board_or_canonical_frame_scope_mismatch"),
            (self.capture("after", actual_board="another-board"), "native_pcb_identity_mismatch"),
            (self.capture("after", reviewed_board="unapproved board"), "project_board_or_canonical_frame_scope_mismatch"),
            ((observed, replace(pins, source=replace(pins.source, binding=before[1].source.binding)), original),
             "review_version_mismatch"),
        )
        for tampered, reason in spoil:
            with self.subTest(reason=reason):
                result = self.run_delta(before, tampered)
                self.assertEqual(result["status"], "UNKNOWN")
                self.assertEqual(result["instances"], [])
                self.assertEqual(result["issues"], [{"side": "after", "code": reason}])

    def test_actual_body_provenance_duplicate_document_and_unknown_format_fail_closed(self):
        first = self.capture("before")
        second = self.capture("after", extra=native.doc("PCB", BOARD))
        self.assertEqual(second[0].status, "READ")  # old single-document intake merges identical heads
        result = self.run_delta(first, second)
        self.assertEqual(result["status"], "UNKNOWN")
        self.assertEqual(result["instances"], [])
        lost = self.capture("after", extra=native.row("UNREVIEWED_COPPER", "unknown-native", {}))
        result = self.run_delta(first, lost)
        self.assertEqual(result["status"], "UNKNOWN")
        self.assertEqual(result["instances"], [])

    def test_isolated_orphan_physical_row_does_not_hide_authorized_move(self):
        only_a = replace(SCOPE, objects=("A",))
        before = self.capture("before", scope=only_a)
        a, *other = ROWS
        after_rows = (a[:3] + (11, *a[4:]), *other)
        ghost = native.row("LAYER_PHYS", ["LAYER_PHYS", 99],
                           dict(layerId=99, zIndex=99, thickness=0.15))
        for composite in (False, True):
            with self.subTest(composite=composite):
                normal = self.capture("after", rows=after_rows, scope=only_a, composite=composite)
                isolated = self.capture("after", rows=after_rows, scope=only_a, composite=composite, extra=ghost)
                self.assertEqual((normal[0].status, isolated[0].status), ("READ", "UNKNOWN"))
                self.assertEqual([g.reason for g in isolated[0].gaps], ["invalid_layer"])
                self.assertEqual(normal[2].raw + ghost.encode("utf-16-le"), isolated[2].raw)
                self.assertEqual(normal[0].placements, isolated[0].placements)

                full = self.run_delta(before, normal, only_a)
                partial = self.run_delta(before, isolated, only_a)
                row, = partial["instances"]
                self.assertEqual((partial["status"], row["object_id"], row["fields"],
                                  row["before"]["x_nm"], row["after"]["x_nm"]),
                                 ("CHANGED", "A", ["x_nm"], 254000, 279400))
                self.assertEqual(row["evidence"]["after"]["status"], "BOUND")
                self.assertEqual(row["evidence"]["after"]["fragment_sha256"],
                                 full["instances"][0]["evidence"]["after"]["fragment_sha256"])
                self.assertEqual(isolated[0].status, "UNKNOWN")
                self.assertIn("stackup_thickness", partial["not_covered"])
                no_line = (isolated[0], replace(isolated[1],
                    source=replace(isolated[1].source, grants={})), isolated[2])
                restricted, = self.run_delta(before, no_line, only_a)["instances"]
                self.assertEqual(restricted["status"], "CHANGED")
                self.assertEqual(restricted["evidence"]["after"],
                                 {"status": "UNKNOWN", "reason": "not_authorized"})

    def test_partial_native_layer_conflict_or_wrong_plane_never_permits_motion(self):
        only_a = replace(SCOPE, objects=("A",))
        before = self.capture("before", scope=only_a)
        a, *others = ROWS
        moved = a[:3] + (11, *a[4:])
        orphan = native.row("LAYER_PHYS", ["LAYER_PHYS", 99],
                            dict(layerId=99, zIndex=99, thickness=0.15))
        colliding = native.row("LAYER_PHYS", ["LAYER_PHYS", 99],
                               dict(layerId=99, zIndex=1, thickness=0.15))
        wrong_role = native.row("LAYER", ["LAYER", 1],
                                dict(layerType="BOTTOM", use=True, layerId=1), 31)
        for altered in (
                self.capture("after", rows=(moved, *others), scope=only_a, extra=colliding),
                self.capture("after", rows=(moved[:6] + (99, moved[-1]), *others), scope=only_a, extra=orphan),
                self.capture("after", rows=(moved, *others), scope=only_a, extra=orphan + wrong_role),
                self.capture("after", rows=(moved, *others), scope=only_a,
                             extra=orphan + native.row("UNREVIEWED_COPPER", "unknown-native", {}))):
            with self.subTest(reasons=altered[0].reason):
                self.assertEqual(altered[0].status, "UNKNOWN")
                result = self.run_delta(before, altered, only_a)
                self.assertEqual((result["status"], result["instances"]), ("UNKNOWN", []))

    def test_isolated_thickness_preserves_exact_bottom_basis_and_angle_wrap(self):
        # Physical order and side still come from actual TOP/BOTTOM roles.
        # Independently approved basis rotates +x to +Y, +y to +X; 'back'
        # is observation provenance, not a second transform.
        narrow = replace(SCOPE, objects=("B",))
        before = self.capture("before", scope=narrow)
        exchanged = (
            ("C", "raw-3", "uid-03", 73, 58, 80, 1, "R5"),
            ("A", "raw-1", "uid-01", 23, 8, -260, 1, "R1"),
            ("B", "raw-2", "uid-02", 43, 28, 0, 2, "U3"),
        )
        invalid_thickness = native.row("LAYER_PHYS", ["LAYER_PHYS", 2],
                                       dict(zIndex=2, thickness=-0.20001), 32)
        for angle, status, arc in ((0, "MATCH", 0), (359, "CHANGED", 1000)):
            with self.subTest(angle=angle):
                rows = (*exchanged[:2], exchanged[2][:5] + (angle, *exchanged[2][6:]))
                after = self.capture("after", frame=EXCHANGE, path=["R", 3, 98, 80, 100, 0, 0],
                                     scope=narrow, rows=rows, composite=True, extra=invalid_thickness)
                self.assertEqual((after[0].status, [g.reason for g in after[0].gaps]),
                                 ("UNKNOWN", ["invalid_layer"]))
                result = self.run_delta(before, after, narrow)
                row, = result["instances"]
                self.assertEqual((result["status"], result["basis_status"], result["observation_view_status"]),
                                 (status, "CHANGED", "CHANGED"))
                self.assertEqual((row["after"]["x_nm"], row["after"]["y_nm"], row["after"]["face"],
                                  row["angle_distance_mdeg"]), (762000, 1016000, "back", arc))
                self.assertEqual(row["fields"], [] if not arc else ["angle_mdeg"])

    def test_unknown_native_view_is_not_rebuilt_from_coordinated_claims(self):
        narrow = replace(SCOPE, objects=("A",))
        before = self.capture("before", scope=narrow)
        isolated = native.row("LAYER_PHYS", ["LAYER_PHYS", 99],
                              dict(layerId=99, zIndex=99, thickness=0.15))
        observed, review, original = self.capture("after", scope=narrow, extra=isolated)
        a, *rest = observed.placements
        candidate_source = replace(a.source, position=(adapters.Quantity("11", "mil"), a.source.position[1]))
        rebuilt = replace(a, pose=replace(a.pose, x_nm=279400), source=candidate_source)
        for unproved in (replace(observed, placements=(rebuilt, *rest)),
                         replace(observed, rounding_error_nm=False),
                         replace(observed, layers=(("2", 0), ("1", 1))),
                         replace(observed, records=observed.records[:-1])):
            with self.subTest(observed=unproved.placements[0].pose):
                result = self.run_delta(before, (unproved, review, original), narrow)
                self.assertEqual((result["status"], result["instances"]), ("UNKNOWN", []))

    @staticmethod
    def line_ring(points):
        first, *remaining = points
        return [*first, "L", *(n for point in (*remaining, first) for n in point)]

    def test_simple_linear_rings_do_not_define_the_approved_pose_datum(self):
        narrow = replace(SCOPE, objects=("A",))
        before = self.capture("before", scope=narrow)
        a, *others = ROWS
        moved = (a[:3] + (11, *a[4:]), *others)
        closed_rings = (((0, 80), (100, 80), (90, 0), (0, 0)),
                        ((0, 0), (100, 0), (30, 30), (100, 80), (0, 80)),
                        ((0, 0), (40, 0), (90, 0), (100, 80), (0, 80)))
        for ring in closed_rings:
            for points in (ring, (*ring[1:], ring[0]), tuple(reversed(ring))):
                with self.subTest(points=points):
                    after = self.capture("after", scope=narrow, rows=moved, path=self.line_ring(points),
                                         composite=points != ring)
                    self.assertEqual((after[0].status, [g.reason for g in after[0].gaps]),
                                     ("UNKNOWN", ["non_rectangular_outline"]))
                    self.assertEqual(frame_audit.audit(after[0])["status"], "UNKNOWN")
                    result = self.run_delta(before, after, narrow)
                    row, = result["instances"]
                    self.assertEqual((result["status"], result["basis_status"], row["fields"],
                                      row["before"]["x_nm"], row["after"]["x_nm"]),
                                     ("CHANGED", "MATCH", ["x_nm"], 254000, 279400))
                    self.assertEqual(row["evidence"]["after"]["status"], "BOUND")
                    reverse, = self.run_delta(after, before, narrow)["instances"]
                    self.assertEqual((reverse["before"]["x_nm"], reverse["after"]["x_nm"]), (279400, 254000))
                    self.assertIn("whole_board_outline", result["not_covered"])

    def test_physical_basis_and_wrap_change_independently_of_two_linear_outlines(self):
        narrow = replace(SCOPE, objects=("B",))
        shape = self.line_ring(((0, 80), (100, 80), (90, 0), (0, 0)))
        old = self.capture("before", scope=narrow, path=shape)
        exchanged = (
            ("C", "raw-3", "uid-03", 73, 58, 80, 1, "R5"),
            ("A", "raw-1", "uid-01", 23, 8, -260, 1, "R1"),
            ("B", "raw-2", "uid-02", 43, 28, 359, 2, "U3"),
        )
        second = self.capture("after", frame=EXCHANGE, path=self.line_ring(((3, 98), (83, 98), (81, 0), (3, 0))),
                              scope=narrow, rows=exchanged, composite=True)
        self.assertTrue(all(x[0].status == "UNKNOWN" for x in (old, second)))
        got = self.run_delta(old, second, narrow)
        b, = got["instances"]
        self.assertEqual((got["status"], got["basis_status"], got["observation_view_status"]),
                         ("CHANGED", "CHANGED", "CHANGED"))
        self.assertEqual((b["fields"], b["before"]["face"], b["after"]["face"], b["angle_distance_mdeg"]),
                         (["angle_mdeg"], "back", "back", 1000))

    def test_independently_isolated_orphan_and_linear_outline_compose_but_do_not_pass_whole_view(self):
        narrow = replace(SCOPE, objects=("A",))
        first = self.capture("before", scope=narrow)
        clean = self.line_ring(((0, 80), (100, 80), (90, 0), (0, 0)))
        orphan = native.row("LAYER_PHYS", ["LAYER_PHYS", 99],
                            dict(layerId=99, zIndex=99, thickness=0.15))
        contents_only = native.row("LAYER_PHYS", ["LAYER_PHYS", 2],
                                   dict(zIndex=2, thickness=-0.20001), 32)
        a, *others = ROWS
        for composite in (False, True):
            for newer, fields, x, face, wrapped in (
                    (a[:3] + (11, *a[4:]), ["x_nm"], 279400, "front", 0),
                    (a[:5] + (1, 2, a[-1]), ["angle_mdeg", "face"], 254000, "back", 11000)):
                with self.subTest(composite=composite, fields=fields):
                    params = dict(scope=narrow, rows=(newer, *others), composite=composite)
                    outline = self.capture("after", path=clean, **params)
                    both = self.capture("after", extra=orphan, path=clean, **params)
                    self.assertEqual(both[2].raw, outline[2].raw + orphan.encode("utf-16-le"))
                    self.assertEqual((both[0].status, [gap.reason for gap in both[0].gaps]),
                                     ("UNKNOWN", ["invalid_layer", "non_rectangular_outline"]))
                    base = self.run_delta(first, outline, narrow)
                    measured = self.run_delta(first, both, narrow)
                    row, = measured["instances"]
                    self.assertEqual((measured["status"], row["fields"], row["after"]["x_nm"],
                                      row["after"]["face"], row["angle_distance_mdeg"]),
                                     ("CHANGED", fields, x, face, wrapped))
                    self.assertEqual(row["evidence"]["after"]["fragment_sha256"],
                                     base["instances"][0]["evidence"]["after"]["fragment_sha256"])
                    self.assertTrue({"whole_board_outline", "stackup_thickness"} <= set(measured["not_covered"]))
                    self.assertEqual(frame_audit.audit(both[0])["status"], "UNKNOWN")
                    # Keep R2's thickness-only capability; joining it here is
                    # outside the nominated orphan-plus-closed-outline case.
                    other = self.capture("after", extra=contents_only, path=clean, **params)
                    held = self.run_delta(first, other, narrow)
                    self.assertEqual((held["status"], held["instances"]), ("UNKNOWN", []))

    def test_any_number_of_distinct_orphan_layer_descriptors_preserves_proved_pose(self):
        narrow = replace(SCOPE, objects=("A",))
        shape = self.line_ring(((0, 80), (100, 80), (90, 0), (0, 0)))
        a, *others = ROWS
        moved = (a[:3] + (11, *a[4:]), *others)

        def orphan(layer, order, *, ticket=20, **extra):
            return native.row("LAYER_PHYS", ["LAYER_PHYS", layer],
                              dict(layerId=layer, zIndex=order, thickness=0.3125) | extra, ticket)

        descriptors = (orphan(98, 107), orphan(99, 108), orphan(102, 12), orphan(43, -8), orphan(85, 29))
        for composite in (False, True):
            original = self.capture("before", scope=narrow, composite=composite)
            args = dict(rows=moved, scope=narrow, path=shape, composite=composite)
            plain = self.capture("after", **args)
            reference, = self.run_delta(original, plain, narrow)["instances"]
            for count in (2, 3, 5):
                for chunk in (descriptors[:count], descriptors[:count][::-1]):
                    with self.subTest(composite=composite, count=count, reordered=chunk[0] != descriptors[0]):
                        raw = "".join(chunk)
                        after = self.capture("after", **args, extra=raw)
                        self.assertEqual(after[2].raw, plain[2].raw + raw.encode("utf-16-le"))
                        self.assertEqual((after[0].status, [gap.reason for gap in after[0].gaps]),
                                         ("UNKNOWN", ["invalid_layer"] * count + ["non_rectangular_outline"]))
                        proven = self.run_delta(original, after, narrow)
                        row, = proven["instances"]
                        self.assertEqual((proven["status"], row["before"]["x_nm"], row["after"]["x_nm"]),
                                         ("CHANGED", 254000, 279400))
                        self.assertEqual(row["evidence"]["after"]["status"], "BOUND")
                        self.assertEqual(row["evidence"]["after"]["fragment_sha256"],
                                         reference["evidence"]["after"]["fragment_sha256"])
                        self.assertIn("whole_board_outline", proven["not_covered"])

            for description, invalid in (
                    ("orphan z collision", orphan(100, 107)),
                    ("known layer z collision", orphan(100, 1)),
                    ("body identity is a real role", orphan(100, 109, layerId=1)),
                    ("unequal rows with same native key and ticket", orphan(98, 109)),
                    ("unknown layer semantics", orphan(100, 109, vendor_layer_ref=1)),
                    ("not a valid isolated native thickness", orphan(100, 109, thickness=0.312501))):
                with self.subTest(composite=composite, invalid=description):
                    after = self.capture("after", **args, extra="".join(descriptors[:2]) + invalid)
                    self.assertEqual(after[0].status, "UNKNOWN")
                    refused = self.run_delta(original, after, narrow)
                    self.assertEqual((refused["status"], refused["instances"]), ("UNKNOWN", []))

            # Two otherwise valid orphans cannot give a real component an
            # effective placement role on one of the unknown layers.
            dependent = (moved[0][:6] + (99, a[-1]), *others)
            after = self.capture("after", **(args | {"rows": dependent}), extra="".join(descriptors[:2]))
            self.assertIn("unsupported_placement", [gap.reason for gap in after[0].gaps])
            refused = self.run_delta(original, after, narrow)
            self.assertEqual((refused["status"], refused["instances"]), ("UNKNOWN", []))

    def test_distinct_effective_layer_keys_do_not_let_any_view_hide_placement_role_or_order(self):
        narrow = replace(SCOPE, objects=("A",))
        a, *others = ROWS
        moved = (a[:3] + (11, *a[4:]), *others)
        shape = self.line_ring(((0, 80), (100, 80), (90, 0), (0, 0)))
        orphans = "".join(native.row("LAYER_PHYS", ["LAYER_PHYS", layer],
                                     dict(layerId=layer, zIndex=z, thickness=.25))
                          for layer, z in ((98, 107), (99, 108), (100, 109)))

        for composite in (False, True):
            first = self.capture("before", scope=narrow, composite=composite)
            for path, unknown in ((RECT, False), (shape, True)):
                for kind, body in (
                        ("LAYER_PHYS", dict(layerId=1, zIndex=5)),
                        ("LAYER", dict(layerId=1, use=True, layerType="BOTTOM")),
                        ("LAYER", dict(layerId=1, use=True, layerType="TOP"))):
                    second_live_key = " " + native.encode([kind, 1])
                    disputed = native.row(kind, second_live_key, body, 30)
                    for beginning in (False, True):
                        with self.subTest(composite=composite, nonrectangle=unknown, kind=kind, first=beginning):
                            extra = orphans if unknown else ""
                            before_layer = {"layer_prefix": disputed, "extra": extra} if beginning else {
                                "extra": extra + disputed}
                            after = self.capture("after", scope=narrow, composite=composite, rows=moved,
                                                 path=path, **before_layer)
                            self.assertEqual(after[0].status, "UNKNOWN" if unknown else "READ")
                            rows = board_delta._native_scope(after[0], strict_document_scope=True)[1][kind]
                            live = {r.source.native_id for r in rows if jlc_adapter._tuple_id(r, 1) == [1]}
                            self.assertEqual(len(live), 2)
                            self.assertEqual(after[0].placements[0].pose.x_nm, 279400)
                            refused = self.run_delta(first, after, narrow)
                            self.assertEqual((refused["status"], refused["instances"], refused["issues"]),
                                             ("UNKNOWN", [], [{"side": "after",
                                                              "code": "native_placement_layer_claims_unproved"}]))

    def test_same_exact_native_keys_high_ticket_update_but_not_real_top_bottom_rank_reversal(self):
        narrow = replace(SCOPE, objects=("A",))
        a, *others = ROWS
        new_components = (a[:3] + (11, *a[4:]), *others)
        shape = self.line_ring(((0, 80), (100, 80), (90, 0), (0, 0)))
        orphan = native.row("LAYER_PHYS", ["LAYER_PHYS", 99],
                            dict(layerId=99, zIndex=19, thickness=.25))
        top = native.row("LAYER", ["LAYER", 1], dict(layerType="TOP", use=True, layerId=1), 32)
        good = native.row("LAYER_PHYS", ["LAYER_PHYS", 1], dict(layerId=1, zIndex=-3, thickness=.425), 33)
        reversed_rank = native.row("LAYER_PHYS", ["LAYER_PHYS", 1], dict(layerId=1, zIndex=14, thickness=.425), 33)
        for composite in (False, True):
            first = self.capture("before", scope=narrow, composite=composite)
            for front in (True, False):
                with self.subTest(composite=composite, first=front):
                    kwargs = dict(scope=narrow, composite=composite, rows=new_components, path=shape)
                    for update, want in ((good, "CHANGED"), (reversed_rank, "UNKNOWN")):
                        updates = top + update
                        options = {"layer_prefix": updates, "extra": orphan} if front else {"extra": orphan + updates}
                        after = self.capture("after", **kwargs, **options)
                        result = self.run_delta(first, after, narrow)
                        self.assertEqual(result["status"], want)
                        if want == "CHANGED":
                            layers = board_delta._native_scope(after[0], strict_document_scope=True)[1]
                            for kind, ticket in (("LAYER", 32), ("LAYER_PHYS", 33)):
                                actual, = [row for row in layers[kind] if jlc_adapter._tuple_id(row, 1) == [1]]
                                self.assertEqual(actual.source.ticket, ticket)
                            self.assertEqual(result["instances"][0]["after"]["x_nm"], 279400)
                        else:
                            self.assertEqual(result["instances"], [])

    def test_unknown_edge_semantics_and_invalid_rings_are_not_local_pose_proofs(self):
        narrow = replace(SCOPE, objects=("A",))
        before = self.capture("before", scope=narrow)
        a, *others = ROWS
        moved = (a[:3] + (11, *a[4:]), *others)
        clean = self.line_ring(((0, 80), (100, 80), (90, 0), (0, 0)))
        crossing = self.line_ring(((0, 0), (100, 100), (80, 0), (0, 60)))
        backtracking = self.line_ring(((0, 0), (100, 0), (60, 0), (100, 80), (0, 80)))
        collision = native.row("LAYER_PHYS", ["LAYER_PHYS", 99],
                               dict(layerId=99, zIndex=1, thickness=0.15))
        for path, kwargs, sole_hint in (
                (crossing, {}, True), (backtracking, {}, True),
                (clean, {"outline_fields": {"partitionId": "not-independent"}}, True),
                (clean, {"outline_fields": {"polyType": "NORMAL"}}, True),
                (clean, {"extra": collision}, False),
                (clean, {"extra": native.row("UNREVIEWED_COPPER", "unknown-native", {})}, False),
                (clean[:-2], {}, False),
                (["R", 0, 80, 100, 80, 0, 2], {}, False)):
            with self.subTest(path=path, kwargs=kwargs):
                status = self.capture("after", scope=narrow, rows=moved, path=path, **kwargs)
                self.assertEqual(status[0].status, "UNKNOWN")
                self.assertEqual([g.reason for g in status[0].gaps] == ["non_rectangular_outline"], sole_hint)
                result = self.run_delta(before, status, narrow)
                self.assertEqual((result["status"], result["instances"]), ("UNKNOWN", []))

    def test_linear_outline_hint_cannot_replace_independent_component_bytes_or_identity(self):
        narrow = replace(SCOPE, objects=("A",))
        before = self.capture("before", scope=narrow)
        shape = self.line_ring(((0, 80), (100, 80), (90, 0), (0, 0)))
        observed, review, original = self.capture("after", scope=narrow, path=shape)
        a, *rest = observed.placements
        fake_source = replace(a.source, position=(adapters.Quantity("11", "mil"), a.source.position[1]))
        forged = replace(observed, placements=(replace(a, source=fake_source, pose=replace(a.pose, x_nm=279400)),
                                               *rest))
        self.assertEqual(frame_audit._placements(forged.frame, dict(forged.layers), forged.placements),
                         {"placements": 3})
        for wrong, expected in (
                ((forged, review, original), "unproved_isolated_linear_outline"),
                ((observed, replace(review, source=replace(review.source, whole_read=())), original),
                 "original_read_not_authorized"),
                ((observed, replace(review, source=replace(review.source, binding=before[1].source.binding)), original),
                 "review_version_mismatch"),
                (self.capture("after", scope=narrow, path=shape, actual_board="different-board"),
                 "native_pcb_identity_mismatch")):
            with self.subTest(expected=expected):
                result = self.run_delta(before, wrong, narrow)
                self.assertEqual((result["status"], result["instances"]), ("UNKNOWN", []))
                self.assertEqual(result["issues"], [{"side": "after", "code": expected}])

    def test_scope_and_row_grants_are_independent_and_order_is_deterministic(self):
        narrow = replace(SCOPE, objects=("B",))
        before = self.capture("before", scope=narrow)
        after = self.capture("after", scope=narrow, max_lines=1)
        result = self.run_delta(before, after, scope=narrow)
        self.assertEqual([r["object_id"] for r in result["instances"]], ["B"])
        report = self.run_delta(self.capture("before"), self.capture("after", max_lines=1))
        self.assertEqual([r["evidence"]["after"]["status"] for r in report["instances"]], ["BOUND", "UNKNOWN", "UNKNOWN"])
        a = report["instances"][0]["evidence"]["after"]
        self.assertEqual(a["subkeys"], ["/x", "/y", "/angle", "/layerId"])
        self.assertEqual(report["instances"][1]["evidence"]["after"]["reason"], "response_budget")
        earlier = self.capture("before")
        later = self.capture("after")
        reordered = replace(later[0], placements=later[0].placements[::-1], records=later[0].records[::-1])
        self.assertEqual(self.run_delta(earlier, later), self.run_delta(earlier, (reordered, *later[1:])))
        with patch.object(frame_audit, "audit", wraps=frame_audit.audit) as read:
            report = self.run_delta(earlier, later, scope=None)
        self.assertFalse(read.called)
        self.assertEqual(report["issues"], [{"code": "current_instance_and_datum_scope_required"}])


if __name__ == "__main__":
    unittest.main()
