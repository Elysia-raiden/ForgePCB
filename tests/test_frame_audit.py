"""Independent numeric oracles and the public static adapter entrypoint."""
from dataclasses import replace
import unittest

from forgepcb import adapters, frame_audit

if __package__:
    from . import test_adapters as generic, test_jlc_adapter as jlc
else:
    import test_adapters as generic, test_jlc_adapter as jlc


class FrameAuditTests(unittest.TestCase):
    def test_public_jlc_static_geometry_keeps_native_units_layers_and_read_scope(self):
        artifacts = jlc.files(encoding="utf-8-sig", pcb_canvas=jlc.PCB_CANVAS | {
            "originX": 25, "originY": -100, "unit": "mm"})
        before = tuple((a.raw, a.sha256) for a in artifacts)
        observed = jlc.observe(artifacts)
        self.assertEqual(observed.status, "READ")
        outline = observed.outline
        part, = observed.placements
        self.assertEqual(outline.outer_nm, ((2000000, 5032000), (-540000, 5032000),
                                           (-540000, 3000000), (2000000, 3000000)))
        self.assertEqual((part.pose.x_nm, part.pose.y_nm, part.pose.angle_mdeg, part.pose.face, part.physical_layer),
                         (1682500, 2746000, 164375, "back", 2))
        self.assertEqual(part.source.position, (adapters.Quantity("12.5", "mil"), adapters.Quantity("-10", "mil")))
        self.assertEqual(part.source.orientation, adapters.Quantity("15.625", "deg"))
        self.assertEqual(part.source.layer, "2")
        result = frame_audit.audit(observed)
        self.assertEqual(result["status"], "MATCH")
        self.assertEqual(result["coverage"], dict(outline_rings=1, outline_vertices=4, placements=1, physical_layers=3))
        self.assertEqual(result["source"]["related_sha256"], [a.sha256 for a in artifacts[1:]])
        self.assertIn("editor_reopen_and_write_authority", result["unverified"])
        self.assertEqual(tuple((a.raw, a.sha256) for a in artifacts), before)

    def test_custom_frame_mixed_axis_units_negative_angle_and_hole(self):
        doc = generic.data()
        original = generic.pack(doc)
        observation = generic.obtain(generic.SyntheticAdapter(), original, action="readback")
        self.assertEqual(observation.status, "READ")
        p, = observation.placements
        self.assertEqual((p.pose.x_nm, p.pose.y_nm, p.pose.angle_mdeg), (766000, 3317500, 195625))
        self.assertEqual((p.source.position[0].unit, p.source.position[1].unit, p.source.orientation.value),
                         ("mm", "mil", "-15.625"))
        self.assertEqual(observation.outline.holes_nm[0][0], (1000000, 4000000))
        self.assertEqual(frame_audit.audit(observation)["coverage"],
                         {"outline_rings": 2, "outline_vertices": 10, "placements": 1, "physical_layers": 2})

        # +x -> -Y, +y -> +X, with determinant +1. Back is provenance, not an extra mirror.
        doc["frame"] = {"origin": [333, -711], "x": [0, -1], "y": [1, 0], "face": "back"}
        doc["poses"][0]["angle"] = ["-15625", "mdeg"]
        swing = generic.obtain(generic.SyntheticAdapter(), generic.pack(doc))
        p, = swing.placements
        self.assertEqual((p.pose.x_nm, p.pose.y_nm, p.pose.angle_mdeg), (317833, -1234711, 254375))
        self.assertEqual(frame_audit.audit(swing)["status"], "MATCH")
        doc["frame"]["face"] = "front"
        same = generic.obtain(generic.SyntheticAdapter(), generic.pack(doc))
        self.assertEqual(same.placements, swing.placements)
        self.assertEqual(frame_audit.audit(same)["status"], "MATCH")

    def test_same_xy_opposite_sides_and_wrapped_angles_remain_distinct(self):
        doc = generic.data()
        doc["poses"].append(doc["poses"][0] | {"id": "front", "face": "front", "layer": "絶縁ø",
                                               "angle": ["704.375", "deg"], "locator": "front:1"})
        doc["poses"].reverse()
        obs = generic.obtain(generic.SyntheticAdapter(), generic.pack(doc))
        self.assertEqual(obs.status, "READ")
        a, b = obs.placements
        self.assertEqual((a.pose.x_nm, a.pose.y_nm, a.pose.angle_mdeg), (b.pose.x_nm, b.pose.y_nm, b.pose.angle_mdeg))
        self.assertEqual({(p.pose.face, p.physical_layer) for p in (a, b)}, {("front", 0), ("back", 1)})
        self.assertEqual(frame_audit.audit(obs)["coverage"]["placements"], 2)
        self.assertEqual(frame_audit.audit(replace(obs, placements=(b, a)))["status"], "MATCH")

    def test_altered_pose_each_axis_angle_layer_face_and_units_do_not_use_source_to_repair(self):
        obs = jlc.observe(jlc.files())
        p, = obs.placements
        x, y = p.pose.x_nm, p.pose.y_nm
        for changed, code, state in (
            (replace(p, pose=replace(p.pose, x_nm=2*obs.frame.origin_nm[0]-x)), "placement_position", "MISMATCH"),
            (replace(p, pose=replace(p.pose, x_nm=y, y_nm=x)), "placement_position", "MISMATCH"),
            (replace(p, pose=replace(p.pose, y_nm=y+1)), "placement_position", "MISMATCH"),
            (replace(p, pose=replace(p.pose, angle_mdeg=p.pose.angle_mdeg+1)), "placement_angle", "MISMATCH"),
            (replace(p, pose=replace(p.pose, face="front")), "placement_layer_or_face", "MISMATCH"),
            (replace(p, physical_layer=0), "placement_layer_or_face", "MISMATCH"),
            (replace(p, source=replace(p.source, layer="16")), "placement_layer_or_face", "MISMATCH"),
            (replace(p, physical_layer=True), "unknown_placement_pose_or_layer", "UNKNOWN"),
            (replace(p, source=replace(p.source, layer="absent")), "unknown_placement_pose_or_layer", "UNKNOWN"),
            (replace(p, source=replace(p.source, position=(adapters.Quantity("12.5", "mm"), p.source.position[1]))),
             "placement_position", "MISMATCH"),
            (replace(p, source=replace(p.source, position=(adapters.Quantity("12.5", "px"), p.source.position[1]))),
             "unknown_placement_units_or_coordinates", "UNKNOWN"),
        ):
            with self.subTest(code=code, state=state, changed=changed):
                got = frame_audit.audit(replace(obs, placements=(changed,)))
                self.assertEqual(got["status"], state)
                self.assertEqual(got["issue"], {"code": code, "locator": p.source.locator, "native_id": p.source.native_id})
                self.assertNotIn("coverage", got)
        self.assertEqual(frame_audit.audit(obs)["status"], "MATCH")

    def test_coordinate_declaration_can_neither_change_origin_nor_axes_with_same_values(self):
        obs = jlc.observe(jlc.files())
        frame = obs.frame
        for original in (replace(frame, origin_nm=(frame.origin_nm[0]+1, frame.origin_nm[1])),
                         replace(frame, x_basis=frame.y_basis, y_basis=frame.x_basis),
                         replace(frame, x_basis=(1, 0))):
            with self.subTest(frame=original):
                got = frame_audit.audit(replace(obs, frame=original))
                self.assertEqual((got["status"], got["issue"]["code"]), ("MISMATCH", "outline_position"))
                self.assertEqual(got["issue"]["locator"], obs.outline.source.locator)
        same = replace(obs, frame=replace(frame, observed_face="front"))
        self.assertEqual(frame_audit.audit(same)["status"], "MATCH")

    def test_single_changed_outline_vertex_hole_or_missing_unit_cannot_pass(self):
        obs = generic.obtain(generic.SyntheticAdapter(), generic.pack(generic.data()))
        shape = obs.outline
        x, y = shape.holes_nm[0][1]
        changed = replace(shape, holes_nm=((shape.holes_nm[0][0], (x, y+1), *shape.holes_nm[0][2:]),))
        bad = frame_audit.audit(replace(obs, outline=changed))
        self.assertEqual(bad["issue"], dict(code="outline_position", locator=shape.source.locator, ring=1, vertex=1))
        self.assertEqual(bad["status"], "MISMATCH")
        result = frame_audit.audit(replace(obs, outline=replace(shape, holes_nm=())))
        self.assertEqual(result["issue"]["code"], "outline_ring_count")
        x, y = shape.source.outer[0]
        raw = replace(shape.source, outer=((replace(x, unit="sheet"), y), *shape.source.outer[1:]))
        result = frame_audit.audit(replace(obs, outline=replace(shape, source=raw)))
        self.assertEqual(result["status"], "UNKNOWN")
        self.assertEqual(result["issue"]["code"], "unknown_outline_ring")

    def test_upstream_unknown_stale_opaque_and_undeclared_scope_never_promote(self):
        doc = generic.data()
        doc["opaque"] = [{"id": "elsewhere", "kind": "opaque", "locator": "opaque:9", "regions": ["other"]}]
        source = generic.pack(doc)
        obs = generic.obtain(generic.SyntheticAdapter(), source)
        self.assertEqual(frame_audit.audit(obs)["status"], "MATCH")
        doc["opaque"][0]["regions"] = None
        affected = generic.obtain(generic.SyntheticAdapter(), generic.pack(doc))
        self.assertEqual(frame_audit.audit(affected)["issue"],
                         {"code": "unsupported_observed_influence", "locator": "opaque:9", "native_id": "elsewhere"})
        bads = (affected, generic.obtain(generic.SyntheticAdapter(), generic.pack(doc | {"revision": "old"})),
                replace(obs, outline=None), replace(obs, placements=None), replace(obs, layers=()),
                replace(obs, layers=(("X", 0), ("Y", 0))),
                replace(obs, rounding_error_nm=False), replace(obs, rounding_error_mdeg=1),
                replace(obs, scope=replace(obs.scope, object_kind="outline")),
                replace(obs, placements=obs.placements*2))
        for bad in bads:
            with self.subTest(bad_status=bad.status):
                got = frame_audit.audit(bad)
                self.assertEqual(got["status"], "UNKNOWN", got)
                self.assertNotIn("coverage", got)
