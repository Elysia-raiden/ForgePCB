from hashlib import sha256
from io import BytesIO
import struct
import unittest
from zipfile import ZIP_DEFLATED, ZipFile

from forgepcb import cam_artwork


PCB = b"fixed board bytes for artwork tests"
ANCHORS = [["C1.1", 800_000, 800_000], ["C2.1", 1_800_000, 800_000], ["C3.1", 800_000, 1_800_000]]
RING = [(2_000_000, 2_000_000), (3_000_000, 2_000_000), (3_000_000, 2_400_000),
        (2_400_000, 2_400_000), (2_400_000, 3_000_000), (2_000_000, 3_000_000), (2_000_000, 2_000_000)]
FRAME = [(0, 0), (0, 4_000_001), (5_000_000, 4_000_001), (5_000_000, 0), (0, 0)]


def point(p, mode):
    return f"G01X{p[0]}Y{p[1]}D0{mode}*"


def stream(role, body, selectors="Pad,BoardOutline,SolidRegion,Line"):
    return "\n".join([f"G04 Layer: {role}*", f"G04 Object Configs: {selectors}*",
                      "G04 Scale: 100 percent, Rotated: No, Reflected: No*", "%FSLAX46Y46*%", "%MOMM*%",
                      "%ADD10R,0.5X0.6*%", "%ADD11C,0.0254*%", "G75*", *body, "M02*"]).encode("ascii")


def gtp(*extra, ring=RING, selectors="Pad,BoardOutline,SolidRegion,Line", anchors=ANCHORS):
    commands = ["G54D10*", *(point((x, y), 3) for _, x, y in anchors)]
    if ring:
        commands += ["G36*", point(ring[0], 2), *(point(p, 1) for p in ring[1:]), "G37*"]
    return stream("TopPasteMaskLayer", [*commands, *extra], selectors)


def gko(frame=FRAME):
    cmd = ["G54D11*", point(frame[0], 2), *(point(p, 1) for p in frame[1:])] if frame else []
    return stream("BoardOutlineLayer", cmd)


def package(*items):
    stream = BytesIO()
    with ZipFile(stream, "w") as z:
        for name, data in items:
            z.writestr(name, data)
    return stream.getvalue()


def expectation(raw, points):
    return {"schema": 1, "pcb_sha256": sha256(PCB).hexdigest(), "gerber_sha256": sha256(raw).hexdigest(),
            "board_extent_nm": [5_000_000, 4_000_000], "anchors": [list(x) for x in ANCHORS], "targets": points}


class CamArtworkTest(unittest.TestCase):
    def observe(self, paste, outline, points=None):
        raw = package(*[(k, d) for k, d in (("actual.GTP", paste), ("actual.GKO", outline)) if d is not None])
        exp = expectation(raw, points if points is not None else [["R1.1", 2_100_000, 2_700_000]])
        return cam_artwork.inspect(raw, PCB, exp)

    def test_finds_nonrectangular_region_and_exact_closed_outline(self):
        actual = self.observe(gtp(point((3_500_000, 2_500_000), 3)), gko(),
                              [["R1.1", 2_100_000, 2_700_000], ["D1.1", 3_500_000, 2_500_000]])
        self.assertTrue(actual["registered_anchors"])
        self.assertEqual(actual["state"], "OBSERVED")
        self.assertFalse(actual["engineering_approval"])
        self.assertEqual(actual["layers"]["GKO"]["stroke_count"], 4)
        self.assertEqual(actual["top_paste_targets"], {"R1.1": {"state": "REGION"}, "D1.1": {"state": "FLASH"}})

    def test_concave_notch_outside_even_when_inside_bbox(self):
        actual = self.observe(gtp(), gko(), [["R1.1", 2_700_000, 2_700_000]])
        self.assertEqual(actual["state"], "HOLD")
        self.assertEqual(actual["top_paste_targets"]["R1.1"]["state"], "UNOBSERVED")

    def test_one_region_cannot_stand_for_two_sites_and_edge_is_ambiguous(self):
        actual = self.observe(gtp(), gko(), [["R1.1", 2_100_000, 2_700_000], ["R1.2", 2_200_000, 2_800_000]])
        self.assertEqual({p["state"] for p in actual["top_paste_targets"].values()}, {"AMBIGUOUS"})
        edge = self.observe(gtp(), gko(), [["R1.1", 2_400_000, 2_700_000]])
        self.assertEqual(edge["top_paste_targets"]["R1.1"]["state"], "AMBIGUOUS")

    def test_missing_and_empty_layers_cannot_be_interpreted_as_missing_pad(self):
        actual = self.observe(None, gko([]))
        self.assertEqual(actual["layers"]["GTP"]["state"], "NOT_EXPORTED")
        self.assertEqual(actual["layers"]["GKO"]["state"], "EMPTY")
        self.assertEqual(actual["top_paste_targets"]["R1.1"]["state"], "UNKNOWN")
        filtered = self.observe(gtp(ring=[], selectors="Pad,BoardOutline"), gko())
        self.assertEqual(filtered["layers"]["GTP"]["region_count"], 0)
        self.assertEqual(filtered["top_paste_targets"]["R1.1"]["state"], "UNOBSERVED")

    def test_late_clear_or_unknown_statement_does_not_leave_old_positive(self):
        for cmd in ("%LPC*%", "G02X2100000Y2000000I1000J0D01*"):
            with self.subTest(cmd=cmd):
                actual = self.observe(gtp(cmd), gko())
                self.assertEqual(actual["layers"]["GTP"]["state"], "UNINTERPRETABLE")
                self.assertEqual(actual["top_paste_targets"]["R1.1"]["state"], "UNKNOWN")

    def test_conflicting_role_or_view_comments_are_not_ignored(self):
        for alternative in (b"G04 Layer: BottomPasteMaskLayer*", b"G04 Scale: 100 percent, Rotated: No, Reflected: Yes*"):
            with self.subTest(alternative=alternative):
                raw = gtp().replace(b'M02*', alternative + b'\nM02*')
                actual = self.observe(raw, gko())
                self.assertEqual(actual["layers"]["GTP"]["state"], "UNINTERPRETABLE")
                self.assertEqual(actual["state"], "HOLD")

    def test_self_crossing_or_open_positive_ring_is_uninterpretable(self):
        for points in (RING[:-1], [RING[i] for i in (0, 1, 5, 2, 0)]):
            with self.subTest(points=points):
                actual = self.observe(gtp(ring=points), gko())
                self.assertEqual(actual["layers"]["GTP"]["state"], "UNINTERPRETABLE")

    def test_outline_dimension_tolerance_does_not_fill_real_endpoint_gap(self):
        broken = stream("BoardOutlineLayer", ["G54D11*", point(FRAME[0], 2), point(FRAME[1], 1),
                        point((0, 4_000_000), 2), *(point(p, 1) for p in FRAME[2:])])
        actual = self.observe(gtp(), broken)
        self.assertEqual(actual["layers"]["GKO"]["state"], "MISMATCH")
        self.assertEqual(actual["state"], "HOLD")

    def test_registrations_require_unique_flash_controls(self):
        translated = [[ref, x-2_000, y] for ref, x, y in ANCHORS]
        for paste in (gtp(anchors=translated), gtp(point((800_000, 800_000), 3))):
            with self.subTest(paste=paste):
                actual = self.observe(paste, gko())
                self.assertEqual(actual["layers"]["GTP"]["state"], "UNREGISTERED")
                self.assertEqual(actual["top_paste_targets"]["R1.1"]["state"], "UNKNOWN")

    def test_cannot_substitute_board_or_choose_one_of_two_gko_members(self):
        points = [["R1.1", 2_100_000, 2_700_000]]
        raw = package(("a.GTP", gtp()), ("a.GKO", gko()))
        with self.assertRaisesRegex(ValueError, "do not match"):
            cam_artwork.inspect(raw, PCB + b"later", expectation(raw, points))
        dupe = package(("a.GTP", gtp()), ("a.GKO", gko()), ("b.GKO", gko()))
        with self.assertRaisesRegex(ValueError, "duplicate.*GKO"):
            cam_artwork.inspect(dupe, PCB, expectation(dupe, points))

    def test_malformed_deflate_is_a_bounded_input_error(self):
        buffer = BytesIO()
        with ZipFile(buffer, "w", compression=ZIP_DEFLATED) as z:
            z.writestr("a.GTP", gtp())
            z.writestr("a.GKO", gko())
        data = bytearray(buffer.getvalue())
        name_len, extra_len = struct.unpack_from("<HH", data, 26)
        first_deflate_byte = 30 + name_len + extra_len
        data[first_deflate_byte] = (data[first_deflate_byte] & 0b11111000) | 0b111  # reserved DEFLATE block type
        raw = bytes(data)
        with self.assertRaisesRegex(ValueError, "unreadable Gerber ZIP"):
            cam_artwork.inspect(raw, PCB, expectation(raw, [["R1.1", 2_100_000, 2_700_000]]))


if __name__ == "__main__":
    unittest.main()
