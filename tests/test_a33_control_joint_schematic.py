"""The optional read-only control service compares the same original two pages."""
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from forgepcb import control, native_schematic_geometry as geometry, terminals
import test_a33_bound_schematic_geometry as authored
from test_schematic_readability_flow import CIRCUIT, TIPS, Coupon


class A33ControlJointSchematicTests(TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(TemporaryDirectory()))

    def joint(self, coupon, supplied, *, reverse=False):
        bindings = authored._BINDINGS[::-1] if reverse else authored._BINDINGS
        pinned = {item.path: item.sha256 for item in supplied.pages}
        read = Path.open
        opened = []

        def once(path, *args, **kw):
            opened.append(path)
            return read(path, *args, **kw)

        with (patch.object(Path, "open", new=once),
              patch.object(terminals, "read_bound_pages", wraps=terminals.read_bound_pages) as reader,
              patch.object(terminals, "verify_bound_pages", wraps=terminals.verify_bound_pages) as verify,
              patch.object(geometry, "project", wraps=geometry.project) as geom):
            result = control.review_saved_pages(coupon.root, bindings, CIRCUIT, TIPS,
                                                native_sha256=pinned, geometry_input=supplied)
        reader.assert_called_once()
        verify.assert_called_once()
        geom.assert_called_once()
        self.assertIs(verify.call_args.args[0], geom.call_args.args[0])
        self.assertCountEqual(opened, coupon.paths)
        return result

    def test_real_coupon_long_and_page_two_gap_share_one_capture_under_both_orders(self):
        for broken in (False, True):
            with self.subTest(broken=broken):
                revision = "joint-gap" if broken else "joint-long"
                coupon = Coupon(self.root, revision, long_leads=not broken,
                                feedback_gap=broken, feedback_page=2)
                before = coupon.state()
                supplied = authored.retained(revision, authored._SHORT if broken else authored._LONG,
                                             authored._BROKEN if broken else authored._RETURN)
                result = self.joint(coupon, supplied)
                self.assertEqual(result, self.joint(coupon, supplied, reverse=True))
                self.assertEqual(coupon.state(), before)
                self.assertEqual((result["saved_pin_pose"], result["reopened_connectivity"], result["visual_state"]),
                                 ("UNKNOWN", "UNKNOWN", "UNKNOWN"))
                self.assertEqual(result["declaration_project_revision"], "UNVERIFIED")
                self.assertEqual(result["geometry"]["state"], "FAIL")
                findings = result["geometry"]["findings"]
                if broken:
                    self.assertEqual(result["ports"]["status"], "REFUSED")
                    self.assertIn("第 2 页 U22.F", result["ports"]["diagnostic"])
                    finding, = findings["items"]
                    self.assertEqual(finding["rule"], "SCHEM.GEOM.TRACE_GAP")
                    self.assertEqual(finding["sources"][0]["line"], 15)
                    self.assertEqual(finding["sources"][0]["path"], coupon.paths[1].name)
                    pinned = {item.path: item.sha256 for item in supplied.pages}
                    with self.assertRaisesRegex(ValueError, "第 2 页 U22.F"):
                        control.validate_saved_pages(coupon.root, authored._BINDINGS, CIRCUIT, TIPS,
                                                     native_sha256=pinned)
                else:
                    self.assertEqual(result["ports"], dict(status="PASS", ends=6, nets=3, sheets=2))
                    self.assertEqual((findings["total"], findings["omitted"]), (2, 0))
                    self.assertEqual({row["margin"] for row in findings["items"]}, {-12700000})
                    renamed = replace(supplied, project="a-project-label-never-certified",
                                      revision="a-revision-label-never-certified")
                    renamed_output = self.joint(coupon, renamed)
                    self.assertEqual(renamed_output, result)
                    self.assertNotIn("never-certified", json.dumps(renamed_output))

    def test_current_saved_symbol_move_does_not_claim_pose_or_use_stale_geometry(self):
        coupon = Coupon(self.root, "symbol-moved")
        page = coupon.paths[0]
        old = page.read_bytes()
        self.assertIn(b'"x":170', old)
        page.write_bytes(old.replace(b'"x":170', b'"x":171', 1))
        pinned = {page.name: sha256(page.read_bytes()).hexdigest(), coupon.paths[1].name: authored._RETURN}
        result = control.review_saved_pages(coupon.root, authored._BINDINGS, CIRCUIT, TIPS,
                                            native_sha256=pinned, geometry_input=authored.retained("older"))
        self.assertEqual(result["ports"], dict(status="PASS", ends=6, nets=3, sheets=2))
        self.assertEqual((result["saved_pin_pose"], result["reopened_connectivity"], result["visual_state"]),
                         ("UNKNOWN", "UNKNOWN", "UNKNOWN"))
        self.assertEqual(result["geometry"]["state"], "UNKNOWN")
        self.assertIn("GEOMETRY_DECLARATION_CUT_UNVERIFIED",
                      {gap["code"] for gap in result["geometry"]["gaps"]["items"]})
        with patch.object(geometry, "project", side_effect=AssertionError("unrequested geometry")):
            strict = control.validate_saved_pages(coupon.root, authored._BINDINGS, CIRCUIT, TIPS,
                                                  native_sha256=pinned)
            plain = control.review_saved_pages(coupon.root, authored._BINDINGS, CIRCUIT, TIPS,
                                               native_sha256=pinned)
        self.assertEqual(strict, {"ports": result["ports"]})
        self.assertNotIn("geometry", plain)
