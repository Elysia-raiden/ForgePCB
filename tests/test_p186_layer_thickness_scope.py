"""P186: the existing layer-stack reader and exact scope-rejection projection."""
import unittest
from unittest.mock import patch
from forgepcb import native_file_consumers as consumers
from forgepcb import native_file_geometry as geometry

class LayerThicknessScopeProjectionTests(unittest.TestCase):
    def report(self, *issues):
        return dict(record_coverage=dict(state="UNVERIFIED", items=[]),
                    thickness_basis=dict(state="UNVERIFIED", reason="independent_thickness_unit_unverified"),
                    independent_constraints=dict(state="UNVERIFIED",
                        reason="independent_same_version_stackup_specification_missing"),
                    issues=list(issues))

    def test_submitted_scope_refusal_suppresses_only_derived_editor_reason(self):
        s=object()
        generic=dict(code="saved_stackup_editor_unverified", locator="owned.epcb2")
        expected=self.report(dict(code="layer_thickness_evidence_scope_unverified", input="evidence"))
        expected["issues"]=tuple(expected["issues"])
        with patch.object(consumers, "_held_scope", side_effect=ValueError("mismatch")), patch.object(
                geometry, "read_stackup", return_value=self.report(generic)) as reader:
            self.assertEqual(consumers.project_stackup(s, raw=b"rejected input"), expected)
            reader.assert_called_once_with(s)

    def test_truly_omitted_evidence_retains_original_editor_reason(self):
        s=object()
        original=self.report(dict(code="saved_stackup_editor_unverified", locator="owned.epcb2"))
        with patch.object(consumers, "_held_scope", side_effect=ValueError("missing")), patch.object(
                geometry, "read_stackup", return_value=original) as reader:
            self.assertIs(consumers.project_stackup(s, raw=None), original)
            self.assertEqual(original["issues"][0]["code"], "saved_stackup_editor_unverified")
            reader.assert_called_once_with(s)

    def test_actual_other_identity_or_native_row_reason_untouched(self):
        s=object()
        for items in ((dict(code="saved_stackup_file_cut_unverified",locator="owned.epcb2"),),
                      (dict(code="invalid_layer_thickness_value",native_layer="2",locator="owned.epcb2:41"),),
                      (dict(code="saved_stackup_editor_unverified",locator="owned.epcb2"),
                       dict(code="missing_layer_thickness",native_layer="2",locator="owned.epcb2:41"))):
            with self.subTest(items=items), patch.object(consumers,"_held_scope",side_effect=ValueError("mismatch")), patch.object(
                    geometry,"read_stackup",return_value=self.report(*items)):
                out=consumers.project_stackup(s,raw=b"rejected")
                self.assertEqual(out["issues"][0],dict(code="layer_thickness_evidence_scope_unverified", input="evidence"))
                self.assertEqual(out["issues"][1:],items)

    def test_same_cut_editor_forwarded_without_suppression(self):
        s=object()
        for editor in ("4.1.128","unsupported editor"):
            original=self.report(dict(code="saved_stackup_editor_unverified",locator="owned.epcb2"))
            with self.subTest(editor=editor), patch.object(consumers,"_held_scope",return_value=(object(),{"editor":editor})), patch.object(
                    geometry,"read_stackup",return_value=original) as reader:
                self.assertIs(consumers.project_stackup(s,raw=b"bound"),original)
                reader.assert_called_once_with(s,editor=editor)
