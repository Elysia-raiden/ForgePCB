import unittest
from types import SimpleNamespace

from forgepcb import native_file_strict as strict


class FootprintLocatorProjectionTests(unittest.TestCase):
    def compare(self, *rows):
        report = SimpleNamespace(
            state="OBSERVED", identity_state="MATCH",
            consumers={"endpoints": {"assembly": {
                "saved_comparison": {"state": "MISMATCH", "issues": rows}}}})
        return strict._assembly_compare(report)

    def row(self, reason="saved_footprint_name_mismatch", state="MISMATCH",
            related="saved.epcb2:29", **extra):
        return dict(state=state, reason=reason, locator="intent.json#/parts/2/footprint/name",
                    uid="test-uid-164", designator="K19", number=None,
                    related_locator=related, next_action="retain_same_cut", **extra)

    def test_bound_hard_footprint_source_is_projected(self):
        result = self.compare(self.row())
        self.assertEqual(result, {
            "state": "MISMATCH", "total": 1, "omitted": 0,
            "by_state": {"MISMATCH": 1, "UNVERIFIED": 0, "MATCH": 0},
            "issues": [{"state": "MISMATCH", "reason": "saved_footprint_name_mismatch",
                        "input": "assembly_intent", "file": "intent.json#/parts/2/footprint/name",
                        "object_id": "test-uid-164", "object_ref": "K19", "pin": None,
                        "next_step": "retain_same_cut", "related_locator": "saved.epcb2:29"}]})

    def test_bounded_existing_projection(self):
        exact = "s" * 226 + ":123"
        self.assertEqual(len(exact), 230)
        self.assertEqual(self.compare(self.row(related=exact))["issues"][0]["related_locator"], exact)
        for value in (None, "", 9, False, {"path": "saved.epcb2"}, "bad\nline", "s" * 231):
            with self.subTest(value=value):
                row = self.compare(self.row(related=value))["issues"][0]
                self.assertNotIn("related_locator", row)
                self.assertEqual(row["state"], "MISMATCH")
        missing = self.row()
        del missing["related_locator"]
        self.assertNotIn("related_locator", self.compare(missing)["issues"][0])

    def test_not_a_general_locator_projection(self):
        for reason, state in (("other_saved_mismatch", "MISMATCH"),
                              ("saved_footprint_name_mismatch", "UNVERIFIED")):
            with self.subTest(reason=reason, state=state):
                result = self.compare(self.row(reason=reason, state=state))
                self.assertEqual(result["state"], state)
                self.assertNotIn("related_locator", result["issues"][0])
        for reason in ("missing_saved_pin", "unexpected_saved_pin"):
            with self.subTest(reason=reason):
                for state in ("UNVERIFIED", "MISMATCH"):
                    self.assertEqual(self.compare(self.row(reason=reason, state=state))["issues"][0]["related_locator"],
                                     "saved.epcb2:29")

    def test_severity_and_existing_unknown_remain(self):
        unknown = self.row(reason="other_saved_unverified", state="UNVERIFIED")
        hard = self.row()
        result = self.compare(unknown, hard)
        self.assertEqual(result["state"], "MISMATCH")
        self.assertEqual(result["total"], 2)
        self.assertEqual(result["omitted"], 0)
        self.assertEqual(result["issues"][0]["reason"], hard["reason"])
        self.assertEqual(result["issues"][0]["related_locator"], hard["related_locator"])
        self.assertEqual(result["issues"][1]["reason"], unknown["reason"])
        self.assertEqual(result["issues"][1]["state"], "UNVERIFIED")
        self.assertNotIn("related_locator", result["issues"][1])
