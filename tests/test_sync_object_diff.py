"""Independent synthetic fixtures for all-object sync attribution, not EDA data."""
import copy
import json
import unittest

from forgepcb.board_netlists import BoardPair
from forgepcb.sync_review import Export, ObjectCoverage, RoleCoverage, ObjectDetailQuery, review_value_sync
from test_sync_review_portable import (PROJECT, UID, PEER, OLD, NEW, enet, inputs,
                                       digest, wire, raw_json, NEAR_A, NEAR_B)

THIRD = "synthetic-third"
ADDED = "synthetic-added"
REPLACEMENT = "synthetic-replacement"


def complete():
    return ObjectCoverage(*(RoleCoverage(True, True, True, True, f"fixture-cut-{i}")
                            for i in range(4)))


class FullObjectSyncTests(unittest.TestCase):
    def setUp(self):
        self.pin, _, self.members = inputs()
        self.sch = enet(NEW, "schematic")
        self.before = enet(OLD, "pcb")
        self.after = enet(NEW, "pcb")
        for side in (self.sch, self.before, self.after):
            third = copy.deepcopy(side["components"][PEER])
            third["props"].update({"Unique ID": THIRD, "Designator": "R3", "Value": "22000"})
            side["components"][THIRD] = third

    def export(self, sch, pcb, session):
        originals = tuple(item if type(item) is bytes else wire(item) for item in (sch, pcb))
        reg = BoardPair(self.pin, session, PROJECT, *map(digest, originals))
        return Export(reg, self.members.copy(), session, originals)

    def call(self, *, coverage=None, before=None, after=None, sch_before=None, sch_after=None,
             selected=None, limit=8, detail=None):
        a = self.export(self.sch if sch_before is None else sch_before,
                        self.before if before is None else before, "fixture-before")
        b = self.export(self.sch if sch_after is None else sch_after,
                        self.after if after is None else after, "fixture-after")
        return review_value_sync(a, b, requested=self.pin.request, uid=UID, previous=OLD,
                                 expected=NEW, object_coverage=coverage, protected_uids=selected,
                                 limit=limit, object_detail=detail)

    def report(self, **kwargs):
        result = self.call(**kwargs)
        ob = result["object_review"]
        self.assertFalse(ob["engineering_approval"])
        self.assertFalse(ob["authorizes_write"])
        self.assertFalse(ob["authorizes_dispatch"])
        self.assertFalse(ob["authorizes_release"])
        return ob

    def test_complete_scope_and_target_only(self):
        result = self.report(coverage=complete())
        self.assertEqual((result["status"], result["coverage"], result["target_value_state"]),
                         ("REFERENCE_ONLY", "DECLARED_COMPLETE", "MATCH"))
        self.assertEqual(result["protection"]["all_observed_uids"], sorted([UID, PEER, THIRD]))
        self.assertEqual(result["counts"]["requested_changes"], 1)
        self.assertEqual(result["counts"]["unexpected_changes"], 0)
        self.assertEqual(result["counts"]["historical_differences"], 0)
        self.assertEqual(result["changes"][0]["origin"], "REQUESTED_VALUE_ALIGNMENT")
        self.assertEqual(result["coverage_attestation"], "DECLARATION_ONLY")
        for key, v in result["role_coverage"].items():
            self.assertTrue(v["registered"]["export_sha256"])
            self.assertTrue(v["source"])
        self.assertNotIn("object_review", self.call())  # byte-compatible literal entry remains explicit

    def test_all_objects_not_preview_or_selected_saved_roster(self):
        self.after["components"][THIRD]["props"]["Channel ID"] = "unexpected-third"
        result = self.report(coverage=complete(), limit=0)
        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(result["changes"], [])
        first = result["first_hard"]
        self.assertEqual((first["uid"], first["field"], first["change"]),
                         (THIRD, "Channel ID", "MODIFIED"))
        page = self.report(coverage=complete(), limit=0, detail=ObjectDetailQuery("changes", 0, 2))
        hard = [x for x in page["detail_page"]["rows"] if x["classification"] == "UNREQUESTED"]
        self.assertEqual([(x["uid"], x["field"], x["change"]) for x in hard],
                         [(THIRD, "Channel ID", "MODIFIED")])
        self.assertEqual(result["counts"]["unexpected_changes"], 1)

    def test_historical_difference_retained_and_incidentally_resolved(self):
        self.sch["components"][PEER]["props"]["Value"] = "6800"
        self.sch["components"][THIRD]["props"]["Value"] = "33000"
        self.after["components"][THIRD]["props"]["Value"] = "33000"
        r = self.report(coverage=complete())
        rows = {(x["uid"], x.get("field")): x for x in r["historical_differences"]}
        self.assertEqual(rows[(PEER, "Value")]["classification"], "HISTORICAL_DIFFERENCE_UNCHANGED")
        self.assertEqual(rows[(THIRD, "Value")]["classification"], "HISTORICAL_DIFFERENCE_RESOLVED")
        self.assertIn({"state": "PRESENT", "kind": "string", "value": "33000"},
                      rows[(THIRD, "Value")]["cells"].values())
        change = next(x for x in r["changes"] if x["uid"] == THIRD and x.get("field") == "Value")
        self.assertEqual((change["classification"], change["origin"]),
                         ("UNREQUESTED", "HISTORICAL_DIFFERENCE_RESOLVED"))
        self.assertEqual(r["status"], "BLOCKED")

    def test_same_designator_replacement_and_add_remove(self):
        replaced = self.after["components"].pop(PEER)
        replaced["props"]["Unique ID"] = REPLACEMENT
        self.after["components"][REPLACEMENT] = replaced
        self.after["components"].pop(THIRD)
        added = copy.deepcopy(self.after["components"][UID])
        added["props"].update({"Unique ID": ADDED, "Designator": "R4"})
        self.after["components"][ADDED] = added
        r = self.report(coverage=complete())
        mem = {(x["uid"], x["change"]) for x in r["changes"] if x["domain"] == "inventory"}
        self.assertEqual(mem, {(PEER, "REMOVED"), (REPLACEMENT, "ADDED"),
                              (THIRD, "REMOVED"), (ADDED, "ADDED")})
        self.assertEqual(r["reference_uid_changes"], [
            {"side": "pcb", "reference": "R2", "before_uid": PEER, "after_uid": REPLACEMENT,
             "classification": "OBSERVED_UID_CHANGED", "inventory_complete": True}])
        self.assertEqual(r["status"], "BLOCKED")

    def test_same_uid_binding_rebuild_is_not_member_replacement(self):
        for p in (self.sch, self.before, self.after):
            p["components"][PEER]["props"].update({"Device": "device-old", "Primitive ID": "p-old"})
        self.after["components"][PEER]["props"].update(
            {"Device": "device-new", "Footprint": "fixture-0805", "Primitive ID": "p-new"})
        r = self.report(coverage=complete())
        m = [x for x in r["changes"] if x["uid"] == PEER]
        self.assertEqual({x["field"] for x in m if x["identity_binding_changed"]},
                         {"Device", "Footprint", "Primitive ID"})
        self.assertEqual(r["reference_uid_changes"], [])
        self.assertEqual(r["identity_scope"], "OBSERVED_LITERAL_BINDINGS_ONLY")

    def test_incomplete_capture_preserves_hard_and_does_not_invent_missing(self):
        self.after["components"][THIRD]["props"]["Value"] = "33000"
        self.after["components"][PEER]["props"]["NotOriginallyCaptured"] = "new literal"
        self.after["components"].pop(UID)  # omitted target, not known deletion on incomplete cut
        cov = ObjectCoverage(RoleCoverage(), complete().before_pcb, complete().after_schematic,
                             RoleCoverage(False, False, True, True, "partial-after-pcb"))
        r = self.report(coverage=cov)
        self.assertEqual((r["status"], r["coverage"], r["target_value_state"]),
                         ("BLOCKED", "INCOMPLETE", "UNVERIFIED"))
        hard = [x for x in r["changes"] if x["classification"] == "UNREQUESTED"]
        self.assertEqual([(x["uid"], x["field"], x["origin"]) for x in hard],
                         [(PEER, "NotOriginallyCaptured", "UNKNOWN_SOURCE"),
                          (THIRD, "Value", "NEW_LITERAL_DIFFERENCE")])
        # Before PCB properties complete, so absence then existence is a real literal addition.
        # In the reverse direction, absence at incomplete after is not proof of removal.
        self.assertFalse(any(x["uid"] == UID and x["domain"] == "inventory" for x in hard))
        self.assertTrue(any(x["uid"] == UID and x["domain"] == "inventory" for x in r["unknown"]))

    def test_unknown_origin_and_unknown_omission_are_separate(self):
        self.sch["components"][THIRD]["props"].pop("Value")
        self.after["components"][THIRD]["props"]["Value"] = "33000"
        self.after["components"][PEER]["props"].pop("Channel ID")
        cov = ObjectCoverage(RoleCoverage(), complete().before_pcb, complete().after_schematic,
                             RoleCoverage(True, False, True, True, "partial-after-fields"))
        r = self.report(coverage=cov)
        hard = [x for x in r["changes"] if x["classification"] == "UNREQUESTED"]
        self.assertEqual([(x["uid"], x["field"], x["origin"]) for x in hard],
                         [(THIRD, "Value", "UNKNOWN_SOURCE")])
        self.assertTrue(any(x["uid"] == PEER and x.get("field") == "Channel ID" for x in r["unknown"]))
        self.assertEqual(r["status"], "BLOCKED")

    def test_captured_omission_delta_blocks_without_inventing_object_addition(self):
        self.after["components"][THIRD]["props"]["NewLiteral"] = "observed"
        r = self.report(coverage=ObjectCoverage())
        self.assertEqual((r["status"], r["coverage"]), ("BLOCKED", "INCOMPLETE"))
        self.assertEqual(r["counts"]["unexpected_changes"], 0)
        self.assertEqual(r["counts"]["literal_only_differences"], 1)
        observed = r["observed_literal_only_differences"][0]
        self.assertEqual((observed["uid"], observed["field"], observed["object_change"]),
                         (THIRD, "NewLiteral", "UNVERIFIED"))
        self.assertEqual(observed["before"], {"state": "ABSENT_FROM_CAPTURE"})
        self.assertEqual(observed["after"]["value"], "observed")

    def test_partial_coverage_without_hard_observations_is_unverified(self):
        r = self.report(coverage=ObjectCoverage())
        self.assertEqual((r["status"], r["coverage"]), ("UNVERIFIED", "INCOMPLETE"))
        self.assertTrue(r["incomplete_roles"])
        self.assertEqual(r["counts"]["unexpected_changes"], 0)

    def test_literal_pin_labels_and_unknown_pin_omission(self):
        self.after["components"][THIRD]["pinInfoMap"]["01"]["net"] = "new-net"
        del self.after["components"][PEER]["pinInfoMap"]["01"]
        cov = ObjectCoverage(complete().before_schematic, complete().before_pcb,
                             complete().after_schematic,
                             RoleCoverage(True, True, False, True, "incomplete-pins"))
        r = self.report(coverage=cov)
        rows = [x for x in r["changes"] if x["domain"] == "pins"]
        self.assertEqual([(x["uid"], x["field"]) for x in rows], [(THIRD, "01")])
        self.assertTrue(any(x["uid"] == PEER and x.get("field") == "01" for x in r["unknown"]))
        self.assertEqual(r["status"], "BLOCKED")

    def test_absent_empty_null_and_numeric_literals_preserved(self):
        for field, before, after in (("Supplier Part", None, ""),
                                    ("Another", "", None)):
            self.before["components"][PEER]["props"][field] = before
            self.after["components"][PEER]["props"][field] = after
        self.after["components"][PEER]["props"].pop("Channel ID")
        self.after["components"][PEER]["props"]["NewNull"] = None
        a = raw_json(self.before, self.before["components"][PEER]["props"], "Precision", NEAR_A)
        b = raw_json(self.after, self.after["components"][PEER]["props"], "Precision", NEAR_B)
        r = self.report(coverage=complete(), before=a, after=b)
        rows = {x["field"]:x for x in r["changes"] if x["uid"] == PEER}
        self.assertEqual(rows["Supplier Part"]["before"]["kind"], "null")
        self.assertEqual(rows["Supplier Part"]["after"]["value"], "")
        self.assertEqual(rows["Channel ID"]["after"]["state"], "ABSENT")
        self.assertEqual(rows["NewNull"]["before"]["state"], "ABSENT")
        self.assertEqual(rows["Precision"]["before"]["literal"], NEAR_A.decode())
        self.assertEqual(rows["Precision"]["after"]["literal"], NEAR_B.decode())
        json.dumps(r, allow_nan=False)

    def test_true_missing_target_remains_visible_and_legacy_contract_unchanged(self):
        self.after["components"].pop(UID)
        r = self.report(coverage=complete())
        self.assertEqual((r["status"], r["target_value_state"]), ("BLOCKED", "MISMATCH"))
        self.assertTrue(any(x["uid"] == UID and x["change"] == "REMOVED" for x in r["changes"]))
        with self.assertRaisesRegex(ValueError, "target UID missing"):
            self.call()

    def test_product_protected_paste_entry_exposes_object_review_without_claiming_coverage(self):
        r = self.call(selected=(PEER,))
        self.assertIn("paste_review", r)
        self.assertIn("object_review", r)
        self.assertEqual(r["object_review"]["protection"]["selected_saved_uids"], [PEER])
        self.assertEqual(r["object_review"]["coverage"], "INCOMPLETE")
        self.assertEqual(r["object_review"]["status"], "UNVERIFIED")
        self.assertEqual((r["object_disposition"],r["object_scope"]),("WITHHELD","NOT_ACCEPTED"))
        self.assertEqual(r["value_review"], self.call())

    def test_protected_default_missing_target_preserves_independent_hard_third(self):
        self.after["components"].pop(UID)
        self.after["components"][THIRD]["props"]["Value"] = "33000"
        default = self.call(selected=(PEER, UID), limit=0)
        explicit = self.call(selected=(PEER, UID), coverage=ObjectCoverage(), limit=0)
        self.assertEqual(default, explicit)
        self.assertEqual(default["status"], "BLOCKED")
        self.assertIn("target_uid_missing", default["value_review"]["reasons"])
        observed = default["object_review"]
        self.assertEqual((observed["status"], observed["target_value_state"], observed["coverage"]),
                         ("BLOCKED", "UNVERIFIED", "INCOMPLETE"))
        first = observed["first_hard"]
        self.assertEqual((first["uid"], first["field"], first["before"]["value"], first["after"]["value"]),
                         (THIRD, "Value", "22000", "33000"))
        self.assertEqual(observed["changes"], [])
        hard_page = self.call(selected=(PEER, UID), limit=0, detail=ObjectDetailQuery("changes", 0, 8))["object_review"]
        hard = [x for x in hard_page["detail_page"]["rows"] if x["classification"] == "UNREQUESTED"]
        self.assertEqual([(x["uid"], x["field"], x["before"]["value"], x["after"]["value"])
                          for x in hard], [(THIRD, "Value", "22000", "33000")])
        self.assertFalse(any(x["uid"] == UID and x["domain"] == "inventory" for x in hard))
        literal_page = self.call(selected=(PEER, UID), limit=0,
                                 detail=ObjectDetailQuery("observed_literal_only_differences"))["object_review"]
        self.assertTrue(any(x["uid"] == UID and x["domain"] == "inventory" and x["object_change"] == "UNVERIFIED"
                            for x in literal_page["detail_page"]["rows"]))
        self.assertIn("selected_saved_paste_unverified", default["blockers"])
        self.assertFalse(default["authorizes_write"] or observed["authorizes_write"])
        with self.assertRaisesRegex(ValueError, "target UID missing"):
            self.call(limit=0)

    def test_existing_review_delivery_keeps_object_diagnostics_from_same_registered_pair(self):
        from test_targeted_same_read_r5 import SameRead
        from forgepcb.targeted_persistence import sync_handoff

        fixture = SameRead()
        result = fixture.s.run(review_value=lambda req: sync_handoff.review(req, fixture.held))
        product = result["product_value_sync_review"]
        self.assertEqual(product["status"], "BLOCKED")
        self.assertEqual(product["object_disposition"], "BLOCKED")
        self.assertIn("object_review", product)
        objects = product["object_review"]
        self.assertEqual(objects["coverage"], "INCOMPLETE")
        self.assertEqual(objects["status"], "BLOCKED")
        # This existing synthetic consumer has no independent coverage source.
        # Raw addition is directly observed, while actual object mutation is not.
        self.assertEqual(objects["counts"]["unexpected_changes"], 0)
        self.assertGreater(objects["counts"]["literal_only_differences"], 0)
        self.assertTrue(all(x["object_change"] == "UNVERIFIED"
                            for x in objects["observed_literal_only_differences"]))
        self.assertFalse(objects["authorizes_write"])

    def _quiet_add(self, extras):
        for n in range(extras):
            uid = f"quiet-{n:03d}"
            for side in (self.sch, self.before, self.after):
                row = copy.deepcopy(side["components"][PEER])
                row["props"].update({"Unique ID": uid, "Designator": f"RQ{n:03d}"})
                side["components"][uid] = row

    def test_full_counts_hard_priority_bounded_default_and_zero_and_pages(self):
        self.after["components"][THIRD]["props"]["Value"] = "33000"
        small_zero = self.call(selected=(PEER,), limit=0)["object_review"]
        small_default = self.call(selected=(PEER,))["object_review"]
        self._quiet_add(60)
        large_zero = self.call(selected=(PEER,), limit=0)["object_review"]
        large_default = self.call(selected=(PEER,))["object_review"]
        large_two = self.call(selected=(PEER,), limit=2)["object_review"]
        self.assertEqual(small_zero["counts"]["objects"], 3)
        self.assertEqual(large_zero["counts"]["objects"], 63)
        self.assertEqual(small_zero["first_hard"], large_zero["first_hard"])
        for r in (small_zero, small_default, large_zero, large_default, large_two):
            self.assertEqual((r["status"], r["coverage"], r["counts"]["unexpected_changes"]),
                             ("BLOCKED", "INCOMPLETE", 1))
            self.assertEqual((r["first_hard"]["uid"], r["first_hard"]["field"]), (THIRD, "Value"))
            d = r["detail_preview"]
            self.assertLessEqual(d["returned"], d["limit"])
            self.assertEqual(d["returned"], sum(len(r[k]) for k in d["categories"]))
            self.assertEqual(d["omitted"], sum(v["omitted"] for v in d["categories"].values()))
            self.assertTrue(all(v["total"] == v["returned"] + v["omitted"]
                                and v["returned"] == len(r[k]) for k,v in d["categories"].items()))
            self.assertEqual(r["protection"]["all_observed_uids_omitted"],
                             r["counts"]["objects"]-len(r["objects"]))
        self.assertEqual(large_zero["detail_preview"]["returned"], 0)
        self.assertEqual(large_two["changes"][0]["classification"], "UNREQUESTED")
        full = []
        for offset in range(0,63,16):
            page = self.call(selected=(PEER,), limit=0,
                             detail=ObjectDetailQuery("objects", offset, 16))["object_review"]
            self.assertEqual(page["counts"], large_zero["counts"])
            rows = page["detail_page"]
            self.assertLessEqual(rows["returned"],16)
            self.assertEqual(rows["total"],63)
            self.assertEqual(rows["omitted_before"]+rows["returned"]+rows["omitted_after"],63)
            full.extend(r["uid"] for r in rows["rows"])
        self.assertEqual(full, sorted(self.sch["components"]))
        self.assertLess(abs(len(wire(small_zero))-len(wire(large_zero))),64)
        self.assertLess(abs(len(wire(small_default))-len(wire(large_default))),2500)

    def test_object_gate_blocks_purely_incomplete_without_rewriting_legacy(self):
        legacy = self.call()
        declared = self.call(coverage=complete())
        unknown = self.call(coverage=ObjectCoverage(), limit=0)
        self.assertEqual(legacy["status"], "REFERENCE_ONLY")
        self.assertEqual(declared["status"], "REFERENCE_ONLY")
        self.assertEqual((unknown["status"], unknown["object_review"]["status"]),
                         ("BLOCKED", "UNVERIFIED"))
        self.assertEqual(unknown["reasons"][0], "object_review_unverified")
        self.assertIsNone(unknown["object_review"]["first_hard"])
        self.assertEqual(unknown["object_review"]["counts"]["unexpected_changes"],0)

    def test_hard_rows_first_oversized_cell_preview_and_explicit_query_validation(self):
        self.after["components"][THIRD]["props"]["LargeLiteral"] = "X"*10000
        r = self.call(coverage=complete(), limit=1)
        ob = r["object_review"]
        self.assertEqual((r["status"], r["object_disposition"]), ("BLOCKED", "BLOCKED"))
        self.assertIn("unrequested_properties",r["reasons"])
        self.assertEqual(ob["first_hard"]["uid"], THIRD)
        self.assertEqual(ob["first_hard"]["field"], "LargeLiteral")
        self.assertEqual(ob["first_hard"]["after"]["state"], "DETAIL_WITHHELD")
        self.assertGreater(ob["first_hard"]["after"]["json_bytes"],2048)
        self.assertEqual(ob["changes"][0]["after"],ob["first_hard"]["after"])
        self.assertEqual(ob["detail_preview"]["returned"],1)
        with self.assertRaises(ValueError):
            ObjectDetailQuery("objects",0,33)
        with self.assertRaises(ValueError):
            ObjectDetailQuery("other",0,1)
        with self.assertRaises(ValueError):
            self.call(detail=ObjectDetailQuery("objects"))

    def test_reject_invented_source_declaration_shape(self):
        with self.assertRaises(ValueError):
            RoleCoverage(inventory=True)
        with self.assertRaises(ValueError):
            RoleCoverage(inventory=1, source="fixture")
        with self.assertRaises(ValueError):
            self.call(coverage={"before_pcb": True})
