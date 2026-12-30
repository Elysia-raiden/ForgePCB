"""Cross-examination of R3's actual composed consumer (no side effects)."""
import unittest

import test_paste_independent as independently_frozen
from test_sync_paste_consumer import export, record
from test_sync_review_portable import UID, PEER, OLD, NEW
from forgepcb import sync_review


class NativeBoardSideAliasTests(unittest.TestCase):
    def review_variant(self, *, declare_one, layer_two):
        before = export("independent-r3-cross-before", OLD)
        after = export("independent-r3-cross-after", NEW)

        def edit(doc, head, payload):
            if doc[0] == "PCB" and head["type"] == "LAYER":
                original = independently_frozen.body(head, payload)
                if declare_one:
                    original += record("LAYER", ["LAYER", 1], {"layerType": "TOP", "use": True})
                return original + record("LAYER", ["LAYER", 2], {"layerType": layer_two, "use": True})
            return None

        variant = independently_frozen.mutate(after, edit)
        opts = dict(requested=before.registration.inventory.request, uid=UID, previous=OLD, expected=NEW)
        literal = sync_review.review_value_sync(before, variant, **opts)
        scoped = sync_review.review_value_sync(before, variant, protected_uids=(PEER,), **opts)
        self.assertEqual(scoped["value_review"], literal)
        self.assertEqual(literal["status"], "REFERENCE_ONLY")
        for key in ("engineering_approval", "authorizes_write", "authorizes_release", "authorizes_dispatch"):
            self.assertFalse(scoped[key])
        member, = scoped["paste_review"]["members"]
        return tuple(scoped["blockers"]), scoped["status"], scoped["paste_review"]["state"], member.get("reason")

    def test_standard_bottom_declaration_is_not_a_conflict(self):
        for one in (True, False):
            with self.subTest(declare_one=one):
                actual = self.review_variant(declare_one=one, layer_two="BOTTOM")
                self.assertEqual(actual, ((), "REFERENCE_ONLY", "MATCH", "same_supported_saved_apertures"))

    def test_explicit_layer_two_top_without_repeated_body_layerid_is_a_conflict(self):
        for one in (True, False):
            with self.subTest(declare_one=one):
                actual = self.review_variant(declare_one=one, layer_two="TOP")
                self.assertEqual(actual, (("selected_saved_paste_unverified",), "BLOCKED", "UNVERIFIED",
                                          "instance_top_layer_unverified"))



class ReservedLayerDeclarationTests(unittest.TestCase):
    def setUp(self):
        self.label = "r4-native-layers"
        self.before = export("r4-baseline", OLD)
        self.after = export(self.label, NEW)

    def run_cut(self, domain, change, *, owner=1, roster=(PEER,)):
        def rewrite(doc, head, body):
            target = doc[0] == "PCB" if domain == "PCB" else doc == ("FOOTPRINT", f"lib-{self.label}-{owner}")
            if target and head["type"] == "LAYER" and head["id"] == '["LAYER",7]':
                return change(head, body)
            return None
        cut = independently_frozen.mutate(self.after, rewrite)
        args = dict(requested=self.before.registration.inventory.request, uid=UID, previous=OLD, expected=NEW)
        direct = sync_review.review_value_sync(self.before, cut, **args)
        combined = sync_review.review_value_sync(self.before, cut, protected_uids=roster, **args)
        self.assertEqual(direct, combined["value_review"])
        self.assertEqual(direct["status"], "REFERENCE_ONLY")
        self.assertFalse(combined["authorizes_write"])
        return combined

    def require_unknown(self, report, reason):
        self.assertEqual(report["status"], "BLOCKED")
        self.assertEqual(report["blockers"], ["selected_saved_paste_unverified"])
        paste = report["paste_review"]
        self.assertEqual(paste["state"], "UNVERIFIED")
        self.assertEqual(paste["counts"], {"MATCH": 0, "CHANGED": 0, "UNVERIFIED": 1})
        self.assertEqual(paste.get("detail", paste["members"][0]["reason"]), reason)

    def test_canonical_copper_and_paste_with_or_without_body_layer_numbers(self):
        for domain in ("PCB", "FOOTPRINT"):
            for explicit in (True, False):
                with self.subTest(domain=domain, explicit=explicit):
                    top = {"layerType": "TOP", "use": True} | ({"layerId": 1} if explicit else {})
                    bottom = {"layerType": "BOTTOM", "use": True, "layerId": 2}
                    bot_paste = {"layerType": "BOT_PASTE_MASK", "use": True, "layerId": 8}
                    report = self.run_cut(domain, lambda h, b: (
                        independently_frozen.body(h, b | ({"layerId": 7} if explicit else {}))
                        + record("LAYER", ["LAYER", 1], top) + record("LAYER", ["LAYER", 2], bottom)
                        + record("LAYER", ["LAYER", 8], bot_paste)
                    ))
                    self.assertEqual((report["status"], report["paste_review"]["state"]),
                                     ("REFERENCE_ONLY", "MATCH"))

    def test_footprint_top_role_must_not_compete_even_without_board_copper_record(self):
        for payload in ({"layerType": "TOP", "use": True}, {"layerType": "TOP", "use": False},
                        {"layerType": "BOTTOM", "use": True, "layerId": 1}):
            with self.subTest(payload=payload):
                result = self.run_cut("FOOTPRINT", lambda h,b: independently_frozen.body(h,b)
                                      + record("LAYER", ["LAYER",2], payload))
                self.require_unknown(result, "footprint_top_layer_unverified")

    def test_wrong_layer_body_cannot_override_key_or_come_through_as_an_alias(self):
        for domain in ("PCB", "FOOTPRINT"):
            for key, payload in (
                (["LAYER",8], {"layerType":"BOT_PASTE_MASK","use":True,"layerId":"007"}),
                (["LAYER",8], {"layerType":"TOP_PASTE_MASK","use":False}),
                (["LAYER","7"], {"layerType":"BOT_PASTE_MASK","use":True}),
                (["LAYER",7,"alias"], {"layerType":"BOT_PASTE_MASK","use":True}),
            ):
                with self.subTest(domain=domain, key=key, payload=payload):
                    report = self.run_cut(domain, lambda h,b: independently_frozen.body(h,b)
                                          + record("LAYER", key, payload))
                    self.require_unknown(report, "top_paste_layer_role_ambiguous")
            for patch in ({"layerId":8}, {"layerId":"7"}, {"layerId":7.0}, {"use":False}, {"use":1}):
                with self.subTest(domain=domain, patch=patch):
                    report = self.run_cut(domain, lambda h,b: independently_frozen.body(h,b | patch))
                    self.require_unknown(report, "top_paste_layer_not_bound")

    def test_tombstoned_top_is_not_the_omitted_legacy_layer(self):
        for domain, reason in (("PCB","instance_top_layer_unverified"),
                               ("FOOTPRINT","footprint_top_layer_unverified")):
            with self.subTest(domain=domain):
                report = self.run_cut(domain, lambda h,b: independently_frozen.body(h,b)
                                      + record("LAYER", ["LAYER",1], None).replace(b"||null|", b"|||"))
                self.require_unknown(report, reason)

    def test_conflicting_footprint_for_unselected_device_does_not_expand_scope(self):
        def conflict(h,b):
            return independently_frozen.body(h,b) + record("LAYER",["LAYER",2],{"layerType":"TOP","use":True})
        clean = self.run_cut("FOOTPRINT", conflict, owner=0)
        self.assertEqual((clean["status"], clean["paste_review"]["state"]), ("REFERENCE_ONLY", "MATCH"))
        combined = self.run_cut("FOOTPRINT", conflict, owner=0, roster=(PEER, UID))
        self.assertEqual(combined["status"], "BLOCKED")
        self.assertEqual([row["state"] for row in combined["paste_review"]["members"]], ["MATCH","UNVERIFIED"])
