"""Selected saved layer contract. Portable, entirely synthetic, no service or disk fixture."""
from dataclasses import dataclass
from typing import Any
import unittest

from forgepcb import sync_review
from test_paste_independent import body, mutate
from test_sync_paste_consumer import export, record
from test_sync_review_portable import NEW, OLD, PEER, UID

LABEL = "r5-layer-contract"
PASTE_KEY = '["LAYER",7]'
TOP = {"layerType": "TOP", "use": True}
BOTTOM = {"layerType": "BOTTOM", "use": True}
TOP_PASTE = {"layerType": "TOP_PASTE_MASK", "use": True}
BOTTOM_PASTE = {"layerType": "BOT_PASTE_MASK", "use": True}


@dataclass(frozen=True)
class Declaration:
    name: str
    domain: str
    key: Any
    fields: dict
    anchor: str = PASTE_KEY
    append: bool = True


ORIGINAL_SIX = (
    Declaration("bare key one with explicit opposite face", "PCB", "1", BOTTOM),
    Declaration("signed numeric composite with opposite face", "PCB", ["LAYER", "+1"], BOTTOM),
    Declaration("decimal numeric text in conflicting body", "PCB", ["LAYER", 2], BOTTOM | {"layerId": "1.0"}),
    Declaration("bare key seven next to the true selected paste layer", "FOOTPRINT", "7", BOTTOM_PASTE),
    Declaration("board paste role explicitly claims a schematic owner", "PCB", ["LAYER", 7],
                TOP_PASTE | {"docType": "SCH_PAGE"}, append=False),
    Declaration("selected footprint paste role explicitly claims a foreign partition", "FOOTPRINT", ["LAYER", 7],
                TOP_PASTE | {"partitionId": "external-domain"}, append=False),
)


def malformed_key_families(layer):
    """Representative shapes/types, not a normalization table."""
    return (
        ("raw number header", layer),
        ("bare number text", str(layer)),
        ("missing composite member", ["LAYER"]),
        ("extra composite member", ["LAYER", layer, "other"]),
        ("wrong composite namespace", ["PAD", layer]),
        ("nested numeric component", ["LAYER", [layer]]),
        ("object numeric component", '["LAYER",{"local":' + str(layer) + "}]"),
        ("boolean numeric component", ["LAYER", True]),
        ("null numeric component", '["LAYER",null]'),
        ("fractional JSON numeric type", '["LAYER",' + str(layer) + ".0]"),
        ("zero-padded text", ["LAYER", f"00{layer}"]),
        ("signed text", ["LAYER", f" +{layer} "]),
        ("decimal text", ["LAYER", f"{layer}.0"]),
        ("exponent text", ["LAYER", f"{layer}e0"]),
        ("radix text", ["LAYER", f"0x{layer:x}"]),
        ("fullwidth text", ["LAYER", chr(0xff10 + layer)]),
    )


def numeric_body_families(layer):
    return (
        ("wrong integer", layer + 1),
        ("quantity encoded as Boolean", True),
        ("missing number represented by JSON null", None),
        ("integer-shaped float", float(layer)),
        ("decimal text", f"{layer}.0"),
        ("exponent text", f"{layer}e0"),
        ("loose signed text", f" +{layer} "),
        ("leading-zero text", f"00{layer}"),
        ("nested value", [layer]),
    )


class SelectedSavedLayerContract(unittest.TestCase):
    def setUp(self):
        self.before = export("r5-layer-before", OLD)
        self.after = export(LABEL, NEW)
        self.options = dict(requested=self.before.registration.inventory.request,
                            uid=UID, previous=OLD, expected=NEW)

    @staticmethod
    def canonical(target):
        def edit(doc, h, v):
            if doc[0] in ("PCB", "FOOTPRINT") and h["type"] == "LAYER" and h["id"] == PASTE_KEY:
                return (body(h, v)
                        + record("LAYER", ["LAYER", 1], TOP)
                        + record("LAYER", ["LAYER", 2], BOTTOM | {"layerId": 2})
                        + record("LAYER", ["LAYER", 8], BOTTOM_PASTE | {"layerId": 8}))
            return None
        return mutate(target, edit)

    @staticmethod
    def variant(target, case, *, footprint_index=1):
        def edit(doc, h, v):
            local = (doc[0] == "PCB" if case.domain == "PCB"
                     else doc == ("FOOTPRINT", f"lib-{LABEL}-{footprint_index}"))
            if not local or h["type"] != "LAYER" or h["id"] != case.anchor:
                return None
            claim = record("LAYER", case.key, case.fields)
            return (body(h, v) if case.append else b"") + claim
        after = mutate(target, edit)
        assert after.originals == target.originals  # Only the independently re-pinned saved member changes.
        return after

    def review(self, after, *, before=None, roster=(PEER,)):
        if before is None:
            before = self.before
        literal = sync_review.review_value_sync(before, after, **self.options)
        combined = sync_review.review_value_sync(before, after, protected_uids=roster, **self.options)
        self.assertEqual(literal["status"], "REFERENCE_ONLY")
        self.assertEqual(combined["value_review"], literal)
        for name in ("engineering_approval", "authorizes_write", "authorizes_dispatch", "authorizes_release"):
            self.assertIs(combined[name], False, name)
            self.assertIs(combined["paste_review"][name], False, name)
        return combined

    def require_block(self, after, *, before=None):
        result = self.review(after, before=before)
        paste = result["paste_review"]
        self.assertEqual((result["status"], paste["state"]), ("BLOCKED", "UNVERIFIED"))
        self.assertIn("selected_saved_paste_unverified", result["blockers"])
        self.assertFalse(paste["exact_geometry_comparison"])
        self.assertFalse(any(item["state"] == "MATCH" for item in paste["members"]))

    def test_six_r4_first_witnesses_remain_inside_original_roster(self):
        for candidate in ORIGINAL_SIX:
            with self.subTest(case=candidate.name):
                self.require_block(self.variant(self.after, candidate))

    def test_noncanonical_layer_keys_in_selected_board_or_bound_footprint(self):
        left,right=self.canonical(self.before),self.canonical(self.after)
        for domain in ("PCB", "FOOTPRINT"):
            for layer, opposing in ((1, BOTTOM), (7, BOTTOM_PASTE)):
                for family, key in malformed_key_families(layer):
                    with self.subTest(carrier=domain, layer=layer, family=family):
                        bad=Declaration(family,domain,key,opposing)
                        self.require_block(self.variant(right,bad),before=left)

    def test_noncanonical_types_for_an_explicit_canonical_key_cannot_be_coerced(self):
        left,right=self.canonical(self.before),self.canonical(self.after)
        for domain in ("PCB", "FOOTPRINT"):
            for layer, role in ((1, TOP), (7, TOP_PASTE)):
                for family, content in numeric_body_families(layer):
                    with self.subTest(carrier=domain, layer=layer, family=family):
                        bad=Declaration(family,domain,["LAYER",layer],role | {"layerId":content},
                                        anchor=f'["LAYER",{layer}]',append=False)
                        self.require_block(self.variant(right,bad),before=left)

    def test_competing_keys_body_number_and_role_cannot_override_saved_identity(self):
        left,right=self.canonical(self.before),self.canonical(self.after)
        for domain in ("PCB", "FOOTPRINT"):
            declarations=(
                Declaration("competing TOP without repeated body number",domain,["LAYER",3],TOP),
                Declaration("disabled competing TOP is still contradictory",domain,["LAYER",3],TOP | {"use":False}),
                Declaration("non-Top role claims the selected copper number",domain,["LAYER",3],BOTTOM | {"layerId":1}),
                Declaration("competing TOP_PASTE",domain,["LAYER",9],TOP_PASTE),
                Declaration("different paste key claims the selected paste number",domain,["LAYER",9],
                            BOTTOM_PASTE | {"layerId":7}),
                Declaration("declared TOP identity explicitly has the opposite face",domain,["LAYER",1],BOTTOM,
                            anchor='["LAYER",1]',append=False),
                Declaration("disabled selected paste",domain,["LAYER",7],TOP_PASTE | {"use":False},append=False),
                Declaration("deleted copper is not the omitted legacy layer",domain,["LAYER",1],None,
                            anchor='["LAYER",1]',append=False),
                Declaration("deleted selected paste",domain,["LAYER",7],None,append=False),
            )
            for candidate in declarations:
                with self.subTest(carrier=domain, case=candidate.name):
                    self.require_block(self.variant(right,candidate),before=left)

    def test_selected_layer_rows_cannot_borrow_ownership_from_containing_dochead(self):
        left,right=self.canonical(self.before),self.canonical(self.after)
        for domain, other in (("PCB","SCH_PAGE"),("FOOTPRINT","PCB")):
            ownership=(("docType",other),("partitionId","foreign"),("lineGroup","foreign"),
                       ("parentId","foreign"),("groupId",9),("groupID",7))
            for layer, role in ((1,TOP),(7,TOP_PASTE)):
                for field,value in ownership:
                    with self.subTest(carrier=domain,layer=layer,field=field):
                        bad=Declaration(field,domain,["LAYER",layer],role | {field:value},
                                        anchor=f'["LAYER",{layer}]',append=False)
                        self.require_block(self.variant(right,bad),before=left)

    def test_two_independently_selected_canonical_cuts_still_match(self):
        left,right=self.canonical(self.before),self.canonical(self.after)
        result=self.review(right,before=left)
        self.assertEqual((result["status"],result["paste_review"]["state"]),("REFERENCE_ONLY","MATCH"))
        self.assertEqual([r["uid"] for r in result["paste_review"]["members"]],[PEER])
        self.assertTrue(result["paste_review"]["exact_geometry_comparison"])
        for domain in ("PCB","FOOTPRINT"):
            changed= self.variant(right,Declaration("exact repeated layerId allowed",domain,["LAYER",7],
                                                    TOP_PASTE | {"layerId":7},append=False))
            with self.subTest(carrier=domain):
                report=self.review(changed,before=left)
                self.assertEqual((report["status"],report["paste_review"]["state"]),("REFERENCE_ONLY","MATCH"))

    def test_unselected_footprint_does_not_expand_gate(self):
        left,right=self.canonical(self.before),self.canonical(self.after)
        defects=(
            Declaration("foreign", "FOOTPRINT", ["LAYER",7], TOP_PASTE | {"partitionId":"external"},append=False),
            Declaration("nonnumeric key", "FOOTPRINT", ["LAYER","unknown"], BOTTOM_PASTE),
            Declaration("bare key", "FOOTPRINT", "7", BOTTOM_PASTE),
        )
        for defect in defects:
            with self.subTest(case=defect.name):
                bad=self.variant(right,defect,footprint_index=0)
                peer=self.review(bad,before=left,roster=(PEER,))
                self.assertEqual((peer["status"],peer["paste_review"]["state"]),("REFERENCE_ONLY","MATCH"))
                both=self.review(bad,before=left,roster=(PEER,UID))
                self.assertEqual(both["status"],"BLOCKED")
                self.assertEqual([(x["uid"],x["state"]) for x in both["paste_review"]["members"]],
                                 [(PEER,"MATCH"),(UID,"UNVERIFIED")])
