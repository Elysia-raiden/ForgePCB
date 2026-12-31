"""Selected saved footprint original absence is not known paste geometry."""
from dataclasses import replace
from hashlib import sha256
import json
import unittest
from unittest.mock import patch

from forgepcb import saved_paste_pair as paste, sync_review
import test_sync_paste_consumer as fixture
import test_sync_review_portable as portable


def altered(label, value, change):
    original = fixture.export(label, value)
    inventory = original.registration.inventory
    active = next(r for r in inventory.documents if r.uid == inventory.request.pcb)
    members = dict(original.members)
    kept = []
    document = None
    footprint = "lib-" + label + "-1"
    owner = "owner-" + label + "-1"
    for line in members[active.path].splitlines(keepends=True):
        header, _, payload = line.partition(b"||")
        h = json.loads(header)
        b = json.loads(payload.rstrip(b"\r\n").removesuffix(b"|"))
        if h["type"] == "DOCHEAD":
            document = b["uuid"]
        if change == "missing" and document == footprint:
            continue
        if change == "other-field" and document == footprint and h["type"] == "PAD":
            b.pop("layerId")
        if change == "new-uid" and h["type"] == "COMPONENT" and h.get("id") == owner:
            b["attrs"]["Unique ID"] = "p200-new-native-uid"
        kept.append(portable.wire(h) + b"||" + portable.wire(b) + b"|\n")
    members[active.path] = b"".join(kept)
    inventory = replace(inventory, documents=tuple(
        replace(r, sha256=sha256(members[r.path]).hexdigest()) if r == active else r
        for r in inventory.documents))
    return replace(original, registration=replace(original.registration, inventory=inventory),
                   members=members)


class P200SavedPasteMissingFootprintTests(unittest.TestCase):
    def invoke(self, before, after, selected=(portable.PEER,)):
        return sync_review.review_value_sync(
            before, after, requested=before.registration.inventory.request,
            uid=portable.UID, previous=portable.OLD, expected=portable.NEW,
            protected_uids=selected)

    def test_same_bound_missing_footprint_role_is_withheld_both_directions(self):
        for side in ("before", "after"):
            with self.subTest(side=side):
                before = altered("p200-before-" + side, portable.OLD, "missing" if side == "before" else None)
                after = altered("p200-after-" + side, portable.NEW, "missing" if side == "after" else None)
                got = self.invoke(before, after)
                row, = got["paste_review"]["members"]
                self.assertEqual(row, dict(uid=portable.PEER, state="UNVERIFIED",
                                           reason="selected_footprint_original_missing", side=side))
                self.assertEqual(got["blockers"], ["selected_saved_paste_unverified"])
                self.assertEqual(got["paste_review"]["coverage"], "INCOMPLETE")
                self.assertFalse(got["paste_review"]["exact_geometry_comparison"])
                self.assertFalse(got["authorizes_write"])
                self.assertFalse(got["authorizes_release"])

    def test_other_missing_field_entity_and_unselected_preserve_existing_scope(self):
        before = altered("p200-ordinary-before", portable.OLD, None)
        for change, reason in (("other-field", "saved_paste_geometry_unverified"),
                               ("new-uid", "uid_unresolved_or_ambiguous")):
            with self.subTest(change=change):
                after = altered("p200-ordinary-after-" + change, portable.NEW, change)
                got = self.invoke(before, after)
                row, = got["paste_review"]["members"]
                self.assertEqual(row["reason"], reason)
                self.assertEqual((row["state"], row["side"]), ("UNVERIFIED", "after"))
        with patch.object(paste, "compare", wraps=paste.compare) as observed:
            got = self.invoke(before, altered("p200-unselected", portable.NEW, "missing"), selected=None)
            self.assertEqual(observed.call_count, 0)
        self.assertNotIn("paste_review", got)
        self.assertEqual(got["scope"], "literal_export_delta_only")

    def test_only_exact_member_lookup_tuple_classified(self):
        example = KeyError(("FOOTPRINT", "fixture-uid"))
        self.assertEqual(paste._member_reason(example), "selected_footprint_original_missing")
        self.assertEqual(paste._reason(example), "saved_paste_geometry_unverified")
        class DifferentKeyError(KeyError):
            pass
        generic = (KeyError(("PCB", "fixture-uid")), KeyError("FOOTPRINT", "fixture-uid"),
                   KeyError(("FOOTPRINT", "")), KeyError(("FOOTPRINT", " trailing ")),
                   KeyError(("FOOTPRINT", "x" * 161)), KeyError("FOOTPRINT"),
                   KeyError(("FOOTPRINT", 3)), DifferentKeyError(("FOOTPRINT", "fixture-uid")))
        for ex in generic:
            self.assertEqual(paste._member_reason(ex), paste._reason(ex))
        self.assertEqual(paste._member_reason(ValueError("uid_unresolved_or_ambiguous")),
                         "uid_unresolved_or_ambiguous")
