"""Portable synthetic dual-domain tests; no PCB files, connector, editor, or service."""
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
import unittest
from unittest.mock import patch

from forgepcb import board_netlists, saved_paste_pair, sync_review
from forgepcb.native_board_selection import Rejected
from test_sync_review_portable import OLD, NEW, PEER, PROJECT, UID, enet, inputs, wire


def record(kind, key, data):
    outer = dict(type=kind, ticket=1)
    if key is not None:
        outer["id"] = wire(key).decode() if type(key) is list else key
    return wire(outer) + b"||" + wire(data) + b"|\n"


def digest(raw):
    return sha256(raw).hexdigest()


def export(label, value, *, changed=(), without=(), ancillary=0, omit_export=(), duplicate=0):
    held, _, data = inputs()
    main = next(d for d in held.documents if d.uid == held.request.pcb)
    canvas = record("CANVAS", "CANVAS", dict(originX=0, originY=0, unit="mil"))
    layer = record("LAYER", ["LAYER", 7], dict(layerType="TOP_PASTE_MASK", use=True))
    pcb = (record("DOCHEAD", None, dict(docType="PCB", uuid=main.uid, client="synthetic"))
           + record("META", "META", dict(title=main.title, board=main.parent)) + canvas + layer)
    pads = {UID: (("01", "source"), ("1", "sense")), PEER: (("01", "sense"), ("1", "return"))}
    libs = b""
    for index, (uid, ends) in enumerate(pads.items()):
        owner, fp = f"owner-{label}-{index}", f"lib-{label}-{index}"
        pcb += record("COMPONENT", owner, dict(layerId=1, x=index*80, y=60, angle=90, attrs={"Unique ID": uid}))
        pcb += record("ATTR", f"footprint-{label}-{index}", dict(parentId=owner, key="Footprint", value=fp))
        libs += record("DOCHEAD", None, dict(docType="FOOTPRINT", uuid=fp, client="synthetic")) + canvas + layer
        for i, (pin, net) in enumerate(ends):
            local = f"pad-{label}-{i}"
            libs += record("PAD", local, dict(num=pin, layerId=1, centerX=i*8, centerY=0,
                                             defaultPad=dict(padType="RECT", width=4, height=4), hole=None))
            pcb += record("PAD_NET", ["PAD_NET", owner, pin, local], {"padNet": net})
        if uid not in without:
            edge = 7 if uid in changed else 8
            shape = dict(layerId=7, fillStyle="SOLID", width=0.2, path=[0, 0, "L", edge, 0, edge, 6, 0, 6, 0, 0])
            libs += record("FILL", f"aperture-{label}", shape)
            if uid == PEER:
                for i in range(duplicate):
                    libs += record("FILL", f"repeated-{i}", shape)
    data[main.path] = libs + pcb
    held = replace(held, documents=tuple(replace(row, sha256=digest(data[row.path])) if row == main else row
                                         for row in held.documents))
    sch, layout = enet(NEW, "schematic"), enet(value, "pcb")
    for uid in omit_export:
        del sch["components"][uid], layout["components"][uid]
    if ancillary:
        sch_props = layout["components"][UID]["props"]
        sch_props.update({f"Unrequested {k:02}": f"literal {k}" for k in range(ancillary)})
    originals = wire(sch), wire(layout)
    session = "independent-synthetic-" + label
    registration = board_netlists.BoardPair(held, session, PROJECT, *map(digest, originals))
    return sync_review.Export(registration, data, session, originals)


class SyncPasteConsumerTests(unittest.TestCase):
    def setUp(self):
        self.before = export("before", OLD)
        self.request = self.before.registration.inventory.request

    def review(self, after, **options):
        return sync_review.review_value_sync(self.before, after, requested=self.request,
                                             uid=UID, previous=OLD, expected=NEW, **options)

    def check_inert(self, combined):
        self.assertEqual(tuple(combined[k] for k in ("approval_binding", "causal_link", "disk_protection",
                                                     "unselected_saved_paste")), ("UNVERIFIED",)*4)
        for scope in (combined, combined["value_review"], combined["paste_review"]):
            for flag in ("engineering_approval", "authorizes_write", "authorizes_release"):
                self.assertIs(scope[flag], False)
        self.assertIs(combined["authorizes_dispatch"], False)

    def check_original(self, after, combined, **options):
        self.assertEqual(combined["value_review"], self.review(after, **options))
        self.check_inert(combined)

    def test_no_roster_retains_exact_legacy_and_does_not_call_paste(self):
        after = export("foreign-paste", NEW, changed=(PEER,))
        with patch.object(saved_paste_pair, "compare", side_effect=AssertionError("unrequested domain")):
            result = self.review(after)
            self.assertEqual(result, self.review(after, protected_uids=None))
        self.assertNotIn("paste_review", result)
        self.assertEqual((result["status"], result["scope"]), ("REFERENCE_ONLY", "literal_export_delta_only"))

    def test_clean_literal_with_selected_equal_apertures_stays_reference_only(self):
        after = export("same", NEW)
        result = self.review(after, protected_uids=(UID, PEER))
        self.assertEqual((result["status"], result["blockers"], result["paste_review"]["state"]),
                         ("REFERENCE_ONLY", [], "MATCH"))
        self.check_original(after, result)

    def test_literal_only_green_is_blocked_if_selected_paste_changed(self):
        after = export("selected-changed", NEW, changed=(PEER,))
        result = self.review(after, protected_uids=(PEER,))
        self.assertEqual((result["status"], result["blockers"], result["value_review"]["status"]),
                         ("BLOCKED", ["selected_saved_paste_changed"], "REFERENCE_ONLY"))
        paste = result["paste_review"]
        self.assertEqual((paste["state"], paste["protected_uids"]), ("CHANGED", [PEER]))
        self.assertTrue(paste["members"][0]["same_selected_copper_pads_and_nets"])
        self.check_original(after, result)

    def test_selected_scope_does_not_expand_to_another_protected_candidate(self):
        after = export("unselected-changed", NEW, changed=(PEER,))
        compared = saved_paste_pair.geometry.member
        with patch.object(saved_paste_pair.geometry, "member", wraps=compared) as called:
            result = self.review(after, protected_uids=(UID,))
        self.assertEqual([x.args[1] for x in called.call_args_list], [UID, UID])
        self.assertEqual((result["status"], result["paste_review"]["protected_uids"]), ("REFERENCE_ONLY", [UID]))
        self.check_original(after, result)

    def test_matching_paste_cannot_flip_original_blocker(self):
        after = export("two-unapproved", NEW, ancillary=2)
        result = self.review(after, protected_uids=(UID, PEER))
        self.assertEqual((result["status"], result["blockers"], result["paste_review"]["state"]),
                         ("BLOCKED", ["literal_export_delta"], "MATCH"))
        self.assertEqual(result["value_review"]["unexpected_property_count"], 2)
        self.check_original(after, result)

    def test_unverified_selected_paste_cannot_be_a_hold_open_success(self):
        after = export("without-explicit", NEW, without=(PEER,))
        result = self.review(after, protected_uids=(PEER,))
        self.assertEqual((result["status"], result["blockers"], result["value_review"]["status"]),
                         ("BLOCKED", ["selected_saved_paste_unverified"], "REFERENCE_ONLY"))
        self.assertEqual((result["paste_review"]["state"], result["paste_review"]["members"][0]["reason"]),
                         ("UNVERIFIED", "no_observed_explicit_apertures"))
        self.check_original(after, result)

    def test_clear_native_difference_and_unknown_selected_member_are_both_retained(self):
        after = export("changed-and-unknown", NEW, changed=(UID,), without=(PEER,), ancillary=1)
        result = self.review(after, protected_uids=(UID, PEER))
        self.assertEqual(result["blockers"], ["literal_export_delta", "selected_saved_paste_changed",
                                              "selected_saved_paste_unverified"])
        self.assertEqual(result["paste_review"]["counts"], {"MATCH": 0, "CHANGED": 1, "UNVERIFIED": 1})
        self.assertEqual(result["paste_review"]["coverage"], "INCOMPLETE")
        self.check_original(after, result)

    def test_present_saved_object_cannot_fill_missing_identity_from_exports(self):
        self.before = export("missing-enet-before", OLD, omit_export=(PEER,))
        after = export("missing-enet-after", NEW, omit_export=(PEER,))
        with patch.object(saved_paste_pair, "compare", side_effect=AssertionError("missing UID read")):
            result = self.review(after, protected_uids=(PEER,))
        self.assertEqual((result["status"], result["value_review"]["status"]), ("BLOCKED", "REFERENCE_ONLY"))
        self.assertEqual(result["paste_review"]["members"], [dict(uid=PEER, state="UNVERIFIED",
                                                   reason="protected_uid_not_in_all_export_roles")])
        self.check_original(after, result)

    def test_missing_enet_uid_does_not_hide_change_on_an_independently_admitted_member(self):
        self.before = export("partial-roster-before", OLD, omit_export=(PEER,))
        after = export("partial-roster-after", NEW, changed=(UID,), omit_export=(PEER,))
        expected = saved_paste_pair.compare
        with patch.object(saved_paste_pair, "compare", wraps=expected) as called:
            result = self.review(after, protected_uids=(PEER, UID))
        self.assertEqual(called.call_args.args[0].protected_uids, (UID,))
        self.assertEqual([r["state"] for r in result["paste_review"]["members"]], ["UNVERIFIED", "CHANGED"])
        self.check_original(after, result)

    def test_two_lanes_share_the_snapshot_of_each_same_export_and_never_open_files(self):
        after = export("snapshotted", NEW)
        original_reader, actual_paste = board_netlists.compare_pair, saved_paste_pair.compare
        admitted = []

        def remember(reg, **args):
            answer = original_reader(reg, **args)
            admitted.append((reg, args["members"], args["originals"]))
            if len(admitted) == 2:  # External producer changes its original dictionary after literal admission.
                after.members.clear()
            return answer

        def check(pin, **args):
            self.assertIs(pin.before, self.before.registration.inventory)
            self.assertIs(pin.after, after.registration.inventory)
            self.assertIs(args["before_members"], admitted[0][1])
            self.assertIs(args["after_members"], admitted[1][1])
            self.assertIs(admitted[0][2], self.before.originals)
            self.assertIs(admitted[1][2], after.originals)
            self.assertIsNot(args["before_members"], self.before.members)
            self.assertIsNot(args["after_members"], after.members)
            return actual_paste(pin, **args)

        with (patch.object(board_netlists, "compare_pair", side_effect=remember),
              patch.object(saved_paste_pair, "compare", side_effect=check),
              patch("builtins.open", side_effect=AssertionError("unexpected open")),
              patch("os.open", side_effect=AssertionError("unexpected native open")),
              patch.object(Path, "read_bytes", side_effect=AssertionError("unexpected reacquisition"))):
            result = self.review(after, protected_uids=(PEER,))
        self.assertEqual(result["status"], "REFERENCE_ONLY")
        self.assertEqual(len(admitted), 2)
        self.assertEqual(result["export_pair"]["after"]["pcb_sha256"], after.registration.pcb_sha256)
        self.check_inert(result)

    def test_wrong_saved_inventory_session_or_export_blocks_before_paste(self):
        after = export("altered-identity", NEW)
        missing_second_pcb = {k:v for k,v in after.members.items() if k != "pcb/aux.epcb2"}
        cases = (replace(after, members=missing_second_pcb), replace(after, session="wrong-session"),
                 replace(after, originals=self.before.originals), replace(after, registration=self.before.registration))
        with patch.object(saved_paste_pair, "compare", side_effect=AssertionError("unadmitted paste read")):
            for bad in cases:
                with self.assertRaises(ValueError):
                    self.review(bad, protected_uids=(PEER,))
            with self.assertRaises(Rejected):
                sync_review.review_value_sync(self.before, after, requested=replace(self.request, page="a"*16),
                                              uid=UID, previous=OLD, expected=NEW, protected_uids=(PEER,))

    def test_invalid_explicit_rosters_fail_instead_of_falling_back(self):
        after = export("bad-args", NEW)
        with patch.object(board_netlists, "compare_pair", side_effect=AssertionError("invalid roster used")):
            for bad in ((), (UID, UID), [UID], UID, ("",), (" pad ",), (True,), tuple(map(str, range(33)))):
                with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "explicit unique protected paste UIDs"):
                    self.review(after, protected_uids=bad)

    def test_presentation_limits_never_turn_two_known_errors_into_success(self):
        after = export("many", NEW, ancillary=37, duplicate=38)
        for limit in (0, 1, 8, 32):
            result = self.review(after, protected_uids=(PEER,), limit=limit)
            value, paste = result["value_review"], result["paste_review"]["members"][0]
            self.assertEqual(result["status"], "BLOCKED")
            self.assertEqual((value["unexpected_property_count"], value["omitted"]), (37, 37-limit))
            self.assertEqual((paste["after_only_count"], len(paste["after_only"]), paste["omitted"]),
                             (38, limit, [0, 38-limit]))
            self.check_original(after, result, limit=limit)


if __name__ == "__main__":
    unittest.main()
