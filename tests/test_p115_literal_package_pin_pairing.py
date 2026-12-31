"""P115: isolated saved endpoint and package inventory semantics; no EDA/export."""
from dataclasses import replace
from unittest import TestCase

from forgepcb import endpoint_crosscheck as audit
import test_endpoint_crosscheck as base


class LiteralPackagePinPairingTests(TestCase):
    def setUp(self):
        self.helper = base.EndpointCrosscheckTests()
        self.helper.setUp()
        self.addCleanup(self.helper.doCleanups)

    def capture(self, facts, side, value=None, *, inventory=None):
        labels = tuple("/synthetic/private/p115/" + side + "/" + t for t in ("entry", "board", "page"))
        keys = ("p115/entry.eprj3", "p115/board.epcb2", "p115/page.esch2")
        if side == "owner-new":
            labels += ("/synthetic/private/p115/owner-new/added-page",)
            keys += ("p115/added-page.esch2",)
        return self.helper.labeled_capture(facts, base.double(base.listing()) if value is None else value,
                                           labels=labels, keys=keys, inventory=inventory)

    def pair(self, tag, *, after=None, after_listing=None):
        old = base.fixture("p115-" + tag + "-old", title="new isolated before " + tag)
        new = after if after is not None else base.fixture("p115-" + tag + "-new", title="new isolated after " + tag)
        return self.capture(old, tag + "-old"), self.capture(new, tag + "-new", after_listing)

    def rights(self, result):
        self.assertFalse(result["write_authorized"])
        self.assertIn("physical_pad_identity_and_connectivity", result["unverified"])

    def test_exact_stable_literal_endpoints_keep_each_component(self):
        a, b = self.pair("stable")
        got = self.helper.check(a, b)
        self.rights(got)
        self.assertEqual(got["lineage"], "VERIFIED_PARENT_PREVIEW")
        for uid in (base.UID, base.SECOND):
            rows = self.helper.rows(got, uid)
            self.assertEqual(set(rows), {"01", "1"})
            self.assertTrue(all(r["kind"] == "unchanged" and r["status"] == "MATCH" and
                                r["before"]["object_id"] == r["after"]["object_id"] == uid for r in rows.values()))

    def test_new_exact_pin_literal_is_not_a_pairing_of_old_number(self):
        fresh = base.fixture("p115-literal-new", title="distinct new pin spelling",
                             assigned=(("007", "e7", "A"), ("1", "e8", "B")), inventory=("007", "1"))
        a, b = self.pair("literal", after=fresh, after_listing=base.double(base.listing(primary={"007": "A", "1": "B"})))
        got = self.helper.check(a, b)
        self.rights(got)
        rows = self.helper.rows(got, base.UID)
        self.assertEqual({k: v["kind"] for k, v in rows.items()}, {"01": "pin_removed", "007": "pin_added", "1": "unchanged"})
        self.assertIsNone(rows["01"]["after"]["native"])
        self.assertIsNone(rows["007"]["before"]["native"])
        self.assertEqual(rows["01"]["before"]["object_id"], base.UID)
        self.assertEqual(rows["007"]["after"]["object_id"], base.UID)
        self.assertTrue(all(r["kind"] == "unchanged" and r["status"] == "MATCH" for r in self.helper.rows(got, base.SECOND).values()))

    def test_same_display_reference_new_uid_no_independent_migration(self):
        new_uid = "p115-independent-unadmitted-uid"
        fresh = base.fixture("p115-owner-new", title="different owner", uid=new_uid, move=True)
        a, b = self.pair("owner", after=fresh, after_listing=base.double(base.listing(uid=new_uid)))
        got = self.helper.check(a, b)
        self.rights(got)
        self.assertEqual((got["status"], got["endpoints"]), ("UNKNOWN", []))
        self.assertNotEqual(got["lineage"], "VERIFIED_PARENT_PREVIEW")

    def test_missing_independent_package_inventory_does_not_guess_old_pins(self):
        old = base.fixture("p115-role-old", title="old documented pinout")
        fresh = base.fixture("p115-role-new", title="new relation with missing package role")
        before = self.capture(old, "role-old")
        complete = self.capture(fresh, "role-known-independent-control")
        missing_inventory = base.expected_pins("p115-role-new",
                                              components=[dict(native_id=base.SECOND, package="PKG-8", pins=["01", "1"])])
        incomplete = self.capture(fresh, "role-incomplete", inventory=missing_inventory)
        self.assertTrue(any(g.reason == "missing_component_pin_inventory" for g in incomplete[0].gaps))
        history = base._root(before[0])
        # The separately complete *new synthetic* candidate pins the intended read;
        # it is not reconstructed from the missing package inventory.
        candidate = base._revision(history, complete[0])
        got = audit.compare(before[0], incomplete[0], before[1], incomplete[1], before_anchor=before[2],
                            after_anchor=incomplete[2], history=history, expected_parent=history.head, candidate=candidate)
        self.rights(got)
        self.assertEqual((got["status"], got["endpoints"]), ("UNKNOWN", []))
        self.assertTrue(any(i["code"] == "incomplete_native_evidence" for i in got["issues"]))

    def test_other_component_same_pin_spelling_changes_without_borrowing_target(self):
        fresh = base.fixture("p115-other-new", title="only other component assignment differs")
        observed, originals, inventory = fresh
        current = originals[1]
        key = ["PAD_NET", "completely-separate-native-key", "01", "second-pad-Z"]
        old_line = base.row("PAD_NET", key, dict(padNet="A"), 103).encode()
        new_line = base.row("PAD_NET", key, dict(padNet="B"), 103).encode()
        self.assertEqual(current.raw.count(old_line), 1)
        amended = (observed, (originals[0], replace(current, raw=current.raw.replace(old_line, new_line)), *originals[2:]), inventory)
        a,b = self.pair("other", after=amended, after_listing=base.double(base.listing(second={"01": "B", "1": "B"})))
        got = self.helper.check(a,b)
        self.rights(got)
        target = self.helper.rows(got,base.UID)
        self.assertTrue(all(r["kind"]=="unchanged" and r["status"]=="MATCH" and r["after"]["object_id"]==base.UID for r in target.values()))
        other = self.helper.rows(got,base.SECOND)
        self.assertEqual(other["01"]["kind"],"net_assignment_changed")
        self.assertEqual(other["01"]["before"]["object_id"],base.SECOND)
        self.assertEqual(other["01"]["after"]["object_id"],base.SECOND)
        self.assertEqual(other["1"]["kind"],"unchanged")
