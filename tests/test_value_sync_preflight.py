from base64 import b64encode
import json
import unittest

from forgepcb import value_sync_preflight as preflight
from test_single_board_reference import add_inline, edit, fixtures, hashes, pins, wire


INTENT = preflight.ValueIntent("test-uid", "1kΩ", "2kΩ")


def run(members, captures, intent=INTENT):
    return preflight.review(intent, members=members, captures=captures, pin=pins(members, captures))


def replace_net(caps, side, change):
    n = side + "-native-raw.json"
    obj = json.loads(caps[n]); change(obj)
    raw = caps[n] = wire(obj)
    edit(caps, "result.json", lambda result: result["netlists"].update({side.upper(): hashes(raw)}))
    edit(caps, side + "-native-original.reply.json", lambda reply: reply["value"]["file"].update(
        size=len(raw), data=b64encode(raw).decode("ascii")))


class ValueSyncPreflightTests(unittest.TestCase):
    def assert_withheld(self, report, reason):
        self.assertEqual((report["status"], report["reason"]), ("WITHHELD", reason))
        for k in ("authorizes_sync", "authorizes_write", "authorizes_release", "engineering_approval"):
            self.assertIs(report[k], False)

    def test_retained_codes_bound_to_exact_old_value_do_not_enter_sync(self):
        decision = run(*fixtures())
        self.assert_withheld(decision, "retained_code_with_changed_value")
        self.assertEqual(decision["findings"][0]["material_fields"], ["Supplier Part", "Manufacturer Part"])
        self.assertEqual(decision["procurement_identity"], "UNVERIFIED")

    def test_recovered_old_value_is_not_the_planned_new_value(self):
        self.assert_withheld(run(*fixtures(sch_value="1kΩ")), "requested_value_change_not_observed")

    def test_change_to_another_pin_net_stops_comparison_before_material_approval(self):
        a, c = fixtures()
        replace_net(c, "sch", lambda d: d["components"]["test-uid"]["pinInfoMap"]["2"].update(net="OTHER"))
        self.assert_withheld(run(a, c), "other_netlist_changes_present")

    def test_unverified_code_does_not_approve_replacement(self):
        a, c = fixtures(second_code="unverified-replacement")
        for side in ("sch", "pcb"):
            replace_net(c, side, lambda d: d["components"]["test-uid"]["props"].update({"Manufacturer Part": None}))
        self.assert_withheld(run(a, c), "independent_material_binding_required")

    def test_direct_declarations_conflict_keeps_evidence_from_acting_on_stale_code(self):
        a, c = fixtures(); add_inline(a, c, {"Value": "1kΩ"})
        self.assert_withheld(run(a, c), "saved_value_declarations_unverified")

    def test_wrong_requested_owner_or_mixed_capture_cannot_authorize_sync(self):
        a, c = fixtures()
        self.assert_withheld(run(a, c, preflight.ValueIntent("different", "1kΩ", "2kΩ")), "target_not_observed")
        old, _ = fixtures(sch_value="1kΩ")
        self.assert_withheld(run(old, c), "reference_unverified")
