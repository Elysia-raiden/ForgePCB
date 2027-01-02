from base64 import b64encode
from copy import deepcopy
import json
from unittest import TestCase

from forgepcb import single_board_sync_archive as sync, value_sync_preflight
from test_single_board_reference import OWNER, PATHS, fixtures, hashes, pins, wire


def cold_fixture(*, value, project, supplier=None):
    fixture_args = {"sch_value": value}
    if supplier is not None:
        fixture_args["second_code"] = supplier
    members, captures = fixtures(**fixture_args)
    receipt = json.loads(captures["result.json"])
    receipt["project"] = project
    receipt["session"] = "session-" + project
    for role in ("sch", "pcb"):
        raw_key, reply_key = role + "-native-raw.json", role + "-native-original.reply.json"
        raw, reply = json.loads(captures[raw_key]), json.loads(captures[reply_key])
        if supplier is not None:
            raw["components"]["test-uid"]["props"]["Supplier Part"] = supplier
        raw["projectId"] = project
        raw = wire(raw)
        v = reply["value"]
        focus = {"doc": v["before"]["doc"], "project": project, "tab": v["before"]["doc"] + "@" + project}
        v.update(before=focus, after=focus, tab=focus["tab"], project=project,
                 file={"size": len(raw), "data": b64encode(raw).decode("ascii")})
        captures[raw_key], captures[reply_key] = raw, wire(reply)
        receipt["netlists"][role.upper()] = hashes(raw)
    captures["result.json"] = wire(receipt)
    return (members, captures), pins(members, captures)


def backup_pin(members):
    return {"schema": "forgepcb.single-board-sync-baseline/1",
            "files": {r: {"path": f, **hashes(members[f])} for r, f in PATHS.items()}}


class SyncArchiveTests(TestCase):
    def setUp(self):
        self.intent = value_sync_preflight.ValueIntent("test-uid", "1kΩ", "2kΩ")
        self.attempt, self.attempt_pin = cold_fixture(value="2kΩ", project="bad")
        self.recovered, self.recovered_pin = cold_fixture(value="1kΩ", project="restored")
        self.backup = self.recovered[0].copy()

    def review(self):
        return sync.inspect(self.intent, attempt=self.attempt, attempt_pin=self.attempt_pin, recovered=self.recovered,
                            recovered_pin=self.recovered_pin, backup=self.backup, backup_pin=backup_pin(self.backup))

    def test_byte_and_runtime_match_does_not_change_the_deny_only_decision(self):
        r = self.review()
        self.assertEqual(r["status"], "WITHHELD")
        self.assertEqual(r["attempt"]["deny_only_preflight"]["reason"], "retained_code_with_changed_value")
        self.assertTrue(r["attempt"]["only_target_value_on_saved_payload"])
        self.assertEqual(r["target"]["saved_owner"], OWNER)
        self.assertEqual(r["recovery"]["state"], "BACKUP_BYTES_AND_RECORDED_BASELINE_MATCH")
        self.assertEqual(r["recovery"]["in_place_rollback"], "NOT_ASSERTED")
        for field in ("engineering_approval", "authorizes_sync", "authorizes_dispatch", "authorizes_write", "authorizes_release"):
            self.assertIs(r[field], False)

    def test_layout_preserving_reformat_does_not_certify_backup_restoration(self):
        file = PATHS["entry"]
        self.backup[file] += b"\n"
        r = self.review()
        self.assertEqual(r["recovery"]["state"], "HOLD")
        self.assertEqual(r["recovery"]["mismatched_roles"], ["entry"])
        self.assertTrue(r["recovery"]["baseline_values_and_netlist_literals_match"])

    def test_backup_without_the_verified_page_cannot_place_a_strict_value_row(self):
        name = PATHS["schematic"]
        marker = b'{"title": "P1",'
        self.assertIn(marker, self.backup[name])
        # Valid saved metadata formatting, but not the identical page whose
        # independently observed owner and Value line the recovery supplies.
        self.backup[name] = self.backup[name].replace(marker, b'{ "title": "P1",', 1)
        out = self.review()
        self.assertEqual(out["recovery"]["state"], "HOLD")
        self.assertFalse(out["attempt"]["only_target_value_on_saved_payload"])
        self.assertFalse(any(r["classification"] == "TARGET_VALUE" for r in out["attempt"]["schematic_rows"]))

    def test_matching_recovered_sides_cannot_hide_changed_catalog_literal(self):
        self.recovered, self.recovered_pin = cold_fixture(value="1kΩ", project="restored", supplier="TEST-NOT-BASELINE")
        r = self.review()
        self.assertTrue(r["recovery"]["same_backup_bytes"])
        self.assertEqual(r["recovery"]["state"], "HOLD")
        self.assertEqual(r["recovery"]["netlist_changes_excluding_runtime_project_id"]["pcb"],
                         ["/components/test-uid/props/Supplier Part"])

    def test_a_second_use_of_the_same_cold_record_is_not_recovery(self):
        self.attempt, self.attempt_pin = self.recovered, self.recovered_pin
        with self.assertRaisesRegex(ValueError, "independent_recorded_cuts_required"):
            self.review()

    def test_two_genuine_cut_pins_cannot_be_mixed(self):
        self.recovered = (self.recovered[0], self.attempt[1])
        self.recovered_pin = deepcopy(self.recovered_pin)
        self.recovered_pin["captures"] = self.attempt_pin["captures"]
        with self.assertRaisesRegex(ValueError, "capture_cut_mismatch"):
            self.review()

    def test_target_record_fields_are_not_conflated_with_the_value(self):
        members, captures = self.attempt
        name = PATHS["schematic"]
        rows = []
        for line in members[name].splitlines(keepends=True):
            h, b = line.split(b"||", 1)
            body = json.loads(b.rstrip(b"\r\n").removesuffix(b"|"))
            if body.get("parentId") == OWNER and body.get("key") == "Value":
                body["zIndex"] = 17
                line = h + b"||" + wire(body) + b"|\n"
            rows.append(line)
        members[name] = b"".join(rows)
        receipt = json.loads(captures["result.json"])
        receipt["preserved"][name] = hashes(members[name])
        captures["result.json"] = wire(receipt)
        self.attempt_pin = pins(members, captures)
        out = self.review()
        self.assertFalse(out["attempt"]["only_target_value_on_saved_payload"])
        row, = out["attempt"]["schematic_rows"]
        self.assertEqual((row["classification"], row["additional_fields"]), ("TARGET_VALUE_WITH_ADDITIONAL_FIELDS", ["/zIndex"]))
