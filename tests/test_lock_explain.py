"""Public synthetic normalized evidence, through the actual historical lock gate."""

from dataclasses import replace
import json
import unittest
from unittest.mock import patch

from forgepcb import interface_locks as locks_api, lock_explain
from forgepcb.boundary import Boundary, Fact, Operation
from forgepcb.identity import Component, Pin, Snapshot
from forgepcb.identity_history import History, Migration, Revision
from forgepcb.interface_locks import (
    Binding, Device, Edit, InterfaceView, Intent, LockSet, Net, PinLock, Pose, Signal, WritePermit)

PATH, OTHER = ("root", "edge"), ("root", "other")
JACK, PEER = (PATH, "J-native"), (OTHER, "J-native")


class LockExplainTests(unittest.TestCase):
    def setUp(self):
        self.rx = Signal("request", "in", 3300, "high_z", "IO", "v1")
        self.tx = Signal("reply", "out", 3300, "low", "IO", "v1")
        self.pose = Pose(110, -70, 90000, "front")
        self.device = Device("header-model", "two-pin", "map:01/1", "fitted")
        # Intentionally use the same display and native names in different
        # stable hierarchy instances. Only the full persistent key selects.
        normal = Component(*JACK, "sheet-a", "J7", "two-pin", {"01": Pin("a"), "1": Pin("b")})
        other = Component(*PEER, "sheet-b", "J7", "two-pin", {"01": Pin("c"), "1": Pin("d")})
        logical = Snapshot("lock-project", {"sheet-a": "left", "sheet-b": "right"},
                           {"a": "REQ", "b": "REPLY", "c": "OTHER-REQ", "d": "OTHER-REPLY"},
                           (normal, other))
        external = {(*key, number): signal for key in (JACK, PEER)
                    for number, signal in (("01", self.rx), ("1", self.tx))}
        self.old = InterfaceView(logical, "r1", "cold", "observation:parent",
                                 {JACK: self.pose, PEER: self.pose},
                                 {JACK: self.device, PEER: self.device},
                                 {"a": self.rx, "b": self.tx, "c": self.rx, "d": self.tx}, {}, external)
        self.new = replace(self.old, revision="r2", source="observation:candidate")
        self.history = History.bootstrap(Revision("r1", 1, None, logical))
        self.head = self.history.head
        stable = {tuple(row["instance"]): row["persistent_id"] for row in self.history.bindings(self.head)}
        self.pid = stable[PATH]
        self.connector = (PATH, self.pid)
        contract = {(*self.connector, "01"): PinLock("a", self.rx),
                    (*self.connector, "1"): PinLock("b", self.tx),
                    (OTHER, stable[OTHER], "01"): PinLock("c", self.rx),
                    (OTHER, stable[OTHER], "1"): PinLock("d", self.tx)}
        intent = Intent("lock-project", "r1", "cold", "change:independent", "contract:OEM", contract, ())
        self.locks = LockSet(self.head, self.old.fingerprint(), intent)
        self.fact = Fact("permissions", "write", "allowed", "confirmed", "approval:board",
                         "owner", ("cold",), "review", "before_write")
        self.limits = Boundary("lock-project", "r1", (self.fact,))

    def observed(self, view, *, key=JACK, **updates):
        parts = tuple(replace(part, **updates) if (part.instance, part.native_id) == key else part
                      for part in view.logical.components)
        return replace(view, logical=replace(view.logical, components=parts))

    def changed_locks(self, *edits):
        return replace(self.locks, intent=replace(self.locks.intent, allowed=edits))

    def permit(self, locks, independent_after, proofs=()):
        return WritePermit(locks.parent, "cold", Operation.WRITE,
                           locks.scope_hash(independent_after, trusted_migrations=proofs),
                           "approval:board", "owner", 10, 20, False)

    def check(self, observed_after=None, *, expected_after=None, observed_before=None,
              expected_before=None, locks=None, **overrides):
        # In the tests the independent declarations are fixed separately from
        # the received observations (even if their content happens to agree).
        before, after = observed_before or self.old, observed_after or self.new
        expected_before, expected_after = expected_before or self.old, expected_after or self.new
        locks = locks or self.locks
        gate_args = dict(history=self.history, candidate=Revision(after.revision, 2, self.head, after.logical),
                         now=10, permit=None, trusted_migrations=(), require=())
        scope_args = dict(connector=self.connector, before_fingerprint=expected_before.fingerprint(),
                          after_fingerprint=expected_after.fingerprint())
        for k, value in overrides.items():
            (gate_args if k in gate_args else scope_args)[k] = value
        limits = scope_args.pop("limits", self.limits)
        expected_gate = locks_api.preflight(before, after, locks, limits, **gate_args)
        ledger = self.history.dumps()
        with patch.object(locks_api, "preflight", wraps=locks_api.preflight) as actual:
            report = lock_explain.explain(before, after, locks, limits, **gate_args, **scope_args)
            actual.assert_called_once_with(before, after, locks, limits, **gate_args)
        self.assertEqual(self.history.dumps(), ledger)
        for field in ("status", "blockers", "permit_status", "checked_at"):
            self.assertEqual(report["preflight"][field], expected_gate[field])
        self.assertFalse(report["write_authorized"])
        self.assertFalse(report["authorizes_execution"])
        self.assertEqual(report["physical_verification"], "UNKNOWN")
        json.dumps(report, allow_nan=False)
        return report

    def test_pure_ref_page_and_net_labels_remain_separate_from_pin_roles(self):
        independently_fixed = self.observed(self.new, ref="J99")
        independently_fixed = replace(independently_fixed, logical=replace(
            independently_fixed.logical,
            pages=independently_fixed.logical.pages | {"sheet-a": "renamed page"},
            nets=independently_fixed.logical.nets | {"a": "RENAMED"}))
        observed = replace(independently_fixed, logical=replace(
            independently_fixed.logical, components=independently_fixed.logical.components[::-1]))
        edits = (Edit("ref", self.pid, "J7", "J99", PATH), Edit("net_name", "a", "REQ", "RENAMED"),
                 Edit("page_name", "sheet-a", "left", "renamed page"))
        locks = self.changed_locks(*edits)
        result = self.check(observed, expected_after=independently_fixed, locks=locks,
                            permit=self.permit(locks, independently_fixed))
        self.assertEqual((result["status"], result["preflight"]["status"]), ("EXPLAINED", "PASS"))
        self.assertEqual([k for k, v in result["categories"].items() if v], ["label"])
        self.assertEqual([p["pin"] for p in result["pins"]], ["01", "1"])
        self.assertEqual(result["connector"]["after"]["ref"], "J99")
        first = result["pins"][0]
        self.assertEqual(first["expected"]["signal"]["role"], "request")
        self.assertEqual(first["expected"]["location"], {
            "kind": "interface_contract", "source": "contract:OEM", "revision": "r1",
            "instance": list(PATH), "persistent_id": self.pid, "pin": "01"})
        self.assertEqual(first["before"]["location"]["fingerprint"], self.old.fingerprint())
        self.assertEqual(first["after"]["location"], {
            "kind": "normalized_observation", "source": "observation:candidate", "revision": "r2",
            "fingerprint": independently_fixed.fingerprint(), "instance": list(PATH),
            "page_id": "sheet-a", "native_id": "J-native", "pin": "01"})
        self.assertNotIn("OTHER-REQ", json.dumps(result))
        self.assertEqual(result["preflight"]["permit_status"], "CURRENT")
        self.assertEqual(result["preflight"]["write_fact_location"]["source"], "approval:board")
        by_kind = {change["kind"]: change["locations"] for change in result["changes"]}
        self.assertEqual(by_kind["net_name"]["after"]["object_id"], "a")
        self.assertEqual(by_kind["page_name"]["after"]["object_id"], "sheet-a")
        self.assertEqual(by_kind["ref"]["after"]["native_id"], "J-native")

    def test_same_count_switch_and_literal_pin_state_are_not_display_changes(self):
        swapped = self.observed(self.new, pins={"1": Pin("a"), "01": Pin("b")})
        x, y = (*self.connector, "01"), (*self.connector, "1")
        edits = (Edit("net", "a", Net(self.rx, (x,)), Net(self.rx, (y,))),
                 Edit("net", "b", Net(self.tx, (y,)), Net(self.tx, (x,))))
        locks = self.changed_locks(*edits)
        result = self.check(swapped, expected_after=swapped, locks=locks, permit=self.permit(locks, swapped))
        self.assertEqual(result["preflight"]["blockers"], ["pinout"])
        self.assertEqual([k for k, v in result["categories"].items() if v], ["pin_meaning", "network"])
        self.assertEqual([(p["pin"], p["before"]["net_id"], p["after"]["net_id"])
                          for p in result["pins"]], [("01", "a", "b"), ("1", "b", "a")])
        for pin in result["pins"]:
            self.assertEqual(pin["status"], "FAIL")
            self.assertEqual(pin["after_against_lock"], ["net_id"])
            self.assertEqual(pin["blockers"], ["pinout"])
        self.assertTrue(all(change["whitelisted"] and change["endpoint_change"]
                            for change in result["changes"]))
        self.assertNotIn("endpoints", json.dumps(result))

        nc = self.observed(self.new, pins={"1": Pin("b"), "01": Pin(None, "intentional_nc")})
        report = self.check(nc, expected_after=nc)
        self.assertEqual(report["pins"][0]["after"]["state"], "intentional_nc")
        self.assertEqual(report["pins"][0]["changed_fields"], ["state", "net_id", "signal"])

    def test_pin_claim_and_separate_net_interpretation_are_not_exchangeable(self):
        point = (*JACK, "01")
        altered = replace(self.rx, direction="out", voltage_mv=1800, power_domain="ALT")
        pin_only = replace(self.new, external=self.new.external | {point: altered})
        report = self.check(pin_only, expected_after=pin_only)
        self.assertEqual(report["preflight"]["blockers"], ["pinout"])
        self.assertEqual(report["pins"][0]["changed_fields"],
                         ["signal.direction", "signal.voltage_mv", "signal.power_domain"])
        self.assertEqual(report["pins"][1]["changed_fields"], [])
        self.assertFalse(report["categories"]["network"])

        net_only = replace(self.new, signals=self.new.signals | {"a": altered})
        edit = Edit("net", "a", Net(self.rx, ((*self.connector, "01"),)),
                    Net(altered, ((*self.connector, "01"),)))
        locks = self.changed_locks(edit)
        report = self.check(net_only, expected_after=net_only, locks=locks, permit=self.permit(locks, net_only))
        self.assertEqual(report["preflight"]["blockers"], ["external_net_signal"])
        self.assertEqual(report["pins"][0]["status"], "PASS")  # Per-pin result; not the net/global verdict.
        self.assertEqual(report["pins"][0]["blockers"], ["external_net_signal"])
        self.assertEqual(report["pins"][1]["blockers"], [])
        self.assertFalse(report["categories"]["pin_meaning"])
        self.assertTrue(report["categories"]["network"])

    def test_pose_and_assembly_state_separate_from_pin_meaning_and_mode(self):
        moved = replace(self.pose, face="back", angle_mdeg=270000)
        changed = replace(self.device, assembly="DNP")
        proposal = replace(self.new, poses=self.new.poses | {JACK: moved},
                           devices=self.new.devices | {JACK: changed})
        only_pose = self.changed_locks(Edit("pose", self.pid, self.pose, moved, PATH))
        result = self.check(proposal, expected_after=proposal, locks=only_pose, permit=self.permit(only_pose, proposal))
        self.assertEqual(result["preflight"]["blockers"], ["outside_whitelist"])
        self.assertEqual(result["connector"]["after"]["pose"]["face"], "back")
        self.assertEqual(result["connector"]["after"]["device"]["assembly"], "DNP")
        self.assertEqual([k for k, v in result["categories"].items() if v], ["pose", "assembly", "device"])
        self.assertEqual([r["status"] for r in result["pins"]], ["PASS", "PASS"])
        self.assertEqual({c["kind"]: c["whitelisted"] for c in result["changes"]}, {"device": False, "pose": True})
        mode = replace(proposal, mode="hot")
        other_mode = self.check(mode, expected_after=mode)
        self.assertEqual((other_mode["status"], other_mode["pins"]), ("UNKNOWN", []))
        self.assertEqual(other_mode["preflight"]["blockers"], ["mode"])

    def test_wrong_motherboard_permit_is_not_a_pin_fault_or_an_authorization(self):
        proposal = self.observed(self.new, ref="J9")
        locks = self.changed_locks(Edit("ref", self.pid, "J7", "J9", PATH))
        current = self.permit(locks, proposal)
        wrong_board = replace(self.head, project_id="other-board")
        for permit, cause in ((replace(current, parent=wrong_board), "permit_scope"),
                              (replace(current, parent=replace(self.head, digest="0"*64)), "permit_scope"),
                              (replace(current, revoked=True), "revoked_permit"),
                              (replace(current, expires_at=10), "inactive_permit"),
                              (replace(current, source="approval:different-board"), "permit_provenance"),
                              (self.permit(locks, self.observed(self.new, ref="J90")), "permit_scope")):
            with self.subTest(cause=cause):
                report = self.check(proposal, expected_after=proposal, locks=locks, permit=permit)
                self.assertEqual((report["status"], report["preflight"]["status"]), ("EXPLAINED", "FAIL"))
                self.assertEqual(report["preflight"]["blockers"], [cause])
                self.assertNotIn("approval:different-board", json.dumps(report))
                self.assertTrue(all(row["status"] == "PASS" and not row["blockers"] for row in report["pins"]))

    def test_unpinned_or_stale_normalized_evidence_cannot_explain_even_gate_pass(self):
        for kwargs, issue in ((dict(before_fingerprint=None), "before_fingerprint_missing"),
                              (dict(after_fingerprint=True), "after_fingerprint_invalid"),
                              (dict(after_fingerprint=self.old.fingerprint()), "after_fingerprint_mismatch"),
                              (dict(before_fingerprint=self.new.fingerprint()), "before_fingerprint_mismatch")):
            with self.subTest(issue=issue):
                report = self.check(**kwargs)
                self.assertEqual((report["status"], report["preflight"]["status"]), ("UNKNOWN", "PASS"))
                self.assertEqual(report["issues"], [issue])
                self.assertEqual(report["pins"], [])
                self.assertNotIn("observation:candidate", json.dumps(report))
        substitute = replace(self.new, source="different producer in same revision")
        report = self.check(substitute)
        self.assertEqual(report["issues"], ["after_fingerprint_mismatch"])

    def test_invalid_version_pin_inventory_and_identity_do_not_leak_unchecked_facts(self):
        for kw, blockers in (
            (dict(limits=replace(self.limits, revision="other")), ["parent_revision"]),
            (dict(candidate=Revision("r2", 3, self.head, self.new.logical)), ["identity"]),
            (dict(candidate=Revision("r2", 2, self.head,
                                     self.observed(self.new, ref="J9").logical)), ["candidate_mismatch"]),
            (dict(observed_after=replace(self.new, external={})), ["external_coverage"]),
        ):
            with self.subTest(blockers=blockers):
                report = self.check(**kw)
                self.assertEqual(report["preflight"]["blockers"], blockers)
                self.assertEqual((report["status"], report["pins"]), ("UNKNOWN", []))
        for selector in ((PATH, "J7"), (PATH, "J-native"), (OTHER, self.pid)):
            result = self.check(connector=selector)
            self.assertEqual(result["issues"], ["connector_not_protected"])
            self.assertEqual(result["pins"], [])
            self.assertNotIn("sheet-b", json.dumps(result))

    def test_history_proof_locates_renumbered_native_id_without_old_name_guess(self):
        new_key = (PATH, "migrated-native")
        after = self.observed(self.new, native_id=new_key[1])
        after = replace(after, poses={new_key: self.pose, PEER: self.pose},
                        devices={new_key: self.device, PEER: self.device},
                        external={(*new_key, "01"): self.rx, (*new_key, "1"): self.tx,
                                  (*PEER, "01"): self.rx, (*PEER, "1"): self.tx})
        child = Revision("r2", 2, self.head, after.logical)
        proof = Migration(self.head, child.fingerprint(), PATH, JACK[1], new_key[1], "identity:witness")
        locks = self.changed_locks(Edit("binding", self.pid, Binding(JACK[1], ()), Binding(new_key[1], ()), PATH))
        no_proof = self.check(after, expected_after=after, locks=locks)
        self.assertEqual(no_proof["preflight"]["blockers"], ["identity"])
        self.assertEqual(no_proof["pins"], [])
        result = self.check(after, expected_after=after, locks=locks,
                            trusted_migrations=(proof,), permit=self.permit(locks, after, (proof,)))
        self.assertEqual(result["preflight"]["status"], "PASS")
        self.assertEqual(result["connector"]["identity_source"], "identity:witness")
        self.assertEqual(result["pins"][0]["before"]["location"]["native_id"], JACK[1])
        self.assertEqual(result["pins"][0]["after"]["location"]["native_id"], new_key[1])
        self.assertTrue(result["categories"]["binding"])

    def test_unrelated_connector_denial_is_not_assigned_to_selected_pins(self):
        after = replace(self.new, external=self.new.external | {
            (*PEER, "01"): replace(self.rx, role="another")})
        result = self.check(after, expected_after=after)
        self.assertEqual(result["preflight"]["blockers"], ["pinout"])
        self.assertEqual(result["status"], "EXPLAINED")
        self.assertTrue(all(not pin["blockers"] and pin["status"] == "PASS" for pin in result["pins"]))
        self.assertNotIn("another", json.dumps(result))
