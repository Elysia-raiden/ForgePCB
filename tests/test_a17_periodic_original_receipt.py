"""Ordinary synthetic host disclosure of one actual original receipt."""

from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
from threading import Event
from unittest.mock import patch

from forgepcb.configuration_service import ConfigurationService
from forgepcb.logical_direction_matters import MatterAuthority, PeriodicAccess
from forgepcb.logical_periodic_consumption import (
    PeriodicConsumption, PeriodicDelivery, PeriodicReceiptDisclosure, PeriodicReceiptRead,
)
from test_a11_logical_direction_triggers import revise
from test_a12_periodic_consumption import PeriodicFixture
from test_configuration_cli import prepare_fixture


class PeriodicOriginalReceiptTests(PeriodicFixture):
    def setUp(self):
        super().setUp()
        self.alpha_policy = self.policy()
        self.beta_policy = revise(self.alpha_policy, policy_id="a17-other-independent-current-policy")
        self.active_policy = self.alpha_policy
        self.advance("a17-confirmed-period", **{"circuit.early_sim": "AUTO"})
        self.service = ConfigurationService.open(self.ws.db, self.ws.origin, expected_pin=self.f.current["pin"])
        self.ref = self.enroll()
        self.direction_allowed = True
        self.approved_clues = set()
        self.observed = []
        self.paired_hook = None
        self.control = self.controller(disclose=True)

    def raw(self, store):
        if not self.direction_allowed:
            return None
        authority = MatterAuthority(self.ref.ledger_id, self.binding.subject_id, self.binding.lineage_id)
        grant = self.f.grant(store, periodic=self.active_policy)
        return PeriodicAccess(authority, grant.continuation, grant.basis, self.active_policy, self.ws.db.resolve())

    def controller(self, *, disclose=False):
        def permits(intent):
            return intent.binding == self.binding

        def disclose_one(store, request):
            self.observed.append(request)
            direction = self.raw(store)
            if self.paired_hook is not None:
                self.paired_hook()
            return PeriodicReceiptDisclosure(request, direction, request.binding == self.binding
                                             and request.clue in self.approved_clues)

        return PeriodicConsumption(self.ref, binding=self.binding, originals=self.originals, authorize=self.raw,
            permits=permits, deliver=lambda store, req: PeriodicDelivery(req, self.raw(store), permits(req.intent)),
            disclose_receipt=disclose_one if disclose else None)

    def clues(self, action, operation):
        ticket = self.control.read(self.service).item.ticket
        clue = self.control.receipt_clue(ticket, action=action, operation_id=operation)
        self.assertIsNotNone(clue)
        return ticket, clue

    def lost_delivery(self, ticket, clue):
        # The real controller writes only here, as the original explicit user
        # action. The independent transport fixture retains the exact receipt;
        # no reply is delivered to the observer using read_receipt.
        delivered = self.control.act(self.service, expected=ticket, action=clue.action, operation_id=clue.operation_id)
        self.assertEqual(delivered.state, "RECORDED", delivered)
        return delivered.receipt

    def stable(self):
        return (self.ws.snapshot(), self.ref.path.read_bytes(), self.ref.path.stat().st_mtime_ns)

    def verify(self, clue):
        return self.control.read_receipt(self.service, clue=clue)

    def unverified(self, view):
        self.assertEqual(view, PeriodicReceiptRead("UNVERIFIED", "periodic_original_receipt_unverified"))

    def test_same_cut_alpha_beta_alpha_and_later_same_item_action_keep_the_original(self):
        alpha, first = self.clues("VIEW", "a17-original-alpha-view")
        original = self.lost_delivery(alpha, first)
        later, second = self.clues("HANDLE", "a17-another-alpha-operation")
        latest = self.lost_delivery(later, second)
        self.assertNotEqual(original.version, latest.version)
        self.assertEqual(original.item_sha, latest.item_sha)
        self.approved_clues.update((first, second))
        before = self.stable()
        with patch.object(PeriodicConsumption, "act", side_effect=AssertionError("receipt read tried an action")) as act:
            self.active_policy = self.beta_policy
            beta = self.control.read(self.service).item
            self.assertEqual((beta.state, beta.ticket.ledger_id, beta.ticket.cut), ("PENDING", alpha.ledger_id, alpha.cut))
            self.assertNotEqual(beta.ticket.item_sha, alpha.item_sha)
            self.unverified(self.verify(first))
            self.active_policy = self.alpha_policy
            self.assertEqual(self.control.read(self.service).item.state, "HANDLED")
            returned = self.verify(first)
            self.assertEqual((returned.state, returned.clue, returned.receipt, returned.read_only),
                             ("VERIFIED", first, original, True))
            self.assertEqual(returned.receipt.state, "VIEWED")
            self.assertEqual(self.verify(second).receipt, latest)
            self.assertTrue(all(request.subject.cut == alpha.cut and request.binding == self.binding
                                for request in self.observed))
            act.assert_not_called()
        self.assertEqual(self.stable(), before)
        self.ws.assert_no_runtime()

    def test_default_denied_wrong_action_absent_revoked_new_controller_and_project(self):
        ticket, clue = self.clues("HANDLE", "a17-alpha-handle")
        original = self.lost_delivery(ticket, clue)
        same_label_other_action = self.control.receipt_clue(ticket, action="VIEW", operation_id=clue.operation_id)
        absent = self.control.receipt_clue(ticket, action="HANDLE", operation_id="a17-a-response-never-attempted")
        denied_controller = self.controller()
        denied_clue = denied_controller.receipt_clue(ticket, action=clue.action, operation_id=clue.operation_id)
        self.assertEqual(denied_controller.read(self.service).item.state, "HANDLED")
        self.unverified(denied_controller.read_receipt(self.service, clue=denied_clue))
        self.unverified(self.verify(clue))  # Ordinary read and processing grants are insufficient.
        self.approved_clues.update((clue, same_label_other_action, absent))
        before = self.stable()
        self.unverified(self.verify(same_label_other_action))  # Allowed inquiry; row proves another action.
        self.unverified(self.verify(absent))
        self.assertEqual(self.verify(clue).receipt, original)

        # Same path/reference plus a snapshot cannot revive an in-process clue.
        fresh = self.controller(disclose=True)
        reopened = ConfigurationService.open(self.ws.db, self.ws.origin)
        self.assertEqual(fresh.read(reopened).item.state, "HANDLED")
        self.unverified(fresh.read_receipt(reopened, clue=clue))
        self.direction_allowed = False
        self.unverified(self.verify(clue))
        self.direction_allowed = True
        self.approved_clues.remove(clue)
        self.unverified(self.verify(clue))
        self.approved_clues.add(clue)

        # Another genuine workspace has no active grant for this original.
        area = Path(self.ws.authored).parent / "other ordinary project"
        prepare_fixture(area)
        other_db, other_origin = area / "workspace.sqlite", area / "origin.txt"
        initial = ConfigurationService.initialize(other_db, other_origin,
            json.loads((area / "bundle.json").read_bytes()))
        other = ConfigurationService.open(other_db, other_origin, expected_pin=initial["pin"])
        self.unverified(self.control.read_receipt(other, clue=clue))
        self.assertEqual(self.stable(), before)

        # An unavailable original ledger is not re-created or read as empty.
        unavailable = self.ref.path.with_suffix(".temporarily-offline")
        self.ref.path.rename(unavailable)
        try:
            self.unverified(self.verify(clue))
            self.assertFalse(self.ref.path.exists())
            self.assertEqual(unavailable.read_bytes(), before[1])
        finally:
            unavailable.rename(self.ref.path)
        self.assertEqual(self.stable(), before)
        self.ws.assert_no_runtime()

    def test_concurrent_ordinary_action_changes_snapshot_then_exact_read_is_idempotent(self):
        alpha, clue = self.clues("VIEW", "a17-concurrent-original-view")
        original = self.lost_delivery(alpha, clue)
        self.approved_clues.add(clue)
        successor, other = self.clues("HANDLE", "a17-concurrent-independent-action")
        writer = self.controller()
        entered, written = Event(), Event()

        def let_writer_finish():
            entered.set()
            self.assertTrue(written.wait(12))

        def actual_other_action():
            self.assertTrue(entered.wait(12))
            try:
                return writer.act(self.service, expected=successor, action=other.action, operation_id=other.operation_id)
            finally:
                written.set()

        self.paired_hook = let_writer_finish
        with ThreadPoolExecutor(max_workers=2) as pool:
            pending = pool.submit(actual_other_action)
            self.unverified(self.verify(clue))
            latest = pending.result(timeout=12)
        self.assertEqual(latest.state, "RECORDED", latest)
        self.assertGreater(latest.receipt.version, original.version)
        self.paired_hook = None
        before = self.stable()
        with ThreadPoolExecutor(max_workers=2) as pool:
            returned = tuple(pool.map(self.verify, (clue, clue)))
        self.assertEqual(returned, (PeriodicReceiptRead("VERIFIED", "periodic_original_receipt_verified",
                                                        original, clue),) * 2)
        self.assertEqual(self.stable(), before)
        self.ws.assert_no_runtime()


    def test_ordinary_workspace_confirmation_during_read_leaves_old_original_unverified(self):
        old, clue = self.clues("HANDLE", "a17-expiring-same-cut-selector")
        original = self.lost_delivery(old, clue)
        self.approved_clues.add(clue)
        self.assertEqual(self.verify(clue).receipt, original)
        ledger_before = (self.ref.path.read_bytes(), self.ref.path.stat().st_mtime_ns)
        entered, confirmed = Event(), Event()

        def allow_normal_confirmation():
            entered.set()
            self.assertTrue(confirmed.wait(12))

        def advance_outside_receipt_reader():
            self.assertTrue(entered.wait(12))
            try:
                self.advance("a17-unrelated-new-confirmed-cut", **{"power.timing": "DISABLED"})
            finally:
                confirmed.set()

        self.paired_hook = allow_normal_confirmation
        with ThreadPoolExecutor(max_workers=2) as pool:
            written = pool.submit(advance_outside_receipt_reader)
            self.unverified(self.verify(clue))
            written.result(timeout=12)
        self.paired_hook = None
        self.service = ConfigurationService.open(self.ws.db, self.ws.origin, expected_pin=self.f.current["pin"])
        fresh = self.control.read(self.service).item
        self.assertEqual((fresh.state, fresh.ticket.item_sha, fresh.ticket.basis_sha),
                         ("HANDLED", old.item_sha, old.basis_sha))
        self.assertNotEqual(fresh.ticket.cut, old.cut)
        self.unverified(self.verify(clue))
        self.assertEqual((self.ref.path.read_bytes(), self.ref.path.stat().st_mtime_ns), ledger_before)
        self.ws.assert_no_runtime()
