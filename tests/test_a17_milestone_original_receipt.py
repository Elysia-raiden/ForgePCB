"""Same-cut original milestone receipts from a real independent synthetic host."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import json
from threading import Event
from unittest import TestCase
from unittest.mock import patch

from forgepcb.configuration_service import ConfigurationService
from forgepcb.logical_direction_consumption import (
    Binding, Consumption, Delivery, MilestoneReceiptDisclosure, MilestoneReceiptRead, provision,
)
from forgepcb.logical_direction_review import Cause
from forgepcb.project import digest
import test_a10_logical_direction_followup as fixture
from test_configuration_cli import prepare_fixture


class MilestoneOriginalReceiptTests(TestCase):
    def setUp(self):
        self.host = fixture.A10LogicalDirectionFollowup()
        self.host.setUp()
        self.addCleanup(self.host.doCleanups)
        self.ws, self.service = self.host.ws, self.host.service
        self.pin, self.basis, self.cause = self.host.current["pin"], self.host.basis, self.host.cause
        origin, project = self.service.workspace_origin, self.ws.inputs["project"]
        scope = digest(["forgepcb.logical-continuation.scope/1", origin, project, ["configuration"],
                        ["port/console", "port/debug", "port/sensor"], ["title"]])
        self.binding = Binding(origin, project, scope, "configuration", "a17-milestone-host")
        path = self.ws.authored.parent / "independent-a17-milestone" / "original-receipt.sqlite"
        path.parent.mkdir()
        self.originals = self.ws.bundle.resolve(), self.ws.ledger_file.resolve()
        self.ref = provision(path, service=self.service, binding=self.binding, originals=self.originals)
        self.direction_allowed = True
        self.approved_clues = set()
        self.observed = []
        self.paired_hook = None
        self.control = self.controller(disclose=True)

    def direction(self, store):
        if not self.direction_allowed:
            return None
        return self.host.grant(store, causes=(self.cause,), basis=self.basis, pin=self.pin)

    def controller(self, *, disclose=False):
        def permits(intent):
            return intent.binding == self.binding

        def disclose_one(store, request):
            self.observed.append(request)
            live = self.direction(store)
            if self.paired_hook is not None:
                self.paired_hook()
            return MilestoneReceiptDisclosure(request, live, request.binding == self.binding
                                              and request.clue in self.approved_clues)

        return Consumption(self.ref, binding=self.binding, originals=self.originals,
            direction_authorize=self.direction, permits=permits,
            deliver=lambda store, req: Delivery(req, self.direction(store), permits(req.intent)),
            disclose_receipt=disclose_one if disclose else None)

    def clues(self, action, operation):
        ticket = self.control.read(self.service).ticket
        clue = self.control.receipt_clue(ticket, action=action, operation_id=operation)
        self.assertIsNotNone(clue)
        return ticket, clue

    def lost_delivery(self, ticket, clue):
        # Original user action only. The transport fixture knows what the
        # recorder returned, but the later lookup gets only the saved clue.
        actual = self.control.act(self.service, expected=ticket, action=clue.action,
                                  operation_id=clue.operation_id)
        self.assertEqual(actual.state, "RECORDED", actual)
        return actual.receipt

    def verify(self, clue):
        return self.control.read_receipt(self.service, clue=clue)

    def unverified(self, view):
        self.assertEqual(view, MilestoneReceiptRead("UNVERIFIED", "milestone_original_receipt_unverified"))

    def stable(self):
        return self.ws.snapshot(), self.ref.path.read_bytes(), self.ref.path.stat().st_mtime_ns

    def test_actual_lost_reply_and_later_same_milestone_action_return_distinct_originals(self):
        first, clue = self.clues("VIEW", "a17-milestone-original-view")
        projected = self.control.read(self.service)
        self.assertEqual((projected.state, projected.review.causes[0].fact_id),
                         ("PENDING", self.cause.fact_id))
        original = self.lost_delivery(first, clue)
        later, second = self.clues("HANDLE", "a17-milestone-later-handle")
        latest = self.lost_delivery(later, second)
        self.assertEqual((first.item_sha, first.cut, first.round_id, first.facts_sha),
                         (later.item_sha, later.cut, later.round_id, later.facts_sha))
        self.assertNotEqual(original.version, latest.version)
        self.approved_clues.update((clue, second))
        before = self.stable()
        with patch.object(Consumption, "act", side_effect=AssertionError("receipt read tried an action")) as act:
            self.assertEqual(self.control.read(self.service).state, "HANDLED")
            exact = self.verify(clue)
            self.assertEqual((exact.state, exact.clue, exact.receipt, exact.read_only),
                             ("VERIFIED", clue, original, True))
            self.assertEqual(exact.receipt.state, "VIEWED")
            self.assertEqual(self.verify(second).receipt, latest)
            self.assertEqual(len(self.observed), 2)
            self.assertTrue(all(row.binding == self.binding for row in self.observed))
            act.assert_not_called()
        self.assertEqual(self.stable(), before)
        self.ws.assert_no_runtime()

    def test_default_denied_wrong_action_absent_revocation_controller_project_and_custody(self):
        ticket, clue = self.clues("HANDLE", "a17-milestone-handle")
        original = self.lost_delivery(ticket, clue)
        wrong = self.control.receipt_clue(ticket, action="VIEW", operation_id=clue.operation_id)
        absent = self.control.receipt_clue(ticket, action="HANDLE", operation_id="a17-never-sent-milestone")
        default = self.controller()
        self.assertEqual(default.read(self.service).state, "HANDLED")
        self.unverified(default.read_receipt(self.service, clue=default.receipt_clue(
            ticket, action=clue.action, operation_id=clue.operation_id)))
        self.unverified(self.verify(clue))  # Ordinary direction and processing grants are insufficient.
        self.approved_clues.update((clue, wrong, absent))
        before = self.stable()
        self.unverified(self.verify(wrong))  # Genuine permission to look, not assertion of a matching row.
        self.unverified(self.verify(absent))
        self.assertEqual(self.verify(clue).receipt, original)

        restarted = self.controller(disclose=True)
        reopened = ConfigurationService.open(self.ws.db, self.ws.origin)
        self.assertEqual(restarted.read(reopened).state, "HANDLED")
        self.unverified(restarted.read_receipt(reopened, clue=clue))
        self.direction_allowed = False
        self.unverified(self.verify(clue))
        self.direction_allowed = True
        self.approved_clues.remove(clue)
        self.assertEqual(self.control.read(self.service).state, "HANDLED")
        self.unverified(self.verify(clue))
        self.approved_clues.add(clue)

        area = self.ws.authored.parent / "different-synthetic-project"
        prepare_fixture(area)
        another_db, another_origin = area / "workspace.sqlite", area / "origin.txt"
        fresh = ConfigurationService.initialize(another_db, another_origin,
            json.loads((area / "bundle.json").read_bytes()))
        other = ConfigurationService.open(another_db, another_origin, expected_pin=fresh["pin"])
        self.unverified(self.control.read_receipt(other, clue=clue))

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

    def test_concurrent_independent_later_action_withholds_moved_read_then_old_receipt_survives(self):
        alpha, clue = self.clues("VIEW", "a17-milestone-concurrent-view")
        original = self.lost_delivery(alpha, clue)
        self.approved_clues.add(clue)
        next_ticket, other = self.clues("HANDLE", "a17-milestone-concurrent-handle")
        writer = self.controller()
        entered, written = Event(), Event()

        def paired_wait():
            entered.set()
            self.assertTrue(written.wait(12))

        def other_ordinary_action():
            self.assertTrue(entered.wait(12))
            try:
                return writer.act(self.service, expected=next_ticket, action=other.action,
                                  operation_id=other.operation_id)
            finally:
                written.set()

        self.paired_hook = paired_wait
        with ThreadPoolExecutor(max_workers=2) as pool:
            pending = pool.submit(other_ordinary_action)
            self.unverified(self.verify(clue))
            latest = pending.result(timeout=12)
        self.assertEqual(latest.state, "RECORDED", latest)
        self.assertGreater(latest.receipt.version, original.version)
        self.paired_hook = None
        before = self.stable()
        with ThreadPoolExecutor(max_workers=2) as pool:
            returned = tuple(pool.map(self.verify, (clue, clue)))
        self.assertEqual(returned, (MilestoneReceiptRead("VERIFIED", "milestone_original_receipt_verified",
                                                         original, clue),) * 2)
        self.assertEqual(self.stable(), before)
        self.ws.assert_no_runtime()

    def test_actual_new_confirmed_milestone_during_terminal_disclosure_cannot_return_old(self):
        old, clue = self.clues("HANDLE", "a17-milestone-before-new-cut")
        original = self.lost_delivery(old, clue)
        self.approved_clues.add(clue)
        self.assertEqual(self.verify(clue).receipt, original)
        ledger_before = self.ref.path.read_bytes(), self.ref.path.stat().st_mtime_ns
        draft = self.ws.draft(pair=("USART2", "I2C1"))
        draft["checks"][self.ws.inputs["optional"]] = "AUTO"
        preview = self.service.preview(draft, expected_pin=self.pin)
        entered, finished = Event(), Event()

        def terminal_read():
            entered.set()
            self.assertTrue(finished.wait(12))

        def independent_confirmation():
            self.assertTrue(entered.wait(12))
            try:
                return self.service.confirm(draft, expected_pin=self.pin, preview_digest=preview["preview_digest"],
                    actor=self.ws.inputs["actors"]["workbench"], operation_id="a17-new-current-milestone")
            finally:
                finished.set()

        self.paired_hook = terminal_read
        with ThreadPoolExecutor(max_workers=2) as pool:
            approved = pool.submit(independent_confirmation)
            self.unverified(self.verify(clue))
            receipt = approved.result(timeout=12)
        self.assertEqual(receipt["state"], "COMMITTED")
        self.paired_hook = None

        # Register the genuine new milestone through the same normal host.
        current = self.service.show()
        authority = replace(self.basis.authority, revision=current["revision"], required_actions=tuple(
            replace(req, action=replace(req.action, scope=replace(req.action.scope, revision=current["revision"])))
            for req in self.basis.authority.required_actions))
        self.pin = current["pin"]
        self.basis = replace(self.basis, pin=self.pin, generation=current["generation"], authority=authority,
                             limits=replace(self.basis.limits, revision=current["revision"]))
        event = current["events"][-1]
        self.cause = Cause("MILESTONE", "commit/" + event["event_id"], digest(event), self.pin)
        fresh = self.control.read(self.service)
        self.assertEqual((fresh.state, fresh.ticket.ledger_id, fresh.ticket.version), ("PENDING", old.ledger_id, 0))
        self.assertNotEqual((fresh.ticket.cut, fresh.ticket.round_id, fresh.ticket.facts_sha),
                            (old.cut, old.round_id, old.facts_sha))
        self.unverified(self.verify(clue))
        self.assertEqual((self.ref.path.read_bytes(), self.ref.path.stat().st_mtime_ns), ledger_before)
        self.ws.assert_no_runtime()
