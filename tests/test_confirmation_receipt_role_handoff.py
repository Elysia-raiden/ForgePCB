"""Synthetic configuration commits and cold, read-only receipt delivery."""
from concurrent.futures import ProcessPoolExecutor
from dataclasses import asdict, replace
from hashlib import sha256
import json
from multiprocessing import get_context
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from threading import Event
import unittest

from forgepcb import configuration_confirmation_readback as readback
from forgepcb import configuration_history, confirmation_receipt_role_handoff as handoff
from forgepcb.circuit_evidence import Circuit, Model, Part
from forgepcb.configuration_service import ConfigurationService
from forgepcb.configuration_workflow import POLICY_REFERENCE
from forgepcb.event_inputs import LogicalDesign
from forgepcb.logical_object_facts import FactCut
from forgepcb.project import canonical, digest
from forgepcb.rules import Interval
from forgepcb.source_checks import PinTable, Source
from forgepcb.stackup import Layer, Mask, Scope, Stackup
from forgepcb.transaction_inputs import TaskPackage, encode
from forgepcb.transactions import Workspace


WITHHELD = dict(state="UNVERIFIED", confirmation=None, read_only=True, authorizes_retry=False)


def _inputs():
    sources = []

    def register(name, text):
        source = Source(name, "1", sha256(text.encode()).hexdigest())
        sources.append((source, text))
        return source

    data = register("synthetic-inputs", "R1 1000 ohm SIG GND; top core bottom; OUT on P1")
    library = register("synthetic-mux", canonical(dict(
        device="Toy", package="One", supply_mv=[3000, 3600], pads={"1": ["P1"]},
        source=dict(url="https://synthetic.invalid/pins", pinout="P1", revision="1", sha256=data.sha256),
        functions={"A": {"TX": ["P1", 1, "out"]}})))
    register(POLICY_REFERENCE, canonical(dict(library=asdict(library), locks={}, checks={})))
    requirements = dict(device="Toy", package="One", supply_mv=3300, fixed={}, pullups={},
                        modes={"run": ["output"]}, ports={"output": dict(
                            instances=["A"], signals={"TX": "SIG"}, peer={"TX": "in"})})
    draft = dict(library=asdict(library), requirements=requirements, checks={})

    scope = Scope("synthetic", "r1", "signal", "main", "run", "top", ("bottom",), "single", 1000)
    layers = (Layer("top", "copper", Interval(30000, 35000), data),
              Layer("core", "dielectric", Interval(90000, 100000), data, Interval(3900000, 4100000)),
              Layer("bottom", "copper", Interval(30000, 35000), data))
    stack = Stackup(scope, data, layers, Mask(data, False))
    part = Part("R1", "R", 1000, "ohm", (("1", "SIG"), ("2", "GND")))
    circuit = Circuit("test", "GND", (part,), data, "R1", True)
    model = Model("R", "resistor", ("1", "2"), 1, 2000, ("run",), data, "R1")
    pins = PinTable(data, "R", "1", "R1", ("table",), "R", "pair", (("1", "A"), ("2", "B")), True)
    logical = LogicalDesign("synthetic", "r1", "Receipt", (circuit,), (model,), (), (pins,), stack)
    task = TaskPackage("synthetic", 1, (("goal", "Assign output"),), (), tuple(sources),
                       "test", "run", (("logical", "configuration"),))
    return json.loads(canonical(dict(task=encode(task), logical=encode(logical)))), draft


class _Host:
    """One independent local read authorization, bound anew on each open."""

    def __init__(self, cut, scope, reader="alice", permitted=True, allowed_operation_id="assign-output"):
        self.cut = cut
        self.scope = scope
        self.reader = reader
        self.permitted = permitted
        self.allowed_operation_id = allowed_operation_id
        self.retired = Event()
        self.access = None

    def authorize(self, workspace):
        binding = readback.ReadbackAccess(workspace, self.cut, self.scope.pending, self.retired)
        self.access = handoff.ReceiptAccess(self.reader, self.permitted, binding, self.scope.position,
                                            self.allowed_operation_id)
        return self.access

    def retire(self):
        self.retired.set()

    def current_access(self):
        return self.access


def _cold_read(folder, cut, record, scope, reader, permitted, retire_on_return, allowed_operation_id):
    """Runs in a new interpreter with no draft, writer, or confirmation response."""
    pending = readback.PendingConfirmation(**json.loads(record.read_text(encoding="utf-8")))
    approval = handoff.ApprovedAttempt(str(record), pending)
    host = _Host(cut, scope, reader, permitted, allowed_operation_id)

    def current_access():
        if retire_on_return:
            host.retire()
        # Return the same object even on retirement, forcing the final check.
        return host.current_access()

    # Observe real calls, including an idempotent resend which would leave the
    # journal unchanged. The observer never changes authorization.
    writes = []
    delivery_order = []

    def observe(frame, kind, value):
        if kind == "call" and frame.f_code in (ConfigurationService.confirm.__code__,
                                               Workspace.confirm_configuration.__code__):
            writes.append(frame.f_code.co_name)
        if kind == "return" and frame.f_code is readback.read.__code__:
            delivery_order.append(value["state"])
        if kind == "return" and frame.f_code is _Host.retire.__code__:
            delivery_order.append("RETIRED")
        if kind == "return" and frame.f_code is handoff.read.__code__:
            delivery_order.append(value["state"])

    sys.setprofile(observe)
    try:
        service = ConfigurationService.open(folder / "db", folder / "origin", expected_pin=cut.pin)
        result = handoff.read(service, approval=approval, authorize=host.authorize,
                              current_access=current_access)
        # The test observer has separate history access. Read the page only
        # after delivery so it cannot provide the approval, cut or receipt.
        page = configuration_history.read(service, expected_pin=cut.pin)
    finally:
        sys.setprofile(None)
    return result, writes, host.retired.is_set(), page, delivery_order


class ConfirmationReceiptHandoffTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.folder = Path(directory.name)
        self.approval = self.folder / "approval-A"
        self.history_rows = {}
        self.scope, self.cut, self.expected = self.commit(self.folder, self.approval)
        self.pending = self.scope.pending

    def commit(self, folder, approval, actor="alice"):
        bundle, draft = _inputs()
        db, origin = folder / "db", folder / "origin"
        initial = ConfigurationService.initialize(db, origin, bundle)
        service = ConfigurationService.open(db, origin, expected_pin=initial["pin"])
        preview = service.preview(draft, expected_pin=initial["pin"])
        self.assertEqual((preview["status"], preview["generation"]), ("READY", 1))
        self.assertTrue(preview["can_confirm"], preview["conflicts"])
        self.assertEqual(service.show(expected_pin=initial["pin"])["events"], [])
        pending = readback.PendingConfirmation(service.workspace_origin, initial["pin"], actor,
                                               "assign-output", preview["preview_digest"])
        with approval.open("x", encoding="utf-8") as record:
            record.write(canonical(asdict(pending)))
        scope = handoff.ApprovedAttempt(str(approval), pending)

        # Only the test oracle sees the writer's event. The disconnected
        # client retains its pre-send identity and receives no acknowledgement.
        committed = service.confirm(draft, expected_pin=pending.parent_pin, actor=pending.actor,
                                    operation_id=pending.operation_id, preview_digest=pending.preview_digest)
        confirmation = committed["confirmation"]
        self.assertEqual((confirmation["actor"], confirmation["operation_id"], confirmation["pin"],
                          confirmation["preview_digest"]),
                         (actor, "assign-output", initial["pin"], preview["preview_digest"]))
        event = committed["event"]
        self.assertEqual((committed["state"], event["kind"], event["changed_ids"], event["sequence"]),
                         ("COMMITTED", "logic_committed", ["configuration"], 1))
        self.assertEqual(event["operation_id"], pending.operation_id)
        self.history_rows[folder] = dict(event_id=event["event_id"], sequence=1, generation=2,
                                         revision=event["revision"],
                                         configuration_sha256=digest(committed["configuration"]))
        after = service.show()
        self.assertEqual((after["generation"], after["revision"]), (2, event["revision"]))
        cut = FactCut(after["project_id"], after["pin"], after["revision"], 2, "run", after["event_checkpoint"])
        expected = dict(state="CONFIRMED", read_only=True, authorizes_retry=False,
                        confirmation=dict(event_id=event["event_id"], operation_id="assign-output",
                                          sequence=1, generation=2, relation="CURRENT"))
        return scope, cut, expected

    def reopen(self, *, reader="alice", permitted=True, retire=False, folder=None, cut=None,
               approval=None, scope=None, allowed_operation_id="assign-output", latest=None):
        folder = folder or self.folder
        cut = cut or self.cut
        with ProcessPoolExecutor(max_workers=1, mp_context=get_context("spawn")) as pool:
            result, writes, retired, page, delivery_order = pool.submit(
                _cold_read, folder, cut, approval or self.approval, scope or self.scope,
                reader, permitted, retire, allowed_operation_id).result()
        self.assertEqual(writes, [])
        self.assertEqual(retired, retire)
        if retire:
            self.assertEqual(delivery_order, ["CONFIRMED", "RETIRED", "UNVERIFIED"])
        self.assertEqual(page["status"], "OK")
        history = page["history"]
        count = 1 if latest is None else 2
        self.assertEqual(history["confirmation_count"], count)
        self.assertEqual(history["first_confirmation"], self.history_rows[folder])
        self.assertEqual(history["latest_confirmation"], latest or self.history_rows[folder])
        self.assertIs(history["latest_is_current"], True)
        service = ConfigurationService.open(folder / "db", folder / "origin", expected_pin=cut.pin)
        after = service.show(expected_pin=cut.pin)
        self.assertEqual((after["generation"], after["event_checkpoint"], len(after["events"])),
                         (count + 1, cut.event_checkpoint, count))
        return result

    def test_operation_scope_cannot_borrow_another_grant_in_the_same_workspace(self):
        service = ConfigurationService.open(self.folder / "db", self.folder / "origin", expected_pin=self.cut.pin)
        _, draft = _inputs()
        draft["requirements"]["ports"]["output"]["signals"]["TX"] = "ALT"
        preview = service.preview(draft, expected_pin=self.cut.pin)
        self.assertTrue(preview["can_confirm"], preview["conflicts"])
        record = self.folder / "approval-reroute"
        pending = readback.PendingConfirmation(service.workspace_origin, self.cut.pin, "alice",
                                               "reroute-output", preview["preview_digest"])
        record.write_text(canonical(asdict(pending)), encoding="utf-8")
        scope = handoff.ApprovedAttempt(str(record), pending)
        committed = service.confirm(draft, expected_pin=pending.parent_pin, actor=pending.actor,
                                    operation_id=pending.operation_id, preview_digest=pending.preview_digest)
        event = committed["event"]
        self.assertEqual((committed["state"], event["operation_id"], event["sequence"]),
                         ("COMMITTED", "reroute-output", 2))
        self.assertEqual(event["parent_event_id"], self.expected["confirmation"]["event_id"])
        after = service.show()
        cut = FactCut(self.cut.project_id, after["pin"], event["revision"], 3, "run", after["event_checkpoint"])
        latest = dict(event_id=event["event_id"], sequence=2, generation=3, revision=event["revision"],
                      configuration_sha256=digest(committed["configuration"]))
        expected = dict(state="CONFIRMED", read_only=True, authorizes_retry=False,
                        confirmation=dict(event_id=event["event_id"], operation_id="reroute-output",
                                          sequence=2, generation=3, relation="CURRENT"))
        # Keep the approved request, binding, reader, position and cut fixed.
        held = dict(approval=record, scope=scope, cut=cut, latest=latest)
        self.assertEqual(self.reopen(**held, allowed_operation_id="reroute-output"), expected)
        self.assertEqual(self.reopen(**held, allowed_operation_id="assign-output"), WITHHELD)
        self.assertEqual(self.reopen(**held, allowed_operation_id="reroute-output"), expected)

    def test_operation_scope_missing_or_narrowed_on_recheck(self):
        self.assertEqual(self.reopen(allowed_operation_id=None), WITHHELD)
        service = ConfigurationService.open(self.folder / "db", self.folder / "origin", expected_pin=self.cut.pin)
        host = _Host(self.cut, self.scope)
        decisions = []

        def narrow(workspace):
            if decisions:
                host.allowed_operation_id = "reroute-output"
            decisions.append(host.allowed_operation_id)
            return host.authorize(workspace)

        self.assertEqual(handoff.read(service, approval=self.scope, authorize=narrow,
                                      current_access=host.current_access), WITHHELD)
        self.assertEqual(decisions, ["assign-output", "reroute-output"])

    def test_cold_read_retire_before_delivery_and_reopen_with_new_grant(self):
        self.assertEqual(self.reopen(), self.expected)
        self.assertEqual(self.reopen(retire=True), WITHHELD)
        self.assertEqual(self.reopen(), self.expected)

    def test_independent_reissue_never_revives_the_retired_access(self):
        db, origin = self.folder / "db", self.folder / "origin"
        service = ConfigurationService.open(db, origin, expected_pin=self.cut.pin)
        old = _Host(self.cut, self.scope)

        def retire():
            old.retire()
            return old.current_access()

        self.assertEqual(handoff.read(service, approval=self.scope, authorize=old.authorize,
                                      current_access=retire), WITHHELD)
        original = old.current_access()
        self.assertTrue(original.binding.retired.is_set())

        reopened = ConfigurationService.open(db, origin, expected_pin=self.cut.pin)
        # Neither the old access object nor its signal rebound on a new
        # handle can provide the receipt. The pending approval is unchanged.
        self.assertEqual(handoff.read(reopened, approval=self.scope, authorize=lambda ws: original,
                                      current_access=lambda: original), WITHHELD)
        self.assertEqual(handoff.read(reopened, approval=self.scope, authorize=old.authorize,
                                      current_access=old.current_access), WITHHELD)
        self.assertIsNot(old.access.binding.workspace, original.binding.workspace)
        self.assertIs(old.access.binding.retired, original.binding.retired)

        fresh = _Host(self.cut, self.scope)
        self.assertEqual(handoff.read(reopened, approval=self.scope, authorize=fresh.authorize,
                                      current_access=fresh.current_access), self.expected)
        self.assertIsNot(fresh.access, original)
        self.assertIsNot(fresh.access.binding.retired, original.binding.retired)
        self.assertTrue(original.binding.retired.is_set())
        self.assertEqual(handoff.read(reopened, approval=self.scope, authorize=old.authorize,
                                      current_access=old.current_access), WITHHELD)
        self.assertEqual(reopened.show(expected_pin=self.cut.pin)["event_checkpoint"], self.cut.event_checkpoint)

    def test_delivery_requires_the_same_live_decision(self):
        service = ConfigurationService.open(self.folder / "db", self.folder / "origin", expected_pin=self.cut.pin)
        host = _Host(self.cut, self.scope)

        def unavailable():
            raise RuntimeError("synthetic host lost the current decision")

        for check in (None, lambda: None, unavailable, lambda: replace(host.current_access())):
            with self.subTest(check=check):
                self.assertEqual(handoff.read(service, approval=self.scope, authorize=host.authorize,
                                              current_access=check), WITHHELD)
        self.assertEqual(self.reopen(), self.expected)

    def test_other_reader_cannot_use_the_original_approval(self):
        self.assertEqual(self.reopen(reader="bob"), WITHHELD)

    def test_same_facts_at_an_unapproved_position_are_withheld(self):
        other_position = self.folder / "approval-B"
        other_position.write_bytes(self.approval.read_bytes())
        self.assertEqual(self.reopen(), self.expected)
        self.assertEqual(self.reopen(approval=other_position), WITHHELD)
        self.assertEqual(self.reopen(), self.expected)

    def test_position_alone_does_not_cover_a_changed_approval(self):
        changed = replace(self.pending, parent_pin=self.cut.pin)
        self.approval.write_text(canonical(asdict(changed)), encoding="utf-8")
        self.assertEqual(self.reopen(), WITHHELD)

    def test_missing_or_changed_read_position_cannot_deliver(self):
        service = ConfigurationService.open(self.folder / "db", self.folder / "origin")
        for decisions in ((None,), (self.scope.position, str(self.folder / "approval-B"))):
            with self.subTest(decisions=decisions):
                host = _Host(self.cut, self.scope)
                observed = []

                def current(workspace):
                    position = decisions[-1] if observed else decisions[0]
                    observed.append(position)
                    host.access = replace(host.authorize(workspace), allowed_position=position)
                    return host.access

                self.assertEqual(handoff.read(service, approval=self.scope, authorize=current,
                                              current_access=host.current_access), WITHHELD)
                self.assertEqual(tuple(observed), decisions)

    def test_stale_generation_with_the_right_event_checkpoint_is_refused(self):
        self.assertEqual(self.reopen(cut=replace(self.cut, generation=1)), WITHHELD)

    def test_cold_host_readback_and_visible_history_have_separate_permissions(self):
        # All three cold opens must show the same independently checked row.
        self.assertEqual(self.reopen(), self.expected)
        self.assertEqual(self.reopen(permitted=False), WITHHELD)
        self.assertEqual(self.reopen(), self.expected)

    def test_host_failure_on_recheck_withholds_the_completed_read(self):
        service = ConfigurationService.open(self.folder / "db", self.folder / "origin", expected_pin=self.cut.pin)
        host = _Host(self.cut, self.scope)
        calls = []

        def authorize(workspace):
            calls.append(workspace)
            if len(calls) == 2:
                raise RuntimeError("synthetic authority unavailable")
            return host.authorize(workspace)

        self.assertEqual(handoff.read(service, approval=self.scope, authorize=authorize,
                                      current_access=host.current_access), WITHHELD)
        self.assertEqual(len(calls), 2)
        self.assertIs(calls[0], calls[1])
        page = configuration_history.read(service, expected_pin=self.cut.pin)
        self.assertEqual(page["history"]["latest_confirmation"], self.history_rows[self.folder])
        self.assertEqual(self.reopen(), self.expected)

    def test_access_from_an_earlier_read_handle_is_refused_on_reopen(self):
        service = ConfigurationService.open(self.folder / "db", self.folder / "origin", expected_pin=self.cut.pin)
        host = _Host(self.cut, self.scope)
        issued = []

        def authorize(workspace):
            issued.append(host.authorize(workspace))
            return issued[-1]

        self.assertEqual(handoff.read(service, approval=self.scope, authorize=authorize,
                                      current_access=host.current_access), self.expected)
        first, last = issued
        self.assertIs(first.binding.workspace, last.binding.workspace)
        reopened = ConfigurationService.open(self.folder / "db", self.folder / "origin", expected_pin=self.cut.pin)
        handles = []

        def reuse(workspace):
            handles.append(workspace)
            return last

        self.assertEqual(handoff.read(reopened, approval=self.scope, authorize=reuse,
                                      current_access=host.current_access), WITHHELD)
        self.assertEqual(len(handles), 1)
        self.assertIsNot(handles[0], last.binding.workspace)
        self.assertFalse(host.retired.is_set())
        self.assertEqual(self.reopen(), self.expected)

    def test_same_custom_number_revocation_survives_history_lookup(self):
        other = self.folder / "bob"
        other.mkdir()
        approval = self.folder / "approval-B"
        scope, cut, expected = self.commit(other, approval, actor="bob")
        pending = scope.pending
        self.assertEqual(pending.operation_id, self.pending.operation_id)
        self.assertEqual(pending.preview_digest, self.pending.preview_digest)
        self.assertNotEqual(pending.parent_pin, self.pending.parent_pin)
        self.assertNotEqual(expected["confirmation"]["event_id"], self.expected["confirmation"]["event_id"])
        bob = dict(folder=other, cut=cut, approval=approval, scope=scope, reader="bob")
        self.assertEqual(self.reopen(), self.expected)
        self.assertEqual(self.reopen(**bob), expected)

        service = ConfigurationService.open(self.folder / "db", self.folder / "origin")
        alice = _Host(self.cut, self.scope)
        self.assertEqual(handoff.read(service, approval=self.scope, authorize=alice.authorize,
                                      current_access=alice.current_access), self.expected)
        alice.retire()
        page = configuration_history.read(service, expected_pin=self.cut.pin)
        self.assertEqual(page["status"], "OK")
        row = page["history"]["latest_confirmation"]
        self.assertEqual(row["event_id"], self.expected["confirmation"]["event_id"])
        self.assertEqual(handoff.read(service, approval=self.scope, authorize=alice.authorize,
                                      current_access=alice.current_access), WITHHELD)
        self.assertEqual(handoff.read(service, approval=self.scope, authorize=lambda workspace: row,
                                      current_access=lambda: row), WITHHELD)
        self.assertEqual(self.reopen(permitted=False), WITHHELD)
        self.assertEqual(self.reopen(**(bob | {"approval": self.approval})), WITHHELD)
        self.assertEqual(self.reopen(**bob), expected)
        self.assertEqual(self.reopen(), self.expected)

    def test_same_named_project_with_its_own_commit_is_refused(self):
        other = self.folder / "other"
        other.mkdir()
        scope, cut, _ = self.commit(other, self.folder / "approval-copy")
        pending = scope.pending
        self.assertEqual(cut.project_id, self.cut.project_id)
        self.assertEqual(pending.preview_digest, self.pending.preview_digest)
        self.assertNotEqual(pending.workspace_origin, self.pending.workspace_origin)
        self.assertEqual(self.reopen(folder=other, cut=cut), WITHHELD)
