"""Concurrent host revocation and physical custody at A11 delivery."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
import os
import sqlite3
from threading import Event
from unittest import TestCase

from forgepcb.circuit_session import open_circuit_audit_workspace
from forgepcb.logical_direction_consumption import Consumption, Delivery
from forgepcb.transaction_inputs import encode

import test_a11_logical_direction_consumption as original


class A11ConsumptionTerminalTests(TestCase):
    def setUp(self):
        original.A11LogicalDirectionConsumption.setUp(self)

    def probe(self, route, disturbance):
        if disturbance in ("hardlink", "terminal_hardlink"):
            original.require_synthetic_hardlink(self, self.path.parent)
        ref = original.A11LogicalDirectionConsumption.provision(self)
        host = original.A11LogicalDirectionConsumption.host
        ticket = host(self, ref).read(self.service).ticket
        bytes_at_start = ref.path.read_bytes()
        inputs_at_start = self.ws.snapshot()
        ready, changed = Event(), Event()
        auth = ref.path.with_name("independent-host-authorization.sqlite")
        with closing(sqlite3.connect(auth)) as db:
            db.execute("CREATE TABLE permission_snapshot(direction INTEGER, processing INTEGER)")
            db.execute("INSERT INTO permission_snapshot VALUES(1, 1)")
            db.commit()
        calls = 0
        alias = ref.path.with_name("a11-synthetic-late-alias")

        def permissions():
            with closing(sqlite3.connect(auth.as_uri() + "?mode=ro", uri=True)) as db:
                # Real independent SQLite snapshot, not two staged checks.
                return db.execute("SELECT direction, processing FROM permission_snapshot").fetchone()

        def wait_for_external_change():
            ready.set()
            if not changed.wait(timeout=20):
                raise RuntimeError("synthetic source notification timed out")

        def direction(store):
            nonlocal calls
            calls += 1
            if disturbance == "processing" and calls == 4:
                # First grant in the post-permit genuine second A10 restore.
                wait_for_external_change()
            return self.f.grant(store) if permissions()[0] == 1 else None

        def permits(_intent):
            # Independent old read may already have its (genuine) result when
            # another thread acts. No permission mutation inside this callback.
            _, allow = permissions()
            if disturbance not in ("processing", "terminal_hardlink"):
                wait_for_external_change()
            return allow == 1

        def paired(store, request):
            allow_direction, allow_processing = permissions()
            if disturbance == "terminal_hardlink":
                wait_for_external_change()
            return Delivery(request, self.f.grant(store) if allow_direction == 1 else None,
                            allow_processing == 1)

        control = host(self, ref, direction=direction, permits=permits, deliver=paired)
        with ThreadPoolExecutor(max_workers=1) as pool:
            if route == "READ":
                run = pool.submit(control.read, self.service)
            else:
                run = pool.submit(control.act, self.service, expected=ticket, action="HANDLE",
                                  operation_id="independent-late-fault/" + disturbance)
            try:
                self.assertTrue(ready.wait(timeout=20))
                if disturbance in ("direction", "processing"):
                    # The two fixed statements belong to this synthetic
                    # independent host, never to the consumer DB or Workspace.
                    command = ("UPDATE permission_snapshot SET direction=0" if disturbance == "direction"
                               else "UPDATE permission_snapshot SET processing=0")
                    with closing(sqlite3.connect(auth)) as db:
                        db.execute(command)
                        db.commit()
                elif disturbance in ("hardlink", "terminal_hardlink"):
                    os.link(ref.path, alias)
                else:
                    with open_circuit_audit_workspace(self.ws.db, self.ws.origin) as store:
                        old = store.recover(expected=ticket.cut.pin)["task"]
                    updated = replace(old, generation=old.generation + 1,
                                      locks=(*old.locks, ("logical", "drawing", "independent new protection")))
                    self.ws.cli("replace-task", "--task", self.ws.write("late-actual-task", encode(updated)),
                                "--pin", ticket.cut.pin)
                    self.assertNotEqual(self.ws.cli("show")["pin"], ticket.cut.pin)
                expected_inputs = self.ws.snapshot()
            finally:
                changed.set()
            result = run.result(timeout=20)

        if alias.exists():
            alias.unlink()
        with closing(sqlite3.connect(ref.path)) as ledger:
            records = ledger.execute("SELECT count(1) FROM consumption_actions").fetchone()[0]
        released = (getattr(result, "ticket", None), getattr(result, "review", None),
                    getattr(result, "receipt", None))
        self.assertEqual((result.state, tuple(value is not None for value in released), records),
                         ("HOLD", (False, False, False), 0))
        self.assertEqual(ref.path.read_bytes(), bytes_at_start)
        self.assertEqual(self.ws.snapshot(), expected_inputs)
        if disturbance != "move":
            self.assertEqual(expected_inputs, inputs_at_start)
        else:
            for fixed in (self.ws.origin, self.ws.ledger_file):
                self.assertEqual(expected_inputs[fixed.name], inputs_at_start[fixed.name])
        self.ws.assert_no_runtime()

    def test_read_after_direction_revocation_in_permit_wait(self):
        self.probe("READ", "direction")

    def test_handle_after_direction_revocation_in_permit_wait(self):
        self.probe("HANDLE", "direction")

    def test_read_after_hardlink_in_permit_wait(self):
        self.probe("READ", "hardlink")

    def test_handle_after_hardlink_in_permit_wait(self):
        self.probe("HANDLE", "hardlink")

    def test_read_after_actual_workspace_head_moves_in_permit_wait(self):
        self.probe("READ", "move")

    def test_handle_after_actual_workspace_head_moves_in_permit_wait(self):
        self.probe("HANDLE", "move")

    def test_read_after_processing_revocation_during_second_p05_read(self):
        self.probe("READ", "processing")

    def test_handle_after_processing_revocation_during_second_p05_read(self):
        self.probe("HANDLE", "processing")

    def test_read_after_hardlink_during_final_paired_authority(self):
        self.probe("READ", "terminal_hardlink")

    def test_handle_after_hardlink_during_final_paired_authority(self):
        self.probe("HANDLE", "terminal_hardlink")

    def test_no_paired_snapshot_does_not_combine_unrelated_genuine_grants(self):
        ref = original.A11LogicalDirectionConsumption.provision(self)
        old = original.A11LogicalDirectionConsumption.host(self, ref).read(self.service).ticket
        control = Consumption(ref, binding=self.binding, originals=self.originals,
                              direction_authorize=self.f.grant, permits=lambda _intent: True)
        before = ref.path.read_bytes()
        result = control.read(self.service)
        self.assertEqual((result.state, result.ticket, result.review), ("UNVERIFIED", None, None))
        applied = control.act(self.service, expected=old, action="HANDLE", operation_id="not-paired")
        self.assertEqual((applied.state, applied.receipt), ("UNVERIFIED", None))
        self.assertEqual(ref.path.read_bytes(), before)

    def test_wrong_paired_intent_or_substituted_raw_grant_cannot_deliver(self):
        ref = original.A11LogicalDirectionConsumption.provision(self)
        host = original.A11LogicalDirectionConsumption.host
        old = host(self, ref).read(self.service).ticket
        before = ref.path.read_bytes()
        for mode in ("wrong-action", "wrong-raw-source"):
            with self.subTest(mode=mode):
                def paired(store, request):
                    grant = self.f.grant(store)
                    if mode == "wrong-action":
                        request = replace(request, intent=replace(request.intent, action="PROMPT"))
                    else:
                        basis = replace(grant.basis, alternate=replace(grant.basis.alternate,
                                                                      candidate_id="same-cut-other-label"))
                        grant = replace(grant, basis=basis)
                    return Delivery(request, grant, True)

                result = host(self, ref, deliver=paired).act(
                    self.service, expected=old, action="HANDLE", operation_id="wrong-paired")
                self.assertEqual((result.state, result.receipt), ("HOLD", None))
                self.assertEqual(ref.path.read_bytes(), before)
