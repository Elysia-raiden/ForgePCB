"""Real A12 periodic reader plus a distinct actual host SQLite adjunct."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import asdict, replace
import os
import sqlite3
import subprocess
import sys
from threading import Barrier, Event
from unittest import TestCase

from forgepcb.circuit_session import open_circuit_audit_workspace
from forgepcb.logical_direction_consumption import Binding, provision as provision_milestone
from forgepcb.logical_direction_triggers import PeriodicProgress
from forgepcb.logical_periodic_consumption import (
    PeriodicBinding, PeriodicConsumption, PeriodicDelivery, PeriodicLedgerRef, provision_periodic,
)
from forgepcb.project import digest
from forgepcb.transaction_inputs import encode

from a08_si5l_fixture import ROOT, cli_env
import test_a11_logical_direction_triggers as synthetic
from test_a11_logical_direction_consumption import require_synthetic_hardlink


class PeriodicFixture(TestCase):
    """Shared real synthetic host for controller and actual Workbench tests."""

    def setUp(self):
        self.f = synthetic.A11DirectionTriggers()
        self.f.setup_project()
        # The mandatory timing check belongs to another concern. It can move
        # as a genuine unrelated commit without implying complete timing
        # evidence or changing this authorized logical comparison scope.
        self.f.targets = tuple(target for target in self.f.targets if target != "check/power.timing")
        self.addCleanup(self.f.doCleanups)
        self.ws, self.service = self.f.ws, self.f.service
        area = self.ws.authored.parent / "authorized-host # A12"
        area.mkdir()
        self.path = area / "periodic 办理.sqlite"
        self.originals = (self.ws.bundle.resolve(), self.ws.ledger_file.resolve())
        origin = self.service.workspace_origin
        scope = digest(["forgepcb.logical-continuation.scope/1", origin, self.ws.inputs["project"],
                        ["configuration"], sorted(self.f.targets), ["title"]])
        self.binding = PeriodicBinding(Binding(origin, self.ws.inputs["project"], scope,
                                               "configuration", "synthetic-policy"), "synthetic-subject",
                                       "synthetic-continuous-lineage", "run")

    def enroll(self, path=None):
        return provision_periodic(path or self.path, service=self.service, binding=self.binding,
                                  originals=self.originals)

    def assert_empty(self, view, *, state="HOLD"):
        self.assertEqual((view.state, view.item, view.review, view.coverage, view.progress),
                         (state, None, None, None, None))

    def policy(self, *, threshold=1):
        return self.f.policy(threshold=threshold, targets=("check/circuit.early_sim",))

    def host(self, ref, *, policy=None, binding=None, authorize=None, permits=None, deliver=None):
        from forgepcb.logical_direction_matters import MatterAuthority, PeriodicAccess

        b = binding or self.binding
        policy = self.policy() if policy is None else policy
        authority = MatterAuthority(ref.ledger_id, b.subject_id, b.lineage_id)

        def source(store):
            row = self.f.grant(store, periodic=policy)
            return PeriodicAccess(authority, row.continuation, row.basis, policy, self.ws.db.resolve())

        raw = source if authorize is None else authorize

        def paired(store, request):
            # Fixed independent synthetic authority is immutable for this
            # operation. The race tests use a separate real paired DB.
            return PeriodicDelivery(request, raw(store), request.intent.binding == b)

        return PeriodicConsumption(ref, binding=b, originals=self.originals, authorize=raw,
                                   permits=(lambda intent: intent.binding == b) if permits is None else permits,
                                   deliver=paired if deliver is None else deliver)

    def act(self, control, ticket, action, op):
        return control.act(self.service, expected=ticket, action=action, operation_id=op)

    def advance(self, label, **checks):
        self.f.confirmation(label, **checks)

    def lock_and_reconfirm(self, label, new_setting):
        with open_circuit_audit_workspace(self.ws.db, self.ws.origin) as store:
            old = store.recover(expected=self.f.current["pin"])["task"]
        task = replace(old, generation=old.generation + 1, locks=tuple(
            (domain, ident, "exact new protected reason " + label) if ident == "title" else (domain, ident, reason)
            for domain, ident, reason in old.locks))
        self.ws.cli("replace-task", "--task", self.ws.write("task-" + label, encode(task)),
                    "--pin", self.f.current["pin"])
        self.f.rebase()
        self.advance("confirmation-" + label, **{"power.timing": new_setting})


class A12PeriodicStoreBoundary(PeriodicFixture):
    def test_no_implicit_store_or_old_milestone_migration(self):
        fixed = self.ws.snapshot()
        missing = PeriodicConsumption(None, binding=self.binding, originals=self.originals,
                                      authorize=lambda _: None, permits=lambda _: True)
        self.assert_empty(missing.read(self.service), state="UNVERIFIED")
        self.assertFalse(self.path.exists())
        old = provision_milestone(self.path, service=self.service, binding=self.binding.project,
                                  originals=self.originals)
        before = old.path.read_bytes()
        held = PeriodicConsumption(old, binding=self.binding, originals=self.originals,
                                   authorize=lambda _: None, permits=lambda _: True, deliver=lambda *_: None)
        self.assert_empty(held.read(self.service), state="UNVERIFIED")
        with self.assertRaises(FileExistsError):
            self.enroll()
        self.assertEqual(old.path.read_bytes(), before)

        # Even a host relabeling a reference to this physical file cannot
        # bypass exact on-disk version/schema validation.
        relabeled = PeriodicLedgerRef(old.path, old.ledger_id, old.device, old.inode, old.workspace_files)
        self.assert_empty(self.host(relabeled).read(self.service), state="UNVERIFIED")
        self.assertEqual(old.path.read_bytes(), before)
        self.assertEqual(self.ws.snapshot(), fixed)
        self.ws.assert_no_runtime()

    def test_reserved_outputs_and_foreign_sidecar_not_touched(self):
        before = self.ws.snapshot()
        for original in (*self.originals, self.ws.db.resolve(), self.ws.origin.resolve()):
            with self.subTest(original=original.name), self.assertRaises(ValueError):
                self.enroll(original)
        side = self.path.with_name(self.path.name + "-wal")
        side.write_bytes(b"independent synthetic side artifact")
        with self.assertRaises(ValueError):
            self.enroll()
        self.assertFalse(self.path.exists())
        self.assertEqual(side.read_bytes(), b"independent synthetic side artifact")
        self.assertEqual(self.ws.snapshot(), before)
        self.ws.assert_no_runtime()


class A12PeriodicConsumption(PeriodicFixture):
    def test_waiting_no_ticket_and_processed_stable_across_unrelated_real_cut(self):
        ref = self.enroll()
        policy = self.policy()
        control = self.host(ref, policy=policy)
        initial = ref.path.read_bytes()
        self.assert_empty(control.read(self.service))
        self.assertEqual(ref.path.read_bytes(), initial)

        self.advance("first-actual-period", **{"circuit.early_sim": "AUTO"})
        at_first = self.ws.snapshot()
        first = control.read(self.service)
        ticket = first.item.ticket
        self.assertEqual((first.state, first.item.state, first.coverage.completed_windows), ("CURRENT", "PENDING", 1))
        self.assertEqual(first.review.cut, ticket.cut)
        self.assertEqual(first.review.round_id, ticket.round_id)
        self.assertEqual(ref.path.read_bytes(), initial)
        first_receipt = self.act(control, ticket, "HANDLE", "handled-real-period").receipt
        self.assertEqual(first_receipt.state, "HANDLED")
        persisted = ref.path.read_bytes()
        self.assertEqual(self.act(control, ticket, "HANDLE", "handled-real-period").receipt, first_receipt)
        unsupported = self.act(control, control.read(self.service).item.ticket, "RESOLVE", "not-resolution")
        self.assertEqual((unsupported.state, unsupported.receipt), ("HOLD", None))
        self.assertEqual(ref.path.read_bytes(), persisted)
        self.assertEqual(self.ws.snapshot(), at_first)

        self.advance("unrelated-check-not-a-window", **{"power.timing": "DISABLED"})
        now = control.read(self.service)
        self.assertEqual(now.item.state, "HANDLED")
        self.assertEqual((now.item.ticket.item_sha, now.item.ticket.basis_sha, now.item.ticket.facts_sha),
                         (ticket.item_sha, ticket.basis_sha, ticket.facts_sha))
        self.assertNotEqual((now.item.ticket.cut, now.item.ticket.round_id), (ticket.cut, ticket.round_id))
        rejected = self.act(control, ticket, "HANDLE", "handled-real-period")
        self.assertEqual((rejected.state, rejected.receipt), ("HOLD", None))
        wrong_retry = self.act(control, now.item.ticket, "HANDLE", "handled-real-period")
        self.assertEqual((wrong_retry.reason, wrong_retry.receipt), ("periodic_operation_id_conflict", None))
        self.assertEqual(ref.path.read_bytes(), persisted)

        self.cold(ref, policy, now)
        # Reopen after two actual additional windows, without viewing or
        # recording the intervening one. Only the latest review is actionable.
        self.advance("second-actual-period", **{"circuit.early_sim": "DISABLED"})
        self.advance("third-actual-period", **{"circuit.early_sim": "AUTO"})
        new = control.read(self.service)
        self.assertEqual((new.state, new.item.state, new.coverage.completed_windows), ("CURRENT", "PENDING", 3))
        self.assertNotEqual(new.item.ticket.item_sha, ticket.item_sha)
        self.assertNotEqual(new.item.ticket.facts_sha, ticket.facts_sha)
        self.assertEqual(ref.path.read_bytes(), persisted)
        with closing(sqlite3.connect(ref.path)) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM periodic_events").fetchone(), (1,))
        self.ws.assert_no_runtime()

    def cold(self, ref, policy, expected):
        before = self.ws.snapshot()
        adjunct = self.path.read_bytes()
        original = self.ws.write("independent-cold-a12-registry", dict(
            project_id=self.binding.project.project_id, pin=self.f.current["pin"], targets=self.f.targets,
            basis=asdict(self.f.basis), causes=[], requested=[], periodic=asdict(policy), milestone=False,
            binding=asdict(self.binding), ref=asdict(ref) | {"path": str(ref.path)}))
        script = """
import json, sys
from pathlib import Path
from forgepcb.configuration_service import ConfigurationService
from forgepcb.logical_direction_consumption import Binding
from forgepcb.logical_direction_matters import MatterAuthority, PeriodicAccess
from forgepcb.logical_periodic_consumption import PeriodicBinding, PeriodicConsumption, PeriodicDelivery, PeriodicLedgerRef
from test_a11_logical_direction_triggers import recovered_issuer
db, origin, budget, bundle, registry = map(Path, sys.argv[1:])
data = json.loads(registry.read_bytes())
b, r = data['binding'], data['ref']
binding = PeriodicBinding(Binding(**b['project']), b['subject_id'], b['lineage_id'], b['mode'])
ref = PeriodicLedgerRef(Path(r['path']), r['ledger_id'], r['device'], r['inode'],
                        tuple(map(tuple, r['workspace_files'])), r['format'])
def authorize(store):
    trigger = recovered_issuer(store, data)
    return PeriodicAccess(MatterAuthority(ref.ledger_id, binding.subject_id, binding.lineage_id),
                          trigger.continuation, trigger.basis, trigger.periodic, db)
def deliver(store, request):
    return PeriodicDelivery(request, authorize(store),
                            request.intent.binding == binding and request.intent.action == 'READ')
control = PeriodicConsumption(ref, binding=binding, originals=(budget, bundle), authorize=authorize,
                              permits=lambda intent: intent.action == 'READ', deliver=deliver)
service = ConfigurationService.open(db, origin, expected_pin=data['pin'])
result = control.read(service)
print(result.state, result.item.state, result.item.ticket.item_sha, result.item.ticket.round_id)
"""
        env = cli_env() | {"PYTHONPATH": str(ROOT / "tests")}
        child = subprocess.run([sys.executable, "-B", "-c", script, str(self.ws.db.resolve()),
                                str(self.ws.origin.resolve()), *map(str, self.originals[::-1]), str(original)],
                               cwd=ROOT, env=env, capture_output=True, text=True, encoding="utf-8", timeout=40)
        self.assertEqual((child.returncode, child.stderr), (0, ""))
        self.assertEqual(child.stdout.strip(), f"CURRENT HANDLED {expected.item.ticket.item_sha} "
                                               f"{expected.item.ticket.round_id}")
        self.assertEqual(self.ws.snapshot(), before)
        self.assertEqual(self.path.read_bytes(), adjunct)

    def test_partial_next_window_progress_does_not_reprompt_same_handled_comparison(self):
        ref = self.enroll()
        control = self.host(ref, policy=self.policy(threshold=3))
        self.assert_empty(control.read(self.service))
        for count, setting in enumerate(("AUTO", "DISABLED", "AUTO"), 1):
            self.advance(f"progress-first-{count}", **{"circuit.early_sim": setting})
        due = control.read(self.service)
        self.assertEqual(due.progress, PeriodicProgress("DUE", 3, 3, 1))
        self.assertEqual(self.act(control, due.item.ticket, "HANDLE", "progress-first-handled").receipt.state,
                         "HANDLED")
        recorded = ref.path.read_bytes()

        # The next two *real* effective commits move progress but restore the
        # previously handled relevant configuration. There is no new full
        # window or substantively different current comparison to re-prompt.
        self.advance("progress-next-4", **{"circuit.early_sim": "DISABLED"})
        self.advance("progress-next-5", **{"circuit.early_sim": "AUTO"})
        fixed = self.ws.snapshot()
        later = control.read(self.service)
        self.assertEqual((later.state, later.item.state), ("CURRENT", "HANDLED"))
        self.assertEqual(later.progress, PeriodicProgress("DUE", 5, 3, 1))
        self.assertEqual(later.coverage, due.coverage)
        self.assertEqual((later.item.ticket.item_sha, later.item.ticket.basis_sha, later.item.ticket.facts_sha),
                         (due.item.ticket.item_sha, due.item.ticket.basis_sha, due.item.ticket.facts_sha))
        self.assertNotEqual(later.item.ticket.cut, due.item.ticket.cut)
        self.assertEqual(control.read(self.service), later)
        self.assertEqual(ref.path.read_bytes(), recorded)
        self.assertEqual(self.ws.snapshot(), fixed)
        self.ws.assert_no_runtime()

    def test_deferral_stays_distinct_then_related_lock_reopens_and_processed_reassesses(self):
        ref = self.enroll()
        control = self.host(ref, policy=self.policy())
        self.advance("deferral-period", **{"circuit.early_sim": "AUTO"})
        first = control.read(self.service).item
        self.assertEqual(self.act(control, first.ticket, "DEFER", "explicit-defer").receipt.state, "DEFERRED")
        self.advance("deferral-unrelated-check", **{"power.timing": "DISABLED"})
        deferred = control.read(self.service).item
        self.assertEqual(deferred.state, "DEFERRED")
        self.assertEqual(deferred.ticket.basis_sha, first.ticket.basis_sha)
        self.lock_and_reconfirm("real-protection-change-1", "MANUAL")
        reopened = control.read(self.service).item
        self.assertEqual((reopened.state, reopened.reason), ("PENDING", "deferral_condition_changed"))
        self.assertEqual(reopened.ticket.item_sha, first.ticket.item_sha)
        self.assertNotEqual(reopened.ticket.basis_sha, first.ticket.basis_sha)
        self.assertEqual(self.act(control, reopened.ticket, "HANDLE", "handle-new-conditions").receipt.state, "HANDLED")
        self.lock_and_reconfirm("real-protection-change-2", "DISABLED")
        next_read = control.read(self.service).item
        self.assertEqual((next_read.state, next_read.reason), ("REASSESS", "verified_basis_changed"))
        self.assertEqual(next_read.ticket.item_sha, reopened.ticket.item_sha)
        self.assertNotEqual(next_read.ticket.basis_sha, reopened.ticket.basis_sha)
        self.assertEqual(self.act(control, reopened.ticket, "HANDLE", "old-protection").state, "HOLD")
        self.ws.assert_no_runtime()

    def test_same_pin_revocation_in_independent_permit_wait_blocks_read_and_action(self):
        ref = self.enroll()
        policy = self.policy()
        self.advance("revocation-period", **{"circuit.early_sim": "AUTO"})
        fixed = self.ws.snapshot()
        ticket = self.host(ref, policy=policy).read(self.service).item.ticket
        for route in ("READ", "HANDLE"):
            with self.subTest(route=route):
                self.probe_revocation(ref, policy, ticket, route)
        self.assertEqual(self.ws.snapshot(), fixed)
        self.ws.assert_no_runtime()

    def probe_revocation(self, ref, policy, ticket, route):
        from forgepcb.logical_direction_matters import MatterAuthority, PeriodicAccess

        auth = ref.path.with_name("independent-authorization-" + route + ".sqlite")
        with closing(sqlite3.connect(auth)) as db:
            db.execute("CREATE TABLE snapshot (direction INTEGER, processing INTEGER)")
            db.execute("INSERT INTO snapshot VALUES (1,1)")
            db.commit()
        ready, changed = Event(), Event()
        before = ref.path.read_bytes()

        def read_grants():
            with closing(sqlite3.connect(auth.as_uri() + "?mode=ro", uri=True)) as db:
                return db.execute("SELECT direction, processing FROM snapshot").fetchone()

        def grant(store):
            raw = self.f.grant(store, periodic=policy)
            return PeriodicAccess(MatterAuthority(ref.ledger_id, self.binding.subject_id, self.binding.lineage_id),
                                  raw.continuation, raw.basis, policy, self.ws.db.resolve())

        def permit(_intent):
            _, allow = read_grants()
            ready.set()
            if not changed.wait(timeout=20):
                raise RuntimeError("synthetic revocation timed out")
            return allow == 1

        def deliver(store, request):
            direction, allow = read_grants()
            return PeriodicDelivery(request, grant(store) if direction == 1 else None, allow == 1)

        control = self.host(ref, policy=policy, authorize=lambda s: grant(s) if read_grants()[0] else None,
                            permits=permit, deliver=deliver)
        with ThreadPoolExecutor(max_workers=1) as pool:
            task = (pool.submit(control.read, self.service) if route == "READ" else
                    pool.submit(self.act, control, ticket, route, "revoked"))
            try:
                self.assertTrue(ready.wait(timeout=20))
                with closing(sqlite3.connect(auth)) as db:
                    column = "direction" if route == "READ" else "processing"
                    db.execute("UPDATE snapshot SET " + column + "=0")
                    db.commit()
            finally:
                changed.set()
            value = task.result(timeout=20)
        if route == "READ":
            self.assert_empty(value)
        else:
            self.assertEqual((value.state, value.receipt), ("HOLD", None))
        self.assertEqual(self.path.read_bytes(), before)

    def test_exact_presented_ticket_rejects_same_cut_raw_issuer_substitution(self):
        ref = self.enroll()
        control = self.host(ref, policy=self.policy())
        self.advance("raw-source-period", **{"circuit.early_sim": "AUTO"})
        first = control.read(self.service)
        old = first.item.ticket
        preserved = ref.path.read_bytes()
        before = self.ws.snapshot()
        self.f.basis = replace(self.f.basis, alternate=replace(
            self.f.basis.alternate, candidate_id="reissued-same-substance-label"))
        current = control.read(self.service)
        fresh = current.item.ticket
        self.assertEqual((fresh.cut, fresh.round_id, fresh.item_sha, fresh.basis_sha),
                         (old.cut, old.round_id, old.item_sha, old.basis_sha))
        self.assertEqual(current.item.state, "PENDING")
        refused = self.act(control, old, "HANDLE", "sent-under-original-issuer")
        self.assertEqual((refused.state, refused.receipt), ("HOLD", None))
        self.assertNotEqual(fresh.direction_source_sha, old.direction_source_sha)
        self.assertEqual(ref.path.read_bytes(), preserved)
        read = self.act(control, fresh, "VIEW", "fresh-independent-issuer")
        self.assertEqual(read.receipt.state, "VIEWED")
        self.f.basis = replace(self.f.basis, alternate=replace(
            self.f.basis.alternate, candidate_id="third-display-label"))
        retained = control.read(self.service).item
        self.assertEqual((retained.ticket.item_sha, retained.state), (old.item_sha, "VIEWED"))
        self.assertEqual(self.ws.snapshot(), before)
        self.ws.assert_no_runtime()

    def test_concurrent_one_row_exact_replay_wrong_subject_gap_and_cross_store(self):
        ref = self.enroll()
        policy = self.policy()
        self.advance("concurrent-real-period", **{"circuit.early_sim": "AUTO"})
        fixed = self.ws.snapshot()
        control = self.host(ref, policy=policy)
        ticket = control.read(self.service).item.ticket
        gate = Barrier(2)

        def race(op):
            gate.wait(timeout=10)
            return self.act(control, ticket, "HANDLE", op)

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = tuple(pool.map(race, ("candidate-a", "candidate-b")))
        self.assertEqual(sorted(row.state for row in results), ["HOLD", "RECORDED"])
        winner, = (row.receipt for row in results if row.receipt is not None)
        data = ref.path.read_bytes()
        self.assertEqual(self.act(control, ticket, "HANDLE", winner.operation_id).receipt, winner)
        self.assert_empty(self.host(ref, policy=policy,
                                    binding=replace(self.binding, subject_id="another-subject")).read(self.service))
        renewed = replace(self.binding, lineage_id="new-after-revocation")
        self.assert_empty(self.host(ref, policy=policy, binding=renewed).read(self.service))
        admitted = provision_periodic(self.path.with_name("new-enrollment.sqlite"), service=self.service,
                                     binding=renewed, originals=self.originals)
        next_lease = self.host(admitted, policy=policy, binding=renewed).read(self.service)
        self.assertEqual((next_lease.state, next_lease.item.state), ("CURRENT", "PENDING"))
        self.assertNotEqual(next_lease.item.ticket.item_sha, ticket.item_sha)
        self.assertEqual(ref.path.read_bytes(), data)
        side = ref.path.with_name(ref.path.name + "-journal")
        side.write_bytes(b"synthetic unrelated existing sidecar")
        try:
            self.assert_empty(control.read(self.service))
            self.assertIsNone(self.act(control, ticket, "HANDLE", "ambiguous-sidecar").receipt)
            self.assertEqual(side.read_bytes(), b"synthetic unrelated existing sidecar")
        finally:
            side.unlink()
        self.assertEqual(ref.path.read_bytes(), data)

        other = self.enroll(self.path.with_name("other-periodic.sqlite"))
        denied = self.act(self.host(other, policy=policy), ticket, "HANDLE", "cross-store")
        self.assertEqual((denied.reason, denied.receipt), ("cross_ledger_periodic_ticket", None))

        dup = self.path.with_name("same-bytes-other-file.sqlite")
        dup.write_bytes(data)
        self.assert_empty(self.host(replace(ref, path=dup), policy=policy).read(self.service))
        with closing(sqlite3.connect(ref.path)) as db:
            db.execute("DELETE FROM periodic_events WHERE seq=1")
            db.commit()
        broken = ref.path.read_bytes()
        self.assert_empty(control.read(self.service))
        self.assertIsNone(self.act(control, ticket, "HANDLE", "gap-not-empty").receipt)
        self.assertEqual(ref.path.read_bytes(), broken)
        self.assertEqual(self.ws.snapshot(), fixed)
        self.ws.assert_no_runtime()

    def test_true_link_custody_refuses_read_and_action(self):
        require_synthetic_hardlink(self, self.path.parent)
        ref = self.enroll()
        policy = self.policy()
        self.advance("aliases-real-period", **{"circuit.early_sim": "AUTO"})
        control = self.host(ref, policy=policy)
        ticket = control.read(self.service).item.ticket
        separate = self.path.with_name("independent-hardlink")
        os.link(ref.path, separate)
        at_start = ref.path.read_bytes()
        fixed = self.ws.snapshot()
        try:
            self.assert_empty(control.read(self.service))
            self.assertIsNone(self.act(control, ticket, "HANDLE", "linked").receipt)
        finally:
            separate.unlink()
        self.assertEqual(ref.path.read_bytes(), at_start)
        self.assertEqual(self.ws.snapshot(), fixed)
        self.ws.assert_no_runtime()
