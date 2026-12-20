"""A11 genuine host processing against synthetic on-disk independent stores."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import asdict, replace
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Barrier
from unittest import TestCase
from unittest.mock import patch

from forgepcb.configuration_service import ConfigurationService
from forgepcb.logical_direction_consumption import Binding, Consumption, Delivery, provision
from forgepcb.logical_direction_followup import read_milestone
from forgepcb.logical_direction_review import Cause
from forgepcb.project import digest
from forgepcb.circuit_session import open_circuit_audit_workspace
from forgepcb.transaction_inputs import encode
from forgepcb.transactions import Workspace

from a08_si5l_fixture import ROOT, cli_env
import test_a10_logical_direction_followup as synthetic


def require_synthetic_hardlink(test, directory):
    """Probe the same scratch volume without touching any engineering file."""
    with TemporaryDirectory(prefix="hardlink-capability-", dir=directory) as scratch:
        source = Path(scratch) / "fresh-file"
        target = Path(scratch) / "fresh-link"
        source.write_bytes(b"independent synthetic hardlink probe")
        try:
            os.link(source, target)
        except OSError as error:
            if sys.platform == "win32" and getattr(error, "winerror", None) == 5:
                test.skipTest("Windows denied independent hardlink probe (WinError 5); physical hardlink not verified")
            raise
        test.assertTrue(source.samefile(target), "hardlink probe did not create a physical alias")


class A11LogicalDirectionConsumption(TestCase):
    def setUp(self):
        self.f = synthetic.A10LogicalDirectionFollowup()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.ws, self.service = self.f.ws, self.f.service
        self.path = self.ws.authored.parent / "independent-host" / "处理记录 # synthetic.sqlite"
        self.path.parent.mkdir()
        self.originals = (self.ws.bundle, self.ws.ledger_file)
        # This fixture is the independent host: it pre-registers the scope and
        # object from its own authored access policy, not the returned Review.
        scope = digest(["forgepcb.logical-continuation.scope/1", self.service.workspace_origin,
                        self.ws.inputs["project"], ["configuration"],
                        ["port/console", "port/debug", "port/sensor"], ["title"]])
        self.binding = Binding(self.service.workspace_origin, self.ws.inputs["project"],
                               scope, "configuration", "synthetic-authority/1")

    def provision(self):
        return provision(self.path, service=self.service, binding=self.binding, originals=self.originals)

    def host(self, ref, *, direction=None, permits=None, binding=None, deliver=None):
        lookup = self.f.grant if direction is None else direction

        def immutable_host_snapshot(store, request):
            # Most fixture authorities are independently authored and
            # immutable. Concurrent revocation uses a separate coherent
            # provider in test_a11_consumption_terminal, not this helper.
            return Delivery(request, lookup(store), request.intent.binding == self.binding)

        return Consumption(ref, binding=binding or self.binding, originals=self.originals,
                           direction_authorize=lookup,
                           permits=(lambda intent: intent.binding == self.binding) if permits is None else permits,
                           deliver=immutable_host_snapshot if deliver is None else deliver)

    def act(self, control, expected, action, op, *, service=None):
        return control.act(service or self.service, expected=expected, action=action, operation_id=op)

    def assert_absent(self, view, state):
        self.assertEqual(view.state, state)
        self.assertIsNone(view.ticket)
        self.assertIsNone(view.review)

    def test_explicit_states_cold_process_and_exact_retry_without_touching_project(self):
        before = self.ws.snapshot()
        missing = self.host(None).read(self.service)
        self.assert_absent(missing, "UNVERIFIED")
        self.assertFalse(self.path.exists())
        ref = self.provision()
        ledger_at_create = self.path.read_bytes()
        control = self.host(ref)
        pending = control.read(self.service)
        self.assertEqual((pending.state, pending.ticket.version), ("PENDING", 0))
        self.assertEqual(pending.review, read_milestone(self.service, authorize=self.f.grant).review)
        self.assertEqual(control.read(self.service), pending)
        self.assertEqual(self.path.read_bytes(), ledger_at_create)
        for index, (action, state) in enumerate((
            ("PROMPT", "PROMPTED"), ("VIEW", "VIEWED"), ("DEFER", "DEFERRED"),
            ("REOPEN", "PENDING"), ("HANDLE", "HANDLED"),
        ), 1):
            with self.subTest(action=action):
                last = control.read(self.service)
                op = f"allowed-action/{index}"
                first = self.act(control, last.ticket, action, op)
                self.assertEqual((first.state, first.receipt.state), ("RECORDED", state))
                written = self.path.read_bytes()
                repeat = self.act(control, last.ticket, action, op)
                self.assertEqual((repeat.reason, repeat.receipt), ("exact_retry", first.receipt))
                self.assertEqual(self.path.read_bytes(), written)
                observed = control.read(self.service)
                self.assertEqual((observed.state, observed.ticket.version), (state, index))
                self.assertEqual(observed.ticket.item_sha, pending.ticket.item_sha)
                self.assertEqual(self.path.read_bytes(), written)
        no_resolution = self.act(control, observed.ticket, "RESOLVE", "ui-cannot-resolve")
        self.assertEqual(no_resolution.state, "HOLD")
        self.assertIsNone(no_resolution.receipt)

        # Cold material is separately retained host input, not a serialized View
        # or advice. The *same* on-disk adjunct is independently located again.
        retained = self.ws.write("a11-independently-retained-host-authorization", dict(
            project_id=self.binding.project_id, pin=self.f.current["pin"], basis=asdict(self.f.basis),
            causes=[asdict(self.f.cause)], binding=asdict(self.binding),
            ref=asdict(ref) | {"path": str(ref.path)}))
        script = """
import json, sys
from pathlib import Path
from forgepcb.configuration_service import ConfigurationService
from forgepcb.logical_direction_consumption import Binding, Consumption, Delivery, LedgerRef
from test_a10_logical_direction_followup import retained_fixture_authorize
db, origin, budget, bundle, retained = map(Path, sys.argv[1:])
data = json.loads(retained.read_bytes())
binding = Binding(**data['binding'])
r = data['ref']
ref = LedgerRef(Path(r['path']), r['ledger_id'], r['device'], r['inode'], tuple(map(tuple, r['workspace_files'])))
c = Consumption(ref, binding=binding, originals=(budget, bundle),
                direction_authorize=lambda ws: retained_fixture_authorize(ws, data),
                permits=lambda intent: intent.binding == binding and intent.action == 'READ',
                deliver=lambda ws, request: Delivery(
                    request, retained_fixture_authorize(ws, data),
                    request.intent.binding == binding and request.intent.action == 'READ'))
s = ConfigurationService.open(db, origin, expected_pin=data['pin'])
v = c.read(s)
print(v.state, v.ticket.version, v.ticket.item_sha)
"""
        env = cli_env() | {"PYTHONPATH": str(ROOT / "tests")}
        child = subprocess.run([sys.executable, "-B", "-c", script, str(self.ws.db), str(self.ws.origin),
                                str(self.ws.ledger_file), str(self.ws.bundle), str(retained)],
                               cwd=ROOT, env=env, capture_output=True, text=True, encoding="utf-8", timeout=30)
        self.assertEqual((child.returncode, child.stderr), (0, ""))
        self.assertEqual(child.stdout.strip(), f"HANDLED 5 {pending.ticket.item_sha}")
        self.assertEqual(self.path.read_bytes(), written)
        self.assertEqual(self.ws.snapshot(), before)
        self.ws.assert_no_runtime()

    def test_same_pin_permission_revocation_and_constructed_review_are_not_authority(self):
        ref = self.provision()
        open_host = self.host(ref)
        pending = open_host.read(self.service)
        original = self.path.read_bytes()
        calls = []

        def revoked(intent):
            calls.append(intent)
            return intent.action == "READ"

        still_read_only = self.host(ref, permits=revoked)
        denied = self.act(still_read_only, pending.ticket, "HANDLE", "denied-despite-p05")
        self.assertEqual((denied.state, denied.reason, denied.receipt),
                         ("HOLD", "current_processing_authority_unavailable", None))
        self.assertEqual((calls[0].binding, calls[0].ticket, calls[0].action),
                         (self.binding, pending.ticket, "HANDLE"))
        self.assertEqual(self.path.read_bytes(), original)
        has_cached_review = self.host(ref, direction=lambda _ws: pending.review)
        self.assert_absent(has_cached_review.read(self.service), "HOLD")
        self.assertIsNone(self.act(has_cached_review, pending.ticket, "HANDLE", "cached-review").receipt)
        releases = []

        def revoke_at_p05_terminal(store):
            releases.append(store)
            return self.f.grant(store) if len(releases) < 3 else None

        revoke = self.host(ref, direction=revoke_at_p05_terminal)
        self.assertIsNone(self.act(revoke, pending.ticket, "HANDLE", "permission-at-last-was-revoked").receipt)
        self.assertEqual(len(releases), 3)
        self.assertIs(releases[0], releases[-1])
        self.assertEqual(self.path.read_bytes(), original)

        # Mutate only independent synthetic custody, after the genuine P05
        # real terminal replay; the last raw grant must not escape.
        recover = Workspace.recover
        after_second, grants = [], []
        side = self.path.with_name(self.path.name + "-wal")

        def observed_grant(store):
            grants.append(store)
            return self.f.grant(store)

        def recover_with_late_custody_loss(store, *args, **kwargs):
            state = recover(store, *args, **kwargs)
            if len(grants) == 2:
                after_second.append(state["pin"])
                if len(after_second) == 2:
                    side.write_bytes(b"fixture reporting ambiguous custody")
            return state

        with patch.object(Workspace, "recover", recover_with_late_custody_loss):
            result = self.act(self.host(ref, direction=observed_grant),
                              pending.ticket, "HANDLE", "custody-changed-at-final-replay")
        self.assertEqual(after_second, [self.f.current["pin"]] * 2)
        self.assertEqual(len(grants), 2)
        self.assertEqual((result.state, result.receipt), ("HOLD", None))
        side.unlink()
        self.assertEqual(self.path.read_bytes(), original)
        replacement = self.host(ref, binding=replace(self.binding, authority_id="different-host-permission"))
        self.assert_absent(replacement.read(self.service), "HOLD")
        other_scope = self.host(ref, binding=replace(self.binding, scope_sha256="0" * 64))
        self.assert_absent(other_scope.read(self.service), "HOLD")
        self.ws.assert_no_runtime()

    def test_cross_ledger_sidecar_and_copied_ledger_are_not_authority(self):
        before = self.ws.snapshot()
        for reserved in (*self.originals, self.ws.db, self.ws.origin):
            with self.subTest(reserved=reserved.name), self.assertRaises((ValueError, FileExistsError)):
                provision(reserved, service=self.service, binding=self.binding, originals=self.originals)
        side = self.path.with_name(self.path.name + "-journal")
        side.write_bytes(b"synthetic other owner's original")
        try:
            with self.assertRaises(ValueError):
                self.provision()
            self.assertFalse(self.path.exists())
            self.assertEqual(side.read_bytes(), b"synthetic other owner's original")
        finally:
            side.unlink()
        first = self.provision()
        second = provision(self.path.with_name("second.sqlite"), service=self.service,
                           binding=self.binding, originals=self.originals)
        ticket = self.host(first).read(self.service).ticket
        before_second = second.path.read_bytes()
        result = self.act(self.host(second), ticket, "VIEW", "cross-store")
        self.assertEqual((result.reason, result.receipt), ("cross_ledger_processing_ticket", None))
        self.assertEqual(second.path.read_bytes(), before_second)
        # Another physical Workspace with the same logical IDs/bytes and
        # origin can itself recover, but cannot reuse the enrollment.
        other_db, other_origin = self.path.with_name("other-workspace.sqlite"), self.path.with_name("other-origin.txt")
        with closing(sqlite3.connect(self.ws.db)) as source, closing(sqlite3.connect(other_db)) as target:
            source.backup(target)
        other_origin.write_bytes(self.ws.origin.read_bytes())
        other = ConfigurationService.open(other_db, other_origin, expected_pin=self.f.current["pin"])
        self.assertEqual(other.show(), self.service.show())
        self.assert_absent(self.host(first).read(other), "HOLD")
        self.assertIsNone(self.act(self.host(first), ticket, "VIEW", "cross-workspace-copy", service=other).receipt)

        # Same bytes and ledger ID at another inode are still not enrolled.
        copy = first.path.with_name("unadmitted-copy.sqlite")
        copy.write_bytes(first.path.read_bytes())
        self.assert_absent(self.host(replace(first, path=copy)).read(self.service), "HOLD")
        self.assertEqual(self.ws.snapshot(), before)
        self.ws.assert_no_runtime()

    def test_hardlinked_original_and_adjunct_are_not_authority(self):
        require_synthetic_hardlink(self, self.path.parent)
        before = self.ws.snapshot()
        alias = self.path.with_name("a-budget-hardlink")
        os.link(self.ws.ledger_file, alias)
        try:
            with self.assertRaises((ValueError, FileExistsError)):
                provision(alias, service=self.service, binding=self.binding, originals=self.originals)
        finally:
            alias.unlink()
        first = self.provision()
        ticket = self.host(first).read(self.service).ticket
        admitted_but_aliased = first.path.with_name("inadmissible-alias.sqlite")
        os.link(first.path, admitted_but_aliased)
        try:
            self.assert_absent(self.host(first).read(self.service), "HOLD")
            self.assertIsNone(self.act(self.host(first), ticket, "VIEW", "now-aliased").receipt)
        finally:
            admitted_but_aliased.unlink()
        self.assertEqual(self.ws.snapshot(), before)
        self.ws.assert_no_runtime()

    def test_concurrent_actions_exact_retry_conflict_and_gap_fail_closed(self):
        ref = self.provision()
        control = self.host(ref)
        ticket = control.read(self.service).ticket
        before = self.ws.snapshot()
        barrier = Barrier(2)

        def submit(op):
            barrier.wait(timeout=10)
            return self.act(control, ticket, "VIEW", op)

        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(submit, ("parallel/1", "parallel/2")))
        self.assertEqual(sorted(item.state for item in results), ["HOLD", "RECORDED"])
        winner, = [item.receipt for item in results if item.receipt]
        self.assertEqual(control.read(self.service).ticket.version, 1)
        exact = self.act(control, ticket, "VIEW", winner.operation_id)
        self.assertEqual(exact.receipt, winner)
        collision = self.act(control, ticket, "HANDLE", winner.operation_id)
        self.assertEqual(collision.reason, "processing_operation_conflict")

        next_ticket = control.read(self.service).ticket
        handled = self.act(control, next_ticket, "HANDLE", "subsequent")
        self.assertEqual(handled.receipt.state, "HANDLED")
        with closing(sqlite3.connect(ref.path)) as db:
            db.execute("DELETE FROM consumption_actions WHERE seq=1")  # Only mutilate the synthetic adjunct.
            db.commit()
        corrupted = self.path.read_bytes()
        self.assert_absent(control.read(self.service), "HOLD")
        self.assertIsNone(self.act(control, next_ticket, "HANDLE", "gap-cannot-repair").receipt)
        self.assertEqual(self.path.read_bytes(), corrupted)
        self.assertEqual(self.ws.snapshot(), before)
        self.ws.assert_no_runtime()

    def test_distinct_real_committed_fact_not_suppressed_and_old_ticket_rejected(self):
        ref = self.provision()
        control = self.host(ref)
        old = control.read(self.service)
        self.assertEqual(self.act(control, old.ticket, "HANDLE", "old-fact").receipt.state, "HANDLED")

        # A real user-approved policy edit leaves the registered comparable
        # objective and resource choice intact, but creates a new commit/fact.
        authored = self.ws.draft(pair=("USART2", "I2C1"))
        authored["checks"][self.ws.inputs["optional"]] = "AUTO"
        candidate = self.service.preview(authored, expected_pin=self.f.current["pin"])
        self.assertTrue(candidate["can_confirm"])
        self.service.confirm(authored, expected_pin=self.f.current["pin"], preview_digest=candidate["preview_digest"],
                             actor=self.ws.inputs["actors"]["workbench"], operation_id="a11-new-milestone")
        current = self.ws.cli("show")
        self.assertEqual(len(current["events"]), 2)
        basis = self.f.basis
        authority = replace(basis.authority, revision=current["revision"], required_actions=tuple(
            replace(req, action=replace(req.action, scope=replace(req.action.scope, revision=current["revision"])))
            for req in basis.authority.required_actions))
        new_basis = replace(basis, pin=current["pin"], generation=current["generation"], authority=authority,
                            limits=replace(basis.limits, revision=current["revision"]))
        fact = current["events"][-1]
        new_cause = Cause("MILESTONE", "commit/" + fact["event_id"], digest(fact), current["pin"])
        fresh = self.host(ref, direction=lambda s: self.f.grant(
            s, causes=(new_cause, new_cause), basis=new_basis, pin=current["pin"]))
        head = ConfigurationService.open(self.ws.db, self.ws.origin, expected_pin=current["pin"])
        self.assert_absent(control.read(head), "HOLD")
        new = fresh.read(head)
        self.assertEqual((new.state, new.ticket.version), ("PENDING", 0))
        self.assertNotEqual(new.ticket.round_id, old.ticket.round_id)
        self.assertNotEqual(new.ticket.facts_sha, old.ticket.facts_sha)
        self.assertEqual(fresh.read(head), new)
        renewed = fresh.read(head, prior=old.ticket)
        self.assertEqual(renewed.ticket, new.ticket)
        self.assertIsNotNone(renewed.renewal)
        self.assertIn(renewed.renewal.state, ("CONTEXT", "REASSESS"))
        self.assertIsNotNone(renewed.renewal.next_action)
        self.assertTrue(renewed.renewal.reasons or renewed.renewal.changed_targets)
        self.assert_absent(fresh.read(head, prior=replace(old.ticket, ledger_id="0" * 32)), "HOLD")
        clean = self.path.read_bytes()
        stale = self.act(fresh, old.ticket, "HANDLE", "old-late", service=head)
        self.assertEqual((stale.reason, stale.receipt), ("processing_ticket_not_current", None))
        self.assertEqual(self.path.read_bytes(), clean)
        with open_circuit_audit_workspace(self.ws.db, self.ws.origin) as store:
            task = store.recover(expected=current["pin"])["task"]
        renewed_lock = replace(task, generation=task.generation + 1, locks=tuple(
            (domain, target, "真实新代保护理由") if target == "title" else (domain, target, why)
            for domain, target, why in task.locks))
        self.ws.cli("replace-task", "--task", self.ws.write("a11-real-lock-change", encode(renewed_lock)),
                    "--pin", current["pin"])
        self.assert_absent(fresh.read(head, prior=new.ticket), "HOLD")
        self.assertIsNone(self.act(fresh, new.ticket, "HANDLE", "after-real-lock-change", service=head).receipt)
        self.assertEqual(self.path.read_bytes(), clean)
        self.ws.assert_no_runtime()
