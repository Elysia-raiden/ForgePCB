"""Integration through the host's real command stream and a durable Workspace."""
from dataclasses import replace
from io import StringIO
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from threading import Event, Thread
from unittest import TestCase
from unittest.mock import patch

from forgepcb import confirmation_receipt_role_handoff as handoff
from forgepcb.logical_object_facts import FactCut
from forgepcb.operation_receipt import LogicalAttempt, ReceiptPermission, ReceiptSession
from forgepcb.project_host import LogicalHost, serve
from forgepcb.transaction_inputs import Approval, input_digest
from forgepcb.transactions import Workspace
from test_a51_configuration_confirmation_readback import Fixture
from test_kl14_confirmation_readback import observe, wire
import test_lost_logical_ack_event_confirmation as logical_fixture


def request(key):
    return dict(op="operation-receipt", observation_id=key)


class ReceiptIntegration(TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.f = f = Fixture(self, Path(tmp.name))
        self.pending, path = f.prepare(f.draft, "lost-reply")
        self.attempt = handoff.ApprovedAttempt("desk-1", self.pending)
        self.event = f.submit(self.pending, path, lose_reply=True)
        self.permit = ReceiptPermission(self.pending.workspace_origin, self.pending.actor,
                                        "configuration", "desk-1", "lost-reply", f.observe())

    def host(self, permit=None):
        session = ReceiptSession(permit or self.permit, self.attempt)
        host = LogicalHost(self.f.db, self.f.anchor, self.f.head["pin"], receipt_session=session)
        return session, host, request(observe(host))

    def test_no_resubmit_and_no_client_supplied_authority(self):
        f = self.f
        before = f.disk()
        session, host, msg = self.host()
        with patch.object(Workspace, "confirm_configuration", side_effect=AssertionError("resend")):
            answer, extra = wire(host, msg, dict(msg, actor=self.pending.actor))
        self.assertEqual(extra["status"], "ERROR")
        self.assertEqual(answer["status"], "CONFIRMED")
        self.assertFalse(answer["authorizes_retry"])
        self.assertEqual(answer["confirmation"]["event_id"], self.event["event_id"])
        self.assertEqual(set(answer["confirmation"]),
                         {"operation_id", "event_id", "generation", "sequence", "relation"})
        self.assertEqual(f.disk(), before)
        session.retire()
        self.assertEqual(host.request(msg), {"status": "UNVERIFIED"})
        observe(host)
        self.assertEqual(host.request(msg), {"status": "STALE"})
        unbound = LogicalHost(f.db, f.anchor, f.head["pin"])
        self.assertEqual(unbound.request(request(observe(unbound))), {"status": "HOLD"})

    def test_identity_and_history(self):
        for change in (dict(kind="logical"), dict(reader="other"), dict(position="desk-2"),
                       dict(operation_id="another"), dict(workspace_origin="b"*64)):
            _, host, msg = self.host(replace(self.permit, **change))
            self.assertEqual(wire(host, msg), [{"status": "UNVERIFIED"}])
        self.f.rebound()
        _, host, msg = self.host(replace(self.permit, cut=self.f.observe()))
        result = host.request(msg)["confirmation"]
        self.assertEqual(result["event_id"], self.event["event_id"])
        self.assertEqual(result["relation"], "HISTORICAL_TASK_ADVANCED")

    def test_change_after_projection_is_not_returned(self):
        original = handoff.read
        for change in ("retire", "advance"):
            session, host, msg = self.host()
            def interrupt(*args, **kwargs):
                actual = original(*args, **kwargs)
                self.assertEqual(actual["state"], "CONFIRMED")
                if change == "advance":
                    self.f.rebound()
                else:
                    session.retire()
                return actual
            with patch.object(handoff, "read", side_effect=interrupt):
                self.assertEqual(wire(host, msg), [{"status": "UNVERIFIED"}])

    def test_open_engineering_issue_does_not_hide_historical_commit(self):
        f = self.f
        task = json.loads((f.inputs/"bundle.json").read_bytes())["task"]
        task["generation"] = f.head["generation"] + 1
        task["blockers"] = ["application-check-open"]
        f.cli("replace-task", "--pin", f.head["pin"], "--task", f.original("blocked-task", task))
        f.head = f.cli("show")
        self.assertIn("application-check-open", f.head["workspace_blockers"])
        with f.service()._workspace(write=True) as workspace:
            workspace.recover(expected=f.head["pin"])
            with self.assertRaisesRegex(ValueError, "阻塞"):
                with workspace._claim_guard(f.head["pin"], f.head["generation"]):
                    self.fail("a receipt must not clear a claim blocker")
        _, host, msg = self.host(replace(self.permit, cut=f.observe()))
        before = f.disk()
        reply = wire(host, msg)[0]
        self.assertEqual(reply["status"], "CONFIRMED")
        self.assertEqual(reply["confirmation"]["relation"], "HISTORICAL_TASK_ADVANCED")
        self.assertFalse(reply["authorizes_retry"])
        self.assertEqual(f.disk(), before)

    def test_real_writer_excluded_through_flush(self):
        session, host, msg = self.host()
        ready, revoked = Event(), Event()

        def withdraw():
            ready.set()
            session.retire()
            revoked.set()

        thread = Thread(target=withdraw)
        case = self

        class Sink(StringIO):
            def flush(self):
                thread.start()
                case.assertTrue(ready.wait(2))
                db = sqlite3.connect(case.f.db, timeout=0)
                try:
                    with case.assertRaisesRegex(sqlite3.OperationalError, "locked"):
                        db.execute("BEGIN IMMEDIATE")
                finally:
                    db.close()
                case.assertFalse(revoked.is_set())
                super().flush()

        sink = Sink()
        serve(host, StringIO(json.dumps(msg) + "\n"), sink)
        thread.join(2)
        self.assertTrue(revoked.is_set())
        self.assertEqual(json.loads(sink.getvalue())["status"], "CONFIRMED")
        self.assertEqual(host.request(msg), {"status": "UNVERIFIED"})
        self.f.rebound()


class LogicalReceiptIntegration(TestCase):
    def test_confirm_lost_logical_commit_through_reopened_host(self):
        f = logical_fixture.LostLogicalAckConfirmationTests()
        f.setUp()
        self.addCleanup(f.doCleanups)
        store, source = f._workspace()
        path = Path(store._db.execute("PRAGMA database_list").fetchone()[2])
        anchor = path.with_name("origin")
        anchor.write_text(store.origin, encoding="ascii")
        approval = Approval(store.recover()["pin"], input_digest(f.first_target), "op-1",
                            "req/change", "synthetic change", source, f.scope)
        attempt = LogicalAttempt("bench", store.origin, "reader", approval)
        store.commit_logical(f.first_target, approval)
        state = store.recover()
        event_id = state["events"][0].event_id

        def read(candidate, kind="logical"):
            cut = FactCut(f.project_id, state["pin"], state["inputs"]["logical"].revision,
                          state["task"].generation, "nominal", state["checkpoint"])
            permission = ReceiptPermission(store.origin, "reader", kind, "bench", "op-1", cut)
            host = LogicalHost(path, anchor, state["pin"],
                               receipt_session=ReceiptSession(permission, candidate))
            return wire(host, request(observe(host)))[0]

        before = path.read_bytes()
        with patch.object(Workspace, "commit_logical", side_effect=AssertionError("resend")):
            seen = read(attempt)
            self.assertEqual(seen["confirmation"]["event_id"], event_id)
            self.assertEqual(seen["confirmation"]["relation"], "CURRENT")
            self.assertEqual(read(attempt, "configuration"), {"status": "UNVERIFIED"})
            other = replace(approval, rationale="different reason")
            self.assertEqual(read(replace(attempt, approval=other)), {"status": "UNVERIFIED"})
        self.assertEqual(path.read_bytes(), before)
        store.commit_logical(f.second_target, Approval(state["pin"], input_digest(f.second_target),
                             "op-2", "req/change", "synthetic change", f.second_evidence, f.scope))
        state = store.recover()
        old = read(attempt)["confirmation"]
        self.assertEqual((old["event_id"], old["relation"]), (event_id, "HISTORICAL"))
