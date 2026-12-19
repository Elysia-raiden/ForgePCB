"""H81 Y03: a real local checker exception is distinct from two open violations."""
from contextlib import closing, redirect_stderr, redirect_stdout
from dataclasses import asdict, replace
from hashlib import sha256
import io
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from unittest import TestCase

from forgepcb import finding_digest, reservation_audit
from forgepcb.context_ledger import Ledger
from forgepcb.project import digest
from forgepcb.receipts import Finding
from forgepcb.source_checks import Source
from forgepcb.transaction_inputs import review_text
from forgepcb.transactions import Approval, Workspace, input_digest
from test_event_inputs import design
import test_verification_service as fixture


EXCEPTION_MARKER = "PRIVATE_SYNTHETIC_CHECKER_DETAIL_45513"
CHANNEL = "channel/link"
OWN_REQUIREMENTS = (
    ("resistance requirement", fixture.LOAD, "above the calibrated resistor limit", "blocking", 60),
    ("channel margin requirement", CHANNEL, "above the separate channel guardband", "important", 65),
)


def expected_identity(rule, obj, cause):
    return sha256(json.dumps([rule, [obj], "run", cause], ensure_ascii=False,
                            separators=(",", ":")).encode()).hexdigest()


EXPECTED = {expected_identity(rule, obj, cause): (obj, severity)
            for rule, obj, cause, severity, _ in OWN_REQUIREMENTS}


class ToolNoticeFlow(TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        before, self.repair = design("1", value=70), design("2", value=50)
        task = replace(fixture.TASK, locks=(), sources=fixture.SOURCES,
                       rules=tuple(("logical", key) for key in fixture.TUNE))
        self.operation = "fixture:approved-repair"
        self.reason = "synthetic change checked locally"
        article = review_text(task, before, self.repair, operation_id=self.operation,
                              requirement_id="D1", rationale=self.reason, whitelist=fixture.TUNE)
        self.proof = Source(self.operation, "1", sha256(article.encode()).hexdigest())
        task = replace(task, sources=(*task.sources, (self.proof, article)))
        self.conn = sqlite3.connect(root / "workspace.sqlite")
        self.addCleanup(self.conn.close)
        self.store = Workspace.create(self.conn, task, logical=before)
        self.ledger = Ledger.create(root / "ledger.sqlite", fixture.BUDGET)
        self.service = fixture.start(self.store, self.ledger, (fixture.LOGIC,))
        # Read-only observation of the actual owned queue: the existing
        # bounded history reader takes a queue, not a copied receipt stream.
        self.queue = self.service._queues["logical"]

    def checker(self, wire, *, expected_value):
        payload = json.loads(wire)
        value = payload["parts"][fixture.LOAD]
        self.assertEqual(value, {"value": expected_value, "unit": "ohm"})
        measured = tuple(Finding(rule, (obj,), "run", cause, severity)
                         for rule, obj, cause, severity, maximum in OWN_REQUIREMENTS
                         if value["value"] > maximum)
        return fixture.response(wire, cost=2, verdict="FAIL" if measured else "PASS", findings=measured)

    def history(self):
        view = finding_digest.page(self.queue, snapshot=self.queue.snapshot, generation=self.queue.generation)
        self.assertEqual(view.state, "CURRENT")
        issues = {item.finding_id: item for item in view.items if item.category == "design_failure"}
        self.assertEqual(set(issues), set(EXPECTED))
        self.assertEqual({uid: (row.objects[0], row.severity) for uid, row in issues.items()}, EXPECTED)
        self.assertEqual(dict(view.severity_totals), dict(blocking=1, important=1, suggestion=0))
        return view, issues

    def retry(self, first):
        next_job = self.service.retry(first.job_id)
        self.assertNotEqual(next_job.job_id, first.job_id)
        self.assertEqual(next_job.request, first.request)
        return next_job

    def test_real_local_exception_notifies_once_preserves_open_findings_and_measured_cost_unknown(self):
        first, = self.service.jobs
        self.assertEqual(self.service.run_one(lambda message: self.checker(message, expected_value=70)), "ACCEPTED")
        before_page, before_issues = self.history()
        self.assertEqual({row.state for row in before_issues.values()}, {"open"})
        before_notices = self.service.notifications
        self.assertEqual({(row["event"], row["finding_id"], row["sequence"], row["domain"]) for row in before_notices},
                         {("open", uid, 1, "logical") for uid in EXPECTED})
        self.assertEqual(len(before_notices), 2)
        self.assertEqual([item.category for item in before_page.items], ["design_failure", "design_failure"])
        baseline = self.ledger.audit()
        self.assertEqual((baseline["calls"], baseline["cost_micros"], baseline["held_micros"]), (1, 2, 2))
        project_pin = self.store.recover()["pin"]

        work = self.retry(first)
        self.assertEqual(self.ledger.audit(), baseline)
        invoked = []

        def fail_tool(payload):
            invoked.append(json.loads(payload)["job_id"])
            raise RuntimeError(EXCEPTION_MARKER)

        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            status = self.service.run_one(fail_tool)
        self.assertEqual((stdout.getvalue(), stderr.getvalue()), ("", ""))
        self.assertEqual((status, invoked), ("ACCEPTED", [work.job_id]))
        notice = dict(sequence=2, event="tool_error", check=work.request.key, domain="logical")
        # This assertion reads the actual service notifications, not a notice
        # reconstructed by the test from the chosen exception class.
        self.assertEqual(self.service.notifications, (*before_notices, notice))
        page, still_open = self.history()
        self.assertEqual(still_open, before_issues)
        error, = (row for row in page.items if row.category == "execution_error")
        self.assertEqual((error.reason, error.state, error.objects, error.finding_id, error.evidence),
                         ("tool_error", "needs_review", (), "", ()))
        self.assertEqual((error.origin.job_id, error.origin.sequence, error.origin.check),
                         (work.job_id, 2, work.request.key))
        self.assertEqual([(n.event, n.origin) for n in error.notices], [("tool_error", error.origin)])
        gate = self.service.barrier()
        self.assertEqual((gate["state"], gate["domains"]["logical"]["open_blocking"]), ("BLOCKED", 1))
        gap, = gate["domains"]["logical"]["gaps"]
        self.assertEqual(gap["reason"], "receipt_unknown")

        unknown_cost = self.ledger.audit()
        self.assertEqual((unknown_cost["calls"], unknown_cost["cost_micros"], unknown_cost["held_micros"]),
                         (2, None, 7))
        booking = next(row for row in unknown_cost["rows"] if row["operation"] == digest(work.job_id))
        self.assertEqual((booking["state"], booking["actual"], booking["upper_bound"]), ("RETURNED", None, 5))
        authority = reservation_audit.Authority(fixture.BUDGET.project, fixture.BUDGET.pool,
                                               unknown_cost["checkpoint"], (first.job_id, work.job_id))
        cost = reservation_audit.audit(self.service, authority=authority)
        error_cost, = (row for row in cost["jobs"] if row["job_id"] == work.job_id)
        self.assertEqual((error_cost["accounting"], error_cost["settled_micros"], error_cost["open_hold_micros"]),
                         ("UNMETERED", None, 5))
        self.assertEqual((cost["totals"]["known_settled_micros"], cost["totals"]["unknown_settlement_jobs"]), (2, 1))

        # Use exactly the admitted synthetic error receipt for a duplicate
        # delivery. This is not a new execution; no new notification or charge.
        delivered = self.queue._receipts[work.job_id]
        self.assertEqual((delivered.execution, delivered.verdict, delivered.findings,
                          delivered.evidence, delivered.usage.cost_micros), ("ERROR", "UNKNOWN", (), (), None))
        for _ in range(2):
            self.assertEqual(self.service.finish(work.job_id, delivered), "not_dispatched_or_duplicate")
        self.assertEqual(self.ledger.audit(), unknown_cost)
        self.assertEqual(reservation_audit.audit(self.service, authority=authority), cost)
        self.assertEqual(self.service.notifications, (*before_notices, notice))
        self.assertEqual(self.history(), (page, before_issues))
        self.assertEqual(self.store.recover()["pin"], project_pin)

        # Retrying normally runs the same actual check: the same two confirmed
        # design failures are not new notices, and are not tool errors.
        self.retry(work)
        self.assertEqual(self.service.run_one(lambda message: self.checker(message, expected_value=70)), "ACCEPTED")
        self.assertEqual(self.service.notifications, (*before_notices, notice))
        repeated, repeated_issues = self.history()
        self.assertTrue(all(row.state == "open" and row.origin.sequence == 3 for row in repeated_issues.values()))
        self.assertFalse(any(item.category == "execution_error" for item in repeated.items))

        approval = Approval(project_pin, input_digest(self.repair), self.operation, "D1",
                            self.reason, self.proof, fixture.TUNE)
        self.assertEqual(self.store.commit_logical(self.repair, approval)["state"], "COMMITTED")
        self.assertEqual(self.service.run_one(lambda message: self.checker(message, expected_value=50)), "ACCEPTED")
        latest, = self.service.jobs
        plain = self.queue._receipts[latest.job_id]
        self.assertEqual((plain.verdict, plain.rechecked), ("PASS", ()))
        after_page, pending = self.history()
        self.assertTrue(all(row.state == "pending_recheck" for row in pending.values()))
        self.assertEqual(self.service.notifications, (*before_notices, notice))
        barrier = self.service.barrier()
        self.assertEqual((barrier["state"], barrier["domains"]["logical"]["rule_gate"]), ("BLOCKED", "READY"))
        final_cost = self.ledger.audit()
        self.assertEqual((final_cost["calls"], final_cost["cost_micros"], final_cost["held_micros"]), (4, None, 11))
        captured = (asdict(page), asdict(after_page), gate, barrier, self.service.notifications,
                    self.service.archive, unknown_cost, cost, final_cost)
        self.assertNotIn(EXCEPTION_MARKER, repr(captured))
