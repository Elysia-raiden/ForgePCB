"""Synthetic Y03 through the real local service, timeline reader and gate.

There is no external notification sender. One fixture observation binds the
history reader to the actual queue owned by the service; no receipts or
events are copied into a different queue. The mutation changes only a
detached projection of real notifications.
"""
from contextlib import ExitStack, closing
from copy import deepcopy
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from unittest import TestCase

from forgepcb import finding_digest, rule_inputs
from forgepcb.context_ledger import Ledger
from forgepcb.receipts import Finding
from forgepcb.source_checks import Source
from forgepcb.transaction_inputs import review_text
from forgepcb.transactions import Approval, Workspace, input_digest
from test_event_inputs import design
import test_transaction_workspace as transaction_fixture
import test_verification_service as fixture


ROOT = fixture.LOAD
RULE = "independent resistance observation"
MODE = "run"
CAUSE = "above independently specified 60 ohm"
LABEL_ONLY = "Changed only the saved display title"
TITLE = ("title",)


def expected_id(rule=RULE, cause=CAUSE):
    # Independent identity oracle for the four stored identity fields. The
    # localized display text, receipt identity and severity are not inputs.
    return sha256(json.dumps([rule, [ROOT], MODE, cause], ensure_ascii=False,
                            separators=(",", ":")).encode()).hexdigest()


def notations(rows):
    return tuple((row["event"], row["finding_id"], row["sequence"], row["domain"]) for row in rows)


def mute_forever(rows):
    """Deliberately wrong observer, not a new production notification provider."""
    seen, altered = set(), []
    for row in rows:
        uid = row.get("finding_id")
        if uid is not None and uid in seen:
            continue
        altered.append(dict(row))
        if uid is not None:
            seen.add(uid)
    return tuple(altered)


class ToolFlow:
    def __init__(self, folder, cleanup):
        initial = design("1", value=50)
        narrowed = design("2", value=70)
        retitled = design("3", value=70, title=LABEL_ONLY)
        repaired = design("4", value=50, title=LABEL_ONLY)
        again = design("5", value=70, title=LABEL_ONLY)
        task = replace(transaction_fixture.TASK, locks=(), sources=transaction_fixture.SOURCES,
                       rules=tuple(("logical", k) for k in (*fixture.TUNE, *TITLE)))
        self.changes = {}
        steps = ((initial, narrowed, fixture.TUNE), (narrowed, retitled, TITLE),
                 (retitled, repaired, fixture.TUNE), (repaired, again, fixture.TUNE))
        for number, (before, after, allowed) in enumerate(steps, start=1):
            op = f"synthetic-independent-review:{number}"
            fixed = review_text(replace(task, generation=number), before, after,
                                operation_id=op, requirement_id="D1", rationale="synthetic review",
                                whitelist=allowed)
            source = Source(op, "1", sha256(fixed.encode()).hexdigest())
            task = replace(task, sources=(*task.sources, (source, fixed)))
            self.changes[number] = after, op, allowed, source
        self.connection = cleanup.enter_context(closing(sqlite3.connect(folder / "workspace.sqlite")))
        self.store = Workspace.create(self.connection, task, logical=initial)
        self.ledger = Ledger.create(folder / "ledger.sqlite", fixture.BUDGET)
        self.worker = fixture.start(self.store, self.ledger, (fixture.LOGIC,), observe=lambda: "approved local fixture")
        # Keep exact owned queue as a read-only observation handle. There is
        # no public service-to-history getter in this fixed baseline.
        self.queue = self.worker._queues["logical"]

    def commit(self, number):
        parent = self.store.recover()
        target, op, allowed, source = self.changes[number]
        reply = self.store.commit_logical(target, Approval(parent["pin"], input_digest(target), op, "D1",
                                                           "synthetic review", source, allowed))
        assert reply["state"] == "COMMITTED"
        state = self.store.recover()
        self.worker.sync(expected=state["pin"])
        return reply, state

    def run(self, value, *, severity=None, display="calibrated local reading", review=(), missing="", retry=False):
        if retry:
            latest, = self.worker.jobs
            fresh = self.worker.retry(latest.job_id)
            assert fresh.job_id != latest.job_id and fresh.request == latest.request
        leased, payload = self.worker.claim()
        actual = json.loads(payload)
        assert actual["parts"][ROOT] == {"value": value, "unit": "ohm"}
        assert ((value > 60) == (severity is not None))
        grade = None if severity is None else Finding(RULE, (ROOT,), MODE, CAUSE, severity, observed=display)
        result = fixture.response(payload, verdict="PASS" if grade is None else "FAIL",
                                  findings=() if grade is None else (grade,), rechecked=review, gap=missing)
        assert self.worker.finish(leased, result) == "ACCEPTED"
        assert self.worker.get(leased).state == "DONE"
        return leased, result

    def page(self):
        return finding_digest.page(self.queue, snapshot=self.queue.snapshot, generation=self.queue.generation)


class NotificationEscalationFlowTests(TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        # Register closing before any assertion in the tests. Keeping the
        # fixture connection local avoids leaked SQLite handles on Windows.
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.flow = ToolFlow(Path(tmp.name), stack)
        self.fid = expected_id()

    def open_item(self, severity, *, state="open", notices=()):
        flow = self.flow
        before = flow.worker.notifications, flow.ledger.audit()
        page = flow.page()
        self.assertEqual(page.state, "CURRENT")
        row, = (item for item in page.items if item.category == "design_failure")
        self.assertEqual((row.finding_id, row.objects, row.severity, row.state), (self.fid, (ROOT,), severity, state))
        self.assertEqual(dict(page.severity_totals),
                         {label: int(label == severity) for label in ("blocking", "important", "suggestion")})
        self.assertEqual(tuple((n.event, n.severity, n.origin.sequence) for n in row.notices), notices)
        self.assertEqual((flow.worker.notifications, flow.ledger.audit()), before)
        raw = flow.worker.barrier()
        self.assertEqual(raw["state"], "BLOCKED")
        self.assertEqual(raw["domains"]["logical"]["open_blocking"], int(severity == "blocking"))
        return row, raw

    def notices_are(self, rows, expected):
        self.assertEqual(notations(rows), tuple((kind, self.fid, seq, "logical") for kind, seq in expected))

    def test_real_service_lifecycle_keeps_display_silence_distinct_from_explicit_recheck(self):
        flow = self.flow
        opening = (("open", 1),)
        first_history = (("open", "important", 1),)
        flow.commit(1)  # rev2: actual independently declared value 70 ohm
        first, exact = flow.run(70, severity="important")
        self.assertEqual(exact.findings[0].finding_id, self.fid)
        self.notices_are(flow.worker.notifications, opening)
        row, _ = self.open_item("important", notices=first_history)
        self.assertEqual((row.origin.job_id, row.origin.sequence), (first, 1))
        money = flow.ledger.audit()
        received = flow.worker.finish(first, exact)  # actual duplicate delivery, not an extra check
        self.assertEqual(received, "not_dispatched_or_duplicate")
        self.assertEqual(flow.ledger.audit(), money)
        self.assertEqual(flow.worker.archive[-1], (first, "not_dispatched_or_duplicate", exact))
        self.notices_are(flow.worker.notifications, opening)

        repeat, duplicate_issue = flow.run(70, severity="important", retry=True)
        self.assertEqual(duplicate_issue, exact)
        self.notices_are(flow.worker.notifications, opening)
        repeated, _ = self.open_item("important", notices=first_history)
        self.assertEqual((repeated.origin.job_id, repeated.origin.sequence), (repeat, 2))
        display, shown = flow.run(70, severity="important", display="Same physical result, local display renamed", retry=True)
        self.assertEqual(replace(shown.findings[0], observed=exact.findings[0].observed), exact.findings[0])
        self.assertEqual(shown.findings[0].finding_id, self.fid)
        self.notices_are(flow.worker.notifications, opening)
        renamed, _ = self.open_item("important", notices=first_history)
        self.assertEqual((renamed.origin.job_id, renamed.origin.sequence), (display, 3))

        held = flow.ledger.audit()
        reply, state = flow.commit(2)  # only the original title is different
        self.assertEqual(state["inputs"]["logical"].title, LABEL_ONLY)
        self.assertEqual(reply["impact"]["observe_ids"], ("drawing", "title"))
        ref, = flow.worker.jobs
        self.assertEqual((ref.state, ref.reused_from), ("REFERENCED", display))
        self.assertEqual(flow.ledger.audit(), held)
        self.notices_are(flow.worker.notifications, opening)
        styled, _ = self.open_item("important", notices=first_history)
        self.assertEqual((styled.origin.job_id, styled.origin.sequence, styled.origin.revision), (ref.job_id, 4, "3"))

        escalated, raised = flow.run(70, severity="blocking", display=shown.findings[0].observed, retry=True)
        self.assertEqual(replace(raised.findings[0], severity="important"), shown.findings[0])
        notices = (*opening, ("escalated", 5))
        history = (*first_history, ("escalated", "blocking", 5))
        self.notices_are(flow.worker.notifications, notices)
        severe, _ = self.open_item("blocking", notices=history)
        self.assertEqual((severe.origin.job_id, severe.origin.sequence), (escalated, 5))
        flow.run(70, severity="blocking", retry=True)
        self.notices_are(flow.worker.notifications, notices)
        self.open_item("blocking", notices=history)

        flow.commit(3)
        stale, _ = self.open_item("blocking", state="pending_recheck", notices=history)
        self.assertEqual(stale.origin.revision, "3")
        _, ordinary = flow.run(50)  # numerical repair, ordinary PASS not a recheck
        active, gate = self.open_item("blocking", state="pending_recheck", notices=history)
        self.assertEqual(active.origin.revision, "3")
        self.assertEqual(gate["domains"]["logical"]["rule_gate"], "READY")
        self.assertEqual(ordinary.rechecked, ())
        self.notices_are(flow.worker.notifications, notices)
        _, partial = flow.run(50, review=(self.fid,), missing="the stated point was not reproduced", retry=True)
        self.assertEqual(partial.rechecked, (self.fid,))
        self.open_item("blocking", state="pending_recheck", notices=history)
        other = expected_id(cause="a distinct independent scope")
        flow.run(50, review=(other,), retry=True)
        self.open_item("blocking", state="pending_recheck", notices=history)
        self.notices_are(flow.worker.notifications, notices)

        _, exact_recheck = flow.run(50, review=(self.fid,), retry=True)
        actual = flow.worker.barrier()
        self.assertEqual(actual["state"], "READY_FOR_REVIEW")
        self.assertFalse(any(i.category == "design_failure" for i in flow.page().items))
        self.assertEqual(dict(flow.page().severity_totals), dict(blocking=0, important=0, suggestion=0))
        self.notices_are(flow.worker.notifications, notices)
        raw = flow.store.recover()
        self.assertEqual(rule_inputs.stage_full(raw["inputs"]["logical"], (fixture.LOGIC,),
                                                receipts=(exact_recheck,))["gate"], "READY")
        self.assertEqual((flow.ledger.audit()["calls"], flow.ledger.audit()["cost_micros"]), (9, 18))

        flow.commit(4)  # actual engineering regression opens again, not a duplicate
        flow.run(70, severity="blocking")
        self.notices_are(flow.worker.notifications, (*notices, ("reopened", 11)))
        self.open_item("blocking", notices=(*history, ("reopened", "blocking", 11)))

    def test_single_bad_observer_dropping_all_later_notices_by_id_is_detected(self):
        flow = self.flow
        flow.commit(1)
        flow.run(70, severity="important")
        flow.run(70, severity="important", retry=True)
        flow.run(70, severity="blocking", retry=True)
        expected = (("open", 1), ("escalated", 3))
        live = flow.worker.notifications
        honest = deepcopy(live)
        self.notices_are(live, expected)
        row, before_gate = self.open_item("blocking", notices=(("open", "important", 1),
                                                               ("escalated", "blocking", 3)))
        self.assertEqual(row.origin.sequence, 3)
        edited = mute_forever(honest)
        self.notices_are(edited, (("open", 1),))
        with self.assertRaises(AssertionError):
            self.notices_are(edited, expected)
        self.assertEqual(flow.worker.notifications, live)
        self.assertEqual(flow.worker.barrier(), before_gate)
        self.assertEqual(flow.page().items[0], row)
