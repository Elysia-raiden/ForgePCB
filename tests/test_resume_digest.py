"""Q43-C06：真实 EventLog、原队列及独立授权对象级队列的合成接续。"""
from dataclasses import asdict, replace
import unittest
from unittest.mock import patch

from forgepcb import event_delta as delta, events, finding_digest, resume_digest as resume
from forgepcb.project import canonical
from forgepcb.receipts import CheckResult, Finding, Usage
from forgepcb.verification_queue import Request, VerificationQueue


PROJECT = "合成工程 C06"
ALLOWED = ("a", "b")
HIDDEN = "未授权器件-隐"
GHOST = "不可公开的检查范围"
GENERATION = 7


def snap(revision, facts, *, domain="logical", project=PROJECT):
    return events.Snapshot(project, revision, domain,
                           tuple(events.Fact(uid, value, ()) for uid, value in facts.items()))


def push(log, target, label):
    last = log.events[-1] if log.events else None
    event = events.EngineeringEvent(label, "operation-" + label, 1 if last is None else last.sequence+1,
                                    "provenance-canary:" + label, log.head(target.snapshot_kind), target,
                                    None if last is None else last.event_id)
    log.append(event)
    return event


def permit(log, start, finish, *, ids=ALLOWED, generation=GENERATION, reader="agent", access_epoch=4):
    window = delta.Window(delta.Anchor.of(start), delta.Anchor.of(finish))
    access = resume.Access(delta.Access(reader, access_epoch, window, ids), log.checkpoint, generation)
    return window, access


def isolated(current, head, *, generation=None):
    # 合成可信上游提供的独立对象投影；不从 C03 全库结果反算授权。
    allow = set(current.events.object_ids)
    projected = replace(head, facts=tuple(f for f in head.facts if f.object_id in allow))
    q = VerificationQueue(projected, "verified-local-restricted-scene", generation=current.generation if generation is None
                          else generation)
    return q, resume.FindingScope(current, q, delta.Anchor.of(projected))


def request(q, check, roots):
    return q.request(Request(events.Binding(q.snapshot, check, "scope:" + check, "checker:v1", roots, q.generation),
                             1, 20, 3, "synthetic worker", "review"))


def issue(uid, rule="visible-defect", severity="important"):
    return Finding(rule, (uid,), "normal", "confirmed-condition", severity, expected_ref="NEVER-return-assertion",
                   observed="NEVER-return-raw-observation")


def finish(q, job, verdict, *, items=(), trace="private-evidence-marker", cost=89, error=False, rechecked=()):
    assert q.claim().job_id == job.job_id
    row = CheckResult(q.snapshot.revision, *job.request.key, "ERROR" if error else "COMPLETED", verdict,
                      evidence=(trace,) if verdict != "UNKNOWN" else (), findings=items, rechecked=rechecked,
                      gap=trace if error else "", input_hash=job.request.input_hash,
                      usage=Usage(cost_micros=cost, calls=7))
    assert q.finish(job.job_id, row) == "ACCEPTED"
    return row


def world(noise=False):
    l0 = snap("r0", {"a": "old", "b": "same", HIDDEN: "private-before"})
    log = events.EventLog(l0, snap("unrelated-r0", {HIDDEN: "opaque t"}, domain="native"))
    if noise:
        push(log, snap("hidden-logical-parent", {"a": "old", "b": "same", HIDDEN: "private-replaced"}),
             "hidden-only-event")
        push(log, snap("unrelated-r1", {HIDDEN: "opaque noise"}, domain="native"), "other-domain-event")
    l1 = snap("r1", {"a": "new", "b": "same", HIDDEN: "private-after-2" if noise else "private-after-1"})
    push(log, l1, "visible-id-two" if noise else "visible-id-one")
    l2 = snap("r2", {"a": "new", "b": "edited", HIDDEN: "another-private" if noise else "private-after-1"})
    push(log, l2, "different-audit-row" if noise else "ordinary-audit-row")
    win, current = permit(log, l0, l2)
    scoped, scope = isolated(current, l2)
    finish(scoped, request(scoped, "allowed-a", ("a",)), "FAIL", items=(issue("a"),))
    finish(scoped, request(scoped, "allowed-b", ("b",)), "UNKNOWN", error=True)
    shared = VerificationQueue(l2, "whole-project", generation=GENERATION)
    finish(shared, request(shared, "allowed-a", ("a",)), "FAIL", items=(issue("a"),))
    private = request(shared, GHOST, (HIDDEN,))
    finish(shared, private, "FAIL", items=(issue(HIDDEN, GHOST, "blocking" if noise else "suggestion"),),
           cost=1234567 if noise else 1)
    if noise:
        finish(shared, request(shared, GHOST + "-error", (HIDDEN,)), "UNKNOWN", error=True)
    return log, win, current, scoped, scope, shared


def query(fixture, **kwargs):
    log, window, access, _, evidence, _ = fixture
    return resume.read(log, window, **(dict(current=access, finding_scope=evidence) | kwargs))


class ResumeDigestTests(unittest.TestCase):
    def test_real_authorized_events_and_findings_combined_with_visible_counts_only(self):
        fixture = world()
        log, window, access, queue, scope, _ = fixture
        saved = log.checkpoint, log.dumps(), queue.notifications, queue.archive, tuple(queue._receipts.items())
        with patch.object(delta, "read", wraps=delta.read) as actual_events, \
                patch.object(finding_digest, "page", wraps=finding_digest.page) as actual_pending, \
                patch.object(VerificationQueue, "request", side_effect=AssertionError("not queueing")), \
                patch.object(VerificationQueue, "claim", side_effect=AssertionError("not invoking a checker")), \
                patch.object(VerificationQueue, "finish", side_effect=AssertionError("not resolving")):
            first = query(fixture, limit=2)
        actual_events.assert_called_once()
        actual_pending.assert_called_once()
        self.assertIs(actual_events.call_args.args[0], log)
        self.assertIs(actual_pending.call_args.args[0], queue)
        self.assertEqual(first.status, "READ")
        self.assertEqual(first.rows, (resume.Row("design_failure", ("a",), "open", "important", issue("a").finding_id),
                                     resume.Row("execution_error", ("b",), "needs_review")))
        self.assertEqual(first.omitted, 2)
        self.assertIsNone(first.complete_view)
        last = query(fixture, limit=2, query=first.next_query, prior_access=access)
        self.assertEqual((last.rows, last.omitted, last.next_query),
                         ((resume.Row("change", ("a",), "updated"), resume.Row("change", ("b",), "updated")), 0, None))
        self.assertEqual(last.complete_view, first.next_query.view)
        for hidden in (log.checkpoint, window.through.fingerprint, "provenance-canary", "visible-id-one", GHOST, HIDDEN,
                       "private-evidence-marker", "NEVER-return", "cost_micros", "job_id"):
            self.assertNotIn(hidden, canonical([asdict(first), asdict(last)]))
        self.assertEqual(saved, (log.checkpoint, log.dumps(), queue.notifications, queue.archive,
                                 tuple(queue._receipts.items())))

    def test_invisible_events_severity_usage_tool_errors_make_identical_authorized_pages(self):
        left, right = world(), world(noise=True)
        self.assertNotEqual(left[0].checkpoint, right[0].checkpoint)
        self.assertNotEqual(left[1].through.fingerprint, right[1].through.fingerprint)
        self.assertNotEqual(len(left[-1]._receipts), len(right[-1]._receipts))
        self.assertNotEqual(finding_digest.page(left[-1], snapshot=left[-1].snapshot, generation=GENERATION).severity_totals,
                            finding_digest.page(right[-1], snapshot=right[-1].snapshot, generation=GENERATION).severity_totals)
        for limit in (1, 2, 4, 64):
            with self.subTest(limit=limit):
                a, b = query(left, limit=limit), query(right, limit=limit)
                self.assertEqual(canonical(asdict(a)), canonical(asdict(b)))
                while a.next_query:
                    a = query(left, limit=limit, query=a.next_query, prior_access=left[2])
                    b = query(right, limit=limit, query=b.next_query, prior_access=right[2])
                    self.assertEqual(canonical(asdict(a)), canonical(asdict(b)))
                self.assertEqual(query(left, limit=limit, known_view=a.complete_view, prior_access=left[2]),
                                 query(right, limit=limit, known_view=b.complete_view, prior_access=right[2]))

    def test_global_or_unproven_pending_input_cannot_return_counts_gaps_or_partial_events(self):
        left, right = world(), world(noise=True)
        hidden = resume.Page("UNAVAILABLE", "scoped_finding_evidence_required")
        with patch.object(finding_digest, "page", side_effect=AssertionError("no whole-queue totals")), \
                patch.object(delta, "read", side_effect=AssertionError("no partial event counts")):
            for fixture in (left, right):
                _, _, current, _, _, mixed = fixture
                self.assertEqual(query(fixture, finding_scope=None), hidden)
                self.assertEqual(query(fixture, finding_scope=resume.FindingScope(
                    current, mixed, delta.Anchor.of(mixed.snapshot))), hidden)
        self.assertIsNone(hidden.omitted)

    def test_visible_new_issue_escalation_and_remediation_invalidate_old_projection(self):
        fixture = world()
        _, _, access, q, _, _ = fixture
        first = query(fixture, limit=1)
        old_visible = query(fixture, limit=64).complete_view
        repeated = query(fixture, known_view=old_visible, prior_access=access)
        self.assertEqual((repeated.status, repeated.rows, repeated.omitted), ("NO_CHANGE", (), 0))
        request_a = q.latest(("allowed-a", "scope:allowed-a")).request
        retry = q.request(request_a, retry=True)
        stronger = issue("a", severity="blocking")
        finish(q, retry, "FAIL", items=(stronger,))
        changed = query(fixture, known_view=old_visible, prior_access=access)
        self.assertEqual(changed.status, "READ")
        self.assertEqual(changed.rows[0].severity, "blocking")
        self.assertEqual(changed.rows[0].finding_id, stronger.finding_id)
        self.assertNotEqual(changed.complete_view, old_visible)
        self.assertEqual(query(fixture, query=first.next_query, limit=1, prior_access=access).status, "REOPEN")
        close = q.request(request_a, retry=True)
        finish(q, close, "PASS", rechecked=(stronger.finding_id,))
        refreshed = query(fixture, known_view=changed.complete_view, prior_access=access)
        self.assertFalse(any(row.category == "design_failure" for row in refreshed.rows))
        self.assertEqual(refreshed.status, "READ")

    def test_visible_projection_next_query_uses_original_access_and_never_follows_global_version(self):
        a, b = world(), world(noise=True)
        first = query(a, limit=1)
        generic = resume.Page("REOPEN", "query_not_current")
        # 可见下一页描述在两版完全一样；只有可信控制端保留的原版绑定可续。
        self.assertEqual(first.next_query, query(b, limit=1).next_query)
        self.assertEqual(query(b, limit=1, query=first.next_query, prior_access=a[2]), generic)
        self.assertEqual(query(a, limit=1, query=first.next_query), generic)
        self.assertEqual(query(a, limit=1, query=first.next_query, prior_access=dict(asdict(a[2]))), generic)
        self.assertEqual(query(a, limit=2, query=first.next_query, prior_access=a[2]), generic)
        self.assertEqual(query(a, limit=1, query=first.next_query, prior_access=a[2], current=None),
                         resume.Page("UNAVAILABLE", "not_authorized"))
        log, _, old, _, _, _ = a
        head = log.head("logical")
        for change in (dict(ids=("a",)), dict(reader="another"), dict(access_epoch=5), dict(generation=8)):
            start = log.events[0].before
            window, fresh = permit(log, start, head, **change)
            _, scope = isolated(fresh, head)
            self.assertEqual(resume.read(log, window, current=fresh, finding_scope=scope, limit=1,
                                        query=first.next_query, prior_access=old), generic)
            allowed_first = resume.read(log, window, current=fresh, finding_scope=scope, limit=1)
            self.assertTrue(all(set(row.objects) <= set(fresh.events.object_ids) for row in allowed_first.rows))

    def test_actual_gap_stale_history_and_generation_do_not_return_partial_view(self):
        fixture = world()
        log, window, access, queue, scope, _ = fixture
        first = query(fixture, limit=1)
        head = log.head("logical")
        bad = events.EngineeringEvent("not-contiguous", "outdated", len(log.events)+2, "test",
                                      head, snap("missing", {"a": "next", "b": "edited", HIDDEN: "old"}),
                                      log.events[-1].event_id)
        with self.assertRaises(ValueError):
            log.append(bad)
        self.assertEqual(query(fixture, limit=1, query=first.next_query, prior_access=access),
                         resume.Page("UNAVAILABLE", "history_unverified"))
        restored = world()
        restored[3].refresh_generation(GENERATION + 1)
        self.assertEqual(query(restored), resume.Page("UNAVAILABLE", "scoped_finding_evidence_required"))
        independent = world()
        queue_gap = events.EngineeringEvent("bad-next", "failed-checkpoint", 2, "test", independent[3].snapshot,
                                           snap("r9", {"a": "9", "b": "2"}), "missing-one")
        with self.assertRaises(ValueError):
            independent[3].committed(queue_gap)
        self.assertEqual(query(independent), resume.Page("UNAVAILABLE", "scoped_finding_evidence_required"))

    def test_empty_scope_ignores_even_erroring_queue_and_no_visible_event_avoids_resend(self):
        start = snap("r0", {"a": "a", HIDDEN: "one"})
        log = events.EventLog(start)
        next_version = snap("r1", {"a": "a", HIDDEN: "two"})
        push(log, next_version, "hidden-only-event")
        none, limited = permit(log, start, next_version, ids=())
        with patch.object(finding_digest, "page", side_effect=AssertionError("do not read any queue")), \
                patch.object(delta, "read", side_effect=AssertionError("do not disclose empty scope history status")):
            empty = resume.read(log, none, current=limited)
        self.assertEqual((empty.status, empty.rows, empty.omitted), ("NO_CHANGE", (), 0))
        visible, current = permit(log, start, next_version, ids=("a",))
        _, valid = isolated(current, next_version)
        verified_empty = resume.read(log, visible, current=current, finding_scope=valid)
        self.assertEqual(verified_empty, empty)
        self.assertEqual(resume.read(log, visible, current=current, finding_scope=None).status, "UNAVAILABLE")

    def test_missing_or_mixed_attribution_and_real_visible_scope_coverage_gap(self):
        start = snap("same", {"a": "a", "b": "b", HIDDEN: "hidden"})
        log = events.EventLog(start)
        win, current = permit(log, start, start)
        q, scope = isolated(current, start)
        q.request(Request(events.Binding(q.snapshot, "pending-checker", "nonpublic-scope", "checker:v1", ("a",),
                                         q.generation), 1, 9, 2, "operator", "review", missing=("native model",)))
        allowed_gap = resume.read(log, win, current=current, finding_scope=scope)
        self.assertEqual(allowed_gap.rows, (resume.Row("coverage_gap", ("a",), "needs_review"),))
        contaminated = request(q, "misdeclared-partition", ("b",))
        finish(q, contaminated, "FAIL", items=(issue(HIDDEN),))
        inaccessible = resume.read(log, win, current=current, finding_scope=scope)
        self.assertEqual(inaccessible, resume.Page("UNAVAILABLE", "scoped_finding_evidence_required"))
        self.assertNotIn(HIDDEN, repr(inaccessible))
        self.assertNotIn("native model", repr(allowed_gap))

    def test_same_current_queue_head_does_not_authenticate_a_forked_scoped_receipt_history(self):
        older = snap("older", {"a": "initial-a", "b": "initial-b", HIDDEN: "opaque"})
        current_head = snap("new", {"a": "changed-a", "b": "initial-b", HIDDEN: "opaque"})
        log = events.EventLog(older)
        push(log, current_head, "actual-event")
        win, access = permit(log, older, current_head)
        _, projected_now = isolated(access, current_head)
        def projected_ledger(origin):
            q = VerificationQueue(origin, "scoped-recovery", generation=GENERATION-1)
            finish(q, request(q, "scope-checker", ("a",)), "FAIL", items=(issue("a"),))
            q.committed(events.EngineeringEvent("verified-scoped", "apply", 1, "scoped-source", q.snapshot,
                                                projected_now.queue.snapshot))
            return resume.FindingScope(access, q, projected_now.anchor)

        true_prior = replace(older, facts=tuple(f for f in older.facts if f.object_id in ALLOWED))
        approved = resume.read(log, win, current=access, finding_scope=projected_ledger(true_prior))
        self.assertEqual(approved.status, "READ")
        self.assertEqual(approved.rows[0].state, "pending_recheck")
        fork = replace(true_prior, facts=(events.Fact("a", "different same-name history", ()), true_prior.index()["b"]))
        refused = resume.read(log, win, current=access, finding_scope=projected_ledger(fork))
        self.assertEqual(refused, resume.Page("UNAVAILABLE", "scoped_finding_evidence_required"))

    def test_real_visible_event_removal_changes_summary_while_hidden_variation_does_not(self):
        start = snap("begin", {"a": "present", "b": "same", HIDDEN: "opaque"})
        for revised, expected in (({"a": "present", "b": "same", HIDDEN: "opaque-changed"}, ()),
                                  ({"b": "same", HIDDEN: "opaque-changed"}, (resume.Row("change", ("a",), "deleted"),))):
            log = events.EventLog(start)
            final = snap("finish", revised)
            push(log, final, "actual-edit")
            win, access = permit(log, start, final)
            _, scope = isolated(access, final)
            seen = resume.read(log, win, current=access, finding_scope=scope)
            self.assertEqual(seen.rows, expected)
            self.assertEqual(seen.status, "READ" if expected else "NO_CHANGE")
            self.assertEqual(seen.omitted, 0)

    def test_larger_authorized_page_uses_full_scoped_c03_feed_before_truncating(self):
        s = snap("same", {"a": "a", "b": "b", HIDDEN: "hidden"})
        log = events.EventLog(s)
        win, current = permit(log, s, s)
        q, scope = isolated(current, s)
        many = tuple(issue("a", rule=f"verified-{i}", severity="suggestion") for i in range(70))
        finish(q, request(q, "published-check", ("a",)), "FAIL", items=many)
        with patch.object(finding_digest, "page", wraps=finding_digest.page) as actual:
            result = resume.read(log, win, current=current, finding_scope=scope, limit=3)
        self.assertEqual(actual.call_count, 2)
        self.assertEqual(result.omitted, 67)
        self.assertEqual({row.severity for row in result.rows}, {"suggestion"})
        self.assertTrue(all(row.finding_id for row in result.rows))


if __name__ == "__main__":
    unittest.main()
