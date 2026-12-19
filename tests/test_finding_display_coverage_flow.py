"""Check displayed membership, not totals, in a fully authorized synthetic view."""
from collections import Counter
from dataclasses import replace
import unittest
from unittest.mock import patch

from forgepcb import finding_coverage, finding_digest, plan_queue_audit, receipts
from forgepcb.verification_queue import VerificationQueue
import test_finding_coverage as fixture


A, B = "synthetic trace A", "synthetic trace B"
TITLE = "same visible width concern"
SOURCES = ("synthetic archived gauge", "synthetic current gauge", "synthetic other gauge")


def problem(object_id, *, cause="same deviation", observed="synthetic measured width"):
    return receipts.Finding(TITLE, (object_id,), "run", cause, "important",
                            expected_ref="synthetic verification locator", observed=observed)


def signed(queue, request, source, *, item=None, rechecked=(), retry=False):
    job = queue.request(request, retry=retry)
    active = queue.claim()
    if active is None or active.job_id != job.job_id:
        raise AssertionError("expected fixture's actual local claim")
    result = receipts.CheckResult(
        job.request.binding.snapshot.revision, *job.request.key, "COMPLETED",
        "FAIL" if item else "PASS",
        evidence=(source,), findings=(item,) if item else (), rechecked=rechecked,
        input_hash=job.request.input_hash)
    if queue.finish(job.job_id, result) != "ACCEPTED":
        raise AssertionError("expected actual acceptance")
    return job, result


def from_receipts(revision, jobs, records):
    """Use independent normal accepted results, not deduced display membership."""
    log = receipts.ReceiptLog(revision, tuple(job.request.key for job in jobs))
    for record in records:
        log.record(record)
    return {row["finding_id"] for row in log.page()["items"]}


def omission(request, finding):
    return dict(check_id=request.key[0], scope=request.key[1],
                category="design_failure", finding_id=finding.finding_id)


def counts(page):
    return page.category_totals, page.severity_totals, page.omitted, len(page.items)


class FindingDisplayCoverageFlowTests(unittest.TestCase):
    def setUp(self):
        self.view, self.catalog, _ = fixture.sample(A, B)
        self.queue = VerificationQueue(self.view.facts, "authorized synthetic scene", namespace="q88-display")
        self.allowed = fixture.bound(self.view, self.catalog)
        self.req_a = fixture.spec(self.queue, self.view, self.catalog, A)
        self.req_b = fixture.spec(self.queue, self.view, self.catalog, B)
        self.reader = finding_digest.page

    def live_page(self):
        return self.reader(self.queue, snapshot=self.queue.snapshot, generation=self.queue.generation, limit=20)

    def audit(self, **kwargs):
        before = (plan_queue_audit.queue_checkpoint(self.queue), self.queue.notifications, self.queue.archive)
        with (patch.object(VerificationQueue, "request", side_effect=AssertionError("no posting")),
              patch.object(VerificationQueue, "claim", side_effect=AssertionError("no claim")),
              patch.object(VerificationQueue, "finish", side_effect=AssertionError("no sign or close"))):
            actual = finding_coverage.audit(self.queue, self.view, self.catalog,
                                           **({"authority": self.allowed} | kwargs))
        self.assertEqual((plan_queue_audit.queue_checkpoint(self.queue), self.queue.notifications,
                          self.queue.archive), before)
        self.assertFalse(actual["authorizes_freeze"])
        return actual

    def replace_display(self, renderer):
        # Test only rendering of already authorized fixture rows; no altered
        # authority, signature, receipt, queue, or object scope.
        def render(queue, **query):
            live = self.reader(queue, **query)
            self.assertIsNone(query["cursor"])
            self.assertIsNone(live.next_cursor)
            projected = replace(live, items=renderer(live.items))
            self.assertEqual(counts(projected), counts(live))
            self.assertEqual(Counter((i.category, i.severity) for i in projected.items),
                             Counter((i.category, i.severity) for i in live.items))
            return projected

        with patch.object(finding_digest, "page", side_effect=render):
            return self.audit()

    def check_redaction(self, out, *jobs):
        for confidential in (*SOURCES, "synthetic verification locator",
                             *(job.job_id for job in jobs)):
            self.assertNotIn(confidential, repr(out))
        for field in ("category_totals", "severity_totals", "next_cursor", "evidence", "job_id"):
            self.assertNotIn(repr(field), repr(out))

    def test_same_count_title_and_finding_id_do_not_prove_current_receipt_origin(self):
        a_old = problem(A, observed="older observation wording")
        old_job, old = signed(self.queue, self.req_a, SOURCES[0], item=a_old)
        old_row, = self.live_page().items
        a_current = problem(A, observed="new independent observation wording")
        self.assertEqual((a_current.rule, a_current.finding_id), (a_old.rule, a_old.finding_id))
        a_job, current = signed(self.queue, self.req_a, SOURCES[1], item=a_current, retry=True)
        b = problem(B)
        b_job, peer = signed(self.queue, self.req_b, SOURCES[2], item=b)
        expected = from_receipts(self.queue.snapshot.revision, (a_job, b_job), (old, current, peer))
        self.assertEqual(expected, {a_current.finding_id, b.finding_id})
        live = self.live_page()
        open_row, = [item for item in live.items if item.finding_id == a_current.finding_id]
        self.assertEqual((old_row.finding_id, old_row.objects, old_row.severity, old_row.reason),
                         (open_row.finding_id, open_row.objects, open_row.severity, open_row.reason))
        self.assertNotEqual(old_row.evidence, open_row.evidence)
        self.assertEqual((old_row.origin.job_id, open_row.origin.job_id), (old_job.job_id, a_job.job_id))
        original = self.audit()
        self.assertEqual({x["finding_id"] for x in original["visible"]}, expected)
        self.assertEqual(original["display_omissions"], ())

        out = self.replace_display(lambda items: tuple(old_row if item.finding_id == a_current.finding_id
                                                       else item for item in items))
        self.assertEqual((out["status"], out["required"]), ("COMPARED", original["required"]))
        self.assertEqual({row["finding_id"] for row in out["visible"]}, {b.finding_id})
        needed = (omission(self.req_a, a_current),)

        def independently_require_missing(report):
            self.assertEqual(report["display_omissions"], needed, "counts alone lose a still-open finding")

        independently_require_missing(out)
        # A count-only view of the same admitted output would claim no
        # omissions since the raw counts were unchanged. Change only this
        # presentation field to verify the independent oracle rejects it.
        with self.assertRaisesRegex(AssertionError, "counts alone lose a still-open finding"):
            independently_require_missing(out | {"display_omissions": ()})
        self.check_redaction(out, old_job, a_job, b_job)

    def test_explicitly_closed_older_row_cannot_fill_a_current_slot_with_same_totals(self):
        obsolete = problem(A, cause="earlier independently closed finding")
        old_job, old = signed(self.queue, self.req_a, SOURCES[0], item=obsolete)
        old_row, = self.live_page().items
        _, close = signed(self.queue, self.req_a, SOURCES[0], rechecked=(obsolete.finding_id,), retry=True)
        current = problem(A, cause="different presently open finding")
        a_job, accepted = signed(self.queue, self.req_a, SOURCES[1], item=current, retry=True)
        peer = problem(B)
        b_job, b = signed(self.queue, self.req_b, SOURCES[2], item=peer)
        expected = from_receipts(self.queue.snapshot.revision, (a_job, b_job), (old, close, accepted, b))
        self.assertEqual(expected, {current.finding_id, peer.finding_id})
        self.assertNotIn(obsolete.finding_id, expected)
        self.assertEqual({row.finding_id for row in self.live_page().items}, expected)

        out = self.replace_display(lambda items: tuple(old_row if item.finding_id == current.finding_id
                                                       else item for item in items))
        self.assertEqual(out["status"], "COMPARED")
        self.assertNotIn(obsolete.finding_id, repr(out))
        self.assertEqual(tuple(row["finding_id"] for row in out["visible"]), (peer.finding_id,))
        self.assertEqual(out["display_omissions"], (omission(self.req_a, current),))
        self.check_redaction(out, old_job, a_job, b_job)

    def test_legitimate_pages_and_reordering_agree_but_duplicate_slots_are_unknown(self):
        a, b = problem(A), problem(B)
        a_job, a_receipt = signed(self.queue, self.req_a, SOURCES[1], item=a)
        b_job, b_receipt = signed(self.queue, self.req_b, SOURCES[2], item=b)
        expected = from_receipts(self.queue.snapshot.revision, (a_job, b_job), (a_receipt, b_receipt))
        with patch.object(finding_digest, "page", wraps=self.reader) as raw:
            paged = self.audit(page_size=1)
        self.assertEqual(raw.call_count, 2)
        self.assertIsNone(raw.call_args_list[0].kwargs["cursor"])
        self.assertIsNotNone(raw.call_args_list[1].kwargs["cursor"])
        self.assertEqual({row["finding_id"] for row in paged["visible"]}, expected)
        self.assertEqual(paged["display_omissions"], ())
        self.assertEqual(self.audit(page_size=20), paged)
        self.assertEqual(self.replace_display(lambda items: tuple(reversed(items))), paged)

        out = self.replace_display(lambda items: (items[0], items[0]))
        self.assertEqual((out["status"], out["reason"]), ("UNKNOWN", "display_unavailable"))
        self.assertEqual((out["required"], out["visible"], out["display_omissions"]), ((), (), ()))
        self.check_redaction(paged, a_job, b_job)
        self.check_redaction(out, a_job, b_job)

    def test_after_withdrawal_only_normal_safe_binding_result_and_no_display_read(self):
        # This check has no stored rows to inspect, and no unapproved content
        # is passed to the display or audit.
        unavailable = replace(self.allowed, scopes=())
        wrong_generation = replace(self.allowed, generation=2)
        with (patch.object(finding_digest, "page", side_effect=AssertionError("no requested display")),
              patch.object(finding_digest, "_capture", side_effect=AssertionError("no raw read"))):
            denied = finding_coverage.audit(self.queue, self.view, self.catalog, authority=unavailable)
            stale = finding_coverage.audit(self.queue, self.view, self.catalog, authority=wrong_generation)
        self.assertEqual((denied["status"], denied["reason"]), ("COMPARED", "no_authorized_scope"))
        self.assertEqual((stale["status"], stale["reason"]), ("UNKNOWN", "authority_binding_mismatch"))
        for out in (denied, stale):
            self.assertEqual((out["required"], out["visible"], out["display_omissions"],
                              out["history_unverified"]), ((), (), (), ()))
            self.assertFalse(out["authorizes_freeze"])
            self.check_redaction(out)
