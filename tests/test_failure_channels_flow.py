"""Q61-B09: actual receipt, notification, review gate and scoped pending view.

All checker responses below are independent synthetic inputs. No actual
checker, editor or billing endpoint is invoked. The fixture only submits to
the public software queue; rule compilation, intake and views are real.
"""
from dataclasses import replace
from unittest import TestCase

from forgepcb import event_delta, events, finding_digest, resume_digest, rules, verification_queue
from forgepcb.receipts import CheckResult, Finding, RoleCoverage, assess_evidence


PROJECT, MODE, DOMAIN = "failure-flow-fixture", "run", "native"
A, B = "copper/trace-01", "copper/trace-1"
SCENE, CHECKER = "synthetic observed scene", "synthetic local checker"
CATALOG = (
    rules.Rule("hard-width", "reviewed-v1", "synthetic independent rule source",
               rules.Selector(roles=("trace",)), (MODE,), DOMAIN, "width", "nm",
               rules.Interval(9, 14), "width", "checker-v1"),
)


def snapshot(revision="rev-0", *, b=None):
    facts = [events.Fact(A, "same observed A", ())]
    if b is not None:
        facts.append(events.Fact(B, b, ()))
    return events.Snapshot(PROJECT, revision, DOMAIN, tuple(facts))


def view_of(facts):
    subjects = tuple(rules.Subject(item.object_id, "trace", (), (rules.Fragment("whole", "signal", "top"),))
                     for item in facts.facts)
    return rules.View(facts, MODE, subjects)


def defect(obj=A, severity="blocking"):
    return Finding("hard-width", (obj,), MODE, "confirmed-boundary-crossing", severity,
                   expected_ref="private-finding-source", observed="private-raw-marker")


def raw_page(worker, **overrides):
    return finding_digest.page(worker, **(dict(snapshot=worker.snapshot, generation=worker.generation) | overrides))


class FailureChannelsFlowTests(TestCase):
    def queue(self, view, *, namespace="fully authorized fixture"):
        return verification_queue.VerificationQueue(view.facts, SCENE, generation=6, namespace=namespace)

    def open_job(self, worker, view, obj, *, retry=False, catalog=CATALOG):
        compiled = rules.precheck(view, catalog)
        activation, = [a for a in compiled["activations"] if a["object_id"] == obj]
        self.assertTrue(activation["hard"])
        self.assertEqual((activation["domain"], activation["mode"], activation["version"], activation["execution"]),
                         (DOMAIN, MODE, catalog[0].version, "READY"))
        spec = verification_queue.from_activation(
            view.facts, worker.generation, compiled, activation, owner=CHECKER, priority=1,
            budget_micros=10, estimate_micros=2)
        self.assertEqual((spec.binding.roots, spec.binding.checker_version, spec.input_hash),
                         ((obj,), "checker-v1", activation["input_hash"]))
        job = worker.request(spec, retry=retry)
        self.assertEqual(job.state, "QUEUED")
        claimed = worker.claim()
        self.assertEqual((claimed.job_id, claimed.request, claimed.state), (job.job_id, job.request, "RUNNING"))
        return claimed

    def response(self, job, verdict, *, findings=(), rechecked=(), gap="", roles=None):
        return CheckResult(job.request.binding.snapshot.revision, *job.request.key,
                           "ERROR" if verdict == "ERROR" else "COMPLETED",
                           "UNKNOWN" if verdict == "ERROR" else verdict,
                           ("private-receipt:" + job.job_id,) if verdict in ("FAIL", "PASS") else (),
                           findings=findings, rechecked=rechecked, gap=gap, input_hash=job.request.input_hash,
                           role_coverage=roles)

    def sign(self, worker, view, obj, verdict, *, retry=False, **kw):
        job = self.open_job(worker, view, obj, retry=retry)
        original = self.response(job, verdict, **kw)
        self.assertEqual(worker.finish(job.job_id, original), "ACCEPTED")
        self.assertEqual(worker.get(job.job_id).state, "DONE")
        return job, original

    def observe(self, worker, view, receipts, *, catalog=CATALOG):
        # The fixture supplies the exact expected current receipts separately;
        # no dashboard output is fed back to the actual gate.
        before = worker.notifications, worker.archive, worker.snapshot, worker.generation
        stage = rules.stage_full(view, catalog, receipts=receipts)
        barrier = worker.barrier(view, catalog, observed_scene_ref=SCENE)
        self.assertEqual(stage["gate"], barrier["rule_gate"])
        gaps = lambda result: [(r["object_id"], r["check_id"], r["scope"], r["reason"]) for r in result["gaps"]]
        self.assertEqual(gaps(stage), gaps(barrier))

        first = raw_page(worker, limit=1)
        self.assertEqual((first.state, first.reason), ("CURRENT", "observation_only"))
        entries = list(first.items)
        page = first
        while page.next_cursor is not None:
            page = raw_page(worker, limit=1, cursor=page.next_cursor)
            self.assertEqual(page.state, "CURRENT")
            self.assertEqual((page.category_totals, page.severity_totals),
                             (first.category_totals, first.severity_totals))
            entries.extend(page.items)
        self.assertEqual(raw_page(worker).items, tuple(entries))
        self.assertEqual(first.omitted, max(0, len(entries) - 1))
        self.assertEqual((worker.notifications, worker.archive, worker.snapshot, worker.generation), before)
        by_category = {kind: tuple(row for row in entries if row.category == kind)
                       for kind in ("design_failure", "execution_error", "coverage_gap", "stale")}
        self.assertEqual({k: len(v) for k, v in by_category.items()}, dict(first.category_totals))
        return barrier, by_category

    def test_fail_error_partial_and_plain_pass_do_not_replace_unclosed_engineering_finding(self):
        view = view_of(snapshot(b="same observed B"))
        worker = self.queue(view)
        first_b, b = self.sign(worker, view, B, "PASS")
        finding = defect()
        first_a, a = self.sign(worker, view, A, "FAIL", findings=(finding,))
        self.assertEqual(first_a.request.key[0], first_b.request.key[0])
        self.assertNotEqual(first_a.request.key, first_b.request.key)
        gate, shown = self.observe(worker, view, (a, b))
        saved, = shown["design_failure"]
        self.assertEqual((saved.finding_id, saved.origin.job_id, saved.severity, saved.state),
                         (finding.finding_id, first_a.job_id, "blocking", "open"))
        self.assertEqual((gate["state"], gate["open_blocking"], gate["gaps"][0]["reason"]),
                         ("BLOCKED", 1, "receipt_fail"))

        tool, error = self.sign(worker, view, A, "ERROR", retry=True, gap="synthetic tool error, no geometry")
        self.assertEqual((assess_evidence(error).effective_verdict, assess_evidence(error).reason),
                         ("UNKNOWN", "tool_error"))
        gate, shown = self.observe(worker, view, (error, b))
        runtime, = shown["execution_error"]
        self.assertEqual((runtime.origin.job_id, runtime.reason, runtime.objects),
                         (tool.job_id, "tool_error", ()))
        self.assertEqual([n.event for n in runtime.notices], ["tool_error"])
        self.assertEqual(shown["design_failure"], (saved,))
        self.assertEqual((gate["state"], gate["open_blocking"], gate["gaps"][0]["reason"]),
                         ("BLOCKED", 1, "receipt_unknown"))

        # Partial structure, not merely a textual warning: the independent
        # requirements and observed report agree on binding, but a role is absent.
        coverage = RoleCoverage("same-checked-requirements", "same-checked-requirements",
                                (("fixture path", "signal"), ("fixture path", "return")),
                                (("fixture path", "signal"),))
        attempt, incomplete = self.sign(worker, view, A, "PASS", retry=True, rechecked=(finding.finding_id,),
                                        roles=coverage)
        inspected = assess_evidence(incomplete)
        self.assertEqual((inspected.effective_verdict, inspected.coverage, inspected.missing_roles),
                         ("UNKNOWN", "INCOMPLETE", (("fixture path", "return"),)))
        gate, shown = self.observe(worker, view, (incomplete, b))
        missing, = shown["coverage_gap"]
        self.assertEqual((missing.origin.job_id, missing.reason), (attempt.job_id, "coverage_incomplete"))
        self.assertEqual((shown["design_failure"], shown["execution_error"]), ((saved,), ()))
        self.assertEqual((gate["state"], gate["open_blocking"], gate["gaps"][0]["reason"]),
                         ("BLOCKED", 1, "receipt_coverage_incomplete"))

        _, plain = self.sign(worker, view, A, "PASS", retry=True)
        gate, shown = self.observe(worker, view, (plain, b))
        self.assertEqual((gate["rule_gate"], gate["gaps"], gate["state"], gate["open_blocking"]),
                         ("READY", (), "BLOCKED", 1))
        self.assertEqual(shown["design_failure"], (saved,))

        # Same checker label and a valid current result, but the other real
        # scope cannot close A even when it names A's exact Finding ID.
        _, unrelated = self.sign(worker, view, B, "PASS", retry=True, rechecked=(finding.finding_id,))
        gate, shown = self.observe(worker, view, (plain, unrelated))
        self.assertEqual(shown["design_failure"], (saved,))
        self.assertEqual((gate["rule_gate"], gate["state"], gate["open_blocking"]), ("READY", "BLOCKED", 1))

        _, checked = self.sign(worker, view, A, "PASS", retry=True, rechecked=(finding.finding_id,))
        gate, shown = self.observe(worker, view, (checked, unrelated))
        self.assertFalse(any(shown.values()))
        self.assertEqual((gate["rule_gate"], gate["state"], gate["open_blocking"]), ("READY", "READY_FOR_REVIEW", 0))
        self.assertEqual([n["event"] for n in worker.notifications], ["open", "tool_error"])

    def test_error_first_same_delivered_result_and_duplicate_finding_do_not_fake_a_second_notice(self):
        view = view_of(snapshot())
        worker = self.queue(view)
        tool, error = self.sign(worker, view, A, "ERROR", gap="setup could not read the selected input")
        gate, shown = self.observe(worker, view, (error,))
        self.assertEqual(shown["design_failure"], ())
        self.assertEqual(shown["execution_error"][0].origin.job_id, tool.job_id)
        self.assertEqual((gate["open_blocking"], gate["state"]), (0, "BLOCKED"))

        low, strong = defect(severity="important"), defect(severity="blocking")
        first, low_result = self.sign(worker, view, A, "FAIL", retry=True, findings=(low, low))
        notices = worker.notifications
        self.assertEqual(worker.finish(first.job_id, low_result), "not_current_running")
        self.assertEqual(worker.notifications, notices)
        self.assertEqual(worker.archive[-1], (first.job_id, "not_current_running", low_result))
        again, repeated = self.sign(worker, view, A, "FAIL", retry=True, findings=(low,))
        self.assertEqual(worker.notifications, notices)
        gate, shown = self.observe(worker, view, (repeated,))
        opened, = shown["design_failure"]
        self.assertEqual((opened.severity, opened.origin.job_id, opened.finding_id),
                         ("important", again.job_id, low.finding_id))
        self.assertEqual(shown["execution_error"], ())
        self.assertEqual([(n.event, n.origin.job_id) for n in opened.notices], [("open", first.job_id)])
        self.assertEqual((gate["open_findings"]["important"], gate["state"]), (1, "BLOCKED"))

        raised, worse = self.sign(worker, view, A, "FAIL", retry=True, findings=(strong,))
        gate, shown = self.observe(worker, view, (worse,))
        high, = shown["design_failure"]
        self.assertEqual((high.finding_id, high.severity, high.origin.job_id),
                         (low.finding_id, "blocking", raised.job_id))
        self.assertEqual([(n.event, n.severity, n.origin.job_id) for n in high.notices],
                         [("open", "important", first.job_id), ("escalated", "blocking", raised.job_id)])
        self.assertEqual([n["event"] for n in worker.notifications], ["tool_error", "open", "escalated"])
        self.assertEqual((gate["open_blocking"], gate["state"]), (1, "BLOCKED"))

    def test_late_same_input_pass_from_old_generation_never_resolves_current_pending_finding(self):
        view = view_of(snapshot())
        worker = self.queue(view)
        finding = defect()
        failed, _ = self.sign(worker, view, A, "FAIL", findings=(finding,))
        old = self.open_job(worker, view, A, retry=True)
        old_pass = self.response(old, "PASS", rechecked=(finding.finding_id,))
        old_generation = worker.generation
        worker.refresh_generation(old_generation + 1)
        self.assertEqual(worker.finish(old.job_id, old_pass), "stale_binding")
        self.assertEqual(worker.archive[-1], (old.job_id, "stale_binding", old_pass))
        stale = raw_page(worker, generation=old_generation)
        self.assertEqual(stale, finding_digest.Page("UNKNOWN", "snapshot_or_generation_mismatch"))
        # A result-only test would mistakenly pass: the original text,
        # revision and actual rules input are unchanged, but its job is old.
        self.assertEqual(rules.stage_full(view, CATALOG, receipts=(old_pass,))["gate"], "READY")
        actual, shown = self.observe(worker, view, ())
        pending, = shown["design_failure"]
        self.assertEqual((pending.state, pending.origin.job_id, pending.finding_id),
                         ("pending_recheck", failed.job_id, finding.finding_id))
        self.assertEqual((actual["rule_gate"], actual["state"], actual["open_blocking"]), ("BLOCKED", "BLOCKED", 1))
        self.assertEqual(shown["stale"][0].origin.job_id, old.job_id)

        fresh, rechecked = self.sign(worker, view, A, "PASS", rechecked=(finding.finding_id,))
        self.assertEqual((fresh.request.key, fresh.request.input_hash), (old.request.key, old.request.input_hash))
        self.assertNotEqual(fresh.request.binding.generation, old.request.binding.generation)
        actual, shown = self.observe(worker, view, (rechecked,))
        self.assertFalse(any(shown.values()))
        self.assertEqual(actual["state"], "READY_FOR_REVIEW")
        self.assertEqual([n["event"] for n in worker.notifications], ["open"])

    def test_same_named_scope_cannot_close_with_input_from_previous_rule_version(self):
        view = view_of(snapshot())
        worker = self.queue(view)
        finding = defect()
        known, _ = self.sign(worker, view, A, "FAIL", findings=(finding,))
        revised = (replace(CATALOG[0], version="reviewed-v2"),)
        now = self.open_job(worker, view, A, catalog=revised)
        self.assertEqual((known.request.key, known.request.binding.generation, known.request.binding.snapshot),
                         (now.request.key, now.request.binding.generation, now.request.binding.snapshot))
        self.assertNotEqual(known.request.input_hash, now.request.input_hash)
        verified = self.response(now, "PASS", rechecked=(finding.finding_id,))
        wrong = replace(verified, input_hash=known.request.input_hash)
        self.assertEqual(worker.finish(now.job_id, wrong), "input_mismatch")
        gate, shown = self.observe(worker, view, (), catalog=revised)
        self.assertEqual((gate["state"], gate["open_blocking"]), ("BLOCKED", 1))
        self.assertEqual((shown["design_failure"][0].state, shown["design_failure"][0].origin.job_id),
                         ("pending_recheck", known.job_id))
        self.assertEqual((shown["stale"][0].reason, shown["stale"][0].origin.job_id),
                         ("input_mismatch", now.job_id))

        self.assertEqual(worker.finish(now.job_id, verified), "ACCEPTED")
        gate, shown = self.observe(worker, view, (verified,), catalog=revised)
        self.assertEqual(gate["state"], "READY_FOR_REVIEW")
        self.assertFalse(any(shown.values()))

    def scope_world(self, *, hidden_fails):
        before = snapshot(b="hidden before")
        head = snapshot("rev-1", b="hidden failure branch" if hidden_fails else "hidden error branch")
        log = events.EventLog(before)
        event = events.EngineeringEvent("private-hidden-event", "private-operation", 1,
                                        "independent hidden reconciliation", before, head)
        log.append(event)
        window = event_delta.Window(event_delta.Anchor.of(before), event_delta.Anchor.of(head))
        access = resume_digest.Access(event_delta.Access("scoped reader", 1, window, (A,)), log.checkpoint, 6)

        # Independent trusted fixture projection: A's entire observed domain
        # is known. Do not filter a whole-queue dashboard or copy private rows.
        visible = view_of(snapshot("rev-1"))
        worker = self.queue(visible, namespace="isolated authorized A")
        self.sign(worker, visible, A, "FAIL", findings=(defect(),))
        _, current = self.sign(worker, visible, A, "ERROR", retry=True, gap="public synthetic tool fault")
        scope = resume_digest.FindingScope(access, worker, event_delta.Anchor.of(visible.facts))

        whole_view = view_of(head)
        mixed = self.queue(whole_view)
        self.sign(mixed, whole_view, A, "FAIL", findings=(defect(),))
        self.sign(mixed, whole_view, A, "ERROR", retry=True, gap="public synthetic tool fault")
        if hidden_fails:
            hidden_job, _ = self.sign(mixed, whole_view, B, "FAIL", findings=(defect(B),))
        else:
            hidden_job, _ = self.sign(mixed, whole_view, B, "ERROR", gap="private hidden tool fault")
        return log, window, access, (worker, visible, current), scope, mixed, hidden_job

    def test_authorized_pages_and_barrier_do_not_use_hidden_side_counts_or_rows(self):
        worlds = (self.scope_world(hidden_fails=False), self.scope_world(hidden_fails=True))
        self.assertNotEqual(raw_page(worlds[0][5]).category_totals, raw_page(worlds[1][5]).category_totals)
        self.assertNotEqual(worlds[0][0].checkpoint, worlds[1][0].checkpoint)
        results = []
        for log, window, access, validated, scope, mixed, hidden in worlds:
            worker, view, current = validated
            gate, shown = self.observe(worker, view, (current,))
            self.assertEqual(set(shown["design_failure"][0].objects), {A})
            self.assertEqual((gate["state"], gate["open_blocking"]), ("BLOCKED", 1))
            page = resume_digest.read(log, window, current=access, finding_scope=scope, limit=1)
            self.assertEqual((page.status, page.rows, page.omitted), (
                "READ", (resume_digest.Row("design_failure", (A,), "open", "blocking", defect().finding_id),), 1))
            final = resume_digest.read(log, window, current=access, finding_scope=scope, limit=1,
                                       query=page.next_query, prior_access=access)
            self.assertEqual((final.rows, final.omitted, final.next_query), (
                (resume_digest.Row("execution_error", (A,), "needs_review"),), 0, None))
            self.assertEqual(resume_digest.read(log, window, current=None, finding_scope=scope, limit=1),
                             resume_digest.Page("UNAVAILABLE", "not_authorized"))
            for outsider in (None, resume_digest.FindingScope(access, mixed, event_delta.Anchor.of(mixed.snapshot))):
                self.assertEqual(resume_digest.read(log, window, current=access, finding_scope=outsider, limit=1),
                                 resume_digest.Page("UNAVAILABLE", "scoped_finding_evidence_required"))
            for secret in (B, hidden.job_id, hidden.request.input_hash, log.checkpoint, "private-raw-marker",
                           "private-receipt", "private-hidden-event", defect(B).finding_id):
                self.assertNotIn(secret, repr((page, final)))
            results.append((page, final))
        self.assertEqual(results[0], results[1])
