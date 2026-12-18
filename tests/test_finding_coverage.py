"""Independent rule obligations vs actual queue receipts and real paginated digest."""
from collections import Counter
from dataclasses import replace
from unittest import TestCase
from unittest.mock import patch

from forgepcb import finding_coverage as audit, finding_digest, rules
from forgepcb.events import EngineeringEvent, Fact
from forgepcb.events import Fact, Snapshot
from forgepcb.receipts import CheckResult, Finding, ReceiptLog
from forgepcb.verification_queue import VerificationQueue, from_activation


def sample(*objects, project="sample", domain="native", revision="rev-1", mode="run"):
    facts = tuple(Fact(obj, "measured", ()) for obj in objects)
    fragments = (rules.Fragment("segment", "region", "top", 40),)
    subjects = tuple(rules.Subject(obj, "trace", (), fragments, 40) for obj in objects)
    candidate = rules.View(Snapshot(project, revision, domain, facts), mode, subjects)
    policy = rules.Rule("physical boundary", "1", "signed policy", rules.Selector(roles=("trace",)),
                        ("run",), domain, "width", "nm", rules.Interval(20, 80), "same display", "v1")
    queue = VerificationQueue(candidate.facts, "independent scene")
    return candidate, (policy,), queue


def bound(view, catalog, *, generation=1, selected=None, visible_objects=None, exceptions=()):
    compiled = rules.precheck(view, catalog, exceptions=exceptions)
    if selected is None:
        selected = {r["object_id"] for r in compiled["activations"]}
    grants = tuple(audit.ScopeGrant(r["check_id"], r["scope"],
                                    (r["object_id"],) if visible_objects is None else visible_objects)
                   for r in compiled["activations"] if r["object_id"] in selected)
    snap = view.facts
    return audit.Authority(snap.project_id, snap.snapshot_kind, snap.revision, generation, view.mode,
                           snap.fingerprint, audit.view_fingerprint(view), compiled["catalog_hash"], grants)


def spec(q, view, catalog, object_id, *, rule_id=None):
    compiled = rules.precheck(view, catalog)
    row, = [r for r in compiled["activations"] if r["object_id"] == object_id
            and (rule_id is None or r["rule_id"] == rule_id)]
    return from_activation(q.snapshot, q.generation, compiled, row, owner="signed request",
                           priority=1, budget_micros=20, estimate_micros=3)


def finding(*objects, severity="blocking", cause="measured deviation"):
    return Finding("reported rule", objects, "run", cause, severity,
                   expected_ref="private local locator", observed="private measured evidence")


def sign(q, job, verdict, *, findings=(), gap="", rechecked=()):
    active = q.claim()
    assert active is not None and active.job_id == job.job_id
    raw = CheckResult(active.request.binding.snapshot.revision, *active.request.key,
                      "ERROR" if verdict == "ERROR" else "COMPLETED",
                      "UNKNOWN" if verdict == "ERROR" else verdict,
                      ("private evidence locator",) if verdict in ("PASS", "FAIL") else (),
                      findings=findings, gap=gap, rechecked=rechecked, input_hash=active.request.input_hash)
    assert q.finish(active.job_id, raw) == "ACCEPTED"
    return raw


def states(report):
    return {(r["check_id"], r["scope"]): (r["status"], r["stage_gap"]) for r in report["required"]}


def pages(q, limit=1):
    cursor = None
    while True:
        page = finding_digest.page(q, snapshot=q.snapshot, generation=q.generation, limit=limit, cursor=cursor)
        assert page.state == "CURRENT"
        yield page
        cursor = page.next_cursor
        if cursor is None:
            break


def hide_in_complete_display(real, fid):
    """Drop only a displayed row and its tally, without mutating receipts."""
    def read(queue, **kw):
        page = real(queue, **kw)
        assert kw["cursor"] is None and page.next_cursor is None
        kept = tuple(i for i in page.items if i.finding_id != fid)
        counts = Counter(i.category for i in kept)
        levels = Counter(i.severity for i in kept)
        return replace(page, items=kept,
                       category_totals=tuple((key, counts[key]) for key, _ in page.category_totals),
                       severity_totals=tuple((key, levels[key]) for key, _ in page.severity_totals))
    return read


class FindingCoverageTests(TestCase):
    def test_actual_empty_page_keeps_missing_receipt_and_no_freeze(self):
        view, catalog, q = sample("A")
        auth = bound(view, catalog)
        key = auth.scopes[0].key
        self.assertEqual(tuple(pages(q))[0].items, ())
        self.assertEqual(rules.stage_full(view, catalog)["gate"], "BLOCKED")
        out = audit.audit(q, view, catalog, authority=auth)
        self.assertEqual(out["status"], "COMPARED")
        self.assertEqual(states(out), {key: ("NO_CURRENT_RECEIPT", "missing_receipt")})
        self.assertEqual((out["visible"], out["display_omissions"], out["authorizes_freeze"]), ((), (), False))
        receipt = sign(q, q.request(spec(q, view, catalog, "A")), "PASS")
        self.assertEqual(rules.stage_full(view, catalog, receipts=(receipt,))["gate"], "READY")
        out = audit.audit(q, view, catalog, authority=auth)
        self.assertEqual(states(out), {key: ("COVERED", None)})
        self.assertFalse(out["authorizes_freeze"])

    def test_real_later_pages_include_fail_insufficient_and_tool_error(self):
        view, catalog, q = sample("A", "B", "C", "D")
        auth = bound(view, catalog)
        reqs = {obj: spec(q, view, catalog, obj) for obj in ("A", "B", "C", "D")}
        f = finding("A")
        failed = sign(q, q.request(reqs["A"]), "FAIL", findings=(f,), gap="partial actual evidence")
        partial = sign(q, q.request(reqs["B"]), "PASS", gap="only partial sample")
        crash = sign(q, q.request(reqs["C"]), "ERROR", gap="secret backend error with path")
        full = rules.stage_full(view, catalog, receipts=(failed, partial, crash))
        recorded = [item for page in pages(q) for item in page.items]
        self.assertEqual(full["gate"], "BLOCKED")
        self.assertEqual(Counter(i.category for i in recorded),
                         {"design_failure": 1, "coverage_gap": 2, "execution_error": 1})
        before = q.notifications, q.archive, tuple(q._receipts.items()), tuple(q._timeline)
        with (patch.object(finding_digest, "page", wraps=finding_digest.page) as read,
              patch.object(rules, "stage_full", wraps=rules.stage_full) as stage,
              patch.object(VerificationQueue, "request", side_effect=AssertionError("not a dispatch")),
              patch.object(VerificationQueue, "claim", side_effect=AssertionError("not a dispatch")),
              patch.object(VerificationQueue, "cancel", side_effect=AssertionError("not a cancellation")),
              patch.object(VerificationQueue, "finish", side_effect=AssertionError("not a receipt write"))):
            out = audit.audit(q, view, catalog, authority=auth, page_size=1)
        self.assertEqual((read.call_count, stage.call_count), (4, 1))
        self.assertEqual(states(out), {reqs[obj].key: (state, gap) for obj, state, gap in (
            ("A", "CONFIRMED_FAILURE", "receipt_fail"),
            ("B", "COVERAGE_INSUFFICIENT", "receipt_coverage_incomplete"),
            ("C", "TOOL_ERROR", "receipt_unknown"),
            ("D", "NO_CURRENT_RECEIPT", "missing_receipt"),
        )})
        self.assertEqual(out["display_omissions"], ())
        self.assertEqual(Counter(x["category"] for x in out["visible"]),
                         {"design_failure": 1, "coverage_gap": 2, "execution_error": 1})
        self.assertEqual([x["finding_id"] for x in out["visible"] if "finding_id" in x], [f.finding_id])
        self.assertNotIn("private", repr(out))
        self.assertNotIn("secret backend", repr(out))
        self.assertEqual(out, audit.audit(q, view, catalog, authority=auth, page_size=100))
        self.assertEqual((q.notifications, q.archive, tuple(q._receipts.items()), tuple(q._timeline)), before)

    def test_only_real_receipt_expected_issues_omitted_by_complete_display_are_reported(self):
        view, catalog, q = sample("A", "B")
        req_a, req_b = (spec(q, view, catalog, name) for name in ("A", "B"))
        auth = bound(view, catalog, selected={"A"})
        f = finding("A")
        fail = sign(q, q.request(req_a), "FAIL", findings=(f,))
        sign(q, q.request(req_b), "ERROR")
        self.assertEqual(rules.stage_full(view, catalog, receipts=(fail,))["gaps"][0]["reason"], "receipt_fail")
        real = finding_digest.page

        def reduced(queue, *, snapshot, generation, limit, cursor):
            actual = real(queue, snapshot=snapshot, generation=generation, limit=limit, cursor=cursor)
            self.assertEqual(len(actual.items), 2)
            item, = [i for i in actual.items if i.category == "execution_error"]
            # Simulate a display regression only: independent signed failure
            # remains untouched, as does the actual read returning both rows.
            return replace(actual, items=(item,), omitted=0,
                           category_totals=tuple((k, int(k == "execution_error")) for k, _ in actual.category_totals),
                           severity_totals=tuple((k, 0) for k, _ in actual.severity_totals))

        with patch.object(finding_digest, "page", side_effect=reduced):
            out = audit.audit(q, view, catalog, authority=auth)
        self.assertEqual(out["status"], "COMPARED")
        self.assertEqual(out["visible"], ())
        self.assertEqual(out["display_omissions"], (dict(check_id=req_a.key[0], scope=req_a.key[1],
                                                        category="design_failure", finding_id=f.finding_id),))
        self.assertNotIn(req_b.key[1], repr(out))
        self.assertFalse(out["authorizes_freeze"])
        self.assertEqual(audit.audit(q, view, catalog, authority=auth)["display_omissions"], ())

    def test_old_pass_and_same_snapshot_old_rule_cannot_cover_current(self):
        view, catalog, q = sample("A")
        req = spec(q, view, catalog, "A")
        first = sign(q, q.request(req), "PASS")
        changed = (replace(catalog[0], version="2", interval=rules.Interval(30, 80)),)
        updated = bound(view, changed)
        out = audit.audit(q, view, changed, authority=updated)
        self.assertEqual(states(out), {req.key: ("STALE_RECEIPT", "stale_receipt")})
        self.assertEqual((out["visible"], out["display_omissions"]), ((), ()))
        self.assertEqual(rules.stage_full(view, changed, receipts=(first,))["gate"], "BLOCKED")
        self.assertEqual(audit.audit(q, view, catalog, authority=updated)["reason"], "catalog_binding_mismatch")

        q.refresh_generation(2)
        out = audit.audit(q, view, catalog, authority=bound(view, catalog, generation=2))
        self.assertEqual(states(out), {req.key: ("NO_CURRENT_RECEIPT", "missing_receipt")})
        self.assertEqual((out["visible"], out["display_omissions"]), ((), ()))
        self.assertEqual(tuple(pages(q))[0].items[0].category, "stale")
        self.assertEqual(audit.audit(q, view, catalog, authority=bound(view, catalog))["status"], "UNKNOWN")

    def test_shared_finding_private_scope_does_not_change_authorized_result_or_severity(self):
        view, catalog, q = sample("A", "private stable object")
        public = spec(q, view, catalog, "A")
        private = spec(q, view, catalog, "private stable object")
        auth = bound(view, catalog, selected={"A"})
        own = finding("A", severity="important")
        mixed = finding("A", "private stable object", cause="private combined diagnosis")
        sign(q, q.request(public), "FAIL", findings=(own, mixed))
        baseline = audit.audit(q, view, catalog, authority=auth, page_size=1)
        self.assertEqual(len(baseline["visible"]), 1)
        self.assertEqual((baseline["visible"][0]["severity"], baseline["visible"][0]["finding_id"]),
                         ("important", own.finding_id))
        sign(q, q.request(private), "FAIL", findings=(replace(own, severity="blocking"),
                                                    finding("private stable object")))
        raw = next(i for p in pages(q) for i in p.items if i.finding_id == own.finding_id)
        self.assertEqual((raw.severity, raw.origin.check), ("blocking", private.key))
        out = audit.audit(q, view, catalog, authority=auth, page_size=1)
        self.assertEqual(out, baseline)
        for hidden in (private.key[1], "private stable object", mixed.finding_id, raw.origin.job_id):
            self.assertNotIn(hidden, repr(out))
        scoped_without_objects = bound(view, catalog, selected={"A"}, visible_objects=())
        redacted = audit.audit(q, view, catalog, authority=scoped_without_objects, page_size=1)
        self.assertEqual(states(redacted), states(baseline))
        self.assertEqual((redacted["visible"], redacted["display_omissions"]), ((), ()))

    def test_same_names_other_domain_project_view_are_not_evidence(self):
        view, catalog, q = sample("A")
        req = spec(q, view, catalog, "A")
        foreign, foreign_rules, foreign_q = sample("A", project="completely foreign")
        foreign_req = spec(foreign_q, foreign, foreign_rules, "A")
        self.assertEqual(req.key, foreign_req.key)  # Scope IDs alone don't encode project.
        sign(foreign_q, foreign_q.request(foreign_req), "PASS")
        logical, logical_rules, logical_q = sample("A", domain="logical")
        logical_req = spec(logical_q, logical, logical_rules, "A")
        self.assertEqual(req.key[0], logical_req.key[0])
        self.assertNotEqual(req.key[1], logical_req.key[1])
        sign(logical_q, logical_q.request(logical_req), "FAIL", findings=(finding("A"),))
        auth = bound(view, catalog)
        own = audit.audit(q, view, catalog, authority=auth)
        self.assertEqual(states(own), {req.key: ("NO_CURRENT_RECEIPT", "missing_receipt")})
        for candidate, cat, source in ((view, catalog, foreign_q), (foreign, foreign_rules, foreign_q),
                                       (logical, logical_rules, logical_q), (view, catalog, logical_q),
                                       (replace(view, missing_collections=("uncertain",)), catalog, q)):
            with self.subTest(domain=candidate.facts.snapshot_kind, project=candidate.facts.project_id):
                with patch.object(finding_digest, "page", side_effect=AssertionError("untrusted read")):
                    denied = audit.audit(source, candidate, cat, authority=auth)
                self.assertEqual((denied["status"], denied["required"], denied["visible"]), ("UNKNOWN", (), ()))
        their = audit.audit(logical_q, logical, logical_rules, authority=bound(logical, logical_rules))
        self.assertEqual(states(their), {logical_req.key: ("CONFIRMED_FAILURE", "receipt_fail")})
        self.assertNotIn(logical_req.key[1], repr(own))

    def test_generation_switch_and_last_page_change_never_expose_partial_result(self):
        for size, expected in ((1, "display_unavailable"), (20, "observation_changed")):
            with self.subTest(page_size=size):
                view, catalog, q = sample("A", "B")
                for obj in ("A", "B"):
                    sign(q, q.request(spec(q, view, catalog, obj)), "FAIL", findings=(finding(obj),))
                real = finding_digest.page
                calls = []

                def shifting(queue, **kw):
                    page = real(queue, **kw)
                    calls.append(page)
                    if len(calls) == 1:
                        queue.refresh_generation(2)
                    return page

                with patch.object(finding_digest, "page", side_effect=shifting):
                    out = audit.audit(q, view, catalog, authority=bound(view, catalog), page_size=size)
                self.assertTrue(calls[0].items)
                self.assertEqual((out["status"], out["reason"]), ("UNKNOWN", expected))
                self.assertEqual((out["required"], out["visible"], out["display_omissions"]), ((), (), ()))
                self.assertFalse(out["authorizes_freeze"])

    def test_real_unclosed_problem_survives_new_pass_until_explicit_recheck(self):
        view, catalog, q = sample("A")
        auth = bound(view, catalog)
        req = spec(q, view, catalog, "A")
        f = finding("A")
        sign(q, q.request(req), "FAIL", findings=(f,))
        sign(q, q.request(req, retry=True), "PASS")
        open_issue = audit.audit(q, view, catalog, authority=auth)
        self.assertEqual(states(open_issue), {req.key: ("COVERED", None)})
        self.assertEqual(open_issue["visible"][0]["finding_id"], f.finding_id)
        self.assertFalse(open_issue["authorizes_freeze"])
        sign(q, q.request(req, retry=True), "PASS", rechecked=(f.finding_id,))
        after = audit.audit(q, view, catalog, authority=auth)
        self.assertEqual(after["visible"], ())
        self.assertFalse(after["authorizes_freeze"])

    def test_waiting_and_compiler_blocker_are_not_drawn_as_receipt_display_omissions(self):
        view, catalog, q = sample("A")
        ready = catalog[0]
        wait = replace(ready, required_inputs=("unmeasured dependency",))
        waiting = audit.audit(q, view, (wait,), authority=bound(view, (wait,)))
        self.assertEqual(tuple(states(waiting).values()), (("WAITING_FOR_INPUTS", "waiting_for_inputs"),))
        self.assertEqual((waiting["visible"], waiting["display_omissions"]), ((), ()))
        other = replace(ready, rule_id="separate constraint", interval=rules.Interval(85, 91))
        conflict = ready, other
        for policy in conflict:
            sign(q, q.request(spec(q, view, conflict, "A", rule_id=policy.rule_id)), "PASS")
        out = audit.audit(q, view, conflict, authority=bound(view, conflict))
        self.assertEqual(rules.stage_full(view, conflict)["status"], "FAIL")
        self.assertTrue(all(x["stage_issues"] == ("empty_intersection",) for x in out["required"]))
        self.assertEqual(out["display_omissions"], ())
        self.assertFalse(out["authorizes_freeze"])

    def test_same_label_and_input_hash_do_not_transfer_the_wrong_object_receipt(self):
        view, catalog, q = sample("A", "private rival")
        public = spec(q, view, catalog, "A")
        other = spec(q, view, catalog, "private rival")
        raw = replace(public, binding=replace(public.binding, roots=other.binding.roots))
        self.assertEqual((raw.key, raw.input_hash), (public.key, public.input_hash))
        wrong = sign(q, q.request(raw), "FAIL", findings=(finding("private rival"),))
        self.assertEqual(len(tuple(pages(q))[0].items), 1)
        self.assertEqual(wrong.key, public.key)
        auth = bound(view, catalog, selected={"A"})
        result = audit.audit(q, view, catalog, authority=auth)
        self.assertEqual(states(result), {public.key: ("NO_CURRENT_RECEIPT", "missing_receipt")})
        self.assertEqual((result["visible"], result["display_omissions"]), ((), ()))
        self.assertNotIn("private rival", repr(result))
        correct = sign(q, q.request(public), "PASS")
        self.assertEqual(rules.stage_full(view, catalog, receipts=(correct,))["gaps"][0]["scope"], other.key[1])
        result = audit.audit(q, view, catalog, authority=auth)
        self.assertEqual(states(result), {public.key: ("COVERED", None)})

    def test_same_revision_cursor_drift_and_truncation_are_unknown_not_omissions(self):
        view, catalog, q = sample("A", "B")
        for obj in ("A", "B"):
            sign(q, q.request(spec(q, view, catalog, obj)), "FAIL", findings=(finding(obj),))
        auth = bound(view, catalog)
        real = finding_digest.page
        calls = []

        def truncate(queue, **kw):
            page = real(queue, **kw)
            self.assertIsNotNone(page.next_cursor)
            return replace(page, next_cursor=None)

        with patch.object(finding_digest, "page", side_effect=truncate):
            result = audit.audit(q, view, catalog, authority=auth, page_size=1)
        self.assertEqual((result["status"], result["reason"]), ("UNKNOWN", "display_unavailable"))
        self.assertEqual(result["display_omissions"], ())

        def update(queue, **kw):
            page = real(queue, **kw)
            calls.append(page)
            if len(calls) == 1:
                spec_a = spec(q, view, catalog, "A")
                sign(q, q.request(spec_a, retry=True), "ERROR")
            return page

        with patch.object(finding_digest, "page", side_effect=update):
            out = audit.audit(q, view, catalog, authority=auth, page_size=1)
        self.assertEqual([p.state for p in calls], ["CURRENT", "UNKNOWN"])
        self.assertEqual((out["status"], out["visible"], out["display_omissions"]), ("UNKNOWN", (), ()))

    def test_valid_receipt_with_misdrawn_finding_objects_is_not_marked_visible(self):
        view, catalog, q = sample("A")
        auth = bound(view, catalog)
        req = spec(q, view, catalog, "A")
        f = finding("A")
        sign(q, q.request(req), "FAIL", findings=(f,))
        real = finding_digest.page

        def wrong_objects(queue, **kw):
            page = real(queue, **kw)
            item, = page.items
            return replace(page, items=(replace(item, objects=("not independently authorized",)),))

        with patch.object(finding_digest, "page", side_effect=wrong_objects):
            out = audit.audit(q, view, catalog, authority=auth)
        self.assertEqual(out["visible"], ())
        self.assertEqual(out["display_omissions"][0]["finding_id"], f.finding_id)
        self.assertNotIn("not independently authorized", repr(out))

    def test_live_open_issue_can_be_missing_under_covered_or_later_failing_status(self):
        view, catalog, q = sample("A", "hidden B")
        auth = bound(view, catalog, selected={"A"})
        req = spec(q, view, catalog, "A")
        hidden = spec(q, view, catalog, "hidden B")
        old = finding("A", severity="important", cause="first actual finding")
        new = finding("A", cause="different new finding")
        hidden_only = finding("hidden B", cause="private cause")
        first = sign(q, q.request(req), "FAIL", findings=(old,))
        accepted = sign(q, q.request(req, retry=True), "PASS")
        actual = ReceiptLog(q.snapshot.revision, (req.key,))
        actual.record(first)
        actual.record(accepted)
        self.assertEqual(actual.page()["items"][0]["finding_id"], old.finding_id)
        self.assertNotIn(req.key[1], {g["scope"] for g in rules.stage_full(view, catalog, receipts=(accepted,))["gaps"]})
        real = finding_digest.page

        def audited():
            with patch.object(finding_digest, "page", side_effect=hide_in_complete_display(real, old.finding_id)):
                return audit.audit(q, view, catalog, authority=auth)

        missing = audited()
        self.assertEqual(states(missing), {req.key: ("COVERED", None)})
        omission = (dict(check_id=req.key[0], scope=req.key[1], category="design_failure", finding_id=old.finding_id),)
        self.assertEqual((missing["visible"], missing["display_omissions"]), ((), omission))
        # An independently signed hidden scope reports the same primary id
        # more severely, as well as an unrelated private finding.
        sign(q, q.request(hidden), "FAIL", findings=(replace(old, severity="blocking"), hidden_only))
        self.assertEqual(audited(), missing)
        latest = sign(q, q.request(req, retry=True), "FAIL", findings=(new,))
        actual.record(latest)
        self.assertEqual({i["finding_id"] for i in actual.page()["items"]}, {old.finding_id, new.finding_id})
        after = audited()
        self.assertEqual(states(after), {req.key: ("CONFIRMED_FAILURE", "receipt_fail")})
        self.assertEqual([i["finding_id"] for i in after["visible"]], [new.finding_id])
        self.assertEqual(after["display_omissions"], omission)
        for private in (hidden.key[1], hidden_only.finding_id, "hidden B", "private cause"):
            self.assertNotIn(private, repr(after))

    def test_incomplete_recheck_or_wrong_roots_do_not_close_an_open_issue(self):
        view, catalog, q = sample("A", "B")
        auth = bound(view, catalog, selected={"A"})
        req = spec(q, view, catalog, "A")
        other = spec(q, view, catalog, "B")
        f = finding("A")
        sign(q, q.request(req), "FAIL", findings=(f,))
        real = finding_digest.page
        def partial_report():
            with patch.object(finding_digest, "page", side_effect=hide_in_complete_display(real, f.finding_id)):
                return audit.audit(q, view, catalog, authority=auth)

        sign(q, q.request(req, retry=True), "PASS", gap="scope not completely remeasured", rechecked=(f.finding_id,))
        result = partial_report()
        self.assertEqual(states(result), {req.key: ("COVERAGE_INSUFFICIENT", "receipt_coverage_incomplete")})
        self.assertEqual([i["category"] for i in result["visible"]], ["coverage_gap"])
        self.assertEqual([i["finding_id"] for i in result["display_omissions"]], [f.finding_id])

        wrong = replace(req, binding=replace(req.binding, roots=other.binding.roots))
        sign(q, q.request(wrong), "PASS", rechecked=(f.finding_id,))
        sign(q, q.request(req), "PASS")
        result = partial_report()
        self.assertEqual(states(result), {req.key: ("COVERED", None)})
        self.assertEqual([i["finding_id"] for i in result["display_omissions"]], [f.finding_id])

        # Only a true, explicitly matching accepted recheck closes the issue.
        before_closure = real(q, snapshot=q.snapshot, generation=q.generation)
        sign(q, q.request(req, retry=True), "PASS", rechecked=(f.finding_id,))
        closed = partial_report()
        self.assertEqual((closed["visible"], closed["display_omissions"]), ((), ()))
        # A stale render containing the old row cannot resurrect the verified closure.
        with patch.object(finding_digest, "page", return_value=before_closure):
            ghost = audit.audit(q, view, catalog, authority=auth)
        self.assertEqual(ghost, closed)

    def test_tool_error_does_not_erase_an_open_current_issue(self):
        view, catalog, q = sample("A")
        auth = bound(view, catalog)
        req = spec(q, view, catalog, "A")
        f = finding("A")
        sign(q, q.request(req), "FAIL", findings=(f,))
        sign(q, q.request(req, retry=True), "ERROR", gap="private external tool diagnostics")
        real = finding_digest.page
        with patch.object(finding_digest, "page", side_effect=hide_in_complete_display(real, f.finding_id)):
            result = audit.audit(q, view, catalog, authority=auth)
        self.assertEqual(states(result), {req.key: ("TOOL_ERROR", "receipt_unknown")})
        self.assertEqual([i["category"] for i in result["visible"]], ["execution_error"])
        self.assertEqual([i["finding_id"] for i in result["display_omissions"]], [f.finding_id])
        self.assertNotIn("private external tool diagnostics", repr(result))

    def test_same_snapshot_authorized_pending_finding_does_not_depend_on_newest_wrong_root(self):
        view, catalog, q = sample("A", "restricted B")
        a, b = (spec(q, view, catalog, obj) for obj in ("A", "restricted B"))
        auth = bound(view, catalog, selected={"A"})
        own = finding("A", severity="important")
        hidden = finding("restricted B", cause="ungranted observation")
        original = sign(q, q.request(a), "FAIL", findings=(own,))
        ledger = ReceiptLog(q.snapshot.revision, (a.key,))
        ledger.record(original)
        other_root = replace(a, binding=replace(a.binding, roots=b.binding.roots))
        registered = q.request(other_root)
        self.assertEqual(registered.state, "QUEUED")
        self.assertEqual((registered.request.key, registered.request.input_hash), (a.key, a.input_hash))
        real = finding_digest.page

        def inspect_pending():
            page = tuple(pages(q, 1))
            raw = next(i for p in page for i in p.items if i.finding_id == own.finding_id)
            good = audit.audit(q, view, catalog, authority=auth, page_size=1)
            self.assertTrue(any(o.roots == a.binding.roots for o in raw.scope_origins))
            self.assertEqual(states(good), {a.key: ("NO_CURRENT_RECEIPT", "missing_receipt")})
            self.assertEqual(good["visible"], (dict(
                check_id=a.key[0], scope=a.key[1], category="design_failure", finding_id=own.finding_id,
                objects=("A",), severity="important", state="pending_recheck"),))
            self.assertEqual(good["display_omissions"], ())
            with patch.object(finding_digest, "page", side_effect=hide_in_complete_display(real, own.finding_id)):
                rendered = audit.audit(q, view, catalog, authority=auth)
            self.assertEqual(states(rendered), states(good))
            self.assertEqual(rendered["visible"], ())
            missing, = rendered["display_omissions"]
            self.assertEqual((missing["finding_id"], missing["state"]), (own.finding_id, "pending_recheck"))
            self.assertFalse(rendered["authorizes_freeze"])
            self.assertNotIn("restricted B", repr(rendered))
            self.assertNotIn(hidden.finding_id, repr(good))
            return good, rendered

        first = inspect_pending()
        sign(q, registered, "PASS", rechecked=(own.finding_id,))
        self.assertEqual(inspect_pending(), first)
        sign(q, q.request(other_root, retry=True), "FAIL", findings=(replace(own, severity="blocking"), hidden))
        self.assertEqual(len(tuple(pages(q, 1))), 2)
        primary = next(i for p in pages(q, 1) for i in p.items if i.finding_id == own.finding_id)
        self.assertEqual((primary.state, primary.severity, primary.origin.roots),
                         ("open", "blocking", b.binding.roots))
        self.assertEqual(inspect_pending(), first)
        denied = bound(view, catalog, selected={"A"}, visible_objects=())
        for drop in (False, True):
            wrapper = hide_in_complete_display(real, own.finding_id) if drop else real
            with patch.object(finding_digest, "page", wraps=wrapper):
                revoked = audit.audit(q, view, catalog, authority=denied)
            self.assertEqual((revoked["visible"], revoked["display_omissions"]), ((), ()))
            self.assertNotIn(own.finding_id, repr(revoked))
        passed = sign(q, q.request(a), "PASS")
        ledger.record(passed)
        resumed = audit.audit(q, view, catalog, authority=auth)
        self.assertEqual((states(resumed)[a.key], resumed["visible"][0]["state"]), (("COVERED", None), "open"))
        closing = sign(q, q.request(a, retry=True), "PASS", rechecked=(own.finding_id,))
        ledger.record(closing)
        self.assertEqual(ledger.page()["items"], [])
        closed = audit.audit(q, view, catalog, authority=auth)
        self.assertEqual((closed["visible"], closed["display_omissions"]), ((), ()))

    def test_pending_current_scope_is_not_permission_to_reveal_old_generation_or_revision(self):
        for boundary in ("generation", "revision", "catalog"):
            with self.subTest(boundary=boundary):
                view, catalog, q = sample("A", "B")
                a = spec(q, view, catalog, "A")
                f = finding("A", cause="closed-version observation")
                sign(q, q.request(a), "FAIL", findings=(f,))
                if boundary == "generation":
                    q.refresh_generation(2)
                elif boundary == "revision":
                    next_snapshot = replace(q.snapshot, revision="r2", facts=(*q.snapshot.facts, Fact("label", "x", ())))
                    q.committed(EngineeringEvent("commit", "save", 1, "upstream", view.facts, next_snapshot))
                    view = replace(view, facts=next_snapshot)
                else:
                    catalog = (replace(catalog[0], version="2"),)
                self.assertIn(f.finding_id, {i.finding_id for p in pages(q) for i in p.items})
                auth = bound(view, catalog, generation=q.generation, selected={"A"})
                real = finding_digest.page
                for renderer in (real, hide_in_complete_display(real, f.finding_id)):
                    with patch.object(finding_digest, "page", wraps=renderer):
                        out = audit.audit(q, view, catalog, authority=auth)
                    self.assertEqual((out["status"], out["visible"], out["display_omissions"]),
                                     ("COMPARED", (), ()))
                    self.assertNotIn(f.finding_id, repr(out))
                    self.assertFalse(out["authorizes_freeze"])

    def test_authorized_open_issue_is_not_closed_by_same_root_wrong_input_recheck(self):
        view, catalog, q = sample("A")
        auth = bound(view, catalog)
        canonical = spec(q, view, catalog, "A")
        f = finding("A")
        sign(q, q.request(canonical), "FAIL", findings=(f,))
        wrong = replace(canonical, rule_input_hash="different confirmed upstream selection")
        self.assertEqual((wrong.key, wrong.binding), (canonical.key, canonical.binding))
        raw = sign(q, q.request(wrong), "PASS", rechecked=(f.finding_id,))
        self.assertEqual(raw.rechecked, (f.finding_id,))
        self.assertNotEqual(raw.input_hash, canonical.input_hash)
        # The actual display's broadened scope lifecycle closed it, but the
        # authorized canonical receipt history still requires the open issue.
        self.assertEqual(tuple(pages(q))[0].items, ())
        out = audit.audit(q, view, catalog, authority=auth)
        self.assertEqual(states(out), {canonical.key: ("STALE_RECEIPT", "stale_receipt")})
        self.assertEqual(out["visible"], ())
        self.assertEqual(out["display_omissions"], (dict(
            check_id=canonical.key[0], scope=canonical.key[1], finding_id=f.finding_id,
            category="design_failure", state="pending_recheck"),))
        sign(q, q.request(canonical), "PASS", rechecked=(f.finding_id,))
        correct = audit.audit(q, view, catalog, authority=auth)
        self.assertEqual(states(correct), {canonical.key: ("COVERED", None)})
        self.assertEqual((correct["visible"], correct["display_omissions"]), ((), ()))

    def test_private_earlier_signature_changes_page_order_but_not_own_pending_origin(self):
        view, catalog, public_only = sample("A", "private B")
        mixed = VerificationQueue(view.facts, "independent scene")
        auth = bound(view, catalog, selected={"A"})
        own = finding("A", severity="important")
        secret = finding("private B", severity="blocking")
        for queue in (public_only, mixed):
            a = spec(queue, view, catalog, "A")
            b = spec(queue, view, catalog, "private B")
            if queue is mixed:
                sign(queue, queue.request(b), "FAIL", findings=(secret,))
            sign(queue, queue.request(a), "FAIL", findings=(own,))
            queue.request(replace(a, binding=replace(a.binding, roots=b.binding.roots)))
        raw_public = next(i for p in pages(public_only) for i in p.items if i.finding_id == own.finding_id)
        raw_mixed = next(i for p in pages(mixed) for i in p.items if i.finding_id == own.finding_id)
        self.assertNotEqual(raw_public.origin.sequence, raw_mixed.origin.sequence)
        true_report = audit.audit(public_only, view, catalog, authority=auth, page_size=1)
        with_hidden = audit.audit(mixed, view, catalog, authority=auth, page_size=1)
        self.assertEqual(with_hidden, true_report)
        self.assertEqual((with_hidden["visible"][0]["finding_id"], with_hidden["visible"][0]["state"]),
                         (own.finding_id, "pending_recheck"))
        self.assertNotIn(secret.finding_id, repr(with_hidden))

    def test_current_coverage_and_independently_replayed_old_rule_findings_are_separate(self):
        for change in ("stamp", "stamp-and-width"):
            with self.subTest(change=change):
                view, catalog, q = sample("A", "B")
                old = spec(q, view, catalog, "A")
                approved_old = bound(view, catalog, selected={"A"})
                approvals = (audit.PriorFrame(view, catalog, approved_old),)
                f = finding("A", severity="important")
                original = sign(q, q.request(old), "FAIL", findings=(f,))
                real_log = ReceiptLog(q.snapshot.revision, (old.key,))
                real_log.record(original)
                self.assertEqual(real_log.page()["items"][0]["finding_id"], f.finding_id)
                kwargs = {"interval": rules.Interval(21, 80)} if change != "stamp" else {}
                new_rules = (replace(catalog[0], version="policy revised", **kwargs),)
                new = spec(q, view, new_rules, "A")
                self.assertEqual((new.key, new.binding), (old.key, old.binding))
                self.assertNotEqual(old.input_hash, new.input_hash)
                current = bound(view, new_rules, selected={"A"})
                both = replace(current, history_sha256=(audit.prior_authority_fingerprint(approved_old),))
                req = q.request(new)
                real = finding_digest.page
                visible = dict(check_id=old.key[0], scope=old.key[1], category="design_failure",
                               finding_id=f.finding_id, objects=("A",), severity="important", state="pending_recheck")
                omitted = dict(check_id=old.key[0], scope=old.key[1], category="design_failure",
                               finding_id=f.finding_id, state="pending_recheck")
                generic = (dict(check_id=old.key[0], scope=old.key[1], reason="historical_basis_unverified"),)

                def read(*, authority=both, prior=approvals, renderer=real):
                    before = finding_digest._capture(q)
                    with (patch.object(finding_digest, "page", wraps=renderer),
                          patch.object(rules, "stage_full", wraps=rules.stage_full) as stage):
                        out = audit.audit(q, view, new_rules, authority=authority, prior_frames=prior, page_size=30)
                    stage.assert_called_once()
                    self.assertEqual(finding_digest._capture(q), before)
                    self.assertFalse(out["authorizes_freeze"])
                    return out

                def expected(state):
                    base = read()
                    self.assertEqual(states(base)[old.key], state)
                    self.assertIn(visible, base["visible"])
                    self.assertEqual((base["display_omissions"], base["history_unverified"]), ((), ()))
                    hidden = read(renderer=hide_in_complete_display(real, f.finding_id))
                    self.assertEqual((states(hidden)[old.key], hidden["display_omissions"]), (state, (omitted,)))
                    self.assertNotIn(f.finding_id, repr(hidden["history_unverified"]))
                    unproved = read(authority=current)
                    self.assertEqual((states(unproved)[old.key], unproved["history_unverified"]), (state, generic))
                    self.assertNotIn(f.finding_id, repr(unproved))
                    self.assertEqual(read(prior=()), unproved)

                expected(("NO_CURRENT_RECEIPT", "missing_receipt"))
                sign(q, req, "PASS")
                expected(("COVERED", None))
                incorrectly_rechecked = sign(q, q.request(new, retry=True), "PASS", rechecked=(f.finding_id,))
                self.assertEqual(incorrectly_rechecked.input_hash, new.input_hash)
                cannot_close = read()
                self.assertEqual(states(cannot_close)[old.key], ("COVERED", None))
                self.assertEqual(cannot_close["display_omissions"], (omitted,))

                # Supplying an old frame neither grants new object access nor
                # lets an unapproved/prior frame take this frame's place.
                no_current_objects = replace(both, scopes=tuple(replace(s, objects=()) for s in both.scopes))
                hidden = read(authority=no_current_objects)
                self.assertEqual((hidden["visible"], hidden["display_omissions"], hidden["history_unverified"]), ((), (), ()))
                invalid = replace(approvals[0], catalog=new_rules)
                self.assertEqual(read(prior=(invalid,)), read(prior=()))
                closed_exact = sign(q, q.request(old), "PASS", rechecked=(f.finding_id,))
                real_log.record(closed_exact)
                self.assertEqual(real_log.page()["items"], [])
                resolved = read()
                self.assertEqual((resolved["visible"], resolved["display_omissions"], resolved["history_unverified"]),
                                 ((), (), ()))
                self.assertEqual(states(resolved)[old.key], ("STALE_RECEIPT", "stale_receipt"))

    def test_queue_signed_but_unpinned_rule_input_cannot_attest_old_catalog_or_hidden_object(self):
        view, catalog, q = sample("A", "hidden B")
        new_rules = (replace(catalog[0], version="approved current"),)
        forged_catalog = (replace(catalog[0], version="unapproved historical catalogue"),)
        approved = bound(view, catalog, selected={"A"})
        fake = bound(view, forged_catalog, selected={"A"})
        current = bound(view, new_rules, selected={"A"})
        authority = replace(current, history_sha256=(audit.prior_authority_fingerprint(approved),))
        history = (audit.PriorFrame(view, forged_catalog, fake), audit.PriorFrame(view, catalog, approved))
        forged = spec(q, view, forged_catalog, "A")
        known = spec(q, view, new_rules, "A")
        hidden = finding("hidden B", cause="secret unauthorized even in same scope key")
        sign(q, q.request(forged), "FAIL", findings=(hidden,))
        first = audit.audit(q, view, new_rules, authority=authority, prior_frames=history)
        self.assertEqual((first["visible"], first["history_unverified"], first["display_omissions"]), ((), (), ()))
        self.assertNotIn(hidden.finding_id, repr(first))
        claimed = finding("A", cause="unapproved historical provenance")
        sign(q, q.request(forged, retry=True), "FAIL", findings=(claimed,))
        sign(q, q.request(known), "PASS", rechecked=(claimed.finding_id,))
        out = audit.audit(q, view, new_rules, authority=authority, prior_frames=history)
        self.assertEqual(states(out)[known.key], ("COVERED", None))
        self.assertEqual((out["visible"], out["display_omissions"]), ((), ()))
        self.assertEqual(out["history_unverified"], (
            dict(check_id=known.key[0], scope=known.key[1], reason="historical_basis_unverified"),))
        for unknown in (hidden.finding_id, claimed.finding_id, "hidden B", "unapproved historical catalogue"):
            self.assertNotIn(unknown, repr(out))

    def test_historical_read_grant_survives_when_current_rule_no_longer_selects_the_object(self):
        for reason in ("selector excludes A", "rule replaced"):
            with self.subTest(reason=reason):
                view, catalog, q = sample("A", "B")
                old = spec(q, view, catalog, "A")
                old_auth = bound(view, catalog, selected={"A"})
                prior = (audit.PriorFrame(view, catalog, old_auth),)
                issue = finding("A", severity="important")
                fail = sign(q, q.request(old), "FAIL", findings=(issue,))
                original_full = rules.stage_full(view, catalog, receipts=(fail,))
                self.assertEqual(next(g["reason"] for g in original_full["gaps"] if g["object_id"] == "A"),
                                 "receipt_fail")
                stamped = (replace(catalog[0], version="current-v2"),)
                # An independently registered replacement for A makes the
                # genuine digest mark its earlier finding pending, not closed.
                pending = q.request(spec(q, view, stamped, "A"))
                only_b = (replace(stamped[0], selector=rules.Selector(objects=("B",)),
                                  rule_id=stamped[0].rule_id if reason == "selector excludes A" else "new check"),)
                current = bound(view, only_b)
                exact = replace(current, scopes=(*current.scopes, *old_auth.scopes),
                                history_sha256=(audit.prior_authority_fingerprint(old_auth),))
                b = spec(q, view, only_b, "B")
                # Cancel only the unrelated prepared job so this test can
                # explicitly claim B. Cancelling a job is not a recheck.
                q.cancel(pending.job_id)
                passed = sign(q, q.request(b), "PASS")
                full = rules.stage_full(view, only_b, receipts=(passed,))
                self.assertEqual(full["gate"], "READY")
                self.assertEqual([r["object_id"] for r in full["activations"]
                                  if r["applicability"] == "APPLICABLE"], ["B"])
                item, = [i for p in pages(q) for i in p.items if i.finding_id == issue.finding_id]
                self.assertEqual(item.state, "pending_recheck")
                stored = finding_digest._capture(q)
                authored = {b.key: ("COVERED", None)}
                expected = dict(check_id=old.key[0], scope=old.key[1], category="design_failure",
                                finding_id=issue.finding_id, state="pending_recheck")

                def observe(grant=exact, history=prior):
                    out = audit.audit(q, view, only_b, authority=grant, prior_frames=history, page_size=30)
                    self.assertEqual(states(out), authored)
                    self.assertEqual(finding_digest._capture(q), stored)
                    self.assertFalse(out["authorizes_freeze"])
                    return out

                shown = observe()
                self.assertEqual(shown["visible"], (expected | dict(objects=("A",), severity="important"),))
                self.assertEqual((shown["display_omissions"], shown["history_unverified"]), ((), ()))
                renderer = hide_in_complete_display(finding_digest.page, issue.finding_id)
                with patch.object(finding_digest, "page", wraps=renderer):
                    absent = observe()
                self.assertEqual((absent["visible"], absent["display_omissions"]), ((), (expected,)))
                for not_authorized in (
                        observe(history=()),
                        observe(history=(replace(prior[0], catalog=stamped),)),
                        observe(replace(exact, history_sha256=())),
                        observe(replace(exact, scopes=current.scopes)),
                        observe(replace(exact, scopes=(*current.scopes, replace(old_auth.scopes[0], objects=())))),
                        observe(replace(exact, scopes=(*current.scopes, replace(old_auth.scopes[0], objects=("B",))))),
                ):
                    self.assertEqual((not_authorized["visible"], not_authorized["display_omissions"],
                                      not_authorized["history_unverified"]), ((), (), ()))
                    self.assertNotIn(issue.finding_id, repr(not_authorized))

    def test_historical_only_scope_recheck_still_requires_exact_input_root_and_epoch(self):
        for mismatch in ("rule input", "root", "epoch", "generation"):
            with self.subTest(mismatch=mismatch):
                view, catalog, q = sample("A", "B")
                old = replace(spec(q, view, catalog, "A"), runtime_epoch=10)
                old_auth = bound(view, catalog, selected={"A"})
                pin = audit.prior_authority_fingerprint(old_auth)
                prior = (audit.PriorFrame(view, catalog, old_auth),)
                issue = finding("A", severity="important")
                sign(q, q.request(old), "FAIL", findings=(issue,))
                revised = (replace(catalog[0], version="later"),)
                only_b = (replace(revised[0], selector=rules.Selector(objects=("B",))),)
                current = bound(view, only_b)
                exact = replace(current, scopes=(*current.scopes, *old_auth.scopes), history_sha256=(pin,))
                b = spec(q, view, only_b, "B")
                sign(q, q.request(b), "PASS")
                suspect = {"rule input": replace(spec(q, view, revised, "A"), runtime_epoch=10),
                           "root": replace(old, binding=replace(old.binding, roots=("B",))),
                           "epoch": replace(old, runtime_epoch=11)}
                if mismatch == "generation":
                    q.refresh_generation(2)
                    exact = replace(exact, generation=2)
                    b = spec(q, view, only_b, "B")
                    sign(q, q.request(b), "PASS")
                    after = audit.audit(q, view, only_b, authority=exact, prior_frames=prior)
                    self.assertEqual((states(after), after["visible"], after["display_omissions"],
                                      after["history_unverified"]), ({b.key: ("COVERED", None)}, (), (), ()))
                    self.assertNotIn(issue.finding_id, repr(after))
                    continue

                self.assertEqual(suspect[mismatch].key, old.key)
                sign(q, q.request(suspect[mismatch]), "PASS", rechecked=(issue.finding_id,))
                surviving = audit.audit(q, view, only_b, authority=exact, prior_frames=prior)
                self.assertEqual(states(surviving), {b.key: ("COVERED", None)})
                witness, = (*surviving["visible"], *surviving["display_omissions"])
                self.assertEqual((witness["finding_id"], witness["state"]), (issue.finding_id, "pending_recheck"))
                sign(q, q.request(old), "PASS", rechecked=(issue.finding_id,))
                closed = audit.audit(q, view, only_b, authority=exact, prior_frames=prior)
                self.assertEqual((states(closed), closed["visible"], closed["display_omissions"]),
                                 ({b.key: ("COVERED", None)}, (), ()))

    def test_runtime_epoch_cannot_close_an_exact_rule_finding_until_a_genuine_same_epoch_recheck(self):
        view, catalog, q = sample("A", "private B")
        epoch11 = replace(spec(q, view, catalog, "A"), runtime_epoch=11)
        epoch12 = replace(epoch11, runtime_epoch=12)
        auth = bound(view, catalog, selected={"A"})
        f = finding("A")
        a = q.request(epoch11)
        sign(q, a, "FAIL", findings=(f,))
        self.assertEqual((epoch11.binding, epoch11.input_hash), (epoch12.binding, epoch12.input_hash))
        b = q.request(epoch12)
        self.assertFalse(q.reference(a.job_id, b.job_id))
        stale = sign(q, b, "PASS", rechecked=(f.finding_id,))
        real_barrier = q.barrier(view, catalog, observed_scene_ref="independent scene", runtime_check=lambda row: (11, ()))
        self.assertEqual(next(g for g in real_barrier["gaps"] if g["scope"] == epoch11.key[1])["reason"],
                         "runtime_reverification_required")
        self.assertEqual(stale.input_hash, epoch11.input_hash)
        missing = (dict(check_id=epoch11.key[0], scope=epoch11.key[1], category="design_failure",
                        finding_id=f.finding_id, state="pending_recheck"),)
        first = audit.audit(q, view, catalog, authority=auth)
        self.assertEqual((first["display_omissions"], first["history_unverified"]), (missing, ()))

        current = q.request(epoch11)
        pending = audit.audit(q, view, catalog, authority=auth)
        self.assertEqual(states(pending)[epoch11.key], ("NO_CURRENT_RECEIPT", "missing_receipt"))
        self.assertEqual(pending["display_omissions"], missing)
        sign(q, current, "PASS", rechecked=(f.finding_id,))
        cleared = audit.audit(q, view, catalog, authority=auth)
        self.assertEqual((states(cleared)[epoch11.key], cleared["visible"], cleared["display_omissions"]),
                         (("COVERED", None), (), ()))

    def test_waiting_canonical_input_does_not_adopt_a_fallback_dependency_hash_as_rule_evidence(self):
        view, catalog, q = sample("A")
        s, = view.subjects
        incomplete = replace(view, subjects=(replace(s, length_nm=s.length_nm + 1),))
        canonical = spec(q, incomplete, catalog, "A")
        self.assertEqual(canonical.wait_reason, "waiting_for_inputs")
        self.assertIsNone(canonical.rule_input_hash)
        # The real queue can accept a differently supplied request of this
        # shape; its generic dependency fingerprint is not a valid stage input.
        raw = replace(canonical, missing=())
        f = finding("A")
        sign(q, q.request(raw), "FAIL", findings=(f,))
        self.assertTrue(any(item.finding_id == f.finding_id for p in pages(q) for item in p.items))
        result = audit.audit(q, incomplete, catalog, authority=bound(incomplete, catalog))
        self.assertEqual(states(result), {raw.key: ("WAITING_FOR_INPUTS", "waiting_for_inputs")})
        self.assertEqual((result["visible"], result["display_omissions"]), ((), ()))
        self.assertNotIn(f.finding_id, repr(result))
