"""Product-facing A07 acceptance, using real CLI and independent control APIs."""

from dataclasses import replace
from hashlib import sha256
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase, skipUnless

from forgepcb.circuit_finding_issuer import RecheckGrant
from forgepcb.circuit_frontier_audit import Evidence, audit_workspace
from forgepcb.project import canonical, digest
from forgepcb.source_checks import Source

from a07_product_replay_fixture import A07Replay, RC, scope, wire


@skipUnless(os.environ.get("FORGEPCB_NGSPICE") and os.environ.get("FORGEPCB_NGSPICE_SHA256"),
            "a real independently pinned ngspice library is required")
class A07ProductReplayTests(TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.f = A07Replay(self, Path(temporary.name))
        self.initial = self.f.boot()
        self.a, self.b = self.f.cases

    def _review(self, report, expected):
        # The A05 parent can rehearse all existing evidence paths without
        # pretending to have the new A07 review decision. Default is strict.
        if os.environ.get("FORGEPCB_A07_BASELINE_ONLY") == "1":
            return
        self.assertEqual(report["review_eligibility"]["state"], expected, report)
        self.assertFalse(report["authorizes_release"])

    def _run_both(self, head, a, b):
        before = self.f.ledger.audit()["calls"]
        jobs = {case: self.f.run(head, case, verdict)
                for case, verdict in ((self.a, a), (self.b, b))}
        after = self.f.ledger.audit()
        self.assertEqual(after["calls"], before+2)
        for case, verdict in ((self.a, a), (self.b, b)):
            job = jobs[case]["job_id"]
            queue = json.loads((self.f.artifacts/(digest(job)+".json")).read_bytes())["queue_receipt"]
            self.assertEqual((queue["scope"], queue["verdict"]), (scope(case), verdict))
            original = next(row for row in after["rows"] if row["operation"] == digest(job))
            self.assertEqual((original["state"], original["response_hash"]), ("RETURNED", digest(queue)))
        return jobs

    def test_complete_history_of_two_failures_and_separate_closures_is_reviewable_not_released(self):
        f = self.f
        failing, repair_a, repair_b = f.original["complete_phases"]
        old, old_files = f.approve(self.initial, failing)
        f.open(old)
        # A05 cannot close a genuine historical timing FAIL; keep 500 on this
        # positive reviewability trajectory and preserve 300 on the other one.
        _, manual = f.issue_timing(old, old_files, "PASS")
        self.assertEqual(manual.margin_evidence.minimum_us, 0)
        failed = self._run_both(old, "FAIL", "FAIL")
        old_history = f.publish(old)
        by_scope = {item["scope"]: item for item in old_history["open_findings"]}
        self.assertEqual(set(by_scope), {scope(self.a), scope(self.b)})
        issue_a, issue_b = by_scope[scope(self.a)], by_scope[scope(self.b)]
        self.assertEqual((issue_a["domain"], issue_a["rule"], issue_a["mode"], issue_a["cause"]),
                         (issue_b["domain"], issue_b["rule"], issue_b["mode"], issue_b["cause"]))
        self.assertNotEqual(issue_a["roots"], issue_b["roots"])
        self.assertNotEqual(issue_a["finding_id"], issue_b["finding_id"])
        self.assertEqual((issue_a["source_job_id"], issue_b["source_job_id"]),
                         (failed[self.a]["job_id"], failed[self.b]["job_id"]))
        f.seal(old)

        first, files_first = f.approve(old, repair_a)
        f.open(first)
        f.issue_timing(first, files_first, "PASS")
        first_runs = self._run_both(first, "PASS", "PASS")
        self.assertEqual({x["finding_id"] for x in f.publish(first)["open_findings"]},
                         {issue_a["finding_id"], issue_b["finding_id"]})
        wrong = RecheckGrant("a07-wrong-case", f.origin, first["pin"], "logical", RC, scope(self.b),
            tuple(issue_b["roots"]), issue_b["source_job_id"], issue_b["finding_id"],
            first["events"][-1]["event_id"], first_runs[self.a]["job_id"])
        with f.read() as w:
            self.assertEqual(f.controller.authorize_recheck(w, wrong)["state"], "HOLD")
        f.link(first, issue_a, first_runs[self.a], self.a, "a07-explicit-close-a")
        halfway = f.publish(first)
        self.assertEqual([(f["scope"], f["source_job_id"]) for f in halfway["open_findings"]],
                         [(scope(self.b), issue_b["source_job_id"])])
        f.seal(first)

        final, files = f.approve(first, repair_b)
        f.open(final)
        f.issue_timing(final, files, "PASS")
        last_jobs = self._run_both(final, "PASS", "PASS")
        f.link(final, issue_b, last_jobs[self.b], self.b, "a07-explicit-close-b")
        history = f.publish(final)
        self.assertEqual(history["open_findings"], [])
        self.assertEqual({row["scope"]: row["rechecked_by"] for row in history["closed_findings"]},
                         {scope(self.a): first_runs[self.a]["job_id"], scope(self.b): last_jobs[self.b]["job_id"]})
        seal = f.seal(final)
        evidence_before = f.storage(), f.ledger.audit(), f.controller.notices(), f.frontier_store.read_bytes()
        cold = f.full(final, seal, files, last_jobs, cut=history["trusted_cut"])
        trace = cold["parts"]["frontier"]
        self.assertEqual((cold["state"], cold["current_full_rule_stage"]["gate"], trace["history_evidence_status"],
                          trace["first_evidence_gap"], cold["authorizes_release"]),
                         ("HOLD", "READY", "COMPLETE_WITH_FAILURES", None, False), cold)
        self._review(cold, "ELIGIBLE")
        self.assertEqual(trace["first_verified_failure"]["workspace_pin"], old["pin"])
        exact_links = {
            scope(self.a): (failed[self.a]["job_id"], first_runs[self.a]["job_id"], issue_a["finding_id"],
                            first["events"][-1]["event_id"], first["pin"]),
            scope(self.b): (failed[self.b]["job_id"], last_jobs[self.b]["job_id"], issue_b["finding_id"],
                            final["events"][-1]["event_id"], final["pin"]),
        }
        self.assertEqual({row["scope"]: (row["source_job_id"], row["job_id"], row["finding_id"],
                                         row["repair_event_id"], row["workspace_pin"])
                          for row in trace["verified_rechecks"]}, exact_links)
        self.assertEqual(trace["worst_margin_by_unit"]["us"], 0)
        self.assertLess(trace["worst_margin_by_unit"]["mV"], 0)
        for head in (old, first, final):
            frame, = [cut for cut in trace["cuts"] if cut["workspace_pin"] == head["pin"]]
            (manual_scope,) = [item["target"]["scope"] for item in head["verification_plan"]["manual_pending"]]
            required = {(RC, scope(self.a)), (RC, scope(self.b)), ("power.timing", manual_scope)}
            self.assertEqual(len(frame["covered"]), 3)
            self.assertEqual({(row["check_id"], row["scope"]) for row in frame["covered"]}, required)
        if os.environ.get("FORGEPCB_A07_BASELINE_ONLY") != "1":
            inventory = trace["review_inventory"]
            self.assertEqual((inventory["state"], inventory["first_difference"]), ("VERIFIED", None))
            full_panel, carried_panel = inventory["full"][-1], inventory["incremental"][-1]
            self.assertEqual((full_panel["workspace_pin"], carried_panel["workspace_pin"], full_panel["items"]),
                             (final["pin"], final["pin"], carried_panel["items"]))
            current_units = {row["scope"]: (row["unit"], row["verified_margin"]) for row in full_panel["items"]}
            self.assertEqual(set(current_units), {scope(self.a), scope(self.b), manual_scope})
            self.assertEqual(current_units[manual_scope], ("us", 0))
            for case in (self.a, self.b):
                unit, margin = current_units[scope(case)]
                self.assertEqual(unit, "mV")
                self.assertGreater(margin, 0)
            self.assertEqual(full_panel["worst_margin_by_unit"], {
                "us": 0, "mV": min(current_units[scope(case)][1] for case in (self.a, self.b))})
            admitted = cold["review_eligibility"]["closure"]["closed"]
            self.assertEqual({row["identity"]["scope"]: (row["original_job_id"], row["recheck_job_id"],
                             row["finding_id"], row["repair_event_id"], row["recheck_pin"]) for row in admitted},
                             exact_links)

        # Deliberately omit one genuinely sealed COMMITTED cut while retaining
        # both the SQLite Workspace and the independent source seal untouched.
        with f.read() as workspace:
            readback = f.issuer.read_evidence(workspace, f.ledger, seal=seal, timing=f._time())
            self.assertEqual(readback["state"], "VERIFIED_INPUT", readback)
            immutable = readback["evidence"]
            copied = json.loads(immutable.payload)
            matching, = [cut for cut in copied["cuts"] if cut["workspace_pin"] == first["pin"]]
            self.assertEqual(matching["incremental"]["event_id"], first["events"][-1]["event_id"])
            copied["cuts"].remove(matching)
            omitted = canonical(copied).encode("utf-8")
            bad_head = replace(immutable.authority, archive_sha256=sha256(omitted).hexdigest())
            self.assertNotEqual(bad_head.archive_sha256, immutable.authority.archive_sha256)
            # Exact new hash is solely an isolated checker negative; it is
            # not an issuer admission or a replacement trusted history.
            reduced = audit_workspace(workspace, expected_pin=final["pin"], evidence=Evidence(bad_head, omitted))
            self.assertEqual((reduced["status"], reduced["history_evidence_status"]), ("HOLD", "INCOMPLETE"))
            failure = reduced["first_evidence_gap"]
            self.assertEqual((failure["reason"], failure["generation"], failure["sequence"]),
                             ("cut_binding_mismatch", first["generation"], first["events"][-1]["sequence"]))
            self.assertEqual(reduced["cuts"][-1]["workspace_pin"], first["pin"])
            self.assertNotIn(final["pin"], {item["workspace_pin"] for item in reduced["cuts"]})
            self.assertTrue(all(item["generation"] <= first["generation"] for item in reduced["cuts"]))
        original_seal_path = f.retained_seal_file(seal)
        retained_bytes = original_seal_path.read_bytes(), original_seal_path.stat().st_mtime_ns
        negative_seal = replace(seal, authority=bad_head)
        self.assertNotEqual(f.retained_seal_file(negative_seal), original_seal_path)
        denied = f.full(final, negative_seal, files, last_jobs, cut=history["trusted_cut"])
        self.assertEqual((denied["state"], denied["parts"]["frontier"]["reason"],
                          denied["authorizes_dispatch"], denied["authorizes_release"]),
                         ("HOLD", "frontier_external_seal_mismatch", False, False))
        self._review(denied, "HOLD")
        self.assertNotEqual(denied["parts"]["frontier"].get("history_evidence_status"), "COMPLETE_WITH_FAILURES")
        self.assertEqual((original_seal_path.read_bytes(), original_seal_path.stat().st_mtime_ns), retained_bytes)
        for case in (self.a, self.b):
            retried = f.run(final, case, record=False)
            self.assertEqual((retried["state"], retried["job_id"]), ("ALREADY_ATTEMPTED", last_jobs[case]["job_id"]))
        self.assertEqual((f.storage(), f.ledger.audit(), f.controller.notices(), f.frontier_store.read_bytes()), evidence_before)

    def test_latest_only_keeps_permanent_history_gap_despite_later_current_pass(self):
        f = self.f
        skipped, latest, repair = f.original["incomplete_phases"]
        first, _ = f.approve(self.initial, skipped)
        f.open(first)
        f.seal(first)  # genuine empty historical cut, not manufactured receipts.
        slow, slow_files = f.approve(first, latest)
        f.open(slow)
        before = f.storage(), f.ledger.audit()
        refused = f.run(first, self.a, record=False, code=2)
        self.assertEqual(refused["status"], "ERROR")
        ambiguous = f.circuit("run", slow, self.a, "--authorize-run", code=1)
        self.assertEqual(ambiguous["state"], "MULTIPLE_CANDIDATES")
        self.assertEqual((f.storage(), f.ledger.audit()), before)
        self.assertEqual(f.ledger.audit()["calls"], 0)
        self.assertEqual(list(f.artifacts.iterdir()), [])
        _, current_timing = f.issue_timing(slow, slow_files, "FAIL")
        self.assertEqual(current_timing.margin_evidence.minimum_us, -200)
        old_jobs = self._run_both(slow, "FAIL", "FAIL")
        bad = f.publish(slow)
        slow_seal = f.seal(slow)
        negative = f.full(slow, slow_seal, slow_files, old_jobs, cut=bad["trusted_cut"])
        self._review(negative, "HOLD")
        gated = negative["current_full_rule_stage"]["stage"]
        self.assertEqual({(gap["check_id"], gap["scope"], gap["reason"]) for gap in gated["gaps"]},
            {(RC, scope(self.a), "receipt_fail"), (RC, scope(self.b), "receipt_fail"),
             ("power.timing", current_timing.activation.scope, "receipt_fail")})
        issues = {row["scope"]: row for row in bad["open_findings"]}
        self.assertEqual(len(issues), 2)

        caption, _ = f.approve(slow, dict(latest, label="actual-caption-only"), title="independent drawing title")
        f.open(caption)
        self.assertEqual(caption["events"][-1]["changed_ids"], ["title"])
        before = f.storage(), f.ledger.audit()
        for case, actual in old_jobs.items():
            panel = f.run(caption, case, record=False)
            self.assertEqual((panel["state"], panel["prior_job_id"]), ("UNCHANGED_INPUT", actual["job_id"]))
        self.assertEqual((f.storage(), f.ledger.audit()), before)
        f.seal(caption)

        last, files = f.approve(caption, repair)
        f.open(last)
        permitted, _ = f.issue_timing(last, files, "PASS", bounded=True)
        fresh = self._run_both(last, "PASS", "PASS")
        for case in (self.a, self.b):
            f.link(last, issues[scope(case)], fresh[case], case, "later-current-"+case)
        fixed = f.publish(last)
        seal = f.seal(last)
        end = f.storage(), f.ledger.audit()
        complete_current = f.full(last, seal, files, fresh, cut=fixed["trusted_cut"])
        trace = complete_current["parts"]["frontier"]
        self.assertEqual((complete_current["state"], complete_current["current_full_rule_stage"]["gate"],
                          trace["history_evidence_status"]), ("HOLD", "READY", "INCOMPLETE"), complete_current)
        self._review(complete_current, "HOLD")
        self.assertIsNotNone(trace["first_evidence_gap"])
        witness, = [cut for cut in trace["cuts"] if cut["workspace_pin"] == first["pin"]]
        self.assertEqual(witness["covered"], [])
        (first_manual,) = [item["target"]["scope"] for item in first["verification_plan"]["manual_pending"]]
        self.assertEqual({(gap["check_id"], gap["scope"]) for gap in witness["gaps"]},
                         {(RC, scope(self.a)), (RC, scope(self.b)), ("power.timing", first_manual)})
        baseline = Source(**json.loads(files.original.read_bytes()))
        wrong_edge = wire(f.trusted/"same-digest-other-source.json", vars(replace(baseline, revision="unissued")))
        mixed = f.full(last, seal, files._replace(original=wrong_edge), fresh, cut=fixed["trusted_cut"])
        self.assertEqual((mixed["state"], mixed["parts"]["timing"]["reason"]),
                         ("HOLD", "timing_admission_source_or_result_mismatch"), mixed)
        expired = f.full(last, seal, files, fresh, as_of=permitted.expires_at, cut=fixed["trusted_cut"])
        self.assertEqual((expired["state"], expired["parts"]["timing"]["reason"]),
                         ("HOLD", "timing_admission_expired"), expired)
        f.revoke_timing(permitted, tick=permitted.expires_at+1)
        withdrawn = f.full(last, seal, files, fresh, cut=fixed["trusted_cut"])
        self.assertEqual((withdrawn["state"], withdrawn["parts"]["timing"]["reason"]),
                         ("HOLD", "timing_admission_revoked"), withdrawn)
        self.assertEqual((f.storage(), f.ledger.audit()), end)

        moved, newer_inputs = f.approve(last, dict(repair, label="get-new-trusted-tail", timing="missing"),
                                        title="new independent title")
        self.assertNotEqual(moved["pin"], last["pin"])
        before = f.storage(), f.ledger.audit()
        stale = f.full(last, seal, files, fresh, cut=fixed["trusted_cut"], code=(1, 2))
        self.assertEqual(stale["state"], "HOLD")
        self.assertNotIn("current_full_rule_stage", stale)
        self.assertEqual((f.storage(), f.ledger.audit()), before)
        self.assertTrue(newer_inputs.packet.is_file())
