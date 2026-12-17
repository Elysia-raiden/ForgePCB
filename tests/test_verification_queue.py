"""只处理合成事实与模拟回执；不执行求解器及 EDA。"""
from dataclasses import replace
import unittest

from forgepcb.events import Binding, EngineeringEvent, Fact, Snapshot
from forgepcb.receipts import CheckResult, Finding, Usage
from forgepcb.rules import Fragment, Interval, Rule, Selector, Subject, View, precheck, stage_full
from forgepcb.verification_queue import Request, VerificationQueue, from_activation


def snap(rev="R12", *, title="A", param="10uH", model=True):
    facts = (Fact("title", title, ()), Fact("R", param, ("model",) if model else ()),
             Fact("feedback", "observed", ("R",)))
    return Snapshot("board", rev, "logical", facts + ((Fact("model", "m1", ()),) if model else ()))


def view(facts):
    return View(facts, "boot", (Subject("feedback", "feedback", ("p:1", "q:2"), (
        Fragment("main", "logic", "L0"),)),))


def rule(rule_id="risk", **kw):
    return Rule(rule_id, kw.get("version", "v1"), "source:" + rule_id, Selector(roles=("feedback",)),
                ("boot",), "logical", "delay", "us", Interval(100, 500), "sim", "solver:1",
                required_inputs=("model",))


def request(q, root="feedback", **extra):
    binding = Binding(q.snapshot, "sim", root, "solver:1", (root,), q.generation)
    return Request(binding, 1, 100, 50, "design_owner", "freeze", **extra)


def submit(q, rules):
    plan = precheck(view(q.snapshot), rules)
    return [q.request(from_activation(q.snapshot, q.generation, plan, row, owner="owner",
                                      priority=10, budget_micros=100, estimate_micros=5))
            for row in plan["activations"]]


def result(job, state="PASS", *, severity="blocking", rechecked=(), cost=None):
    req = job.request
    findings = (Finding("delay", ("R",), "boot", "margin", severity),) if state == "FAIL" else ()
    return CheckResult(req.binding.snapshot.revision, *req.key,
                       "ERROR" if state == "ERROR" else "COMPLETED",
                       "UNKNOWN" if state == "ERROR" else state,
                       ("synthetic",) if state in ("PASS", "FAIL") else (), findings, rechecked,
                       input_hash=req.input_hash, usage=Usage(cost_micros=cost))


def event(before, after, seq=1):
    return EngineeringEvent(f"E{seq}", f"OP{seq}", seq, "synthetic", before, after,
                            None if seq == 1 else f"E{seq-1}")


class QueueTests(unittest.TestCase):
    def setUp(self):
        self.start = snap()
        self.q = VerificationQueue(self.start, "scene:1")

    def gate(self, rules=(rule(),), **kw):
        return self.q.barrier(view(self.q.snapshot), rules, **({"observed_scene_ref": "scene:1"} | kw))

    def test_deterministic_priority_merge_and_quota(self):
        slow = self.q.request(request(self.q))
        merged = self.q.request(slow.request)
        self.assertEqual((slow.job_id, merged.merged), (merged.job_id, 1))
        title = self.q.request(replace(request(self.q, "title"), priority=20))
        costly = self.q.request(replace(request(self.q, "R"), estimate_micros=101))
        self.assertEqual((costly.state, costly.reason), ("WAITING", "over_budget"))
        self.assertEqual(self.q.claim().job_id, title.job_id)
        self.assertEqual(self.q.request(title.request).state, "RUNNING")
        self.assertEqual(self.q.claim().job_id, slow.job_id)
        self.assertIsNone(self.q.claim())

    def test_cancellation_and_duplicate_receipts_are_isolated(self):
        job = self.q.request(request(self.q))
        self.assertEqual(self.q.finish(job.job_id, result(job)), "not_current_running")
        self.q.claim()
        self.assertEqual(self.q.cancel(job.job_id).state, "CANCELLED")
        self.assertEqual(self.q.finish(job.job_id, result(job)), "not_current_running")
        self.assertEqual(len(self.q.archive), 2)
        self.assertEqual(self.q.notifications, ())
        new = self.q.request(job.request, retry=True)
        self.assertNotEqual(new.job_id, job.job_id)
        self.q.claim()
        self.assertEqual(self.q.finish(new.job_id, replace(result(new), revision="mixed")),
                         "snapshot_or_request_changed")
        self.assertEqual(self.q.finish(new.job_id, replace(result(new), input_hash="mixed")), "input_mismatch")
        self.assertEqual(self.q.finish(new.job_id, result(new)), "ACCEPTED")
        self.assertEqual(self.q.finish(new.job_id, result(new, "FAIL")), "not_current_running")
        self.assertEqual(self.q.notifications, ())

    def test_y04_reference_requires_accepted_source_and_same_dep_digest(self):
        old = self.q.request(request(self.q))
        self.q.claim()
        self.q.finish(old.job_id, result(old))
        r13 = snap("R13", title="B")
        first = event(self.start, r13)
        self.q.committed(first)
        self.assertIsNone(self.q.committed(first))
        c13 = self.q.request(request(self.q))
        self.assertTrue(self.q.reference(old.job_id, c13.job_id))
        self.assertEqual(self.q.get(c13.job_id).reused_from, old.job_id)
        c14_snapshot = snap("R14", title="B", param="22uH")
        self.q.committed(event(r13, c14_snapshot, 2))
        c14 = self.q.request(request(self.q))
        self.assertFalse(self.q.reference(old.job_id, c14.job_id))
        self.assertEqual(self.q.claim().job_id, c14.job_id)
        self.assertEqual(self.q.finish(old.job_id, result(old, "FAIL")), "stale_binding")
        self.assertEqual(self.q.get(c14.job_id).state, "RUNNING")

    def test_y04_gap_stops_queue_and_freeze(self):
        job = self.q.request(request(self.q))
        self.q.claim()
        bad = event(self.start, snap("R14", param="22uH"), 2)
        with self.assertRaises(ValueError):
            self.q.committed(bad)
        self.assertIsNone(self.q.claim())
        self.assertEqual(self.q.finish(job.job_id, result(job)), "sequence_gap")
        self.assertEqual(self.gate()["state"], "BLOCKED")

    def test_y09_latest_electrical_inputs_wait_and_unrelated_work_keeps_running(self):
        unrelated = self.q.request(request(self.q, "title"))
        self.q.claim()
        obsolete, = submit(self.q, (rule(),))
        r13 = snap("R13", param="15uH")
        self.q.committed(event(self.start, r13))
        scheduled, = submit(self.q, (rule(),))
        self.assertEqual(self.q.get(obsolete.job_id).state, "STALE")
        self.assertEqual(self.q.claim().job_id, scheduled.job_id)
        r14 = snap("R14", param="15uH", model=False)
        self.q.committed(event(r13, r14, 2))
        self.assertEqual(self.q.get(scheduled.job_id).state, "CANCELLED")
        self.assertEqual(self.q.get(unrelated.job_id).state, "RUNNING")
        waiting, = submit(self.q, (rule(),))
        self.assertEqual(waiting.reason, "waiting_for_inputs")
        self.assertIn("input:model", waiting.request.missing)
        self.assertIsNone(self.q.claim())
        self.assertEqual(self.gate()["state"], "BLOCKED")
        self.assertEqual(self.q.finish(unrelated.job_id, result(unrelated)), "stale_binding")
        r15 = snap("R15", param="15uH")
        self.q.committed(event(r14, r15, 3))
        ready, = submit(self.q, (rule(),))
        self.assertEqual(self.q.claim().job_id, ready.job_id)
        self.q.finish(ready.job_id, result(ready))
        self.assertEqual(self.gate()["state"], "READY_FOR_REVIEW")

    def test_y03_repeated_issue_escalation_tool_exception_and_explicit_close(self):
        job, = submit(self.q, (rule(),))
        reports = (("FAIL", "important"), ("FAIL", "important"), ("FAIL", "blocking"), ("ERROR", "blocking"))
        for idx, (state, severity) in enumerate(reports):
            if idx:
                job = self.q.request(job.request, retry=True)
            self.q.claim()
            self.q.finish(job.job_id, result(job, state, severity=severity))
        self.assertEqual([n["event"] for n in self.q.notifications], ["open", "escalated", "tool_error"])
        self.assertEqual(self.gate()["open_blocking"], 1)
        passed = self.q.request(job.request, retry=True)
        self.q.claim()
        self.q.finish(passed.job_id, result(passed))
        self.assertEqual(self.gate()["state"], "BLOCKED")
        recheck = self.q.request(job.request, retry=True)
        self.q.claim()
        fid = result(recheck, "FAIL").findings[0].finding_id
        self.q.finish(recheck.job_id, result(recheck, rechecked=(fid,)))
        self.assertEqual(self.gate()["state"], "READY_FOR_REVIEW")

    def test_y07_separate_full_rebuild_catches_missing_running_and_failed(self):
        both = (rule(), rule("independent"))
        only, = submit(self.q, both[:1])
        self.assertEqual(len(self.gate(both)["missing_jobs"]), 1)
        self.assertEqual({i["job_state"] for i in self.gate(both)["gaps"]}, {"MISSING", "QUEUED"})
        self.q.claim()
        self.assertEqual({i["job_state"] for i in self.gate(both)["gaps"]}, {"MISSING", "RUNNING"})
        self.q.finish(only.job_id, result(only, "UNKNOWN"))
        self.assertEqual(self.gate(both)["state"], "BLOCKED")
        renewed = self.q.request(only.request, retry=True)
        self.q.claim()
        self.q.finish(renewed.job_id, result(renewed))
        other, = submit(self.q, both[1:])
        self.q.claim()
        self.q.finish(other.job_id, result(other))
        self.q.request(request(self.q, "title"))  # 无关工作不会挡住全检
        self.q.claim()
        self.assertEqual(self.gate(both)["state"], "READY_FOR_REVIEW")
        self.assertEqual(self.gate(both, unresolved=("extra:drift",))["state"], "BLOCKED")
        self.assertEqual(self.gate(both, observed_scene_ref="scene:2")["state"], "BLOCKED")

    def test_r10a_incomplete_pass_blocks_independent_rule_and_queue_review(self):
        rules = (rule(),)
        job, = submit(self.q, rules)
        self.q.claim()
        partial = replace(result(job), gap="缺少必检波形")
        self.assertEqual(self.q.finish(job.job_id, partial), "ACCEPTED")
        self.assertEqual(stage_full(view(self.start), rules, receipts=(partial,))["gate"], "BLOCKED")
        self.assertEqual(self.gate()["state"], "BLOCKED")
        self.assertEqual(self.gate()["gaps"][0]["reason"], "receipt_coverage_incomplete")

        last = self.q.request(job.request, retry=True)
        self.q.claim()
        self.q.finish(last.job_id, result(last))
        self.assertEqual(self.gate()["state"], "READY_FOR_REVIEW")

    def test_r10a_incomplete_pass_is_not_reused_across_unchanged_dependencies(self):
        job, = submit(self.q, (rule(),))
        self.q.claim()
        self.assertEqual(self.q.finish(job.job_id, replace(result(job), gap="缺少热启动覆盖")),
                         "ACCEPTED")
        self.q.committed(event(self.start, snap("R13", title="B")))
        current, = submit(self.q, (rule(),))
        self.assertEqual(job.request.input_hash, current.request.input_hash)
        self.assertFalse(self.q.reference(job.job_id, current.job_id))
        self.assertEqual(self.q.get(current.job_id).state, "QUEUED")
        self.assertEqual(self.gate()["state"], "BLOCKED")

    def test_r10a_reused_violation_with_incomplete_coverage_remains_blocking(self):
        job, = submit(self.q, (rule(),))
        self.q.claim()
        partial_fail = replace(result(job, "FAIL"), gap="缺少另一工况")
        self.assertEqual(self.q.finish(job.job_id, partial_fail), "ACCEPTED")
        self.assertEqual(self.gate()["gaps"][0]["reason"], "receipt_fail")
        self.q.committed(event(self.start, snap("R13", title="B")))
        current, = submit(self.q, (rule(),))
        self.assertTrue(self.q.reference(job.job_id, current.job_id))
        gate = self.gate()
        self.assertEqual((gate["state"], gate["open_blocking"]), ("BLOCKED", 1))
        self.assertEqual(gate["gaps"][0]["reason"], "receipt_fail")

    def test_rule_version_or_generation_change_requires_current_result(self):
        job, = submit(self.q, (rule(),))
        self.q.claim()
        self.q.finish(job.job_id, result(job))
        self.assertEqual(self.gate()["state"], "READY_FOR_REVIEW")
        self.assertEqual(self.gate((rule(version="v2"),))["state"], "BLOCKED")
        self.q.refresh_generation(self.q.generation + 1)
        self.assertEqual(self.gate()["gaps"][0]["job_state"], "STALE")
        self.assertEqual(self.q.finish(job.job_id, result(job)), "stale_binding")
        fresh, = submit(self.q, (rule(),))
        self.q.claim()
        self.q.finish(fresh.job_id, result(fresh, cost=101))
        self.assertEqual(self.q.notifications[-1]["event"], "budget_exceeded")

    def test_y07_referenced_receipt_counts_only_after_current_stage_signoff(self):
        old, = submit(self.q, (rule(),))
        self.q.claim()
        self.q.finish(old.job_id, result(old))
        self.q.committed(event(self.start, snap("R13", title="B")))
        self.assertEqual(self.gate()["gaps"][0]["job_state"], "STALE")
        current, = submit(self.q, (rule(),))
        self.assertEqual(self.gate()["gaps"][0]["job_state"], "QUEUED")
        self.assertTrue(self.q.reference(old.job_id, current.job_id))
        self.assertEqual(self.gate()["state"], "READY_FOR_REVIEW")
        self.assertEqual(self.q.finish(old.job_id, result(old, "FAIL")), "stale_binding")
        self.assertEqual(self.q.notifications, ())

    def test_reference_to_old_rule_digest_is_denied_even_when_roots_unchanged(self):
        old, = submit(self.q, (rule(),))
        self.q.claim()
        self.q.finish(old.job_id, result(old))
        self.q.committed(event(self.start, snap("R13", title="B")))
        new, = submit(self.q, (rule(version="v2"),))
        self.assertFalse(self.q.reference(old.job_id, new.job_id))
        self.assertEqual(self.gate((rule(version="v2"),))["state"], "BLOCKED")


if __name__ == "__main__":
    unittest.main()
