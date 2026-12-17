import unittest
from copy import deepcopy
from dataclasses import replace
from pathlib import Path

from forgepcb import resources
from forgepcb.receipts import CheckResult, Finding, ReceiptLog, Usage, assess_evidence, from_assignment


DATA = Path(__file__).resolve().parents[1] / "examples" / "control"


def problem(index=0, severity="important"):
    return Finding("SEQ.MIN_DELAY", (f"A{index}", "B"), "cold", "delay", severity,
                   margin=-index, unit="us", expected_ref="spec:1", observed=str(500-index))


def result(*findings, revision="R1", ref="trace:1", **kwargs):
    return CheckResult(revision, "timing", "boot", "COMPLETED", "FAIL" if findings else "PASS",
                       (ref,), findings, **kwargs)


class ReceiptTests(unittest.TestCase):
    def setUp(self):
        self.log = ReceiptLog("R1", [("timing", "boot")])

    def test_assignment_adapter_preserves_scope_and_ignores_rejected_candidates(self):
        board = resources.read(DATA/"board.json")
        lib = resources.read(DATA/"stm32g030f6p6.json")
        report = resources.solve(board, lib)
        self.assertTrue(report["rejected"])
        receipt = from_assignment(report, "R1", "assignment:1", requirements=board)
        log = ReceiptLog("R1", [receipt.key])
        log.record(receipt)
        self.assertEqual(log.page()["verdict"], "PASS")
        self.assertEqual(log.notifications, [])
        self.assertEqual(receipt.input_hash, report["execution_digest"])
        for patch in (dict(scope="pin_assignment_and_declared_modes"),
                      dict(execution_digest="bad"), dict(assignments={}), dict(status="FAIL")):
            with self.subTest(patch=patch), self.assertRaises(ValueError):
                from_assignment(report | patch, "R1", "assignment:2", requirements=board)
        board["ports"]["console"]["instances"] = ["USART1"]
        blocked = resources.solve(board, lib)
        log.revise("R2")
        log.record(from_assignment(blocked, "R2", "assignment:3", requirements=board))
        self.assertEqual(log.page()["verdict"], "FAIL")
        self.assertEqual(log.page()["totals"]["blocking"], 1)
        self.assertEqual(log.page()["items"][0]["evidence"], ("assignment:3",))

    def _assignment_recheck_case(self):
        board = resources.read(DATA/"board.json")
        lib = resources.read(DATA/"stm32g030f6p6.json")
        blocked = deepcopy(board)
        blocked["ports"]["console"]["instances"] = ["USART1"]
        failed = from_assignment(resources.solve(blocked, lib), "R1", "assignment:conflict",
                                 requirements=blocked)
        return board, resources.solve(board, lib), failed

    def _pending_assignment(self, failed):
        log = ReceiptLog("R1", [failed.key])
        log.record(failed)
        self.assertEqual(log.page()["verdict"], "FAIL")
        log.revise("R2")
        self.assertEqual(log.page()["totals"]["blocking"], 1)
        return log, failed.findings[0].finding_id

    def test_r10a_a01_recheck_matches_independent_interface_role_set(self):
        board, original, failed = self._assignment_recheck_case()
        for case, missing, extra in (
            ("normal", (), ()),
            ("reordered", (), ()),
            ("deleted", (("sensor", "SDA"),), ()),
            ("renamed", (("sensor", "SDA"),), (("sensor", "invented"),)),
            ("added", (), (("sensor", "invented"),)),
        ):
            with self.subTest(case=case):
                report = deepcopy(original)
                signals = report["assignments"]["sensor"]["signals"]
                if case == "reordered":
                    report["assignments"] = dict(reversed(tuple(report["assignments"].items())))
                    report["assignments"]["sensor"]["signals"] = dict(reversed(tuple(signals.items())))
                if case == "deleted":
                    del signals["SDA"]
                if case == "renamed":
                    signals["invented"] = signals.pop("SDA")
                if case == "added":
                    signals["invented"] = deepcopy(signals["SDA"])
                self.assertEqual(report["execution_digest"], original["execution_digest"])
                log, fid = self._pending_assignment(failed)
                receipt = from_assignment(report, "R2", f"assignment:{case}",
                                          requirements=board, rechecked=(fid,))
                self.assertEqual((receipt.verdict, receipt.gap), ("PASS", ""))
                observed = assess_evidence(receipt)
                self.assertEqual((observed.missing_roles, observed.extra_roles), (missing, extra))
                log.record(receipt)
                if missing or extra:
                    self.assertEqual((observed.coverage, observed.validity, observed.effective_verdict),
                                     ("INCOMPLETE", "INSUFFICIENT", "UNKNOWN"))
                    self.assertEqual((log.page()["verdict"], log.page()["totals"]["blocking"]), ("UNKNOWN", 1))
                    self.assertEqual(log.history[fid][-1]["state"], "pending")
                else:
                    self.assertEqual((observed.coverage, observed.validity, observed.effective_verdict),
                                     ("COMPLETE", "VALID", "PASS"))
                    self.assertEqual((log.page()["verdict"], log.page()["totals"]["blocking"]), ("PASS", 0))
                    self.assertEqual(log.history[fid][-1]["state"], "resolved")

    def test_r10a_a01_pass_requires_expected_roles_bound_to_report_requirements(self):
        board, report, failed = self._assignment_recheck_case()
        other = board | {"supply_mv": board["supply_mv"] + 1}  # 角色相同，但需求摘要不同
        for case, requirements, validity, reason in (
            ("missing", None, "INSUFFICIENT", "coverage_unverified"),
            ("wrong_hash", other, "STALE", "requirements_mismatch"),
            ("legacy", board, "INSUFFICIENT", "coverage_unverified"),
        ):
            with self.subTest(case=case):
                log, fid = self._pending_assignment(failed)
                receipt = from_assignment(report, "R2", "assignment:unbound",
                                          requirements=requirements, rechecked=(fid,))
                if case == "legacy":  # 旧形态的分配回执不能绕过适配器
                    receipt = replace(receipt, role_coverage=None)
                observed = assess_evidence(receipt)
                self.assertEqual((observed.coverage, observed.validity, observed.effective_verdict, observed.reason),
                                 ("UNKNOWN", validity, "UNKNOWN", reason))
                self.assertEqual((observed.missing_roles, observed.extra_roles), (None, None))
                log.record(receipt)
                self.assertEqual((log.page()["verdict"], log.page()["totals"]["blocking"]), ("UNKNOWN", 1))
                self.assertEqual(log.history[fid][-1]["state"], "pending")
        observed = assess_evidence(failed)
        self.assertEqual((observed.coverage, observed.validity, observed.effective_verdict),
                         ("UNKNOWN", "VALID", "FAIL"))

    def test_count_before_paging_and_bind_cursor(self):
        issues = [problem(i) for i in range(5)] + [problem(5, "blocking")]
        self.log.record(result(*issues))
        first = self.log.page()
        self.assertEqual(first["totals"], dict(blocking=1, important=5, suggestion=0))
        self.assertEqual(first["verdict"], "FAIL")
        self.assertEqual(first["omitted"], 1)
        self.assertEqual(first["omitted_range"], (6, 6))
        self.assertEqual([r["margin"] for r in first["items"]], [-5,-4,-3,-2,-1])
        cursor = first["next_cursor"]
        last = self.log.page(cursor=cursor)
        self.assertEqual(last["items"][0]["margin"], 0)
        self.assertEqual(last["totals"], first["totals"])
        self.assertEqual(last["omitted"], 0)
        self.assertIsNone(last["next_cursor"])
        self.assertEqual(self.log.page(severity="suggestion")["verdict"], "FAIL")
        for kwargs in (dict(limit=2), dict(severity="important")):
            with self.assertRaises(ValueError):
                self.log.page(cursor=cursor, **kwargs)
        self.log.record(result(problem(6)))
        with self.assertRaises(ValueError):
            self.log.page(cursor=cursor)
        cursor = self.log.page()["next_cursor"]
        self.log.revise("R2")
        with self.assertRaises(ValueError):
            self.log.page(cursor=cursor)

    def test_merge_keep_observations_and_surface_escalation(self):
        f = problem(1)
        repeated = replace(f, objects=["B", "A1"], observed="498", margin=-2)
        escalated = replace(f, severity="blocking")
        self.assertEqual(f.finding_id, repeated.finding_id)
        for key in ("mode", "cause", "rule"):
            self.assertNotEqual(f.finding_id, replace(f, **{key:"other"}).finding_id)
        self.log.record(result(f))
        self.log.record(result(repeated, ref="trace:2"))
        self.log.record(result(repeated, escalated, ref="trace:3"))
        self.assertEqual([e["event"] for e in self.log.notifications], ["open","escalated"])
        self.assertEqual(self.log.page()["totals"], dict(blocking=1, important=0, suggestion=0))
        events = self.log.history[f.finding_id]
        self.assertEqual([self.log.records[e["sequence"]-1].evidence[0] for e in events],
                         ["trace:1", "trace:2", "trace:3"])
        self.assertEqual(self.log.records[0].findings[0].margin, -1)

    def test_revision_does_not_close_and_regression_reopens(self):
        f = problem(1)
        self.log.record(result(f))
        self.log.revise("R2")
        self.assertEqual(self.log.page()["items"][0]["state"], "pending")
        self.log.record(result(rechecked=(f.finding_id,)))  # 旧版迟到
        self.log.record(result(revision="R2"))  # 未明确覆盖该问题
        self.assertEqual(self.log.page()["verdict"], "UNKNOWN")
        self.log.record(result(revision="R2", rechecked=(f.finding_id,)))
        self.assertEqual(self.log.page()["verdict"], "PASS")
        self.assertEqual(self.log.history[f.finding_id][-1]["state"], "resolved")
        self.log.record(result(f, revision="R2"))
        self.assertEqual(self.log.notifications[-1]["event"], "reopened")

    def test_r10a_incomplete_pass_does_not_close_historical_blocker(self):
        f = problem(1, "blocking")
        self.log.record(result(f))
        self.log.revise("R2")
        incomplete = result(revision="R2", rechecked=(f.finding_id,), gap="温升工况未复验")
        self.log.record(incomplete)
        page = self.log.page()
        self.assertEqual((page["verdict"], page["totals"]["blocking"]), ("UNKNOWN", 1))
        self.assertEqual(self.log.history[f.finding_id][-1]["state"], "pending")
        self.assertEqual(self.log.records[-1], incomplete)
        self.log.record(result(revision="R2", ref="trace:complete", rechecked=(f.finding_id,)))
        self.assertEqual(self.log.history[f.finding_id][-1]["state"], "resolved")
        self.assertEqual(self.log.page()["verdict"], "PASS")

    def test_r10a_evidence_distinguishes_execution_coverage_freshness_and_conclusion(self):
        passed = result(input_hash="bound:1")
        failed = result(problem(1, "blocking"), gap="另一个工况尚未覆盖")
        error = CheckResult("R1", "timing", "boot", "ERROR", "UNKNOWN", gap="timeout")
        not_requested = CheckResult("R1", "timing", "boot", "NOT_REQUESTED", "NOT_REQUESTED")
        cases = (
            (passed, {}, ("COMPLETE", "VALID", "PASS")),
            (replace(passed, gap="缺工况"), {}, ("INCOMPLETE", "INSUFFICIENT", "UNKNOWN")),
            (failed, {}, ("INCOMPLETE", "VALID", "FAIL")),
            (failed, {"revision": "R0"}, ("INCOMPLETE", "STALE", "UNKNOWN")),
            (passed, {"input_hash": "bound:2"}, ("COMPLETE", "STALE", "UNKNOWN")),
            (passed, {"key": ("timing", "warm")}, ("COMPLETE", "STALE", "UNKNOWN")),
            (error, {}, ("UNKNOWN", "UNAVAILABLE", "UNKNOWN")),
            (not_requested, {}, ("UNKNOWN", "UNAVAILABLE", "NOT_REQUESTED")),
        )
        for receipt, binding, expected in cases:
            with self.subTest(receipt=receipt, binding=binding):
                assessment = assess_evidence(receipt, **binding)
                self.assertEqual((assessment.coverage, assessment.validity, assessment.effective_verdict), expected)
                self.assertEqual((assessment.execution, assessment.reported_verdict, assessment.scope),
                                 (receipt.execution, receipt.verdict, receipt.scope))
        self.log.record(failed)
        self.assertEqual(self.log.page()["verdict"], "FAIL")
        self.assertEqual(self.log.page()["items"][0]["evidence"], failed.evidence)

    def test_errors_are_not_violations_and_missing_coverage_cannot_pass(self):
        error = CheckResult("R1", "timing", "boot", "ERROR", "UNKNOWN", gap="timeout")
        self.log.record(error)
        page = self.log.page()
        self.assertEqual((page["verdict"], page["errors"], page["items"]), ("UNKNOWN", 1, []))
        self.assertEqual(self.log.notifications[0]["event"], "tool_error")
        self.log.record(result(problem()))
        self.log.record(error)
        self.assertEqual(self.log.page()["verdict"], "FAIL")
        self.assertEqual(self.log.page()["errors"], 1)
        for values in (dict(verdict="FAIL"), dict(execution="COMPLETED", verdict="PASS")):
            with self.assertRaises(ValueError):
                replace(error, **values)
        self.assertEqual(ReceiptLog("R1", []).page()["verdict"], "UNKNOWN")
        log = ReceiptLog("R1", [("timing", "boot"), ("timing", "reset")])
        log.record(result())
        self.assertEqual(log.page()["missing"], 1)
        log.record(CheckResult("R1","timing","reset","NOT_REQUESTED","NOT_REQUESTED"))
        self.assertEqual(log.page()["verdict"], "UNKNOWN")

    def test_unknown_cost_and_preserve_interventions(self):
        self.log.record(result(usage=Usage("RESCUE", calls=2, elapsed_ms=20, cost_micros=3)))
        self.log.record(result(usage=Usage("TOOL", elapsed_ms=5, cost_micros=0)))
        self.assertEqual(self.log.usage(), dict(calls=3, categories={"RESCUE":1,"TOOL":1},
                                               elapsed_ms=25, cost_micros=3))
        self.log.record(result())
        self.assertEqual(self.log.page()["usage"]["cost_micros"], "UNKNOWN")
        self.assertEqual([r.usage.category for r in self.log.records], ["RESCUE", "TOOL", "TOOL"])
        with self.assertRaises(ValueError):
            Usage(cost_micros=False)

    def test_shared_finding_needs_each_scope_rechecked(self):
        log = ReceiptLog("R1", [("timing", "boot"), ("timing", "reset")])
        f = problem(1, "blocking")
        log.record(result(f))
        log.record(replace(result(replace(f, severity="important"), ref="trace:2"), scope="reset"))
        first = log.page()
        self.assertEqual(first["totals"]["blocking"], 1)
        self.assertEqual(first["items"][0]["sequence"], 1)
        passed = result(rechecked=(f.finding_id,))
        log.record(passed)
        self.assertEqual(log.page()["verdict"], "FAIL")
        self.assertEqual(log.page()["items"][0]["evidence"], ("trace:2",))
        log.record(replace(passed, scope="reset"))
        self.assertEqual(log.page()["verdict"], "PASS")
        log.revise("R2")
        with self.assertRaises(ValueError):
            log.revise("R1")
