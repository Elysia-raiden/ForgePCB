"""SI2b circuit CLI: native ngspice and cold queries across real processes."""

from contextlib import closing
from hashlib import sha256
from math import inf, nextafter
import json
import os
import re
from pathlib import Path
import shutil
import sqlite3
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase, skipUnless

from forgepcb.event_inputs import LogicalDesign
from forgepcb.transaction_inputs import decode

from circuit_cli_fixture import CircuitCliFixture, SECOND_CASE, read_json, write_input
from test_logical_cli import CASE, VALIDATOR
from test_circuit_spice import build


def _digest(value):
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return sha256(encoded.encode("utf-8")).hexdigest()


def _period_groups(samples, period_us, cycles):
    return [[volts for at, volts in samples
             if i * period_us / 1_000_000 < at <= (i + 1) * period_us / 1_000_000]
            for i in range(cycles)]


class CircuitCliOracleTests(TestCase):
    def test_exact_endpoint_is_the_only_sample_that_can_save_first_cycle(self):
        from forgepcb.circuit_execution import _assess_voltage

        case = build().case
        edge = case.period_us / 1_000_000
        # Initial t=0 yields no credit. All later periods qualify independently.
        times = [0., edge / 2, edge, *((i + .5) * edge for i in range(1, case.cycles))]
        values = [.005, .010, .020, *([.030] * (case.cycles - 1))]
        late = times[:]
        late[2] = nextafter(edge, inf)
        incorrect = [volts for at, volts in zip(times, values, strict=True) if 0 <= at < edge]
        self.assertEqual(max(incorrect), .010)  # [start,end) gives a false first-cycle failure.
        for at, peak, result, below in ((times, .020, "PASS", []),
                                         (late, .010, "FAIL", [1])):
            with self.subTest(result=result):
                groups = _period_groups(list(zip(at, values, strict=True)), case.period_us, case.cycles)
                self.assertEqual(max(groups[0]), peak)
                self.assertTrue(all(max(group) >= .020 for group in groups[1:]))
                assessment = _assess_voltage(case, 20, dict(time_s=at, voltage_v=values),
                                             waveform_complete=True, case_verdict="PASS",
                                             unavailable_reason="")
                self.assertEqual((assessment["cycles"][0]["peak"]["voltage_v"], assessment["verdict"],
                                  assessment["missing_cycles"], assessment["below_lower_cycles"]),
                                 (peak, result, [], below))


class _CircuitCliCase(TestCase):
    def setUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.fx = CircuitCliFixture(self, Path(scratch.name))


class CircuitCliSetupTests(_CircuitCliCase):
    def test_same_config_workspace_records_two_independent_approvals(self):
        confirmed = self.fx.configure()
        first = self.fx.edit(confirmed, "first-fast", 1)
        second = self.fx.edit(first, "second-slow", 100)
        self.assertEqual((first["generation"], second["generation"]), (4, 6))
        self.assertEqual(second["configuration"], confirmed["configuration"])
        self.assertEqual([event["operation_id"] for event in second["events"]],
                         ["c31-si1", "first-fast", "second-slow"])
        first_plan, second_plan = first["verification_plan"], second["verification_plan"]
        (fast,), (slow,) = first_plan["auto_candidates"], second_plan["auto_candidates"]
        self.assertEqual((fast["check_id"], fast["roots"], slow["check_id"], slow["roots"]),
                         (VALIDATOR, [CASE], VALIDATOR, [CASE]))
        self.assertNotEqual(fast["input_hash"], slow["input_hash"])
        self.assertFalse(self.fx.ledger.exists())
        self.assertEqual(list(self.fx.artifacts.iterdir()), [])


class CircuitCliAttemptTests(_CircuitCliCase):
    def test_interruption_after_marking_blocks_same_version_without_started_job_id(self):
        from forgepcb.circuit_cli import _attempt_path, _run

        live_job = dict(state="QUEUED", check_id=VALIDATOR, scope="synthetic-single-scope")
        session = SimpleNamespace(ledger_path=self.fx.ledger, solver=SimpleNamespace(current=lambda: True),
                                  workspace=SimpleNamespace(origin="first-origin"))
        marker = _attempt_path(session, "fixed-revision", live_job)
        another = SimpleNamespace(ledger_path=self.fx.ledger, workspace=SimpleNamespace(origin="other-origin"))
        self.assertNotEqual(marker, _attempt_path(another, "fixed-revision", live_job))

        def interrupted():
            self.assertEqual(marker.read_bytes(), b"")
            raise RuntimeError("synthetic interruption before a job ID can be reported")

        runner = SimpleNamespace(run_one=interrupted)
        with self.assertRaisesRegex(RuntimeError, "synthetic interruption"):
            _run(session, runner, {"blockers": []}, [live_job], marker, self.fx.artifacts)
        self.assertEqual(marker.read_bytes(), b"")

        # Session and runner deliberately absent: the early duplicate guard
        # must have no need to consult either before returning.
        repeated = _run(None, None, None, None, marker, self.fx.artifacts)
        self.assertEqual((repeated["state"], repeated["verdict"], repeated["job_id"]),
                         ("ALREADY_ATTEMPTED", "UNKNOWN", None))
        self.assertEqual(marker.read_bytes(), b"")


@skipUnless(os.environ.get("FORGEPCB_NGSPICE") and os.environ.get("FORGEPCB_NGSPICE_SHA256"),
            "explicit trusted local ngspice path and independent SHA-256 not supplied")
class CircuitCliNativeTests(_CircuitCliCase):
    def _ledger_rows(self):
        if not self.fx.ledger.exists():
            return []
        with closing(sqlite3.connect(self.fx.ledger.as_uri() + "?mode=ro", uri=True)) as database:
            database.row_factory = sqlite3.Row
            return [dict(row) for row in database.execute("SELECT * FROM calls ORDER BY rowid")]

    def _calls(self):
        keys = ("operation", "state", "actual", "upper_bound", "response_hash")
        return [tuple(row[key] for key in keys) for row in self._ledger_rows()]

    def _run(self, head, verdict, *, create=False, gap=""):
        flags = ["--authorize-run"]
        if create:
            flags.append("--create-ledger")
        before = self._ledger_rows()
        result = self.fx.circuit("run", head["pin"], *flags, code=0 if verdict == "PASS" else 1)
        self.assertEqual((result["state"], result["execution_state"], result["verdict"], result["gap"]),
                         ("ACCEPTED", "ACCEPTED", verdict, gap), result)
        self.assertEqual((result["pin"], result["generation"]), (head["pin"], head["generation"]))
        self.assertRegex(result["job_id"], r"^[0-9a-f]{64}$")
        (job,) = result["jobs"]
        (candidate,) = head["verification_plan"]["auto_candidates"]
        self.assertEqual((job["state"], job["check_id"], job["scope"], job["input_hash"]),
                         ("QUEUED", VALIDATOR, candidate["scope"], candidate["input_hash"]))
        after = self._ledger_rows()
        self.assertEqual(after[:-1], before)
        self.assertEqual(len(after), len(before) + 1)
        self.assertEqual((after[-1]["operation"], after[-1]["role"], after[-1]["input_hash"],
                          after[-1]["state"], after[-1]["actual"], after[-1]["upper_bound"],
                          after[-1]["response_hash"]),
                         (_digest(result["job_id"]), "verification", candidate["input_hash"],
                          "RETURNED", None, 4, result["settlement"]["response_hash"]))
        return result["job_id"]

    def _cold_audit(self, head, job, verdict, *, required_mv=20, case_verdict=None, gap=""):
        before = self.fx.snapshot()
        rows = self._ledger_rows()
        (row,) = [record for record in rows if record["operation"] == _digest(job)]
        audit = self.fx.circuit("evidence", head["pin"], "--job-id", job,
                                code=0 if verdict == "PASS" else 1)
        self.assertEqual((audit["state"], audit["verdict"], audit["job_id"]),
                         ("ACCEPTED", verdict, job), audit)
        self.assertEqual(self.fx.snapshot(), before)
        self.assertEqual(self._ledger_rows(), rows)
        self.assertEqual({p["code"] for p in audit["problems"]},
                         {"evidence_unknown"} if verdict == "UNKNOWN" else set())
        evidence = audit["evidence"]
        self.assertEqual((evidence["case_object"], evidence["measured_net"],
                          evidence["workspace_pin"], evidence["task_generation"]),
                         (CASE, "sense", head["pin"], head["generation"]))
        queue, solver = evidence["queue"], evidence["solver"]
        (candidate,) = head["verification_plan"]["auto_candidates"]
        self.assertEqual((queue["scope"], queue["input_hash"], queue["reported_verdict"], queue["gap"]),
                         (candidate["scope"], candidate["input_hash"], verdict, gap))
        case_verdict = verdict if case_verdict is None else case_verdict
        self.assertEqual((solver["scope"], solver["reported_verdict"], solver["verified"]),
                         ("test/dc", case_verdict, True))
        self.assertNotEqual(queue["scope"], solver["scope"])
        self.assertNotEqual(queue["input_hash"], solver["input_hash"])
        self.assertNotEqual(queue["output_hash"], solver["output_hash"])

        wave = evidence["waveform"]
        self.assertNotIn("raw", wave)
        # A rule finding may cite one peak; the CLI must not return sample arrays,
        # even as JSON encoded in a string.
        wire = json.dumps(audit).replace(r'\"', '"')
        self.assertIsNone(re.search(r'"(?:time_s|voltage_v)"\s*:\s*\[', wire))
        self.assertEqual(wave["probe"], "sense")
        self.assertEqual(wave["file"], evidence["evidence_file"])
        file = Path(wave["file"])
        if not file.is_absolute():
            file = self.fx.artifacts / file
        self.assertEqual(file.parent.resolve(), self.fx.artifacts.resolve())
        source = read_json(file)
        basis = source["evidence"]
        original = basis["solver"]["artifact"]
        raw_receipt = basis["solver"]["receipt"]
        self.assertEqual(wave["pointer"], "/evidence/solver/artifact/raw")
        self.assertEqual(wave["sha256"], _digest(original))
        self.assertEqual(queue["output_hash"], _digest(basis))
        self.assertEqual(solver["output_hash"], _digest(basis["solver"]["report"]))
        self.assertEqual((raw_receipt["verdict"], source["queue_receipt"]["verdict"]),
                         (case_verdict, verdict))
        self.assertEqual(basis["rule"]["interval"], {"lower": required_mv, "upper": None})
        raw = original["raw"]
        self.assertEqual(wave["points"], len(raw["time_s"]))
        samples = list(zip(raw["time_s"], raw["voltage_v"], strict=True))
        near_50us = min(samples, key=lambda row: abs(row[0] - 50e-6))[1]
        if case_verdict == "PASS":
            self.assertGreater(near_50us, 1.99)
        else:
            self.assertLess(near_50us, 1.52)
            (case_issue,) = raw_receipt["findings"]
            self.assertEqual(case_issue["objects"], ["sense"])
            parts = {part["id"]: part for part in basis["preparation"]["parts"]}
            self.assertEqual((parts["load"]["value"], parts["cap"]["value"]), (100, 1500))

        # Independent raw-waveform oracle. Do not implement the producer's
        # binning helper or use the Case's quantized summary as the oracle.
        self.assertEqual((basis["case"]["period_us"], basis["case"]["cycles"]), (100, 5))
        groups = _period_groups(samples, 100, 5)
        self.assertTrue(all(groups))
        peaks = [max(group) for group in groups]
        below = [i for i, peak in enumerate(peaks, 1) if peak < required_mv / 1000]
        expected_below = [1, 2, 3, 4, 5] if verdict == "FAIL" else []
        self.assertEqual(below, expected_below)
        assessment = basis["rule_assessment"]
        self.assertEqual((assessment["verdict"], assessment["case_verdict"], assessment["lower_mv"],
                          assessment["acquisition_complete"], assessment["missing_cycles"],
                          assessment["below_lower_cycles"]),
                         (verdict, case_verdict, required_mv, True, [], expected_below))
        self.assertEqual([cycle["sample_count"] for cycle in assessment["cycles"]], list(map(len, groups)))
        self.assertEqual([cycle["peak"]["voltage_v"] for cycle in assessment["cycles"]], peaks)
        if verdict == "FAIL":
            (finding,) = evidence["findings"]
            self.assertEqual(finding["rule"], "CIRCUIT.SAMPLE_VOLTAGE/early-circuit-plan")
            self.assertCountEqual(finding["objects"], ["sense", CASE, "project/demo",
                                                       "rule-scope/" + queue["scope"]])
            self.assertTrue(finding["finding_id"])
            self.assertNotEqual(finding["rule"], case_issue["rule"])
        else:
            self.assertEqual(evidence["findings"], [])
            self.assertEqual(source["queue_receipt"]["findings"], [])

        settlement = audit["settlement"]
        self.assertEqual((settlement["state"], settlement["ledger_state"], settlement["cost_state"],
                          settlement["actual_micros"], settlement["upper_bound_micros"],
                          settlement["held_micros"], settlement["gap"]),
                         ("ACCEPTED", "RETURNED", "UNKNOWN", None, 4, 4, gap))
        self.assertEqual(settlement["response_hash"], _digest(source["queue_receipt"]))
        self.assertEqual((row["state"], row["role"], row["actual"], row["upper_bound"],
                          row["response_hash"], row["input_hash"], row["page_hash"]),
                         ("RETURNED", "verification", None, 4, settlement["response_hash"],
                          queue["input_hash"], basis["claim_sha256"]))
        return evidence

    def _assert_partial_archives(self, head, job, evidence):
        # Exercise both omissions against the authentic returned budget row.
        # Use isolated transport copies; never modify the canonical archive.
        evidence_file = evidence["evidence_file"]
        settlement_file = _digest(job) + ".settlement.json"
        authoritative, rows = self.fx.snapshot(), self._ledger_rows()
        for included, problem in ((evidence_file, "settlement_missing"),
                                  (settlement_file, "evidence_missing")):
            with self.subTest(problem=problem), TemporaryDirectory(dir=self.fx.work) as folder:
                archive = Path(folder)
                shutil.copyfile(self.fx.artifacts / included, archive / included)
                before = self.fx.snapshot()
                incomplete = self.fx.circuit("evidence", head["pin"], "--job-id", job,
                                             artifacts=archive, code=1)
                self.assertEqual((incomplete["state"], incomplete["verdict"]),
                                 ("INCOMPLETE", "UNKNOWN"), incomplete)
                self.assertIn(problem, {p["code"] for p in incomplete["problems"]})
                self.assertEqual(incomplete["settlement"]["ledger_state"], "RETURNED")
                if problem == "settlement_missing":
                    self.assertEqual(incomplete["evidence"]["workspace_pin"], head["pin"])
                    self.assertEqual(incomplete["evidence"]["findings"], [])
                else:
                    self.assertIsNone(incomplete["evidence"])
                self.assertEqual(self.fx.snapshot(), before)
                self.assertEqual(self._ledger_rows(), rows)
        self.assertEqual(self.fx.snapshot(), authoritative)
        self.assertEqual(self._ledger_rows(), rows)

    def test_same_disk_fast_pass_slow_fail_and_cold_audit(self):
        confirmed = self.fx.configure()
        self.fx.trusted_local()
        fast = self.fx.edit(confirmed, "fast-pass", 1, required_mv=1500)
        first = self._run(fast, "PASS", create=True)
        fast_evidence = self._cold_audit(fast, first, "PASS", required_mv=1500)
        slow = self.fx.edit(fast, "slow-fail", 100, required_mv=1500)
        second = self._run(slow, "FAIL")
        slow_evidence = self._cold_audit(slow, second, "FAIL", required_mv=1500)
        self.assertNotEqual(first, second)
        self.assertNotEqual(fast_evidence["waveform"]["run_id"], slow_evidence["waveform"]["run_id"])
        self.assertNotEqual(fast_evidence["solver"]["input_hash"], slow_evidence["solver"]["input_hash"])
        self.assertEqual(len(self._calls()), 2)

        before = self.fx.snapshot()
        history = self.fx.circuit("evidence", slow["pin"], "--job-id", first, code=1)
        self.assertEqual((history["state"], history["verdict"]), ("STALE", "UNKNOWN"), history)
        self.assertEqual(history["evidence"]["workspace_pin"], fast["pin"])
        self.assertIn("stale_workspace_binding", {p["code"] for p in history["problems"]})
        self.assertEqual(self.fx.snapshot(), before)

    def test_two_commits_before_first_run_use_only_latest_and_never_reissue(self):
        for lower, verdict, gap in ((20, "UNKNOWN", "case_failed_without_rule_violation"),
                                    (1500, "FAIL", "")):
            with self.subTest(lower=lower), TemporaryDirectory() as scratch:
                self.fx = CircuitCliFixture(self, Path(scratch))
                confirmed = self.fx.configure()
                self.assertFalse(self.fx.local.exists())
                first = self.fx.edit(confirmed, "pending-fast", 1, required_mv=lower)
                self.assertFalse(self.fx.local.exists())
                self.assertEqual(self.fx.execution_snapshot(), {})
                self.assertEqual(self._ledger_rows(), [])
                final = self.fx.edit(first, "current-slow", 100, required_mv=lower)
                self.assertFalse(self.fx.local.exists())
                self.assertEqual(self.fx.execution_snapshot(), {})
                self.assertEqual(self._ledger_rows(), [])
                # Only after both independently read-back commits does the
                # operator make the native library/capability available.
                self.fx.trusted_local()
                self.assertEqual((first["generation"], final["generation"]), (4, 6))
                self.assertEqual(final["configuration"], confirmed["configuration"])
                self.assertEqual([event["operation_id"] for event in final["events"]],
                                 ["c31-si1", "pending-fast", "current-slow"])
                self.assertFalse(self.fx.ledger.exists())
                self.assertEqual(list(self.fx.artifacts.iterdir()), [])
                before = self.fx.snapshot()
                empty = self.fx.circuit("status", final["pin"])
                self.assertEqual((empty["state"], empty["jobs"]), ("LEDGER_REQUIRED", []))
                self.fx.circuit("run", final["pin"], "--create-ledger", code=2)
                self.fx.circuit("run", first["pin"], "--authorize-run", "--create-ledger", code=2)
                self.assertEqual(self.fx.snapshot(), before)

                job = self._run(final, verdict, create=True, gap=gap)
                evidence = self._cold_audit(final, job, verdict, required_mv=lower,
                                            case_verdict="FAIL", gap=gap)
                (obsolete,) = first["verification_plan"]["auto_candidates"]
                self.assertNotEqual(obsolete["input_hash"], evidence["queue"]["input_hash"])
                (call,) = self._calls()
                self.assertEqual(call[:4], (_digest(job), "RETURNED", None, 4))
                self._assert_partial_archives(final, job, evidence)
                before = self.fx.snapshot()
                repeated = self.fx.circuit("run", final["pin"], "--authorize-run", "--create-ledger", code=1)
                self.assertEqual((repeated["state"], repeated["verdict"], repeated["job_id"]),
                                 ("ALREADY_ATTEMPTED", "UNKNOWN", job))
                self.assertEqual(self._calls(), [call])
                self.assertEqual(self.fx.snapshot(), before)

    def test_title_only_cold_run_never_reserves_or_settles_again(self):
        confirmed = self.fx.configure(allow_title=True)
        self.fx.trusted_local()
        fast = self.fx.edit(confirmed, "caption-fast-pass", 1, required_mv=1500)
        first = self._run(fast, "PASS", create=True)
        fast_evidence = self._cold_audit(fast, first, "PASS", required_mv=1500)
        electrical = self.fx.edit(fast, "caption-slow-fail", 100, required_mv=1500)
        failed = self._run(electrical, "FAIL")
        old_evidence = self._cold_audit(electrical, failed, "FAIL", required_mv=1500)
        self.assertNotEqual(first, failed)
        self.assertNotEqual(fast_evidence["waveform"]["run_id"], old_evidence["waveform"]["run_id"])
        old_claim = read_json(self.fx.artifacts / old_evidence["evidence_file"])["evidence"]["claim"]
        before = self.fx.config("show", "--pin", electrical["pin"], "--include-logical")["logical"]
        originals = {file: file.read_bytes() for file in
                     (self.fx.local, *sorted(self.fx.model_root.iterdir()))}
        rows = self._ledger_rows()
        self.assertEqual(len(rows), 2)
        row = rows[-1]
        baseline = self.fx.execution_snapshot()
        initial_status = self.fx.circuit("status", electrical["pin"])
        budget = initial_status["budget"]
        self.assertEqual((budget["calls"], budget["held_micros"], budget["overrun"]), (2, 8, False))

        title = "C02 固定图签 · 仅显示更正"
        display = self.fx.edit_title(electrical, "caption-only", title, required_mv=1500)
        saved = self.fx.config("show", "--pin", display["pin"], "--include-logical")["logical"]
        self.assertEqual(saved["title"], title)
        self.assertNotEqual(saved["title"], before["title"])
        self.assertNotEqual(display["pin"], electrical["pin"])
        self.assertNotEqual(display["revision"], electrical["revision"])
        self.assertEqual(display["generation"], electrical["generation"] + 2)
        self.assertEqual(display["events"][-1]["changed_ids"], ["title"])
        self.assertEqual(display["configuration"], electrical["configuration"])
        expected = before | {"title": title, "revision": display["revision"],
                             "stackup": before["stackup"] | {
                                 "scope": before["stackup"]["scope"] | {"revision": display["revision"]}}}
        self.assertEqual(saved, expected)
        (prior_candidate,) = electrical["verification_plan"]["auto_candidates"]
        (candidate,) = display["verification_plan"]["auto_candidates"]
        self.assertEqual(candidate, prior_candidate)
        self.assertEqual(candidate["roots"], [CASE])

        def dependency_refs(logical):
            index = decode(LogicalDesign, logical).snapshot().index()
            result, pending = {}, list(candidate["roots"])
            while pending:
                key = pending.pop()
                if key not in result:
                    fact = index[key]
                    self.assertIsNotNone(fact.depends_on)
                    result[key] = [fact.object_id, fact.value_ref, list(fact.depends_on)]
                    pending.extend(fact.depends_on)
            return result

        self.assertEqual(set(old_claim["facts"]), {CASE, "circuit/test", "part/test/load", "part/test/cap",
                                                  "part/test/pulse", "model/c", "model/d", "model/r"})
        self.assertEqual(dependency_refs(before), old_claim["facts"])
        self.assertEqual(dependency_refs(saved), old_claim["facts"])
        self.assertEqual((row["operation"], row["input_hash"], old_claim["input_hash"]),
                         (_digest(failed), candidate["input_hash"], candidate["input_hash"]))
        self.assertEqual({file: file.read_bytes() for file in originals}, originals)
        self.assertEqual(self.fx.execution_snapshot(), baseline)
        self.assertEqual(self._ledger_rows(), rows)

        status = self.fx.circuit("status", display["pin"])
        self.assertTrue(status["solver_verified"], status)
        self.assertEqual(status["budget"], budget)
        historical = self.fx.circuit("evidence", display["pin"], "--job-id", failed, code=1)
        self.assertEqual((historical["state"], historical["verdict"], historical["job_id"]),
                         ("STALE", "UNKNOWN", failed), historical)
        self.assertEqual(historical["evidence"]["workspace_pin"], electrical["pin"])
        self.assertEqual(historical["evidence"]["waveform"], old_evidence["waveform"])
        self.assertEqual(historical["evidence"]["queue"]["reported_verdict"], "FAIL")
        self.assertEqual(historical["evidence"]["solver"]["reported_verdict"], "FAIL")
        self.assertEqual(historical["evidence"]["findings"], [])
        self.assertIn("stale_workspace_binding", {p["code"] for p in historical["problems"]})
        self.assertEqual(self.fx.execution_snapshot(), baseline)
        self.assertEqual(self._ledger_rows(), rows)

        # Execute the real public command, with input availability and
        # remaining budget proved above. Accept either exit provisionally so
        # an erroneous successful redispatch reaches the accounting assertion.
        attempt = self.fx.circuit("run", display["pin"], "--authorize-run", code=(0, 1))
        after = self._ledger_rows()
        execution = self.fx.execution_snapshot()
        prior_operations = {entry["operation"] for entry in rows}
        new_rows = [entry for entry in after if entry["operation"] not in prior_operations]
        delta = dict(calls=len(after) - len(rows), reservations=len(new_rows),
                     settlements=sum(entry["state"] == "RETURNED" for entry in new_rows))
        self.assertEqual(delta, dict(calls=0, reservations=0, settlements=0), {
            "title": saved["title"], "changed_ids": display["events"][-1]["changed_ids"],
            "new_pin": display["pin"], "old_pin": electrical["pin"],
            "same_input_hash": candidate["input_hash"], "old_job": failed,
            "new_job": attempt.get("job_id"), "state": attempt["state"], "verdict": attempt["verdict"],
            "new_rows": new_rows, "new_files": sorted(set(execution) - set(baseline)),
        })
        self.assertEqual(after, rows)
        self.assertEqual(execution, baseline)
        self.assertEqual(self.fx.circuit("status", display["pin"])["budget"], budget)
        for read in (status, attempt):
            self.assertEqual((read["state"], read["verdict"], read["job_id"],
                              read["prior_revision"], read["prior_job_id"]),
                             ("UNCHANGED_INPUT", "UNKNOWN", None, electrical["revision"], failed), read)

        self._assert_title_failure_negative_controls(display, electrical, failed, old_evidence, rows, budget)

        # Move from the untouched title boundary to a genuinely new electrical
        # input (not a repeat of either previously solved resistor value).
        repaired = self.fx.edit(display, "caption-distinct-electrical", 2, required_mv=1500)
        (new_candidate,) = repaired["verification_plan"]["auto_candidates"]
        (fast_candidate,) = fast["verification_plan"]["auto_candidates"]
        self.assertEqual(new_candidate["scope"], candidate["scope"])
        self.assertNotIn(new_candidate["input_hash"], {candidate["input_hash"], fast_candidate["input_hash"]})
        ready = self.fx.circuit("status", repaired["pin"])
        self.assertEqual((ready["state"], ready["verdict"], ready["budget"]),
                         ("READY", "UNKNOWN", budget), ready)
        third = self._run(repaired, "PASS")
        self.assertNotIn(third, {first, failed})
        fresh = self._cold_audit(repaired, third, "PASS", required_mv=1500)
        self.assertNotIn(fresh["waveform"]["run_id"],
                         {fast_evidence["waveform"]["run_id"], old_evidence["waveform"]["run_id"]})
        accounting = self._ledger_rows()
        self.assertEqual(accounting[:-1], rows)
        self.assertEqual(len(accounting), 3)
        before = self.fx.snapshot()
        repeat = self.fx.circuit("run", repaired["pin"], "--authorize-run", code=1)
        self.assertEqual((repeat["state"], repeat["verdict"], repeat["job_id"]),
                         ("ALREADY_ATTEMPTED", "UNKNOWN", third), repeat)
        self.assertEqual(self._ledger_rows(), accounting)
        self.assertEqual(self.fx.snapshot(), before)

        # A real confirmed AUTO → MANUAL policy change, followed by a fresh
        # approved title save, is distinct from a stale plan or a forged
        # selector. Still use the same available tool and fixed budget pool.
        changed_policy = self.fx.reconfigure_execution(repaired, "caption-policy-manual", "MANUAL")
        manual = self.fx.edit_title(changed_policy, "caption-after-policy", "C02 手动策略读回",
                                    required_mv=1500)
        plan = manual["verification_plan"]
        self.assertEqual(plan["status"], "PLANNED")
        self.assertEqual(plan["auto_candidates"], [])
        (pending,) = [entry for entry in plan["manual_pending"] if entry["target"]["check_id"] == VALIDATOR]
        self.assertEqual((pending["execution"], pending["reason"], pending["input_hash"]),
                         ("MANUAL", "manual_trigger_required", new_candidate["input_hash"]))
        before = self.fx.snapshot()
        status = self.fx.circuit("status", manual["pin"])
        self.assertEqual((status["state"], status["verdict"], status["jobs"], status["solver_verified"]),
                         ("BLOCKED", "UNKNOWN", [], True), status)
        no_run = self.fx.circuit("run", manual["pin"], "--authorize-run", code=1)
        self.assertEqual((no_run["state"], no_run["verdict"], no_run["job_id"], no_run["jobs"]),
                         ("NO_CLAIM", "UNKNOWN", None, []), no_run)
        stale = self.fx.circuit("evidence", manual["pin"], "--job-id", third, code=1)
        self.assertEqual((stale["state"], stale["verdict"], stale["job_id"]), ("STALE", "UNKNOWN", third))
        self.assertEqual(self._ledger_rows(), accounting)
        self.assertEqual(self.fx.snapshot(), before)

    def _assert_title_failure_negative_controls(self, display, electrical, failed, old_evidence, rows, budget):
        pin = display["pin"]
        artifact = self.fx.artifacts / old_evidence["evidence_file"]
        authoritative = self.fx.snapshot()

        # Same declared model, path, capability and pin. Distinguish true
        # absence from same-length content drift, before checking reuse.
        model = self.fx.model_root / "c.original"
        content = model.read_bytes()
        local = self.fx.local.read_bytes()
        for fault in ("runtime_missing", "runtime_wrong_source"):
            with self.subTest(fault=fault):
                try:
                    if fault == "runtime_missing":
                        model.unlink()
                    else:
                        model.write_bytes(bytes([content[0] ^ 1]) + content[1:])
                        self.assertTrue(model.is_file())
                        self.assertEqual(model.stat().st_size, len(content))
                    self.assertEqual(self.fx.local.read_bytes(), local)
                    status = self.fx.circuit("status", pin)
                    (job,) = status["jobs"]
                    self.assertEqual((status["state"], status["verdict"], status["budget"],
                                      job["state"], job["runtime_gaps"]),
                                     ("BLOCKED", "UNKNOWN", budget, "WAITING", [["model/c", fault]]), status)
                    denied = self.fx.circuit("run", pin, "--authorize-run", code=1)
                    self.assertEqual((denied["state"], denied["verdict"], denied["job_id"]),
                                     ("NO_CLAIM", "UNKNOWN", None), denied)
                    old = self.fx.circuit("evidence", pin, "--job-id", failed, code=1)
                    self.assertEqual((old["state"], old["verdict"], old["evidence"]["queue"]["reported_verdict"]),
                                     ("STALE", "UNKNOWN", "FAIL"), old)
                    self.assertEqual(self._ledger_rows(), rows)
                    self.assertEqual(self.fx.snapshot(), authoritative)
                finally:
                    model.write_bytes(content)

        # Transport actual files to a different archive to tamper only the
        # older failed execution original. Preserve the authentic ledger,
        # authentic settlement, other archived job and canonical evidence.
        for expected_code in ("evidence_missing", "evidence_mismatch"):
            with self.subTest(fault=expected_code), TemporaryDirectory(dir=self.fx.root) as folder:
                archive = Path(folder)
                for file in self.fx.artifacts.iterdir():
                    shutil.copyfile(file, archive / file.name)
                target = archive / artifact.name
                if expected_code == "evidence_missing":
                    target.unlink()
                else:
                    document = read_json(target)
                    document["evidence"]["measured_net"] = "different-synthetic-probe"
                    write_input(target, document)
                archive_before = {file.name: file.read_bytes() for file in archive.iterdir()}
                status = self.fx.circuit("status", pin, artifacts=archive)
                attempt = self.fx.circuit("run", pin, "--authorize-run", artifacts=archive, code=1)
                for read in (status, attempt):
                    self.assertEqual((read["state"], read["verdict"], read["reason"], read["job_id"],
                                      read["prior_job_id"], read["prior_revision"]),
                                     ("INCOMPLETE", "UNKNOWN", "reconcile_historical_attempt", None,
                                      failed, electrical["revision"]), read)
                self.assertEqual(status["budget"], budget)
                unprovable = self.fx.circuit("evidence", pin, "--job-id", failed, artifacts=archive, code=1)
                self.assertEqual(unprovable["verdict"], "UNKNOWN", unprovable)
                self.assertIn(expected_code, {problem["code"] for problem in unprovable["problems"]})
                self.assertEqual({file.name: file.read_bytes() for file in archive.iterdir()}, archive_before)
                self.assertEqual(self._ledger_rows(), rows)
                self.assertEqual(self.fx.snapshot(), authoritative)

        with TemporaryDirectory(dir=self.fx.root) as folder:
            # Simulate a lost historical transaction in an isolated Workspace
            # copy, retaining the independent origin, original tail seal, ledger
            # and archive. Never repair/re-sign the broken chain.
            broken = Path(folder) / "workspace-missing-history.sqlite"
            shutil.copyfile(self.fx.db, broken)
            with closing(sqlite3.connect(broken)) as database, database:
                (missing_seq,) = [seq for seq, body in database.execute(
                    "SELECT seq, body FROM forge_transactions ORDER BY seq")
                    if json.loads(body).get("result", {}).get("event", {}).get("operation_id") ==
                    electrical["events"][-1]["operation_id"]]
                self.assertEqual(database.execute("DELETE FROM forge_transactions WHERE seq = ?",
                                                  (missing_seq,)).rowcount, 1)
            contents = broken.read_bytes()
            for action, flags in (("status", ()), ("run", ("--authorize-run", "--create-ledger")),
                                  ("evidence", ("--job-id", failed))):
                reply = self.fx.circuit(action, pin, *flags, db=broken, code=2)
                self.assertEqual(reply["status"], "ERROR", reply)
                self.assertIn("事务缺号", reply["reason"], reply)
                self.assertNotEqual(reply.get("verdict"), "PASS")
                self.assertEqual(broken.read_bytes(), contents)
                self.assertEqual(self._ledger_rows(), rows)
                self.assertEqual(self.fx.snapshot(), authoritative)

        self.assertEqual((restored := self.fx.circuit("status", pin))["state"], "UNCHANGED_INPUT", restored)
        self.assertEqual(restored["budget"], budget)
        self.assertEqual(restored["prior_job_id"], failed)
        self.assertEqual(self.fx.snapshot(), authoritative)

    def test_disabled_and_runtime_missing_never_reserve_or_solve(self):
        for execution in ("DISABLED", "AUTO"):
            with self.subTest(execution=execution), TemporaryDirectory() as scratch:
                self.fx = CircuitCliFixture(self, Path(scratch))
                confirmed = self.fx.configure(execution)
                self.fx.trusted_local()
                current = self.fx.edit(confirmed, "optional-check", 1)
                missing = self.fx.model_root / "c.original"
                original = missing.read_bytes()
                if execution == "AUTO":
                    missing.unlink()
                returned = self.fx.circuit("run", current["pin"], "--authorize-run", "--create-ledger", code=1)
                self.assertEqual((returned["state"], returned["verdict"]), ("NO_CLAIM", "UNKNOWN"), returned)
                before = self.fx.snapshot()
                status = self.fx.circuit("status", current["pin"])
                jobs = status["jobs"]
                if execution == "DISABLED":
                    self.assertEqual(jobs, [])
                else:
                    (waiting,) = jobs
                    self.assertEqual((waiting["check_id"], waiting["state"]), (VALIDATOR, "WAITING"))
                    self.assertIn(["model/c", "runtime_missing"], waiting["runtime_gaps"])
                self.assertEqual(self.fx.snapshot(), before)
                self.assertEqual(self._calls(), [])
                self.assertEqual(list(self.fx.artifacts.iterdir()), [])
                if execution == "AUTO":
                    missing.write_bytes(original)
                    restored = self.fx.circuit("status", current["pin"])
                    self.assertEqual(restored["state"], "READY", restored)
                    job = self._run(current, "PASS")
                    self._cold_audit(current, job, "PASS")
                    self.assertEqual(len(self._calls()), 1)

    def test_required_manual_circuit_is_never_claimed_by_auto_cli(self):
        confirmed = self.fx.configure("MANUAL", required_circuit=True)
        self.fx.trusted_local()
        current = self.fx.edit(confirmed, "required-manual", 1, required_mv=1500)
        pin = current["pin"]

        def assert_manual_plan():
            shown = self.fx.config("show", "--pin", pin)
            settings = shown["configuration"]["checks"][VALIDATOR]
            self.assertEqual((settings["execution"], settings["required"]), ("MANUAL", True))
            plan = shown["verification_plan"]
            self.assertEqual((plan["status"], plan["gate"]), ("PLANNED", "BLOCKED"))
            self.assertEqual((plan["auto_candidates"], plan["manual_candidates"]), ([], []))
            self.assertFalse(plan["authorizes_dispatch"])
            self.assertFalse(plan["authorizes_engineering_release"])
            for section, reason in (("obligations", None), ("coverage_gaps", "missing_receipt"),
                                    ("manual_pending", "manual_trigger_required")):
                (entry,) = [row for row in plan[section] if row["target"]["check_id"] == VALIDATOR]
                self.assertEqual((entry["execution"], entry["hard"], entry["applicability"],
                                  entry["object_id"], entry["missing"]),
                                 ("MANUAL", True, "APPLICABLE", CASE, []))
                self.assertRegex(entry["input_hash"], r"^[0-9a-f]{64}$")
                if reason is not None:
                    self.assertEqual(entry["reason"], reason, entry)
            self.assertEqual(shown["pin"], pin)
            return plan

        initial_plan = assert_manual_plan()
        original = self.fx.model_root / "c.original"
        saved = original.read_bytes()
        (model,) = [item for item in self.fx.models if item.id == "c"]
        self.assertEqual(sha256(saved).hexdigest(), model.source.sha256)
        original.unlink()
        self.assertFalse(original.exists())
        prior = self.fx.snapshot()
        before_ledger = self.fx.circuit("status", pin)
        self.assertEqual((before_ledger["state"], before_ledger["verdict"], before_ledger["jobs"],
                          before_ledger["plan_state"]), ("LEDGER_REQUIRED", "UNKNOWN", [], "PLANNED"))
        self.assertEqual(self.fx.snapshot(), prior)

        def authorized_run(*extra):
            result = self.fx.circuit("run", pin, "--authorize-run", *extra, code=1)
            self.assertEqual((result["state"], result["verdict"], result["job_id"], result["jobs"],
                              result["reason"], result["plan_state"]),
                             ("NO_CLAIM", "UNKNOWN", None, [], "no_eligible_job", "PLANNED"), result)
            self.assertNotIn("attempt_file", result)

        authorized_run("--create-ledger")
        opened = self.fx.snapshot()
        self.assertEqual(set(opened) - set(prior), {self.fx.ledger.name})
        self.assertEqual({name: opened[name] for name in prior}, prior)
        self.assertEqual(self._ledger_rows(), [])
        self.assertEqual(list(self.fx.artifacts.iterdir()), [])

        checkpoint = None
        for has_original in (False, True):
            with self.subTest(has_original=has_original):
                if has_original:
                    original.write_bytes(saved)
                    self.assertEqual(sha256(original.read_bytes()).hexdigest(), model.source.sha256)
                self.assertEqual(assert_manual_plan(), initial_plan)
                status = self.fx.circuit("status", pin)
                self.assertEqual((status["state"], status["verdict"], status["jobs"], status["plan_state"],
                                  status["solver_verified"]),
                                 ("BLOCKED", "UNKNOWN", [], "PLANNED", True), status)
                budget = status["budget"]
                self.assertEqual((budget["calls"], budget["held_micros"], budget["cost_micros"],
                                  budget["overrun"]), (0, 0, None, False))
                self.assertRegex(budget["checkpoint"], r"^[0-9a-f]{64}$")
                if checkpoint is None:
                    checkpoint = budget["checkpoint"]
                self.assertEqual(budget["checkpoint"], checkpoint)
                authorized_run()
                self.assertEqual(self.fx.circuit("status", pin), status)
                self.assertEqual(self._ledger_rows(), [])
                self.assertEqual(self.fx.snapshot(), opened)

    def test_required_disabled_keeps_obligation_without_manual_or_auto_claim(self):
        # Same independent required policy as the MANUAL control; the only
        # policy choice varied by this case is the operator's draft setting.
        confirmed = self.fx.configure("DISABLED", required_circuit=True)
        self.fx.trusted_local()
        current = self.fx.edit(confirmed, "required-disabled", 1, required_mv=1500)
        pin = current["pin"]
        shown = self.fx.config("show", "--pin", pin)
        setting = shown["configuration"]["checks"][VALIDATOR]
        self.assertEqual((setting["default"], setting["execution"], setting["required"]),
                         ("MANUAL", "DISABLED", True))
        plan = shown["verification_plan"]
        self.assertEqual((plan["status"], plan["gate"]), ("PLANNED", "BLOCKED"))
        self.assertFalse(plan["authorizes_dispatch"])
        self.assertFalse(plan["authorizes_engineering_release"])
        self.assertEqual((plan["auto_candidates"], plan["manual_candidates"]), ([], []))
        self.assertNotIn(VALIDATOR, {entry["target"]["check_id"] for entry in plan["manual_pending"]})
        for section, reason in (("obligations", None), ("coverage_gaps", "missing_receipt"),
                                ("exclusions", "disabled")):
            (entry,) = [row for row in plan[section] if row["target"]["check_id"] == VALIDATOR]
            self.assertEqual((entry["execution"], entry["hard"], entry["applicability"],
                              entry["object_id"], entry["missing"]),
                             ("DISABLED", True, "APPLICABLE", CASE, []))
            if reason is not None:
                self.assertEqual(entry["reason"], reason, entry)
        self.assertEqual(plan["uncovered_required_checks"], [])

        before = self.fx.snapshot()
        result = self.fx.circuit("run", pin, "--authorize-run", "--create-ledger", code=1)
        self.assertEqual((result["state"], result["verdict"], result["job_id"], result["jobs"]),
                         ("NO_CLAIM", "UNKNOWN", None, []), result)
        opened = self.fx.snapshot()
        self.assertEqual(set(opened) - set(before), {self.fx.ledger.name})
        self.assertEqual({name: opened[name] for name in before}, before)
        status = self._zero_claim_status(pin)
        self.assertEqual(status["jobs"], [])
        self.assertEqual(self.fx.config("show", "--pin", pin)["verification_plan"], plan)

        repeated = self.fx.circuit("run", pin, "--authorize-run", code=1)
        self.assertEqual((repeated["state"], repeated["verdict"], repeated["job_id"], repeated["jobs"]),
                         ("NO_CLAIM", "UNKNOWN", None, []), repeated)
        self.assertNotIn("attempt_file", repeated)
        self.assertEqual(self._zero_claim_status(pin), status)
        self.assertEqual(self.fx.snapshot(), opened)

    def _zero_claim_status(self, pin):
        status = self.fx.circuit("status", pin)
        self.assertEqual((status["state"], status["verdict"], status["plan_state"], status["solver_verified"]),
                         ("BLOCKED", "UNKNOWN", "PLANNED", True), status)
        budget = status["budget"]
        self.assertEqual((budget["calls"], budget["held_micros"], budget["cost_micros"], budget["overrun"]),
                         (0, 0, None, False))
        self.assertRegex(budget["checkpoint"], r"^[0-9a-f]{64}$")
        self.assertEqual(self._ledger_rows(), [])
        self.assertEqual(list(self.fx.artifacts.iterdir()), [])
        self.assertEqual(list(self.fx.work.glob("*.attempt")), [])
        return status

    def test_present_runtime_original_with_byte_drift_is_wrong_source_not_missing(self):
        confirmed = self.fx.configure("AUTO")
        self.fx.trusted_local()
        current = self.fx.edit(confirmed, "present-but-drifted", 1, required_mv=1500)
        pin = current["pin"]
        (candidate,) = current["verification_plan"]["auto_candidates"]
        (model,) = [item for item in self.fx.models if item.id == "c"]
        local_bytes = self.fx.local.read_bytes()
        (binding,) = [item for item in read_json(self.fx.local)["models"] if item["model_id"] == "c"]
        self.assertEqual((binding["reference"], binding["revision"]),
                         (model.source.reference, model.source.revision))
        path = self.fx.model_root / binding["path"]
        present = path.resolve(strict=True)
        original = path.read_bytes()
        self.assertTrue(original)
        self.assertEqual(sha256(original).hexdigest(), model.source.sha256)
        drifted = bytes([original[0] ^ 1]) + original[1:]
        path.write_bytes(drifted)
        self.assertEqual(path.resolve(strict=True), present)
        self.assertTrue(path.is_file())
        self.assertEqual(path.stat().st_size, len(original))
        self.assertNotEqual(sha256(path.read_bytes()).hexdigest(), model.source.sha256)
        self.assertEqual(self.fx.local.read_bytes(), local_bytes)

        def assert_waiting(result):
            (job,) = result["jobs"]
            self.assertEqual((job["check_id"], job["scope"], job["input_hash"], job["state"], job["reason"]),
                             (VALIDATOR, candidate["scope"], candidate["input_hash"],
                              "WAITING", "waiting_for_runtime"), result)
            self.assertEqual(job["runtime_gaps"], [["model/c", "runtime_wrong_source"]], result)

        before = self.fx.snapshot()
        outcome = self.fx.circuit("run", pin, "--authorize-run", "--create-ledger", code=1)
        self.assertEqual((outcome["state"], outcome["verdict"], outcome["job_id"]),
                         ("NO_CLAIM", "UNKNOWN", None), outcome)
        self.assertNotIn("attempt_file", outcome)
        assert_waiting(outcome)
        opened = self.fx.snapshot()
        self.assertEqual(set(opened) - set(before), {self.fx.ledger.name})
        self.assertEqual({name: opened[name] for name in before}, before)
        status = self._zero_claim_status(pin)
        assert_waiting(status)
        self.assertEqual(self.fx.snapshot(), opened)

        # Restore precisely the original bytes at the same path and pin. This
        # reverses the eligibility result but does not itself authorize solving.
        path.write_bytes(original)
        self.assertEqual(path.resolve(strict=True), present)
        self.assertEqual(sha256(path.read_bytes()).hexdigest(), model.source.sha256)
        self.assertEqual(self.fx.local.read_bytes(), local_bytes)
        ready = self.fx.circuit("status", pin)
        self.assertEqual((ready["state"], ready["verdict"], ready["solver_verified"]),
                         ("READY", "UNKNOWN", True), ready)
        (restored,) = ready["jobs"]
        self.assertEqual((restored["state"], restored["input_hash"], restored["runtime_gaps"]),
                         ("QUEUED", candidate["input_hash"], []))
        self.assertEqual(ready["budget"], status["budget"])
        self.assertEqual(self._ledger_rows(), [])
        self.assertEqual(self.fx.snapshot(), opened)

    def test_multiple_selected_cases_block_even_when_one_is_runnable(self):
        confirmed = self.fx.configure(two_cases=True)
        self.fx.trusted_local()
        current = self.fx.edit(confirmed, "two-selected-cases", 1)
        self.assertEqual({tuple(row["roots"]) for row in current["verification_plan"]["auto_candidates"]},
                         {(CASE,), (SECOND_CASE,)})

        before = self.fx.snapshot()
        result = self.fx.circuit("run", current["pin"], "--authorize-run", "--create-ledger", code=1)
        self.assertEqual((result["state"], result["reason"], result["verdict"]),
                         ("MULTIPLE_CANDIDATES", "single_candidate_required", "UNKNOWN"), result)
        self.assertEqual(sorted(job["state"] for job in result["jobs"]), ["QUEUED", "WAITING"])
        after = self.fx.snapshot()
        self.assertEqual(set(after) - set(before), {self.fx.ledger.name})
        self.assertEqual({name: after[name] for name in before}, before)
        self.assertEqual(self._calls(), [])

        status = self.fx.circuit("status", current["pin"])
        self.assertEqual((status["state"], status["reason"], status["verdict"]),
                         ("MULTIPLE_CANDIDATES", "single_candidate_required", "UNKNOWN"), status)
        self.assertEqual(self.fx.snapshot(), after)
