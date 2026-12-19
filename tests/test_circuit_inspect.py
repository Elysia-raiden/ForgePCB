"""Cold evidence projection against real SI2b files and a real budget ledger."""
from dataclasses import replace
import json
import os
from pathlib import Path
from subprocess import TimeoutExpired
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase, skipUnless
from unittest.mock import patch

from forgepcb import circuit_spice
from forgepcb.circuit_inspect import (
    _recompute_voltage_assessment, _validate_voltage_acquisition, inspect_evidence,
)
from forgepcb.context_ledger import Budget, Ledger
from forgepcb.project import canonical, digest

import test_circuit_execution as si2b


class CircuitInspectInputTests(TestCase):
    def test_invalid_id_does_not_open_a_record_or_ledger(self):
        result = inspect_evidence(None, None, None, "../outside")
        self.assertEqual((result["state"], result["verdict"]), ("MISMATCH", "UNKNOWN"))
        self.assertEqual(result["problems"][0]["code"], "invalid_job_id")

    def test_opening_empty_real_budget_returns_no_effective_evidence(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            ledger = Ledger.create(root / "budget.sqlite", Budget("demo", "a", 2, 4096, 0, 8))
            state = {"task": SimpleNamespace(project_id="demo")}
            before = ledger.audit()
            result = inspect_evidence(state, ledger, root, digest("unknown job"))
            self.assertEqual((result["state"], result["verdict"]), ("INCOMPLETE", "UNKNOWN"))
            self.assertEqual(result["problems"][0]["code"], "ledger_row_missing")
            self.assertEqual(ledger.audit(), before)


class CircuitInspectVoltageTests(TestCase):
    case = dict(period_us=40, cycles=5, max_step_us=10, low_mv=100, high_mv=1000)

    def assessment(self, times, volts, verdict="PASS", *, complete=True):
        return _recompute_voltage_assessment(
            self.case, 500, dict(time_s=times, voltage_v=volts),
            waveform_complete=complete, case_verdict=verdict,
            unavailable_reason="sample_voltage_waveform_unavailable")

    def test_exact_edge_and_equal_peak_keep_first_raw_index(self):
        from math import inf, nextafter

        ends = [n * 40 / 1_000_000 for n in range(1, 6)]
        times = [0, 1e-6, 2e-6, ends[0], nextafter(ends[0], inf),
                 *ends[1:], nextafter(ends[-1], inf)]
        result = self.assessment(times, [6, .5, .5, .25, .2, .5, .5, .6, .5, 6])
        self.assertEqual((result["verdict"], result["reason"]),
                         ("PASS", "sample_voltage_and_case_passed"))
        self.assertTrue(result["acquisition_complete"])
        self.assertEqual([row["sample_count"] for row in result["cycles"]], [3, 2, 1, 1, 1])
        self.assertEqual(result["cycles"][0], dict(
            cycle=1, start_us=0, end_us=40, sample_count=3,
            peak=dict(index=1, time_s=times[1], voltage_v=.5), reached_lower=True))
        self.assertEqual(result["cycles"][-1]["peak"]["index"], 8)

    def test_missing_cycle_takes_precedence_over_below_bound(self):
        ends = [n * 40 / 1_000_000 for n in range(1, 6)]
        result = self.assessment([0, ends[0], ends[1], ends[3], ends[4]],
                                 [6, .499, .5, .5, .5], "FAIL")
        self.assertEqual((result["verdict"], result["reason"]),
                         ("UNKNOWN", "sample_voltage_cycle_coverage_missing"))
        self.assertFalse(result["acquisition_complete"])
        self.assertEqual(result["below_lower_cycles"], [1])
        self.assertEqual(result["missing_cycles"], [3])
        self.assertEqual(result["cycles"][2], dict(
            cycle=3, start_us=80, end_us=120, sample_count=0, peak=None, reached_lower=None))

    def test_complete_refutation_vs_case_fail_without_refutation(self):
        times = [0, *(n * 40 / 1_000_000 for n in range(1, 6))]
        result = self.assessment(times, [6, .5, .5, .5, .5, .499], "FAIL")
        self.assertEqual((result["verdict"], result["reason"], result["below_lower_cycles"]),
                         ("FAIL", "sample_voltage_below_lower_bound", [5]))
        self.assertTrue(result["acquisition_complete"])
        result = self.assessment(times, [6, .5, .5, .5, .5, .5], "FAIL")
        self.assertEqual((result["verdict"], result["reason"], result["below_lower_cycles"]),
                         ("UNKNOWN", "case_failed_without_rule_violation", []))
        self.assertTrue(result["acquisition_complete"])
        result = self.assessment(None, None, "UNKNOWN", complete=False)
        self.assertEqual((result["verdict"], result["reason"], result["cycles"]),
                         ("UNKNOWN", "sample_voltage_waveform_unavailable", []))
        self.assertFalse(result["acquisition_complete"])

    def validate(self, times, volts=None):
        if volts is None:
            volts = [.5] * len(times)
        _validate_voltage_acquisition(self.case, dict(time_s=times, voltage_v=volts))

    def test_some_finite_samples_are_outside_voltage_domain_or_ambiguous(self):
        from math import inf, nextafter, ulp

        times = [n * 5 / 1_000_000 for n in range(41)]
        volts = [.5] * len(times)
        for voltage in (-ulp(6.0), 0, .100, 1.0, 6.0):
            with self.subTest(voltage=voltage):
                volts[1] = voltage
                self.validate(times, volts)
        for voltage in (nextafter(-ulp(6.0), -inf), nextafter(6.0, inf)):
            with self.subTest(voltage=voltage):
                volts[1] = voltage
                with self.assertRaisesRegex(ValueError, "outside the voltage domain"):
                    self.validate(times, volts)
        for voltage in (.1001, .9999):
            with self.subTest(voltage=voltage):
                volts[1] = voltage
                with self.assertRaisesRegex(ValueError, "changed the threshold classification"):
                    self.validate(times, volts)
        for voltage in (True, float("inf"), float("nan")):
            with self.subTest(voltage=voltage):
                volts[1] = voltage
                with self.assertRaisesRegex(ValueError, "invalid raw sample voltage number"):
                    self.validate(times, volts)

    def test_timing_end_and_largest_step_are_distinct_constraints(self):
        from math import inf, nextafter

        def advance(value, count):
            for _ in range(count):
                value = nextafter(value, inf)
            return value

        dense = [n * 5 / 1_000_000 for n in range(41)]
        self.validate([0, advance(10e-6, 4), *dense[3:]])
        with self.assertRaisesRegex(ValueError, "step exceeds"):
            self.validate([0, advance(10e-6, 5), *dense[3:]])
        self.validate([*dense[:-1], advance(dense[-1], 4)])
        with self.assertRaisesRegex(ValueError, "end time"):
            self.validate([*dense[:-1], advance(dense[-1], 5)])
        with self.assertRaisesRegex(ValueError, "start at zero"):
            self.validate([1e-9, *dense[1:]])
        with self.assertRaisesRegex(ValueError, "not strictly increasing"):
            self.validate([0, 0, *dense[2:]])
        with self.assertRaisesRegex(ValueError, "not strictly increasing"):
            self.validate([*dense[:3], 9e-6, *dense[4:]])


@skipUnless(os.environ.get("FORGEPCB_NGSPICE"), "explicit trusted local ngspice not supplied")
class CircuitInspectExecutionTests(TestCase):
    def setUp(self):
        # Reuse the SI2b setup and real producer; no hand-built claims, budget
        # reservations, evidence, or queue receipts take the place of a run.
        self.fixture = si2b.CircuitExecutionTests()
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.fixture.start()

    def inspect(self, run):
        fixture = self.fixture
        cold = fixture.open_workspace().recover()
        ledger = Ledger(fixture.root / "shared.sqlite", fixture.ledger.budget)
        before, files = ledger.audit(), {p.name: p.read_bytes() for p in fixture.outputs.iterdir()}
        with patch.object(circuit_spice, "execute", side_effect=AssertionError("read dispatched a solve")) as solve:
            result = inspect_evidence(cold, ledger, fixture.outputs, run["job_id"])
        solve.assert_not_called()
        self.assertEqual(ledger.audit(), before)
        self.assertEqual({p.name: p.read_bytes() for p in fixture.outputs.iterdir()}, files)
        return result

    def test_current_pass_fail_and_historical_read_with_changed_checkpoint(self):
        fixture = self.fixture
        fast = fixture.runner(fixture.edit("fast-inspect", 1, required_mv=1500)).run_one()
        inspected = self.inspect(fast)
        self.assertEqual((inspected["state"], inspected["verdict"]), ("ACCEPTED", "PASS"), inspected)
        self.assertEqual(inspected["problems"], [])
        self.assertEqual(inspected["evidence"]["findings"], [])
        evidence = inspected["evidence"]
        on_disk = json.loads(fast["evidence_path"].read_text(encoding="utf-8"))
        self.assertEqual(evidence["queue"]["scope"], on_disk["evidence"]["claim"]["scope"])
        self.assertEqual(evidence["queue"]["input_hash"], on_disk["evidence"]["claim"]["input_hash"])
        self.assertEqual(evidence["solver"]["scope"], "test/dc")
        original = on_disk["evidence"]["solver"]
        self.assertEqual(evidence["solver"]["output_hash"], digest(original["report"]))
        self.assertNotEqual(evidence["solver"]["input_hash"], evidence["queue"]["input_hash"])
        waveform = evidence["waveform"]
        self.assertEqual(waveform["file"], fast["evidence_path"].name)
        self.assertEqual(waveform["pointer"], "/evidence/solver/artifact/raw")
        self.assertEqual(waveform["sha256"], digest(original["artifact"]))
        self.assertEqual(waveform["points"], len(original["artifact"]["raw"]["time_s"]))
        self.assertNotIn("voltage_v", canonical(inspected))
        self.assertNotIn("time_s", canonical(inspected))
        cost = inspected["settlement"]
        self.assertEqual((cost["cost_state"], cost["actual_micros"], cost["held_micros"]), ("UNKNOWN", None, 4))

        slow = fixture.runner(fixture.edit("slow-inspect", 100, required_mv=1500)).run_one()
        latest = self.inspect(slow)
        self.assertEqual((latest["state"], latest["verdict"]), ("ACCEPTED", "FAIL"), latest)
        self.assertEqual((latest["evidence"]["case_object"], latest["evidence"]["measured_net"]),
                         ("case/test/dc", "sense"))
        issue, = latest["evidence"]["findings"]
        self.assertEqual(set(issue["objects"]), {
            "sense", "case/test/dc", "project/demo", "rule-scope/" + latest["evidence"]["queue"]["scope"],
        })
        self.assertEqual(issue["finding_id"], slow["receipt"].findings[0].finding_id)
        historical = self.inspect(fast)
        self.assertEqual((historical["state"], historical["verdict"]), ("STALE", "UNKNOWN"))
        self.assertEqual(historical["settlement"]["state"], "ACCEPTED")
        self.assertNotEqual(historical["settlement"]["recorded_checkpoint"],
                            historical["settlement"]["audit_checkpoint"])
        self.assertEqual(historical["evidence"]["solver"]["reported_verdict"], "PASS")
        self.assertEqual(historical["problems"][0]["code"], "stale_workspace_binding")

    def test_missing_settlement_and_cross_bound_budget_row_do_not_prove_pass(self):
        fixture = self.fixture
        run = fixture.runner(fixture.edit("mixed-inspect", 1)).run_one()
        self.assertEqual(run["verdict"], "PASS")
        path = run["settlement_path"]
        saved = json.loads(path.read_text(encoding="utf-8"))
        path.unlink()
        missing = self.inspect(run)
        self.assertEqual((missing["state"], missing["verdict"]), ("INCOMPLETE", "UNKNOWN"))
        self.assertEqual(missing["problems"][0]["code"], "settlement_missing")
        self.assertIsNotNone(missing["evidence"]["waveform"])
        self.assertEqual(missing["settlement"]["ledger_state"], "RETURNED")
        # The duplicate row in the settlement is not the source of actual cost.
        saved["ledger_row"]["actual"] = 0
        path.write_text(canonical(saved), encoding="utf-8")
        mismatch = self.inspect(run)
        self.assertEqual((mismatch["state"], mismatch["verdict"]), ("MISMATCH", "UNKNOWN"))
        self.assertEqual(mismatch["problems"][0]["code"], "settlement_mismatch")
        self.assertIsNone(mismatch["settlement"]["actual_micros"])

        saved["ledger_row"]["actual"] = None
        path.write_text(canonical(saved), encoding="utf-8")
        run["evidence_path"].unlink()
        unavailable = self.inspect(run)
        self.assertEqual((unavailable["state"], unavailable["verdict"]), ("INCOMPLETE", "UNKNOWN"))
        self.assertEqual(unavailable["problems"][0]["code"], "evidence_missing")

    def test_modified_waveform_bundle_is_not_admitted(self):
        fixture = self.fixture
        run = fixture.runner(fixture.edit("wave-inspect", 1)).run_one()
        path = run["evidence_path"]
        saved = json.loads(path.read_text(encoding="utf-8"))
        saved["evidence"]["solver"]["artifact"]["probe"] = "unrelated-net"
        path.write_text(canonical(saved), encoding="utf-8")
        result = self.inspect(run)
        self.assertEqual((result["state"], result["verdict"]), ("MISMATCH", "UNKNOWN"))
        self.assertEqual(result["problems"][0]["code"], "evidence_mismatch")
        self.assertIsNone(result["evidence"])

    def test_rebound_peak_index_is_rejected_by_cold_rule_recompute(self):
        from forgepcb import circuit_inspect

        fixture = self.fixture
        run = fixture.runner(fixture.edit("proof-rebind-inspect", 1, required_mv=1500)).run_one()
        self.assertEqual((run["state"], run["verdict"]), ("ACCEPTED", "PASS"), run)
        files_before = {p.name: p.read_bytes() for p in fixture.outputs.iterdir()}
        original_audit = fixture.ledger.audit()
        job_id = run["job_id"]
        source_row, = (row for row in original_audit["rows"] if row["operation"] == digest(job_id))
        evidence_name, settlement_name = run["evidence_path"].name, run["settlement_path"].name
        original_evidence = files_before[evidence_name]
        original_settlement = files_before[settlement_name]
        baseline = json.loads(original_evidence)
        basis = baseline["evidence"]
        first_peak = basis["rule_assessment"]["cycles"][0]["peak"]
        times = basis["solver"]["artifact"]["raw"]["time_s"]
        end_s = basis["case"]["period_us"] / 1_000_000
        other_index = next(i for i, at in enumerate(times)
                           if 0 < at <= end_s and i != first_peak["index"])

        def cold_read(folder, *, changed):
            folder.mkdir()
            doc = json.loads(original_evidence)
            saved = json.loads(original_settlement)
            if changed:
                doc["evidence"]["rule_assessment"]["cycles"][0]["peak"]["index"] = other_index
            self.assertEqual(doc["evidence"]["solver"], basis["solver"])
            self.assertEqual(doc["evidence"]["claim"], basis["claim"])

            # Rebuild only the envelope and its independent test ledger.
            queue = doc["queue_receipt"]
            queue["output_hash"] = digest(doc["evidence"])
            proof = f"circuit-execution:{job_id}:{queue['output_hash']}"
            queue["evidence"] = [proof + "#/rule_assessment", proof + "#/solver/artifact/raw"]
            response_hash = digest(queue)
            if changed:
                self.assertNotEqual(response_hash, source_row["response_hash"])
            else:
                self.assertEqual(response_hash, source_row["response_hash"])
            ledger_path = folder / "ledger.sqlite"
            ledger = Ledger.create(ledger_path, fixture.ledger.budget)
            ledger._reserve([source_row])
            ledger._finish(source_row["operation"], source_row["actual"], response_hash)
            audit = ledger.audit()
            settled_row, = audit["rows"]
            saved.update(queue_receipt=queue, queue_response_sha256=response_hash,
                         ledger_row=settled_row, ledger_checkpoint=audit["checkpoint"])

            outputs = folder / "outputs"
            outputs.mkdir()
            (outputs / evidence_name).write_text(canonical(doc), encoding="utf-8")
            (outputs / settlement_name).write_text(canonical(saved), encoding="utf-8")
            before = {p.name: p.read_bytes() for p in outputs.iterdir()}
            cold_ledger = Ledger(ledger_path, fixture.ledger.budget)
            cold_state = fixture.open_workspace().recover()

            reasons = []
            summary = circuit_inspect._evidence_summary

            def capture(*args, **kwargs):
                try:
                    return summary(*args, **kwargs)
                except ValueError as exc:
                    reasons.append(str(exc))
                    raise

            with (
                patch.object(circuit_inspect, "_evidence_summary", side_effect=capture) as inspect,
                patch.object(circuit_spice, "execute",
                             side_effect=AssertionError("read dispatched a solve")) as solve,
            ):
                result = inspect_evidence(cold_state, cold_ledger, outputs, job_id)
            inspect.assert_called_once()
            solve.assert_not_called()
            self.assertEqual(cold_ledger.audit(), audit)
            self.assertEqual({p.name: p.read_bytes() for p in outputs.iterdir()}, before)
            return result, reasons

        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            control, reasons = cold_read(root / "control", changed=False)
            self.assertEqual(reasons, [])
            self.assertEqual((control["state"], control["verdict"]), ("ACCEPTED", "PASS"), control)
            self.assertEqual(control["problems"], [])

            rejected, reasons = cold_read(root / "changed", changed=True)
            self.assertEqual(reasons, ["sample voltage assessment does not match raw samples"])
            self.assertEqual((rejected["state"], rejected["verdict"]), ("MISMATCH", "UNKNOWN"))
            self.assertEqual([p["code"] for p in rejected["problems"]], ["evidence_mismatch"])
            self.assertIsNone(rejected["evidence"])

        self.assertEqual(fixture.ledger.audit(), original_audit)
        self.assertEqual({p.name: p.read_bytes() for p in fixture.outputs.iterdir()}, files_before)

    def test_exact_cost_bound_and_independent_claim_response_digests(self):
        fixture = self.fixture
        runner = fixture.runner(fixture.edit("exact-cost-inspect", 1, required_mv=1500))
        usage = runner._usage
        # Only metering is a deterministic test input. The solver, case and settlement are real.
        with patch.object(runner, "_usage", side_effect=lambda started: replace(usage(started), cost_micros=4)):
            run = runner.run_one()
        self.assertEqual((run["state"], run["verdict"]), ("ACCEPTED", "PASS"), run)
        result = self.inspect(run)
        self.assertEqual((result["state"], result["verdict"]), ("ACCEPTED", "PASS"), result)
        self.assertEqual(result["problems"], [])
        cost = result["settlement"]
        self.assertEqual((cost["cost_state"], cost["actual_micros"], cost["upper_bound_micros"],
                          cost["held_micros"]), ("KNOWN", 4, 4, 4))
        audit = fixture.ledger.audit()
        row, = audit["rows"]
        self.assertEqual((audit["calls"], audit["overrun"], row["actual"]), (1, False, 4))
        before = {path.name: path.read_bytes() for path in fixture.outputs.iterdir()}
        evidence_name, settlement_name = run["evidence_path"].name, run["settlement_path"].name
        original = json.loads(before[evidence_name])
        original_basis = original["evidence"]
        original_claim = canonical(original_basis["claim"])
        self.assertEqual((row["page_hash"], row["response_hash"]),
                         (digest(original_claim), digest(original["queue_receipt"])))

        def cold_read(folder, doc, settlement, ledger_path):
            folder.mkdir()
            (folder / evidence_name).write_text(canonical(doc), encoding="utf-8")
            (folder / settlement_name).write_text(canonical(settlement), encoding="utf-8")
            ledger = Ledger(ledger_path, fixture.ledger.budget)
            retained = ledger.audit()
            with patch.object(circuit_spice, "execute",
                              side_effect=AssertionError("read dispatched a solve")) as solve:
                outcome = inspect_evidence(fixture.open_workspace().recover(), ledger, folder, run["job_id"])
            solve.assert_not_called()
            self.assertEqual(ledger.audit(), retained)
            self.assertEqual((outcome["state"], outcome["verdict"]), ("MISMATCH", "UNKNOWN"))
            self.assertIsNone(outcome["evidence"])
            return outcome

        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            wrong_response = json.loads(before[evidence_name])
            wrong_response["queue_receipt"]["usage"]["elapsed_ms"] += 1
            changed_response = wrong_response["queue_receipt"]
            settlement = json.loads(before[settlement_name])
            settlement.update(queue_receipt=changed_response, queue_response_sha256=digest(changed_response))
            self.assertEqual(wrong_response["evidence"], original_basis)
            self.assertNotEqual(settlement["queue_response_sha256"], row["response_hash"])
            rejected = cold_read(root / "wrong-response", wrong_response, settlement,
                                 fixture.root / "shared.sqlite")
            self.assertEqual([item["code"] for item in rejected["problems"]], ["settlement_mismatch"])

            # Rebind the response and settlement in a separate ledger, retaining the
            # original claim page hash and length. A wrong pin has the same wire size.
            wrong_claim = json.loads(before[evidence_name])
            basis = wrong_claim["evidence"]
            pin = basis["claim"]["workspace_pin"]
            basis["claim"]["workspace_pin"] = ("0" if pin[0] != "0" else "1") + pin[1:]
            changed_claim = canonical(basis["claim"])
            basis["claim_sha256"] = digest(changed_claim)
            self.assertEqual(len(changed_claim.encode("utf-8")), row["wire_bytes"])
            self.assertNotEqual(basis["claim_sha256"], row["page_hash"])
            self.assertEqual(basis["solver"], original_basis["solver"])
            self.assertEqual(basis["rule_assessment"], original_basis["rule_assessment"])
            queue = wrong_claim["queue_receipt"]
            queue["output_hash"] = digest(basis)
            proof = f"circuit-execution:{run['job_id']}:{queue['output_hash']}"
            queue["evidence"] = [proof + "#/rule_assessment", proof + "#/solver/artifact/raw"]
            response_hash = digest(queue)
            rebound_path = root / "response-bound.sqlite"
            rebound = Ledger.create(rebound_path, fixture.ledger.budget)
            rebound._reserve([row])
            rebound._finish(row["operation"], row["actual"], response_hash)
            rebound_audit = rebound.audit()
            rebound_row, = rebound_audit["rows"]
            self.assertEqual((rebound_row["page_hash"], rebound_row["response_hash"]),
                             (row["page_hash"], response_hash))
            settlement = json.loads(before[settlement_name])
            settlement.update(queue_receipt=queue, queue_response_sha256=response_hash,
                              ledger_row=rebound_row, ledger_checkpoint=rebound_audit["checkpoint"])
            rejected = cold_read(root / "wrong-claim", wrong_claim, settlement, rebound_path)
            self.assertEqual([item["code"] for item in rejected["problems"]], ["evidence_mismatch"])
            self.assertEqual(rejected["settlement"]["state"], "ACCEPTED")

        self.assertEqual(fixture.ledger.audit(), audit)
        self.assertEqual({path.name: path.read_bytes() for path in fixture.outputs.iterdir()}, before)

    def test_actual_cost_one_over_bound_blocks_raw_pass_and_relabelled_settlement(self):
        fixture = self.fixture
        runner = fixture.runner(fixture.edit("over-cost-inspect", 1, required_mv=1500))
        usage = runner._usage
        with patch.object(runner, "_usage", side_effect=lambda started: replace(usage(started), cost_micros=5)):
            run = runner.run_one()
        self.assertEqual((run["state"], run["verdict"]), ("budget_exceeded", "UNKNOWN"), run)
        checked = self.inspect(run)
        self.assertEqual((checked["state"], checked["verdict"]), ("budget_exceeded", "UNKNOWN"))
        self.assertEqual(checked["evidence"]["solver"]["reported_verdict"], "PASS")
        self.assertEqual(checked["evidence"]["queue"]["reported_verdict"], "PASS")
        self.assertEqual([item["code"] for item in checked["problems"]], ["settlement_not_accepted"])
        cost = checked["settlement"]
        self.assertEqual((cost["cost_state"], cost["actual_micros"], cost["upper_bound_micros"],
                          cost["held_micros"]), ("KNOWN", 5, 4, 5))
        audit = fixture.ledger.audit()
        self.assertEqual((audit["calls"], audit["overrun"], audit["held_micros"]), (1, True, 5))
        before = {path.name: path.read_bytes() for path in fixture.outputs.iterdir()}

        evidence_name, settlement_name = run["evidence_path"].name, run["settlement_path"].name
        settlement = json.loads(before[settlement_name])
        settlement.update(state="ACCEPTED", verdict="PASS")
        with TemporaryDirectory() as temporary:
            folder = Path(temporary)
            (folder / evidence_name).write_bytes(before[evidence_name])
            (folder / settlement_name).write_text(canonical(settlement), encoding="utf-8")
            ledger = Ledger(fixture.root / "shared.sqlite", fixture.ledger.budget)
            with patch.object(circuit_spice, "execute",
                              side_effect=AssertionError("read dispatched a solve")) as solve:
                rejected = inspect_evidence(fixture.open_workspace().recover(), ledger, folder, run["job_id"])
            solve.assert_not_called()
        self.assertEqual((rejected["state"], rejected["verdict"]), ("MISMATCH", "UNKNOWN"))
        self.assertEqual([item["code"] for item in rejected["problems"]], ["settlement_mismatch"])
        self.assertIsNone(rejected["evidence"])
        self.assertEqual(rejected["settlement"]["actual_micros"], 5)
        self.assertEqual(fixture.ledger.audit(), audit)
        self.assertEqual({path.name: path.read_bytes() for path in fixture.outputs.iterdir()}, before)

    def test_caption_cold_read_shows_only_anchored_original_failure(self):
        from hashlib import sha256

        from forgepcb.source_checks import Source
        from forgepcb.transaction_inputs import Approval, input_digest, review_text

        fixture = self.fixture
        fast = fixture.runner(fixture.edit("fast-archive", 1, required_mv=1500)).run_one()
        slow = fixture.runner(fixture.edit("slow-archive", 100, required_mv=1500)).run_one()
        self.assertEqual((fast["state"], fast["verdict"], slow["state"], slow["verdict"]),
                         ("ACCEPTED", "PASS", "ACCEPTED", "FAIL"), (fast, slow))
        original_finding, = slow["receipt"].findings
        original_state = fixture.open_workspace().recover()
        old_design = original_state["inputs"]["logical"]
        old_task = original_state["task"]
        originals = {entry.name: entry.read_bytes() for entry in fixture.outputs.iterdir()}
        before = fixture.ledger.audit()
        self.assertEqual((before["calls"], len(before["rows"])), (2, 2))

        revision = "reviewed-caption-archive"
        caption = replace(old_design, title="Caption only", revision=revision, stackup=replace(
            old_design.stackup, scope=replace(old_design.stackup.scope, revision=revision)))
        whitelist = ("title",)
        task = replace(old_task, generation=old_task.generation + 1,
                       locks=tuple(row for row in old_task.locks if row[:2] != ("logical", "title")),
                       rules=tuple(sorted(set(old_task.rules) | {("logical", "title")})))
        requirement, _ = next(iter(task.requirements))
        operation, rationale = "caption-archive", "synthetic independent title review"
        decision = review_text(task, old_design, caption, operation_id=operation, requirement_id=requirement,
                               rationale=rationale, whitelist=whitelist)
        source = Source("fixture-review:caption-archive", str(task.generation),
                        sha256(decision.encode("utf-8")).hexdigest())
        self.assertEqual(fixture.store.replace_task(
            replace(task, sources=(*task.sources, (source, decision))), expected=original_state["pin"]),
            {"state": "REBOUND"})
        pending = fixture.store.recover()
        result = fixture.store.commit_logical(
            caption, Approval(pending["pin"], input_digest(caption), operation, requirement,
                              rationale, source, whitelist))
        self.assertEqual(result["state"], "COMMITTED")
        self.assertEqual(tuple(result["impact"]["changed_ids"]), ("title",))
        current = fixture.store.recover()
        self.assertEqual(current["inputs"]["logical"], caption)
        self.assertEqual((caption.circuits, caption.cases, caption.models),
                         (old_design.circuits, old_design.cases, old_design.models))
        current_pin = current["pin"]

        def cold_read(job_id, folder=fixture.outputs, *, workspace=None):
            state = (fixture.open_workspace().recover(expected=current_pin)
                     if workspace is None else workspace.recover())
            ledger = Ledger(fixture.root / "shared.sqlite", fixture.ledger.budget)
            with (patch.object(circuit_spice, "execute", side_effect=AssertionError("read solved")) as solve,
                  patch.object(Ledger, "_reserve", side_effect=AssertionError("read reserved")) as reserve,
                  patch.object(Ledger, "_finish", side_effect=AssertionError("read settled")) as finish):
                inspected = inspect_evidence(state, ledger, folder, job_id)
            for callback in (solve, reserve, finish):
                callback.assert_not_called()
            self.assertEqual(ledger.audit(), before)
            return inspected

        stale_fast = cold_read(fast["job_id"])
        stale_slow = cold_read(slow["job_id"])
        for inspected in (stale_fast, stale_slow):
            self.assertEqual((inspected["state"], inspected["verdict"]), ("STALE", "UNKNOWN"))
            self.assertEqual(inspected["problems"][0]["code"], "stale_workspace_binding")
            self.assertEqual(inspected["evidence"]["findings"], [])
            self.assertNotIn("time_s", canonical(inspected))
            self.assertNotIn("voltage_v", canonical(inspected))
        self.assertNotIn("historical_findings", stale_fast["evidence"])
        self.assertEqual(stale_fast["evidence"]["solver"]["reported_verdict"], "PASS")
        self.assertEqual(stale_slow["settlement"]["state"], "ACCEPTED")
        historical, = stale_slow["evidence"]["historical_findings"]
        self.assertEqual((historical["source_job_id"], historical["source_revision"], historical["finding_id"]),
                         (slow["job_id"], old_design.revision, original_finding.finding_id))
        self.assertEqual((historical["rule"], historical["objects"], historical["expected_ref"]),
                         (original_finding.rule, list(original_finding.objects), original_finding.expected_ref))

        evidence_name, settlement_name = slow["evidence_path"].name, slow["settlement_path"].name
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            other = si2b.CircuitExecutionTests()
            self.addCleanup(other.doCleanups)
            other.setUp()
            other.start()
            other.edit("fast-archive", 1, required_mv=1500)
            other_pin = other.edit("slow-archive", 100, required_mv=1500)
            other_workspace = other.open_workspace()
            unrelated = other_workspace.recover(expected=other_pin)
            self.assertNotEqual(unrelated["origin"], original_state["origin"])
            self.assertEqual(unrelated["task"].project_id, original_state["task"].project_id)
            self.assertEqual(unrelated["task"].generation, old_task.generation)
            self.assertEqual(unrelated["inputs"]["logical"].snapshot(), old_design.snapshot())
            self.assertEqual(other.ledger.audit()["rows"], [])
            alien = cold_read(slow["job_id"], workspace=other_workspace)
            self.assertEqual((alien["state"], alien["verdict"]), ("STALE", "UNKNOWN"))
            self.assertEqual(alien["evidence"]["findings"], [])
            self.assertNotIn("historical_findings", alien["evidence"])

            modified = json.loads(originals[evidence_name])
            modified["evidence"]["solver"]["artifact"]["raw"]["voltage_v"][1] += .01
            samples = canonical(modified).encode("utf-8")
            variants = (
                ("waveform", samples, originals[settlement_name], "MISMATCH", "evidence_mismatch"),
                ("wrong-settlement", originals[evidence_name], originals[fast["settlement_path"].name],
                 "MISMATCH", "settlement_mismatch"),
                ("missing-settlement", originals[evidence_name], None, "INCOMPLETE", "settlement_missing"),
            )
            for label, evidence, settlement, state, problem in variants:
                with self.subTest(label=label):
                    area = root / label
                    area.mkdir()
                    (area / evidence_name).write_bytes(evidence)
                    if settlement is not None:
                        (area / settlement_name).write_bytes(settlement)
                    inspected = cold_read(slow["job_id"], area)
                    self.assertEqual((inspected["state"], inspected["verdict"]), (state, "UNKNOWN"))
                    self.assertEqual([item["code"] for item in inspected["problems"]], [problem])
                    self.assertNotIn("historical_findings", inspected["evidence"] or {})
        self.assertEqual(fixture.ledger.audit(), before)
        self.assertEqual({entry.name: entry.read_bytes() for entry in fixture.outputs.iterdir()}, originals)

    def test_late_nonacceptance_is_preserved_without_promoting_raw_pass(self):
        fixture = self.fixture
        pin = fixture.edit("late-inspect", 1)
        runner = fixture.runner(pin)
        actual = circuit_spice.execute

        def late(*args, **kwargs):
            original = actual(*args, **kwargs)
            previous = fixture.store.recover(expected=pin)["task"]
            fixture.store.replace_task(replace(previous, generation=previous.generation + 1), expected=pin)
            return original

        with patch.object(circuit_spice, "execute", side_effect=late):
            run = runner.run_one()
        self.assertEqual(run["state"], "stale_binding")
        checked = self.inspect(run)
        self.assertEqual((checked["state"], checked["verdict"]), ("stale_binding", "UNKNOWN"), checked)
        self.assertEqual(checked["evidence"]["solver"]["reported_verdict"], "PASS")
        self.assertEqual(checked["evidence"]["findings"], [])

    def test_accepted_solver_timeout_is_unknown_and_keeps_cost_upper_bound(self):
        fixture = self.fixture
        runner = fixture.runner(fixture.edit("timeout-inspect", 1))
        with patch.object(circuit_spice.subprocess, "run", side_effect=TimeoutExpired([], 20)):
            run = runner.run_one()
        checked = self.inspect(run)
        self.assertEqual((checked["state"], checked["verdict"]), ("ACCEPTED", "UNKNOWN"), checked)
        self.assertEqual(checked["settlement"]["gap"], "solver_timeout")
        self.assertEqual(checked["settlement"]["held_micros"], 4)
        self.assertIsNone(checked["evidence"]["waveform"])
        self.assertEqual(checked["evidence"]["findings"], [])


@skipUnless(os.environ.get("FORGEPCB_NGSPICE"), "explicit trusted local ngspice not supplied")
class CircuitInspectSameProbeTests(TestCase):
    def test_two_case_scopes_keep_independent_findings_in_either_cold_read_order(self):
        from contextlib import closing
        import sqlite3

        from forgepcb.circuit_evidence import Case
        from forgepcb.transactions import Workspace
        import test_circuit_issue_scope as scope_fixture
        from test_circuit_issue_scope import CASES, LIMIT_MV, PROBE, RULE_ID, CircuitIssueScopeTests

        def replace_second_case(instance, **changes):
            if isinstance(instance, Case) and instance.id == "dc" and changes.get("id") == "other":
                changes["pulse_high_us"] = instance.pulse_high_us + 4
            return replace(instance, **changes)

        fixture = CircuitIssueScopeTests()
        self.addCleanup(fixture.doCleanups)
        with patch.object(scope_fixture, "replace", side_effect=replace_second_case):
            fixture.setUp()
        records = {}
        for _ in CASES:
            run, basis, finding = fixture.read_failed_run()
            case_object = basis["case_object"]
            self.assertNotIn(case_object, records)
            records[case_object] = (run, basis, finding)
        self.assertEqual(set(records), set(CASES))
        left_case, right_case = (records[name][1]["case"] for name in CASES)
        self.assertEqual({key for key in left_case if left_case[key] != right_case[key]},
                         {"id", "locator", "pulse_high_us"})
        self.assertEqual(right_case["pulse_high_us"] - left_case["pulse_high_us"], 4)

        def independent_cycles(basis):
            raw = basis["solver"]["artifact"]["raw"]
            samples = list(enumerate(zip(raw["time_s"], raw["voltage_v"], strict=True)))
            period = basis["case"]["period_us"]
            cycles = []
            for cycle in range(1, basis["case"]["cycles"] + 1):
                start, end = (cycle - 1) * period, cycle * period
                points = [(idx, time, volts) for idx, (time, volts) in samples
                          if start / 1_000_000 < time <= end / 1_000_000]
                index, time, volts = max(points, key=lambda point: point[2])
                self.assertLess(volts, LIMIT_MV / 1000)
                cycles.append(dict(cycle=cycle, start_us=start, end_us=end,
                                   sample_count=len(points), reached_lower=False,
                                   peak=dict(index=index, time_s=time, voltage_v=volts)))
            return cycles

        expected_cycles = {name: independent_cycles(records[name][1]) for name in CASES}
        left_cycles, right_cycles = (expected_cycles[name] for name in CASES)
        self.assertTrue(any(
            abs(left["peak"]["voltage_v"] - right["peak"]["voltage_v"]) > .010
            for left, right in zip(left_cycles, right_cycles, strict=True)
        ), "case isolation needs observably different raw cycle peaks")

        path = records[CASES[0]][0]["evidence_path"].parent
        database = path.parent / "workspace.sqlite"
        ledger_path = path.parent / "budget.sqlite"
        origin = fixture.runner._workspace.origin
        before = fixture.ledger.audit()
        artifacts_before = {entry.name: entry.read_bytes() for entry in path.iterdir()}
        self.assertEqual((before["calls"], len(before["rows"])), (2, 2))

        def read_in_order(order):
            observed = {}
            for case_object in order:
                run, basis, expected = records[case_object]
                with closing(sqlite3.connect(database)) as db:
                    state = Workspace(db, origin).recover()
                    cold_ledger = Ledger(ledger_path, fixture.ledger.budget)
                    result = inspect_evidence(state, cold_ledger, path, run["job_id"])
                self.assertEqual((result["state"], result["verdict"]), ("ACCEPTED", "FAIL"), result)
                self.assertEqual(result["job_id"], run["job_id"])
                self.assertEqual(result["problems"], [])
                evidence = result["evidence"]
                solve = basis["solver"]
                artifact = solve["artifact"]
                claim = basis["claim"]

                self.assertEqual((evidence["case_object"], evidence["measured_net"]), (case_object, PROBE))
                self.assertEqual((evidence["workspace_pin"], evidence["task_generation"]),
                                 (claim["workspace_pin"], claim["task_generation"]))
                self.assertEqual((evidence["queue"]["scope"], evidence["queue"]["input_hash"]),
                                 (claim["scope"], claim["input_hash"]))
                self.assertEqual((evidence["solver"]["scope"], evidence["solver"]["output_hash"]),
                                 (solve["receipt"]["scope"], digest(solve["report"])))
                self.assertTrue(evidence["solver"]["verified"])
                waveform = evidence["waveform"]
                self.assertEqual((waveform["file"], waveform["run_id"], waveform["sha256"]),
                                 (run["evidence_path"].name, artifact["run"], digest(artifact)))
                self.assertEqual(waveform["probe"], PROBE)
                self.assertEqual(waveform["pointer"], "/evidence/solver/artifact/raw")
                queue_doc = json.loads(artifacts_before[run["evidence_path"].name])["queue_receipt"]
                self.assertEqual((result["settlement"]["state"], result["settlement"]["response_hash"]),
                                 ("ACCEPTED", digest(queue_doc)))

                issue, = evidence["findings"]
                objects = sorted((PROBE, case_object, "project/" + state["task"].project_id,
                                  "rule-scope/" + claim["scope"]))
                rule_code = "CIRCUIT.SAMPLE_VOLTAGE/" + RULE_ID
                cause = "sample_voltage_below_lower_bound"
                self.assertEqual((issue["rule"], issue["cause"], issue["objects"]), (rule_code, cause, objects))
                self.assertEqual(issue["finding_id"], digest([rule_code, objects, basis["case"]["mode"], cause]))
                self.assertEqual(issue["finding_id"], expected.finding_id)
                proof = f"circuit-execution:{run['job_id']}:{digest(basis)}"
                self.assertEqual(issue["expected_ref"], proof + "#/rule")

                self.assertEqual(json.loads(issue["observed"]), dict(
                    source=proof + "#/solver/artifact/raw", lower_mv=LIMIT_MV,
                    failed=expected_cycles[case_object]))
                observed[case_object] = result
            return observed

        with patch.object(circuit_spice, "execute", side_effect=AssertionError("read dispatched a solve")) as solve:
            forward = read_in_order(CASES)
            backward = read_in_order(tuple(reversed(CASES)))
        solve.assert_not_called()
        self.assertEqual(tuple(forward), CASES)
        self.assertEqual(tuple(backward), tuple(reversed(CASES)))
        self.assertEqual(forward, backward)
        left, right = (forward[case_object] for case_object in CASES)
        self.assertNotEqual(left["job_id"], right["job_id"])
        self.assertNotEqual(left["evidence"]["queue"]["scope"], right["evidence"]["queue"]["scope"])
        self.assertNotEqual(left["evidence"]["solver"]["scope"], right["evidence"]["solver"]["scope"])
        self.assertNotEqual(left["evidence"]["waveform"]["run_id"], right["evidence"]["waveform"]["run_id"])
        self.assertNotEqual(left["evidence"]["findings"][0]["finding_id"], right["evidence"]["findings"][0]["finding_id"])
        self.assertEqual(fixture.ledger.audit(), before)
        self.assertEqual({entry.name: entry.read_bytes() for entry in path.iterdir()}, artifacts_before)
