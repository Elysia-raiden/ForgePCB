"""SI2b: real configured Workspace, ledger, runtime originals and fixed local RC solver."""
from dataclasses import asdict, replace
from hashlib import file_digest, sha256
import json
from math import inf, nextafter
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase, skipUnless
from unittest.mock import patch

from forgepcb import circuit_spice
from forgepcb.circuit_execution import CircuitExecution, LocalSolver, _assess_voltage
from forgepcb.circuit_runtime import LocalCircuitRuntime, LocalModelArtifact, RuntimeCapability
from forgepcb.context_ledger import Budget, Ledger
from forgepcb.project import canonical, digest
from forgepcb.source_checks import PinTable
from forgepcb.transaction_inputs import Approval, LogicalDesign, TaskPackage, decode, encode
from forgepcb.transactions import Workspace

from test_circuit_spice import build
from test_configuration_cli import ROOT, _write
from test_logical_cli import CASE, VALIDATOR, _read, prepare_approval, prepare_bootstrap, prepare_review


def prepare_rc_bundle(directory, *, execution):
    """Independent logical RC inputs; seed 2 Ω/1500 nF, then edit R to 1 or 100 Ω."""
    prepare_bootstrap(directory, execution=execution)
    bundle = _read(directory / "bundle.json")
    logical = decode(LogicalDesign, bundle["logical"])
    seeded = build(cap=1500)
    parts = tuple(replace(part, id="load", value=2) if part.id == "series" else part
                  for part in seeded.circuit.parts)
    circuit = replace(seeded.circuit, id="test", parts=parts)
    case = replace(seeded.case, circuit="test", id="dc", mode="run",
                   connections=tuple(("load" if part == "series" else part, pin, net)
                                     for part, pin, net in seeded.case.connections))
    models = tuple(replace(model, modes=("run",)) for model in seeded.models)
    shared = logical.libraries[0].source
    libraries = tuple(PinTable(shared, model.id, "1", "/independent-fixture",
                               ("si2b-extract",), model.id, "synthetic",
                               (("1", "p"), ("2", "n")), True) for model in models)
    logical = replace(logical, circuits=(circuit,), cases=(case,), models=models, libraries=libraries)
    live_sources = {circuit.source, case.source, *(model.source for model in models)}
    bundle["task"]["sources"].extend(
        [asdict(item), item.reference] for item in sorted(live_sources, key=lambda source: source.reference))
    bundle["logical"] = encode(logical)
    _write(directory / "bundle.json", bundle)
    _write(directory / "task.json", bundle["task"])
    return models


class CircuitRuleAssessmentTests(TestCase):
    def test_exact_cutoff_and_actual_sample_ownership(self):
        case = build().case
        edge = case.period_us / 1_000_000
        # The high initial sample belongs to neither cycle. An exactly equal
        # sample just past the first edge qualifies the second cycle only.
        raw = dict(time_s=[0., edge / 2, edge, nextafter(edge, inf), 2 * edge,
                           *(i * case.period_us / 1_000_000 for i in range(3, case.cycles + 1))],
                   voltage_v=[2., 0.1499, 0.14999, 0.15, 0.12, 0.16, 0.16, 0.16])
        observed = _assess_voltage(case, 150, raw, waveform_complete=True,
                                   case_verdict="FAIL", unavailable_reason="")
        self.assertEqual((observed["verdict"], observed["below_lower_cycles"]), ("FAIL", [1]))
        self.assertEqual([row["sample_count"] for row in observed["cycles"]], [2, 2, 1, 1, 1])
        self.assertEqual([row["peak"]["index"] for row in observed["cycles"][:2]], [2, 3])
        self.assertEqual([row["reached_lower"] for row in observed["cycles"]], [False, True, True, True, True])
        # t == edge itself belongs to cycle 1.
        raw["voltage_v"][2] = 0.15
        observed = _assess_voltage(case, 150, raw, waveform_complete=True,
                                   case_verdict="PASS", unavailable_reason="")
        self.assertEqual((observed["verdict"], observed["below_lower_cycles"]), ("PASS", []))

    def test_an_empty_cycle_is_not_negative_evidence(self):
        case = build().case
        raw = dict(time_s=[0., *(i * case.period_us / 1_000_000 for i in range(2, case.cycles + 1))],
                   voltage_v=[2., 0., 0., 0., 0.])
        observed = _assess_voltage(case, 150, raw, waveform_complete=True,
                                   case_verdict="FAIL", unavailable_reason="")
        self.assertEqual((observed["verdict"], observed["missing_cycles"], observed["acquisition_complete"]),
                         ("UNKNOWN", [1], False))


@skipUnless(os.environ.get("FORGEPCB_NGSPICE"), "explicit trusted local ngspice not supplied")
class CircuitExecutionTests(TestCase):
    def setUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.db = self.root / "workspace.sqlite"
        self.origin = self.root / "origin.txt"
        self.inputs, self.outputs = self.root / "originals", self.root / "immutable-evidence"
        self.outputs.mkdir()
        self.runtime_root = self.root / "runtime-files"
        self.runtime_root.mkdir()
        library = Path(os.environ["FORGEPCB_NGSPICE"]).resolve(strict=True)
        with library.open("rb") as stream:
            library_sha = file_digest(stream, "sha256").hexdigest()
        self.solver = LocalSolver(library, library_sha, 400)

    def invoke(self, action, *args):
        child = subprocess.run(
            [sys.executable, "-X", "utf8", "-B", "-m", "forgepcb", "config", action,
             "--db", str(self.db), "--origin", str(self.origin), *map(str, args)],
            cwd=ROOT, capture_output=True, encoding="utf-8", timeout=25)
        self.assertEqual(child.returncode, 0, (child.stdout, child.stderr))
        return json.loads(child.stdout)

    def start(self, *, execution="AUTO", max_calls=4, max_cost_micros=40):
        models = prepare_rc_bundle(self.inputs, execution=execution)
        base = self.invoke("init", "--bundle", self.inputs / "bundle.json")
        draft = self.inputs / "ready.json"
        preview = self.invoke("preview", "--draft", draft)
        self.invoke("confirm", "--draft", draft, "--pin", base["pin"],
                    "--preview-digest", preview["preview_digest"], "--operation-id", "rc-si1",
                    "--actor", "synthetic-fixture")
        self.task_original = self.inputs / "task.json"
        self.ledger = Ledger.create(self.root / "shared.sqlite", Budget("demo", "local-RC", max_calls,
                                                                       100_000, 0, max_cost_micros))
        registered = []
        for model in models:
            filename = Path(model.id + ".original")
            (self.runtime_root / filename).write_bytes(model.source.reference.encode("utf-8"))
            registered.append(LocalModelArtifact(model.id, model.source.reference, model.source.revision, filename))

        def observe_scope(scope):
            if (scope.project, scope.domain, scope.mode, scope.check_id, scope.checker_version,
                    scope.owner, scope.model_ids) != ("demo", "logical", "run", VALIDATOR,
                                                      "r09a:1", "fixture-owner", ("c", "d", "r")):
                return None
            return RuntimeCapability(scope, 1, "available")

        self.runtime = LocalCircuitRuntime("demo", self.runtime_root, observe_scope, models=tuple(registered))
        self.store = self.open_workspace()

    def open_workspace(self):
        db = sqlite3.connect(self.db)
        self.addCleanup(db.close)
        return Workspace(db, self.origin.read_text(encoding="ascii").strip())

    def edit(self, label, resistance, *, required_mv=None):
        prior = self.invoke("show")
        output = self.invoke("show", "--pin", prior["pin"], "--include-logical")
        shown = self.root / (label + "-pinned.json")
        _write(shown, output)
        directory = self.root / label
        _, template = prepare_review(self.task_original, shown, directory, operation=label,
                                     resistance=resistance)
        self.task_original = directory / "task.json"
        if required_mv is not None:
            # An independent amended catalog, not a forged result or modified claim.
            document = _read(self.task_original)
            for origin, raw in document["sources"]:
                if origin["reference"] == "forgepcb.configuration-plan":
                    plan = json.loads(raw)
                    rule, = (entry for entry in plan["rules"] if entry["validator"] == VALIDATOR)
                    rule["interval"]["lower"] = required_mv
                    plan["catalog_sha256"] = digest([plan["rules"], []])
                    revised = canonical(plan)
                    origin["sha256"] = sha256(revised.encode("utf-8")).hexdigest()
                    document["sources"] = [[o, revised if o is origin else value]
                                           for o, value in document["sources"]]
                    break
            _write(self.task_original, document)
        task = decode(TaskPackage, _read(self.task_original))
        self.assertEqual(self.store.replace_task(task, expected=prior["pin"]), {"state": "REBOUND"})
        intermediate = self.store.recover()
        approval = directory / "approval.json"
        prepare_approval(template, intermediate["pin"], approval)
        committed = self.store.commit_logical(decode(LogicalDesign, _read(directory / "target.json")),
                                              decode(Approval, _read(approval)))
        self.assertEqual(committed["state"], "COMMITTED")
        return self.store.recover()["pin"]

    def runner(self, expected):
        cold = self.open_workspace()
        return CircuitExecution(cold, self.ledger, lambda: "independent:synthetic-RC-scene",
                                runtime=self.runtime, solver=self.solver, artifacts=self.outputs,
                                expected=expected)

    def check_record(self, run, verdict, pin, *, case_verdict=None):
        self.assertEqual((run["state"], run["verdict"]), ("ACCEPTED", verdict), run)
        persisted = _read(run["evidence_path"])
        report, queue_receipt = persisted["evidence"], persisted["queue_receipt"]
        direct = report["solver"]["receipt"]
        wave = report["solver"]["artifact"]
        self.assertEqual((direct["verdict"], queue_receipt["verdict"]), (case_verdict or verdict, verdict))
        self.assertEqual(report["rule_assessment"]["verdict"], verdict)
        self.assertEqual(report["claim"]["workspace_pin"], pin)
        self.assertEqual((report["case_object"], report["measured_net"]), (CASE, "sense"))
        self.assertEqual(direct["scope"], "test/dc")
        self.assertEqual(queue_receipt["scope"], report["claim"]["scope"])
        self.assertNotEqual(direct["scope"], queue_receipt["scope"])
        self.assertEqual(direct["input_hash"], wave["input_hash"])
        self.assertEqual(queue_receipt["input_hash"], report["claim"]["input_hash"])
        self.assertNotEqual(direct["input_hash"], queue_receipt["input_hash"])
        self.assertEqual(direct["output_hash"], digest(report["solver"]["report"]))
        self.assertEqual(queue_receipt["output_hash"], digest(report))
        self.assertEqual(report["solver"]["report"]["observation"]["sha256"], digest(wave))
        self.assertEqual(report["solver"]["library_sha256"], self.solver.sha256)
        self.assertEqual([(row["model_id"], row["state"]) for row in report["runtime"]["models"]],
                         [("c", "available"), ("d", "available"), ("r", "available")])
        ledger_row, = [row for row in self.ledger.audit()["rows"] if row["operation"] == digest(run["job_id"])]
        self.assertEqual((ledger_row["state"], ledger_row["page_hash"], ledger_row["response_hash"],
                          ledger_row["actual"], ledger_row["upper_bound"]),
                         ("RETURNED", report["claim_sha256"], digest(asdict(run["receipt"])), None, 4))
        settled = _read(run["settlement_path"])
        self.assertEqual((settled["state"], settled["verdict"], settled["ledger_row"],
                          settled["evidence_file"]),
                         ("ACCEPTED", verdict, ledger_row, run["evidence_path"].name))
        return report, wave["raw"]

    def test_same_disk_workspace_fast_slow_real_rc_settle_and_pin_both_originals(self):
        self.start()
        fast_pin = self.edit("fast", 1, required_mv=1500)
        runner = self.runner(fast_pin)
        first = runner.run_one()
        fast, wave_fast = self.check_record(first, "PASS", fast_pin)
        self.assertEqual(runner.run_one()["state"], "NO_CLAIM")
        slow_pin = self.edit("slow", 100, required_mv=1500)
        second = runner.run_one()
        slow, wave_slow = self.check_record(second, "FAIL", slow_pin)
        self.assertNotEqual(fast["solver"]["artifact"]["run"], slow["solver"]["artifact"]["run"])
        self.assertNotEqual(fast["solver"]["receipt"]["input_hash"], slow["solver"]["receipt"]["input_hash"])
        self.assertEqual((fast["claim"]["task_generation"], slow["claim"]["task_generation"]), (4, 6))
        # Independent rough RC bounds at the first high plateau: tau=1.5 us
        # vs 150 us. The raw observation must independently agree with both.
        nearest = lambda wave: min(zip(wave["time_s"], wave["voltage_v"]),
                                   key=lambda row: abs(row[0] - 50e-6))[1]
        self.assertGreater(nearest(wave_fast), 1.99)
        self.assertLess(nearest(wave_slow), 1.52)
        # This assertion reconstructs each raw-sample maximum independently of
        # the adapter's evaluator, including the actual end-edge convention.
        period = slow["case"]["period_us"]
        maxima = [max(value for point, value in zip(wave_slow["time_s"], wave_slow["voltage_v"], strict=True)
                      if i * period / 1e6 < point <= (i + 1) * period / 1e6)
                  for i in range(slow["case"]["cycles"])]
        self.assertTrue(all(value < 1.5 for value in maxima))
        self.assertEqual([cycle["peak"]["voltage_v"] for cycle in slow["rule_assessment"]["cycles"]], maxima)
        self.assertEqual(slow["rule_assessment"]["below_lower_cycles"], [1, 2, 3, 4, 5])
        finding, = second["receipt"].findings
        self.assertEqual(finding.rule, "CIRCUIT.SAMPLE_VOLTAGE/" + slow["rule"]["rule_id"])
        self.assertEqual(set(finding.objects), {"sense", CASE, "project/demo", "rule-scope/" + slow["rule"]["scope"]})
        self.assertEqual(slow["solver"]["receipt"]["findings"][0]["objects"], ["sense"])
        observed = json.loads(finding.observed)
        self.assertEqual([row["peak"]["voltage_v"] for row in observed["failed"]], maxima)
        self.assertEqual(self.ledger.audit()["calls"], 2)
        self.assertEqual(self.ledger.audit()["held_micros"], 8)

    def test_weak_lower_bound_meets_every_cycle_but_case_failure_stays_unknown(self):
        self.start()
        pin = self.edit("weak-lower", 100, required_mv=20)
        result = self.runner(pin).run_one()
        saved, raw = self.check_record(result, "UNKNOWN", pin, case_verdict="FAIL")
        rule = saved["rule_assessment"]
        self.assertEqual(result["gap"], "case_failed_without_rule_violation")
        self.assertEqual(result["receipt"].findings, ())
        self.assertEqual(rule["below_lower_cycles"], [])
        self.assertEqual(rule["missing_cycles"], [])
        self.assertEqual(saved["solver"]["receipt"]["findings"][0]["objects"], ["sense"])
        for i in range(saved["case"]["cycles"]):
            self.assertTrue(any(i / 10_000 < at <= (i + 1) / 10_000 and value >= 0.020
                                for at, value in zip(raw["time_s"], raw["voltage_v"], strict=True)))

    def test_budget_wait_does_not_start_solver(self):
        self.start(max_cost_micros=3)
        pin = self.edit("denied", 1)
        runner = self.runner(pin)
        with patch("forgepcb.circuit_spice.execute", side_effect=AssertionError("unexpected solve")) as solve:
            self.assertEqual(runner.run_one()["state"], "NO_CLAIM")
            solve.assert_not_called()
        self.assertEqual(self.ledger.audit()["calls"], 0)
        self.assertEqual(list(self.outputs.iterdir()), [])

    def test_consecutive_submissions_before_any_claim_solve_only_latest(self):
        self.start()
        pending_pin = self.edit("unclaimed-fast", 1)
        runner = self.runner(pending_pin)
        self.assertEqual(self.ledger.audit()["calls"], 0)
        latest_pin = self.edit("current-slow", 100, required_mv=1500)
        result = runner.run_one()
        saved, _ = self.check_record(result, "FAIL", latest_pin)
        self.assertEqual(saved["claim"]["task_generation"], 6)
        self.assertEqual(runner.run_one()["state"], "NO_CLAIM")
        self.assertEqual(self.ledger.audit()["calls"], 1)

    def test_drifted_runtime_original_with_budget_cannot_reach_solver(self):
        self.start()
        pin = self.edit("original-drift", 1)
        runner = self.runner(pin)
        (self.runtime_root / "c.original").write_bytes(b"independently replaced bytes")
        with patch("forgepcb.circuit_spice.execute", side_effect=AssertionError("unexpected solve")) as solve:
            self.assertEqual(runner.run_one()["state"], "NO_CLAIM")
            solve.assert_not_called()
        self.assertEqual(self.ledger.audit()["calls"], 0)
        self.assertEqual(list(self.outputs.iterdir()), [])

    def test_case_pass_cannot_satisfy_a_stronger_catalog_voltage_rule(self):
        self.start()
        pin = self.edit("unproved-five-volts", 1, required_mv=5000)
        runner = self.runner(pin)
        with patch("forgepcb.circuit_spice.execute", side_effect=AssertionError("unsupported rule reached solver")) as solve:
            result = runner.run_one()
            solve.assert_not_called()
        self.assertEqual((result["verdict"], result["gap"], result["evidence_path"]),
                         ("UNKNOWN", "circuit_rule_not_covered_by_case", None))
        settlement = _read(result["settlement_path"])
        self.assertEqual(settlement["ledger_row"]["state"], "RETURNED")

    def test_disabled_policy_no_claim_and_zero_budget_reservation(self):
        self.start(execution="DISABLED")
        pin = self.edit("disabled", 1)
        runner = self.runner(pin)
        with patch("forgepcb.circuit_spice.execute", side_effect=AssertionError("unexpected solve")) as solve:
            self.assertEqual(runner.run_one()["state"], "NO_CLAIM")
            solve.assert_not_called()
        self.assertEqual(self.ledger.audit()["calls"], 0)

    def test_late_original_is_retained_and_settled_but_never_admitted(self):
        self.start()
        pin = self.edit("late", 1)
        runner = self.runner(pin)
        real_solver = circuit_spice.execute

        def supersede(*args, **kwargs):
            actual = real_solver(*args, **kwargs)
            frozen = self.store.recover(expected=pin)
            task = frozen["task"]
            self.store.replace_task(replace(task, generation=task.generation + 1), expected=pin)
            return actual

        with patch("forgepcb.circuit_spice.execute", side_effect=supersede):
            late = runner.run_one()
        self.assertNotEqual(late["state"], "ACCEPTED")
        self.assertEqual(late["verdict"], "UNKNOWN")
        self.assertEqual(_read(late["evidence_path"])["evidence"]["solver"]["receipt"]["verdict"], "PASS")
        settlement = _read(late["settlement_path"])
        self.assertEqual((settlement["state"], settlement["verdict"]), (late["state"], "UNKNOWN"))
        row, = self.ledger.audit()["rows"]
        self.assertEqual((row["state"], row["actual"]), ("RETURNED", None))

    def test_waveform_scope_mismatch_keeps_original_but_cannot_pass(self):
        self.start()
        pin = self.edit("bad-probe", 1)
        runner = self.runner(pin)
        real_solver = circuit_spice.execute

        def wrong_probe(*args, **kwargs):
            actual = real_solver(*args, **kwargs)
            return actual | {"artifact": actual["artifact"] | {"probe": "other"}}

        with patch("forgepcb.circuit_spice.execute", side_effect=wrong_probe):
            returned = runner.run_one()
        self.assertEqual((returned["verdict"], returned["receipt"].execution, returned["gap"]),
                         ("UNKNOWN", "ERROR", "solver_result_unverified"))
        originals = _read(returned["evidence_path"])["evidence"]["solver"]
        self.assertEqual((originals["verified"], originals["receipt"]["verdict"]), (False, "PASS"))

    def test_solver_timeout_settles_unknown_and_preserves_budget_bound(self):
        self.start()
        pin = self.edit("timeout", 1)
        runner = self.runner(pin)
        with patch("forgepcb.circuit_spice.subprocess.run", side_effect=subprocess.TimeoutExpired([], 20)):
            returned = runner.run_one()
        self.assertEqual((returned["verdict"], returned["receipt"].execution, returned["gap"]),
                         ("UNKNOWN", "ERROR", "solver_timeout"))
        originals = _read(returned["evidence_path"])["evidence"]["solver"]
        self.assertIsNone(originals["artifact"])
        row, = self.ledger.audit()["rows"]
        self.assertEqual((row["state"], row["actual"], self.ledger.audit()["held_micros"]),
                         ("RETURNED", None, 4))

    def test_ledger_audit_failure_after_finish_does_not_retry_or_claim_a_settlement_file(self):
        self.start()
        pin = self.edit("audit-after-finish", 1)
        runner = self.runner(pin)
        actual_finish, actual_audit = runner.service.finish, self.ledger.audit
        finished = False

        def finish(*args):
            nonlocal finished
            disposition = actual_finish(*args)
            finished = True
            return disposition

        def audit():
            if finished:
                raise sqlite3.OperationalError("synthetic audit failure")
            return actual_audit()

        with (patch.object(runner.service, "finish", side_effect=finish) as prior_finish,
              patch.object(self.ledger, "audit", side_effect=audit)):
            result = runner.run_one()
            prior_finish.assert_called_once()
        self.assertEqual((result["state"], result["verdict"], result["settlement_path"]),
                         ("ACCEPTED", "PASS", None))
        self.assertTrue(result["evidence_path"].is_file())
        self.assertEqual(self.ledger.audit()["calls"], 1)
