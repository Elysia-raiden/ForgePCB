"""Real SI2b case-scoped finding delivery, with independent RC limits and originals."""

from dataclasses import asdict, replace
from hashlib import file_digest, sha256
import os
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from unittest import TestCase, skipUnless
from unittest.mock import patch

from forgepcb import circuit_spice
from forgepcb.circuit_execution import CircuitExecution, LocalSolver
from forgepcb.circuit_runtime import LocalCircuitRuntime, LocalModelArtifact, RuntimeCapability
from forgepcb.configuration_verification import PLAN_FORMAT, PLAN_REFERENCE
from forgepcb.configuration_workflow import evaluate
from forgepcb.context_ledger import Budget, Ledger
from forgepcb.project import canonical, digest
from forgepcb.rules import Interval, Rule, Selector
from forgepcb.source_checks import Source
from forgepcb.transaction_inputs import LogicalDesign, TaskPackage, decode
from forgepcb.transactions import Workspace

from test_circuit_execution import prepare_rc_bundle
from test_logical_cli import VALIDATOR, _read


CASES = ("case/test/dc", "case/test/other")
PROBE = "sense"
RULE_ID = "independent-rc-lower"
LIMIT_MV = 1500


@skipUnless(os.environ.get("FORGEPCB_NGSPICE"), "explicit trusted local ngspice not supplied")
class CircuitIssueScopeTests(TestCase):
    def setUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        root = Path(scratch.name)
        inputs = root / "independent-input"
        models = prepare_rc_bundle(inputs, execution="AUTO")
        bundle = _read(inputs / "bundle.json")
        task = decode(TaskPackage, bundle["task"])
        logical = decode(LogicalDesign, bundle["logical"])
        circuit, = logical.circuits
        case, = logical.cases
        # Same physical probe and identical RC setup, but two independently named case scopes.
        # Settled pulse peak is below 1 V: tau=150 us, high=40 us, period=100 us, drive=2 V.
        circuit = replace(circuit, parts=tuple(
            replace(part, value=100) if part.id == "load" else part for part in circuit.parts))
        logical = replace(logical, circuits=(circuit,), cases=(case, replace(case, id="other", locator="/other")))
        self.assertLessEqual(LIMIT_MV, case.high_mv)
        self.assertEqual(case.measure, PROBE)
        catalog = [asdict(entry) for entry in (
            Rule(RULE_ID, "1", "fixture:independent-voltage-floor", Selector(roles=("circuit_case",), objects=CASES),
                 ("run",), "logical", "sample_voltage", "mV", Interval(LIMIT_MV, None),
                 VALIDATOR, "r09a:1", hard=False),
            Rule("manual-timing", "1", "fixture:manual-only", Selector(objects=("channel/link",)),
                 ("run",), "logical", "width", "nm", Interval(120, None), "timing", "1",
                 required_inputs=("stackup",)),
        )]
        policy, = (item for item, _ in task.sources if item.reference == "forgepcb.configuration-policy")
        planning = canonical(dict(
            format=PLAN_FORMAT, project_id=task.project_id, domain="logical", mode="run", generation=2,
            policy=asdict(policy), rules=catalog, catalog_sha256=digest([catalog, []]),
            execution={key: dict(owner="fixture-owner", priority=1, budget_micros=9, estimate_micros=4)
                       for key in (VALIDATOR, "timing")}, budget=dict(max_calls=2, max_cost_micros=9)))
        source = Source(PLAN_REFERENCE, "independent-case-scopes", sha256(planning.encode("utf-8")).hexdigest())
        task = replace(task, sources=task.sources + ((source, planning),))
        database = root / "workspace.sqlite"
        db = sqlite3.connect(database)
        self.addCleanup(db.close)
        store = Workspace.create(db, task, logical=logical)
        draft = _read(inputs / "ready.json")
        trial = evaluate(task, logical, draft)
        store.confirm_configuration(draft, pin=store.recover()["pin"], operation_id="two-case-confirm",
                                    actor="fixture", preview_digest=trial["preview_digest"])

        library = Path(os.environ["FORGEPCB_NGSPICE"]).resolve(strict=True)
        with library.open("rb") as stream:
            self.library_sha256 = file_digest(stream, "sha256").hexdigest()
        artifacts, runtime_root = root / "evidence", root / "runtime"
        artifacts.mkdir()
        runtime_root.mkdir()
        registered = []
        for model in models:
            name = Path(model.id + ".original")
            (runtime_root / name).write_bytes(model.source.reference.encode("utf-8"))
            registered.append(LocalModelArtifact(model.id, model.source.reference, model.source.revision, name))

        def capability(scope):
            if (scope.project, scope.domain, scope.check_id, scope.checker_version, scope.model_ids) == (
                    "demo", "logical", VALIDATOR, "r09a:1", ("c", "d", "r")):
                return RuntimeCapability(scope, 1, "available")
            return None

        runtime = LocalCircuitRuntime("demo", runtime_root, capability, models=tuple(registered))
        self.ledger = Ledger.create(root / "budget.sqlite", Budget("demo", "two-case", 4, 100_000, 0, 20))
        cold_db = sqlite3.connect(database)
        self.addCleanup(cold_db.close)
        self.pin = store.recover()["pin"]
        self.runner = CircuitExecution(
            Workspace(cold_db, store.origin), self.ledger, lambda: "fixture:same-RC",
            runtime=runtime, solver=LocalSolver(library, self.library_sha256, 400), artifacts=artifacts,
            expected=self.pin)

    def read_failed_run(self, scope=None):
        if scope is None:
            # Older readback fixtures ask this test helper for the next original.
            # The helper chooses the fixture case; production still takes an explicit scope.
            selected = min((job for job in self.runner.service.jobs if job.state == "QUEUED"),
                           key=lambda job: job.request.key)
            scope = selected.request.binding.scope
        run = self.runner.run_one(scope=scope, expected_pin=self.pin)
        self.assertEqual((run["state"], run["verdict"]), ("ACCEPTED", "FAIL"), run)
        saved = _read(run["evidence_path"])
        basis, queue = saved["evidence"], saved["queue_receipt"]
        solver = basis["solver"]
        artifact, raw = solver["artifact"], solver["receipt"]
        self.assertTrue(solver["verified"])
        self.assertEqual((solver["version"], solver["library_sha256"]), (circuit_spice.VERSION, self.library_sha256))
        self.assertEqual((basis["case_object"], basis["measured_net"]), ("case/" + raw["scope"], PROBE))
        self.assertEqual((basis["rule"]["rule_id"], basis["rule"]["interval"]), (RULE_ID, {"lower": LIMIT_MV, "upper": None}))
        self.assertEqual((basis["claim"]["workspace_pin"], basis["claim"]["task_generation"]), (self.pin, 2))
        self.assertEqual((raw["verdict"], raw["findings"][0]["objects"]), ("FAIL", [PROBE]))
        self.assertEqual((raw["findings"][0]["rule"], raw["findings"][0]["cause"]),
                         ("CIRCUIT.SAMPLED_CYCLE", "unexpected_edges"))
        self.assertEqual(raw["input_hash"], artifact["input_hash"])
        self.assertEqual(raw["output_hash"], digest(solver["report"]))
        self.assertEqual(solver["report"]["observation"]["sha256"], digest(artifact))
        self.assertEqual((queue["scope"], queue["input_hash"]), (basis["claim"]["scope"], basis["claim"]["input_hash"]))
        self.assertEqual(queue["output_hash"], digest(basis))
        self.assertNotEqual(raw["input_hash"], queue["input_hash"])
        self.assertNotEqual(raw["scope"], queue["scope"])

        wave = artifact["raw"]
        self.assertGreater(len(wave["time_s"]), 200)
        self.assertEqual(len(wave["time_s"]), len(wave["voltage_v"]))
        self.assertTrue(all(a < b for a, b in zip(wave["time_s"], wave["time_s"][1:])))
        self.assertAlmostEqual(wave["time_s"][-1], 500e-6, delta=1e-8)
        peak_v = max(wave["voltage_v"])
        self.assertGreater(peak_v, 0.80)  # a real response, not a flat missing-data sentinel
        self.assertLess(peak_v, 1.10)
        self.assertLess(peak_v * 1000, LIMIT_MV)

        settled = _read(run["settlement_path"])
        ledger_row, = (row for row in self.ledger.audit()["rows"] if row["operation"] == digest(run["job_id"]))
        self.assertEqual(settled["ledger_row"], ledger_row)
        self.assertEqual((ledger_row["state"], ledger_row["page_hash"], ledger_row["response_hash"]),
                         ("RETURNED", basis["claim_sha256"], digest(queue)))
        finding, = run["receipt"].findings
        self.assertEqual(queue["findings"][0], asdict(finding) | {"objects": list(finding.objects)})
        return run, basis, finding

    def test_unscoped_run_refuses_even_when_only_one_of_two_scopes_is_ready(self):
        first, second = sorted(self.runner.service.jobs, key=lambda job: job.request.key)
        pinned = first.request.binding.scope
        unavailable = second.request.binding.scope
        original_capability = self.runner._runtime._probe

        def readback(scope):
            if scope.scope == unavailable:
                return RuntimeCapability(scope, 2, "revoked")
            return original_capability(scope)

        before = self.ledger.audit()
        with patch.object(self.runner._runtime, "_probe", side_effect=readback):
            state = self.runner.service.sync(expected=self.pin)
            self.assertEqual({row.request.binding.scope: row.state for row in state["jobs"]},
                             {pinned: "QUEUED", unavailable: "WAITING"})
            with patch.object(circuit_spice, "execute", side_effect=AssertionError("ambiguous claim")) as solve:
                self.assertEqual(self.runner.run_one()["state"], "NO_CLAIM")
                self.assertEqual(self.runner.run_one(scope=unavailable, expected_pin=self.pin)["state"],
                                 "NO_CLAIM")
            solve.assert_not_called()
            self.assertEqual((self.ledger.audit(), self.runner.service.notifications), (before, ()))
            run, basis, _ = self.read_failed_run(pinned)
        self.assertEqual((run["job_id"], basis["claim"]["scope"]), (first.job_id, pinned))
        self.assertEqual(self.ledger.audit()["calls"], 1)

    def test_same_probe_two_rule_scopes_open_two_independent_issues_and_retry_does_not_duplicate(self):
        jobs = sorted(self.runner.service.jobs, key=lambda job: job.request.key)
        self.assertEqual([job.state for job in jobs], ["QUEUED", "QUEUED"])
        before = self.ledger.audit()
        with patch.object(circuit_spice, "execute", side_effect=AssertionError("ambiguous claim")) as solve:
            self.assertEqual(self.runner.run_one()["state"], "NO_CLAIM")
        solve.assert_not_called()
        self.assertEqual((self.ledger.audit(), self.runner.service.notifications), (before, ()))
        # Invert the global priority order: scope selection decides the actual dequeue.
        preferred, selected = (job.request.binding.scope for job in jobs)
        first, left, left_issue = self.read_failed_run(selected)
        self.assertEqual((left["claim"]["scope"], first["job_id"]), (selected, jobs[1].job_id))
        self.assertEqual(self.runner.service.get(jobs[0].job_id).state, "QUEUED")
        second, right, right_issue = self.read_failed_run(preferred)
        self.assertEqual(second["job_id"], jobs[0].job_id)
        self.assertEqual({left["case_object"], right["case_object"]}, set(CASES))
        self.assertEqual(left["claim"]["revision"], right["claim"]["revision"])
        self.assertNotEqual(left["claim"]["scope"], right["claim"]["scope"])
        self.assertNotEqual(left["claim"]["input_hash"], right["claim"]["input_hash"])
        self.assertNotEqual(left["solver"]["receipt"]["input_hash"], right["solver"]["receipt"]["input_hash"])
        self.assertNotEqual(left["solver"]["artifact"]["run"], right["solver"]["artifact"]["run"])
        self.assertNotEqual(first["job_id"], second["job_id"])
        notifications = self.runner.service.notifications
        scoped_ids = {left_issue.finding_id, right_issue.finding_id}
        self.assertEqual((len(scoped_ids), len(notifications)), (2, 2),
                         (left["case_object"], right["case_object"], scoped_ids, notifications))
        for basis, issue in ((left, left_issue), (right, right_issue)):
            self.assertIn(PROBE, issue.objects)
            self.assertIn(basis["case_object"], issue.objects)
            self.assertIn("rule-scope/" + basis["claim"]["scope"], issue.objects)
        self.assertEqual([(row["event"], row["finding_id"]) for row in notifications],
                         [("open", left_issue.finding_id), ("open", right_issue.finding_id)])
        self.assertEqual(self.runner.run_one()["state"], "NO_CLAIM")

        retried = self.runner.service.retry(first["job_id"])
        third, retry, repeated = self.read_failed_run(selected)
        self.assertEqual(third["job_id"], retried.job_id)
        self.assertNotEqual(third["job_id"], first["job_id"])
        self.assertEqual(retry["claim"]["scope"], left["claim"]["scope"])
        self.assertEqual(retry["claim"]["input_hash"], left["claim"]["input_hash"])
        self.assertEqual(retry["solver"]["receipt"]["input_hash"], left["solver"]["receipt"]["input_hash"])
        self.assertNotEqual(retry["claim_sha256"], left["claim_sha256"])
        self.assertNotEqual(retry["solver"]["artifact"]["run"], left["solver"]["artifact"]["run"])
        self.assertEqual(repeated.finding_id, left_issue.finding_id)
        self.assertEqual(self.runner.service.notifications, notifications)
        self.assertEqual((self.ledger.audit()["calls"], self.ledger.audit()["held_micros"]), (3, 12))
