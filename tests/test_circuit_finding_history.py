"""Isolated SI3-D2 candidate: authentic same-Workspace RC originals, controller-owned cut."""
from copy import deepcopy
from dataclasses import asdict, replace
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
from unittest import TestCase, skipUnless
from unittest.mock import patch

from forgepcb import circuit_spice
from forgepcb.circuit_execution import CircuitExecution
from forgepcb.circuit_finding_history import FORMAT
from forgepcb.project import canonical, digest
from forgepcb.source_checks import Source
from forgepcb.transaction_inputs import Approval, input_digest, review_text

import test_circuit_issue_scope as scopes
from test_circuit_issue_scope import CASES
from test_configuration_cli import ROOT
from test_logical_cli import ALLOWED, REQUIREMENT


_COLD = r"""
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import sys
from unittest.mock import patch

from forgepcb import circuit_spice
from forgepcb.circuit_finding_history import Authority, read_history
from forgepcb.context_ledger import Budget, Ledger
from forgepcb.project import canonical
from forgepcb.transactions import Workspace

db, budget_db, directory, index, budget, pin = sys.argv[1:]
authority = Authority(**json.loads(pin))
with (closing(sqlite3.connect(Path(db).as_uri() + "?mode=ro", uri=True)) as connection,
      patch.object(circuit_spice, "execute", side_effect=AssertionError("cold read solved")) as solve,
      patch.object(Ledger, "_reserve", side_effect=AssertionError("cold read reserved")) as reserve,
      patch.object(Ledger, "_finish", side_effect=AssertionError("cold read settled")) as finish):
    workspace = Workspace(connection, authority.origin)
    # Use the actual Ledger audit implementation with a physically read-only connection.
    ledger = Ledger.__new__(Ledger)
    ledger.budget = Budget(**json.loads(budget))
    ledger._uri = Path(budget_db).as_uri() + "?mode=ro"
    result = read_history(workspace, ledger, Path(directory), Path(index), authority=authority)
    for hook in (solve, reserve, finish):
        hook.assert_not_called()
    print(canonical(result))
"""


@skipUnless(os.environ.get("FORGEPCB_NGSPICE"), "explicit trusted local ngspice not supplied")
class ColdCircuitFindingHistoryTests(TestCase):
    def setUp(self):
        fixture = scopes.CircuitIssueScopeTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.fixture = fixture
        self.runner = fixture.runner
        self.workspace = self.runner._workspace
        self.ledger = fixture.ledger
        self.artifacts = self.runner._artifacts
        self.root = self.artifacts.parent
        self.records = []
        self.serial = 0

    def repair(self, label, resistance, *, prior):
        state = self.workspace.recover(expected=prior)
        before, task = state["inputs"]["logical"], state["task"]
        confirmed = state["configuration_confirmation"]
        circuit, = before.circuits
        revision = "cold-repair-" + label
        circuit = replace(circuit, parts=tuple(
            replace(part, value=resistance) if part.id == "load" else part for part in circuit.parts))
        after = replace(before, revision=revision, circuits=(circuit,), stackup=replace(
            before.stackup, scope=replace(before.stackup.scope, revision=revision)))
        previous, = (pair for pair in task.sources if pair[0].reference == "forgepcb.configuration-plan")
        prior_plan = json.loads(previous[1])
        library = next(source for source, _ in task.sources
                       if source.reference == confirmed["configuration"]["library"]["reference"])
        new_plan = canonical(prior_plan | dict(
            revision=revision, generation=task.generation + 2, library=asdict(library),
            confirmation_event=confirmed["event"]["event_id"],
            configuration_sha256=digest(confirmed["configuration"]),
            locks={k: row["instance"] for k, row in confirmed["configuration"]["locks"].items()}))
        plan_source = Source(previous[0].reference, label, sha256(new_plan.encode()).hexdigest())
        review_task = replace(task, generation=task.generation + 1, requirements=((REQUIREMENT, "fixture repair"),),
                              rules=tuple(("logical", key) for key in ALLOWED),
                              sources=tuple(p for p in task.sources if p != previous) + ((plan_source, new_plan),))
        rationale = "independent synthetic RC repair " + str(resistance)
        review = review_text(review_task, before, after, operation_id=label, requirement_id=REQUIREMENT,
                             rationale=rationale, whitelist=ALLOWED)
        review_source = Source("fixture-review:" + label, label, sha256(review.encode()).hexdigest())
        review_task = replace(review_task, sources=review_task.sources + ((review_source, review),))
        self.assertEqual(self.workspace.replace_task(review_task, expected=prior), {"state": "REBOUND"})
        parent = self.workspace.recover()["pin"]
        result = self.workspace.commit_logical(after, Approval(
            parent, input_digest(after), label, REQUIREMENT, rationale, review_source, ALLOWED))
        self.assertEqual(result["state"], "COMMITTED", result)
        self.assertIn("part/test/load", result["event"]["changed_ids"])
        return self.workspace.recover()["pin"], result["event"]["event_id"]

    def new_runner(self, pin):
        return CircuitExecution(self.workspace, self.ledger, lambda: "fixture:same-RC",
                                runtime=self.runner._runtime, solver=self.runner._solver,
                                artifacts=self.artifacts, expected=pin)

    def observe(self, run, observed_pin):
        # Independent fixture controller sees actual hot return before pinning
        # the exact originals. It never infers admission from a Ledger digest.
        self.records.append(dict(
            sequence=len(self.records) + 1, job_id=run["job_id"], disposition=run["state"],
            observed_pin=observed_pin, recheck=None, **{
                field: sha256(run[path].read_bytes()).hexdigest()
                for field, path in (("evidence_sha256", "evidence_path"),
                                    ("settlement_sha256", "settlement_path"))}))
        return self.records[-1]

    def cut(self, pin, records=None):
        self.serial += 1
        ledger_cut = self.ledger.audit()["checkpoint"]
        doc = dict(format=FORMAT, origin=self.workspace.origin, workspace_pin=pin,
                   ledger_checkpoint=ledger_cut, records=self.records if records is None else records)
        wire = canonical(doc).encode()
        index = self.root / f"controller-cut-{self.serial}.json"
        index.write_bytes(wire)
        return index, dict(origin=self.workspace.origin, workspace_pin=pin,
                           ledger_checkpoint=ledger_cut, index_sha256=sha256(wire).hexdigest())

    def cold(self, index, authority):
        paths = (self.root / "workspace.sqlite", self.root / "budget.sqlite")
        before = {p: p.read_bytes() for p in (*paths, index, *self.artifacts.iterdir())}
        audit = self.ledger.audit()
        child = subprocess.run([sys.executable, "-B", "-c", _COLD, *map(str, paths), str(self.artifacts), str(index),
                                canonical(asdict(self.ledger.budget)), canonical(authority)],
                               cwd=ROOT, capture_output=True, encoding="utf-8", timeout=30)
        self.assertEqual((child.returncode, child.stderr), (0, ""), (child.stdout, child.stderr))
        self.assertEqual(self.ledger.audit(), audit)
        self.assertEqual({p: p.read_bytes() for p in (*paths, index, *self.artifacts.iterdir())}, before)
        return json.loads(child.stdout)

    def assert_history(self, result, opened, closed):
        self.assertEqual((result["state"], result["verdict"], result["authorizes_dispatch"]),
                         ("VERIFIED_HISTORY", "UNKNOWN", False), result)
        self.assertFalse(result["authorizes_engineering_release"])
        self.assertEqual({row["finding_id"] for row in result["open_findings"]}, opened)
        self.assertEqual({row["finding_id"] for row in result["closed_findings"]}, closed)

    def assert_hold(self, result):
        self.assertEqual((result["state"], result["verdict"], result["open_findings"],
                          result["closed_findings"], result["authorizes_dispatch"]),
                         ("HOLD", "UNKNOWN", None, None, False), result)

    def test_real_old_failure_late_return_exact_recheck_and_read_only_cold_restart(self):
        with patch.object(circuit_spice, "execute", wraps=circuit_spice.execute) as solve:
            old = self.workspace.recover(expected=self.fixture.pin)
            scopes = {job.request.binding.roots[0]: job.request.binding.scope for job in self.runner.service.jobs}
            failures = [self.fixture.read_failed_run(scopes[case]) for case in CASES]
            self.assertEqual({basis["case_object"] for _, basis, _ in failures}, set(CASES))
            for run, _, _ in failures:
                self.observe(run, old["pin"])
            ids = {issue.finding_id for _, _, issue in failures}
            self.assertEqual(len(ids), 2)
            self.assertEqual(len({(item.rule, item.mode, item.cause) for _, _, item in failures}), 1)
            self.assert_history(self.cold(*self.cut(old["pin"])), ids, set())
            self.assertEqual(solve.call_count, 2)

        intermediate, _ = self.repair("provisional-change", 2, prior=old["pin"])
        pending = self.new_runner(intermediate)
        actual, final = circuit_spice.execute, {}

        def real_delayed(*args, **kwargs):
            raw = actual(*args, **kwargs)
            self.assertEqual((raw["receipt"].execution, raw["receipt"].verdict), ("COMPLETED", "PASS"))
            final["pin"], final["repair"] = self.repair("final-change", 1, prior=intermediate)
            return raw

        with (patch.object(circuit_spice, "execute", side_effect=real_delayed) as solve,
              patch.object(self.ledger, "_finish", wraps=self.ledger._finish) as settle):
            late = pending.run_one(scope=scopes[CASES[0]], expected_pin=intermediate)
        solve.assert_called_once()
        settle.assert_called_once()
        self.assertEqual((late["state"], late["verdict"], late["receipt"].verdict),
                         ("stale_binding", "UNKNOWN", "PASS"), late)
        self.assertEqual(pending.service.finish(late["job_id"], late["receipt"]), "not_dispatched_or_duplicate")
        late_witness = self.observe(late, final["pin"])
        self.assertEqual(self.ledger.audit()["calls"], 3)
        late_only = self.cold(*self.cut(final["pin"]))
        self.assert_history(late_only, ids, set())
        self.assertEqual(late_only["archive"], [dict(job_id=late["job_id"], disposition="stale_binding")])

        with (patch.object(circuit_spice, "execute", wraps=circuit_spice.execute) as solve,
              patch.object(self.ledger, "_finish", wraps=self.ledger._finish) as settle):
            fresh = self.new_runner(final["pin"]).run_one(scope=scopes[CASES[0]], expected_pin=final["pin"])
        solve.assert_called_once()
        settle.assert_called_once()
        self.assertEqual((fresh["state"], fresh["verdict"], fresh["receipt"].rechecked),
                         ("ACCEPTED", "PASS", ()), fresh)
        self.assertEqual(late["receipt"].key, fresh["receipt"].key)
        self.assertNotEqual(late["receipt"].input_hash, fresh["receipt"].input_hash)
        self.assertEqual(self.ledger.audit()["calls"], 4)
        final_witness = self.observe(fresh, final["pin"])
        source, _, finding = next(row for row in failures if row[0]["receipt"].scope == fresh["receipt"].scope)
        other, _, other_finding = next(row for row in failures if row[2] != finding)
        self.assert_history(self.cold(*self.cut(final["pin"])), ids, set())  # bare current PASS cannot close
        link = dict(source_job_id=source["job_id"], finding_id=finding.finding_id, repair_event_id=final["repair"])

        variants = ("late_link", "wrong_scope", "wrong_repair", "drop_original", "duplicate", "forged_admission")
        for label in variants:
            with self.subTest(label=label):
                invalid = deepcopy(self.records)
                if label == "late_link":
                    invalid[late_witness["sequence"] - 1]["recheck"] = link
                elif label == "wrong_scope":
                    invalid[-1]["recheck"] = link | dict(source_job_id=other["job_id"],
                                                         finding_id=other_finding.finding_id)
                elif label == "wrong_repair":
                    invalid[-1]["recheck"] = link | dict(repair_event_id=old["events"][-1].event_id)
                elif label == "drop_original":
                    invalid.pop(0)
                    for seq, row in enumerate(invalid, 1):
                        row["sequence"] = seq
                elif label == "duplicate":
                    invalid[-1] = invalid[-2] | dict(sequence=invalid[-1]["sequence"])
                else:
                    invalid[late_witness["sequence"] - 1]["disposition"] = "ACCEPTED"
                self.assert_hold(self.cold(*self.cut(final["pin"], invalid)))

        # In this isolated fixture the controller directly authorizes one
        # original+scope repair association. Never rewrite the C02 rechecked=[].
        final_witness["recheck"] = link
        index, authority = self.cut(final["pin"])
        recovered = self.cold(index, authority)
        self.assert_history(recovered, {other_finding.finding_id}, {finding.finding_id})
        closed, = recovered["closed_findings"]
        self.assertEqual((closed["source_job_id"], closed["scope"], closed["rechecked_by"], closed["repair_event_id"]),
                         (source["job_id"], fresh["receipt"].scope, fresh["job_id"], final["repair"]))
        opened, = recovered["open_findings"]
        self.assertEqual((opened["source_job_id"], opened["scope"], opened["source_pin"]),
                         (other["job_id"], other["receipt"].scope, old["pin"]))
        self.assertEqual(self.cold(index, authority), recovered)
        for key in ("origin", "workspace_pin", "ledger_checkpoint", "index_sha256"):
            with self.subTest(wrong_authority=key):
                self.assert_hold(self.cold(index, authority | {key: "0" * 64}))

        for original in (source["evidence_path"], fresh["settlement_path"]):
            with self.subTest(missing_file=original.name):
                gone = original.with_suffix(".missing")
                original.rename(gone)
                try:
                    missing = self.cold(index, authority)
                    self.assert_hold(missing)
                    self.assertEqual(missing["reason"], "issue_history_original_missing")
                finally:
                    gone.rename(original)
        self.assertEqual(self.cold(index, authority), recovered)
        for run in [*(row[0] for row in failures), late, fresh]:
            artifact = json.loads(run["evidence_path"].read_bytes())
            self.assertEqual(artifact["queue_receipt"]["rechecked"], [])
        self.assertEqual(self.ledger.audit()["calls"], 4)
