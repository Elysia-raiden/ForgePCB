"""A04: actual pinned sessions, independent audit and real competing processes."""
from contextlib import closing
from dataclasses import asdict
import json
import os
import sqlite3
import subprocess
import sys
from unittest import TestCase, skipUnless
from unittest.mock import patch

from forgepcb import circuit_execution, circuit_finding_issuer, circuit_spice
from forgepcb.circuit_execution import CircuitExecution
from forgepcb.circuit_finding_issuer import CircuitFindingController, read_complete_admission, read_issued_history
from forgepcb.circuit_session import bind_circuit_audit_workspace, load_local, open_circuit_audit_workspace, open_session
from forgepcb.context_ledger import Ledger
from forgepcb.project import canonical, digest
from forgepcb.transactions import Workspace
from forgepcb.verification_service import ContinuousVerification, RuntimeScope

import test_circuit_finding_issuer as base
import test_circuit_issue_scope as cases
from test_configuration_cli import ROOT


_CHILD = r"""
from pathlib import Path
import sys
from forgepcb import circuit_execution, circuit_spice
from forgepcb.circuit_execution import CircuitExecution
from forgepcb.circuit_finding_issuer import CircuitFindingController
from forgepcb.circuit_session import load_local, open_circuit_audit_workspace, open_session
from forgepcb.project import canonical

db, origin, local, ledger, artifacts, replicas, authority, pin, scope, operation, action = sys.argv[1:]
local = load_local(Path(local))
if action == "pause-after-solver":
    actual = circuit_spice.execute
    def paus(*args, **kwargs):
        report = actual(*args, **kwargs)
        print("READY:" + report["receipt"].verdict, flush=True)
        if sys.stdin.readline().strip() != "continue":
            raise RuntimeError("controlled fixture signal missing")
        return report
    circuit_spice.execute = paus
if action == "suppress-settlement":
    publish = circuit_execution._publish
    def skip(directory, job_id, value, **kwargs):
        if kwargs.get("suffix") == ".settlement.json":
            raise OSError("controlled missing settlement file")
        return publish(directory, job_id, value, **kwargs)
    circuit_execution._publish = skip

with (open_session(Path(db), Path(origin), pin, local, Path(ledger), write=True) as session,
      open_circuit_audit_workspace(Path(db), Path(origin)) as audit):
    controller = CircuitFindingController(Path(authority), Path(artifacts), Path(replicas),
                                          origin=session.state["origin"], ledger=session.ledger)
    runner = CircuitExecution(session.workspace, session.ledger, session.observe_scene,
                              runtime=session.runtime, solver=session.solver,
                              artifacts=Path(artifacts), expected=pin)
    original_service = runner.service
    out = controller.run_once(runner, operation=operation, expected_pin=pin, scope=scope,
                              audit_workspace=audit, include_run=True)
    if runner.service is not original_service or "_claim_configured" in vars(original_service):
        raise AssertionError("controller replaced or rewrote the actual service")
    print(canonical(out), flush=True)
"""


@skipUnless(os.environ.get("FORGEPCB_NGSPICE"), "explicit trusted local ngspice not supplied")
class PinnedCircuitControlTests(TestCase):
    def setUp(self):
        self.f = base.CircuitFindingIssuerTests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.root = cases.CASES[0]
        self.scope = self.f.scope[self.root]
        self.origin = self.f.root / "independent-origin.txt"
        self.origin.write_bytes((self.f.workspace.origin + "\n").encode("ascii"))
        self.local = self.f.root / "independent-local.json"
        runtime = self.f.fixture.runner._runtime
        models = [asdict(row.artifact) | {"path": str(row.artifact.path)} for row in runtime._models.values()]
        scope = RuntimeScope("demo", "logical", "run", "circuit.early_sim", self.scope, "r09a:1",
                             "fixture-owner", ("c", "d", "r"))
        solver = self.f.fixture.runner._solver
        self.local.write_bytes(canonical(dict(
            format="forgepcb.circuit-local/1", scene="fixture:same-RC", model_root=str(runtime._root), models=models,
            capability=asdict(scope) | {"serial": 1, "state": "available"},
            solver=dict(library=str(solver.library), sha256=solver.sha256, max_points=solver.max_points),
            budget=asdict(self.f.ledger.budget))).encode())

    def operation(self, pin):
        return digest(["forgepcb.circuit-control-operation/1", self.f.workspace.origin, pin, self.scope])

    def command(self, pin, action="normal"):
        f = self.f
        return [sys.executable, "-B", "-c", _CHILD, *map(str, (
            f.db, self.origin, self.local, f.ledger_file, f.artifacts, f.indexes, f.authority,
            pin, self.scope, self.operation(pin), action))]

    def run_controlled(self, pin, action="normal"):
        child = subprocess.run(self.command(pin, action), cwd=ROOT, capture_output=True, encoding="utf-8", timeout=35)
        self.assertEqual((child.returncode, child.stderr), (0, ""), (child.stdout, child.stderr))
        return json.loads(child.stdout)

    def start_paused(self, pin):
        proc = subprocess.Popen(self.command(pin, "pause-after-solver"), cwd=ROOT, encoding="utf-8",
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

        def clean():
            if proc.poll() is None:
                proc.kill()
            proc.communicate(timeout=10)

        self.addCleanup(clean)
        return proc

    def locator(self, pin, result):
        f = self.f
        locator = result["admission_locator"]
        self.assertEqual(locator, dict(origin=f.workspace.origin, operation=result["operation"],
                                       job_id=result["job_id"]))
        ledger = Ledger.__new__(Ledger)
        ledger.budget, ledger._uri = f.ledger.budget, f.ledger_file.as_uri() + "?mode=ro"
        with open_circuit_audit_workspace(f.db, self.origin) as workspace:
            return read_complete_admission(workspace, ledger, f.artifacts, f.indexes, control_path=f.authority,
                                           expected_origin=locator["origin"], expected_pin=pin,
                                           operation=locator["operation"], job_id=locator["job_id"])

    def clone_database(self):
        f = self.f
        other = f.root / "replacement-identical.sqlite"
        with (closing(sqlite3.connect(f.db.as_uri() + "?mode=ro", uri=True)) as original,
              closing(sqlite3.connect(other)) as copied):
            original.backup(copied)
        self.assertFalse(other.samefile(f.db))
        return other

    @skipUnless(os.name != "nt", "live SQLite pathname-replacement isolation exercised on Linux")
    def test_reused_path_cannot_match_dispatch_a_to_audit_b_even_with_identical_contents(self):
        f = self.f
        pin, _ = f.repair("a04-identical-db-swap", 101, prior=f.pin)
        clone = self.clone_database()
        old = f.root / "dispatch-original.sqlite"
        local = load_local(self.local)
        before = (f.ledger.audit(), f.authority.read_bytes())
        with (open_session(f.db, self.origin, pin, local, f.ledger_file, write=True) as session,
              open_circuit_audit_workspace(f.db, self.origin) as first_audit):
            bind_circuit_audit_workspace(session.workspace, first_audit, require_read_only=True)
            runner = CircuitExecution(session.workspace, session.ledger, session.observe_scene, runtime=session.runtime,
                                      solver=session.solver, artifacts=f.artifacts, expected=pin)
            controller = CircuitFindingController(f.authority, f.artifacts, f.indexes,
                                                  origin=f.workspace.origin, ledger=session.ledger)
            f.db.rename(old)
            clone.rename(f.db)
            try:
                self.assertFalse(old.samefile(f.db))
                with open_circuit_audit_workspace(f.db, self.origin) as new_audit:
                    self.assertEqual(new_audit.recover(expected=pin)["origin"], f.workspace.origin)
                    self.assertEqual(session.workspace._db.execute("PRAGMA main.database_list").fetchone()[2],
                                     new_audit._db.execute("PRAGMA main.database_list").fetchone()[2])
                    # The first assertion is the safe red check on v2: do not
                    # attempt to execute from the split connections on that version.
                    with self.assertRaises(ValueError):
                        bind_circuit_audit_workspace(session.workspace, new_audit)
                    with self.assertRaises(ValueError):
                        bind_circuit_audit_workspace(session.workspace, first_audit)
                    with (patch.object(session.ledger, "_reserve", wraps=session.ledger._reserve) as reserve,
                          patch.object(circuit_spice, "execute", side_effect=AssertionError("split ran")) as solve):
                        with self.assertRaises(ValueError):
                            controller.run_once(runner, operation=self.operation(pin), expected_pin=pin,
                                                scope=self.scope, audit_workspace=new_audit, include_run=True)
                    reserve.assert_not_called()
                    solve.assert_not_called()
            finally:
                f.db.rename(clone)
                old.rename(f.db)
            self.assertEqual((f.ledger.audit(), f.authority.read_bytes()), before)

    @skipUnless(os.name != "nt", "live SQLite pathname-replacement isolation exercised on Linux")
    def test_path_replaced_during_guarded_runtime_read_refuses_before_reserving(self):
        f = self.f
        pin, _ = f.repair("a05-replace-after-runtime-guard", 2, prior=f.pin)
        # Preserve the independently bound plan and the exact input bytes, not
        # the file identity of the already-open SQLite dispatch/audit handles.
        clone = self.clone_database()
        old = f.root / "dispatch-before-guarded-runtime.sqlite"
        local = load_local(self.local)
        published = f.publish(pin)
        before = f.ledger.audit(), f.controller.notices(), f.cold(pin)
        with closing(sqlite3.connect(f.authority)) as db:
            epoch = db.execute("SELECT epoch FROM control").fetchone()
        hits = []

        try:
            with (open_session(f.db, self.origin, pin, local, f.ledger_file, write=True) as session,
                  open_circuit_audit_workspace(f.db, self.origin) as audit):
                runner = CircuitExecution(session.workspace, session.ledger, session.observe_scene,
                                          runtime=session.runtime, solver=session.solver,
                                          artifacts=f.artifacts, expected=pin)
                controller = CircuitFindingController(f.authority, f.artifacts, f.indexes,
                                                      origin=f.workspace.origin, ledger=session.ledger)
                probe = session.runtime._probe

                def read_then_swap(scope):
                    result = probe(scope)
                    if scope.scope == self.scope and session.workspace._db.in_transaction and not hits:
                        bind_circuit_audit_workspace(session.workspace, audit, require_read_only=True)
                        f.db.rename(old)
                        clone.rename(f.db)
                        self.assertFalse(f.db.samefile(old))
                        hits.append(scope.scope)
                    return result

                with (patch.object(session.runtime, "_probe", side_effect=read_then_swap),
                      patch.object(session.ledger, "_reserve", wraps=session.ledger._reserve) as reserve,
                      patch.object(session.ledger, "_finish", wraps=session.ledger._finish) as finish,
                      patch.object(circuit_spice, "execute", wraps=circuit_spice.execute) as solve):
                    result = controller.run_once(runner, operation=self.operation(pin), expected_pin=pin,
                                                 scope=self.scope, audit_workspace=audit, include_run=True)
                self.assertEqual(hits, [self.scope])
                reserve.assert_not_called()
                finish.assert_not_called()
                solve.assert_not_called()
                self.assertEqual((result["issue_state"], result["issue_reason"], result["safe_to_clear_marker"],
                                  result["job_id"], result["admission_locator"]),
                                 ("HOLD", "issue_claim_refused_before_reserve", True, None, None), result)
            self.assertEqual((f.ledger.audit(), f.controller.notices(), f.cold(pin)), before)
            self.assertEqual(f.publish(pin), published)
            with closing(sqlite3.connect(f.authority)) as db:
                self.assertEqual(db.execute("SELECT epoch FROM control").fetchone(), epoch)
                self.assertEqual(db.execute("SELECT count(*) FROM attempts").fetchone(), (0,))

            # The copied physical path is now genuinely selected by both new
            # handles. Retry uses the original operation and claims exactly once.
            current = self.run_controlled(pin)
            self.assertEqual((current["state"], current["issue_state"]), ("ACCEPTED", "COMPLETE"), current)
            self.assertEqual(self.locator(pin, current | {"operation": self.operation(pin)})["state"],
                             "CURRENT_ADMISSION")
            self.assertEqual((f.ledger.audit()["calls"], f.ledger.audit()["rows"][0]["state"]), (1, "RETURNED"))
        finally:
            if old.exists():
                if f.db.exists():
                    f.db.rename(clone)
                old.rename(f.db)

    @skipUnless(os.name != "nt", "live SQLite pathname-replacement isolation exercised on Linux")
    def test_path_replaced_after_real_finish_keeps_known_job_but_blocks_admission_witness(self):
        f = self.f
        pin, _ = f.repair("a04-swap-after-real-finish", 2, prior=f.pin)
        clone = self.clone_database()
        old = f.root / "dispatch-before-finish-observation.sqlite"
        local = load_local(self.local)
        finish = ContinuousVerification.finish
        replaced = []

        def real_finish_then_swap(service, job_id, result, **kwargs):
            state = finish(service, job_id, result, **kwargs)
            self.assertEqual(state, "ACCEPTED")
            # No further project writes are expected or attempted after swap.
            f.db.rename(old)
            clone.rename(f.db)
            replaced.append(job_id)
            return state

        with (open_session(f.db, self.origin, pin, local, f.ledger_file, write=True) as session,
              open_circuit_audit_workspace(f.db, self.origin) as audit):
            runner = CircuitExecution(session.workspace, session.ledger, session.observe_scene, runtime=session.runtime,
                                      solver=session.solver, artifacts=f.artifacts, expected=pin)
            controller = CircuitFindingController(f.authority, f.artifacts, f.indexes,
                                                  origin=f.workspace.origin, ledger=session.ledger)
            try:
                with patch.object(ContinuousVerification, "finish", new=real_finish_then_swap):
                    result = controller.run_once(runner, operation=self.operation(pin), expected_pin=pin,
                                                 scope=self.scope, audit_workspace=audit, include_run=True)
            finally:
                if old.exists():
                    f.db.rename(clone)
                    old.rename(f.db)
        completed_job, = replaced
        self.assertEqual((result["issue_state"], result["job_id"], result["safe_to_clear_marker"],
                          result["admission_locator"]), ("HOLD", completed_job, False, None), result)
        self.assertEqual((f.ledger.audit()["calls"], f.ledger.audit()["rows"][0]["state"]), (1, "RETURNED"))
        self.assertEqual((f.cold(pin)["state"], f.controller.notices()), ("HOLD", ()))

    @skipUnless(os.name != "nt", "live SQLite pathname-replacement isolation exercised on Linux")
    def test_path_replaced_after_observation_before_complete_keeps_returned_once(self):
        f = self.f
        pin, _ = f.repair("a04-swap-after-archive-publication", 2, prior=f.pin)
        clone = self.clone_database()
        old = f.root / "dispatch-before-complete.sqlite"
        local = load_local(self.local)
        publish = circuit_execution._publish
        job_ids = []

        def publish_then_swap(folder, job, doc, **kwargs):
            path = publish(folder, job, doc, **kwargs)
            if kwargs.get("suffix") == ".settlement.json":
                with closing(sqlite3.connect(f.authority.as_uri() + "?mode=ro", uri=True)) as db:
                    phase, observed_job = db.execute(
                        "SELECT phase, job FROM attempts WHERE operation=?", (self.operation(pin),)).fetchone()
                self.assertEqual((phase, observed_job), ("OBSERVED", job))
                self.assertEqual(f.ledger.audit()["rows"][0]["state"], "RETURNED")
                f.db.rename(old)
                clone.rename(f.db)
                job_ids.append(job)
            return path

        with (open_session(f.db, self.origin, pin, local, f.ledger_file, write=True) as session,
              open_circuit_audit_workspace(f.db, self.origin) as audit):
            runner = CircuitExecution(session.workspace, session.ledger, session.observe_scene, runtime=session.runtime,
                                      solver=session.solver, artifacts=f.artifacts, expected=pin)
            controller = CircuitFindingController(f.authority, f.artifacts, f.indexes,
                                                  origin=f.workspace.origin, ledger=session.ledger)
            try:
                with patch.object(circuit_execution, "_publish", side_effect=publish_then_swap):
                    result = controller.run_once(runner, operation=self.operation(pin), expected_pin=pin,
                                                 scope=self.scope, audit_workspace=audit, include_run=True)
            finally:
                if old.exists():
                    f.db.rename(clone)
                    old.rename(f.db)
        job, = job_ids
        self.assertEqual((result["issue_state"], result["job_id"], result["safe_to_clear_marker"],
                          result["execution_state"], result["admission_locator"]),
                         ("HOLD", job, False, "ACCEPTED", None), result)
        with closing(sqlite3.connect(f.authority.as_uri() + "?mode=ro", uri=True)) as db:
            self.assertEqual(db.execute("SELECT phase, job, record FROM attempts").fetchall(), [("OBSERVED", job, None)])
        ledger = f.ledger.audit()
        self.assertEqual((ledger["calls"], ledger["rows"][0]["state"]), (1, "RETURNED"))
        self.assertEqual(f.cold(pin)["state"], "HOLD")
        self.assertEqual(self.run_controlled(pin)["issue_state"], "HOLD")
        self.assertEqual((f.ledger.audit(), f.controller.notices()), (ledger, ()))

    def test_pin_move_during_original_verification_rolls_back_complete(self):
        f = self.f
        pin, _ = f.repair("a04-capture-old-complete-pin", 2, prior=f.pin)
        local = load_local(self.local)
        read_original = circuit_finding_issuer._read_record
        changed = {}

        def read_then_commit(folder, name):
            doc = read_original(folder, name)
            if name.endswith(".settlement.json"):
                self.assertFalse(changed)
                changed["pin"], _ = f.repair("a04-pin-changes-before-complete", 101, prior=pin)
            return doc

        with (open_session(f.db, self.origin, pin, local, f.ledger_file, write=True) as session,
              open_circuit_audit_workspace(f.db, self.origin) as audit):
            runner = CircuitExecution(session.workspace, session.ledger, session.observe_scene, runtime=session.runtime,
                                      solver=session.solver, artifacts=f.artifacts, expected=pin)
            controller = CircuitFindingController(f.authority, f.artifacts, f.indexes,
                                                  origin=f.workspace.origin, ledger=session.ledger)
            with patch.object(circuit_finding_issuer, "_read_record", side_effect=read_then_commit):
                result = controller.run_once(runner, operation=self.operation(pin), expected_pin=pin,
                                             scope=self.scope, audit_workspace=audit, include_run=True)
        self.assertNotEqual(changed["pin"], pin)
        self.assertEqual((result["issue_state"], result["safe_to_clear_marker"], result["execution_state"],
                          result["admission_locator"]), ("HOLD", False, "ACCEPTED", None), result)
        self.assertIsNotNone(result["job_id"])
        with closing(sqlite3.connect(f.authority.as_uri() + "?mode=ro", uri=True)) as db:
            self.assertEqual(db.execute("SELECT phase, job, record FROM attempts").fetchall(),
                             [("OBSERVED", result["job_id"], None)])
        ledger = f.ledger.audit()
        self.assertEqual((ledger["calls"], ledger["rows"][0]["state"]), (1, "RETURNED"))
        self.assertEqual(f.cold(changed["pin"])["state"], "HOLD")
        self.assertEqual(self.run_controlled(changed["pin"])["issue_state"], "HOLD")
        self.assertEqual((f.ledger.audit(), f.controller.notices()), (ledger, ()))

    def test_formal_observer_rejects_writable_and_borrowed_same_database_handles(self):
        f = self.f
        pin, _ = f.repair("a04-formal-observer-binding", 101, prior=f.pin)
        local = load_local(self.local)
        before = (f.authority.read_bytes(), f.ledger.audit())
        with (open_session(f.db, self.origin, pin, local, f.ledger_file, write=True) as session,
              closing(sqlite3.connect(f.db.as_uri() + "?mode=rw", uri=True)) as separate_writer,
              closing(sqlite3.connect(f.db.as_uri() + "?mode=ro", uri=True)) as raw_reader):
            runner = CircuitExecution(session.workspace, session.ledger, session.observe_scene,
                                      runtime=session.runtime, solver=session.solver,
                                      artifacts=f.artifacts, expected=pin)
            controller = CircuitFindingController(f.authority, f.artifacts, f.indexes,
                                                  origin=f.workspace.origin, ledger=session.ledger)
            origin = session.workspace.origin
            for label, audit in (
                ("writable separate", Workspace(separate_writer, origin)),
                ("borrowed dispatch handle", Workspace(session.workspace._db, origin)),
                ("read-only but unissued", Workspace(raw_reader, origin)),
            ):
                with self.subTest(label=label):
                    with patch.object(circuit_spice, "execute", wraps=circuit_spice.execute) as solve:
                        with self.assertRaises(ValueError):
                            controller.run_once(runner, operation=self.operation(pin), expected_pin=pin,
                                                scope=self.scope, audit_workspace=audit, include_run=True)
                    solve.assert_not_called()
                    self.assertEqual((f.authority.read_bytes(), f.ledger.audit()), before)
            with open_circuit_audit_workspace(f.db, self.origin) as audit:
                genuine = controller.run_once(runner, operation=self.operation(pin), expected_pin=pin,
                                              scope=self.scope, audit_workspace=audit, include_run=True)
            self.assertEqual((genuine["state"], genuine["issue_state"]), ("ACCEPTED", "COMPLETE"), genuine)
        self.assertEqual(f.ledger.audit()["calls"], 1)

    def test_complete_locator_refuses_tampered_authorized_entry_pin_or_scope(self):
        f = self.f
        pin, _ = f.repair("a04-complete-entry-binding", 101, prior=f.pin)
        result = self.run_controlled(pin) | {"operation": self.operation(pin)}
        self.assertEqual(result["state"], "ACCEPTED", result)
        genuine = self.locator(pin, result)
        self.assertTrue(genuine["currently_accepted"])
        other_scope = f.scope[cases.CASES[1]]
        self.assertNotEqual(other_scope, self.scope)
        for field, original, mismatched in (("pin", pin, f.pin), ("scope", self.scope, other_scope)):
            with self.subTest(field=field):
                with closing(sqlite3.connect(f.authority)) as db, db:
                    db.execute("UPDATE attempts SET " + field + "=? WHERE operation=?", (mismatched, result["operation"]))
                try:
                    adjusted = self.locator(pin, result)
                    self.assertEqual((adjusted["state"], adjusted["currently_accepted"]), ("HOLD", False))
                    self.assertNotIn("hot", adjusted)
                    self.assertNotIn("control_epoch", adjusted)
                finally:
                    with closing(sqlite3.connect(f.authority)) as db, db:
                        db.execute("UPDATE attempts SET " + field + "=? WHERE operation=?", (original, result["operation"]))
        self.assertEqual(self.locator(pin, result), genuine)
        self.assertEqual(f.ledger.audit()["calls"], 1)

    def test_issued_history_never_returns_trusted_cut_for_wrong_witness_origin(self):
        f = self.f
        pin, _ = f.repair("a04-published-origin-negative", 2, prior=f.pin)
        self.assertEqual(self.run_controlled(pin)["state"], "ACCEPTED")
        f.publish(pin)
        with (open_circuit_audit_workspace(f.db, self.origin) as workspace,
              closing(sqlite3.connect(f.authority)) as db):
            options = dict(control_path=f.authority, expected_origin=f.workspace.origin, expected_pin=pin, include_cut=True)
            good = read_issued_history(workspace, f.ledger, f.artifacts, f.indexes, **options)
            self.assertEqual(good["trusted_cut"].origin, f.workspace.origin)
            origin, wire = db.execute("SELECT origin, witness FROM control").fetchone()
            self.assertEqual(origin, f.workspace.origin)
            with db:
                db.execute("UPDATE control SET witness=?", (canonical(json.loads(wire) | {"origin": "0" * 64}),))
            try:
                wrong = read_issued_history(workspace, f.ledger, f.artifacts, f.indexes, **options)
                self.assertEqual((wrong["state"], wrong["reason"]), ("HOLD", "issue_history_external_cut_mismatch"))
                self.assertNotIn("trusted_cut", wrong)
            finally:
                with db:
                    db.execute("UPDATE control SET witness=?", (wire,))

    def test_two_real_processes_share_one_controlled_claim_and_stable_locator(self):
        f = self.f
        pin, _ = f.repair("a04-race-approved", 101, prior=f.pin)
        first = self.start_paused(pin)
        self.assertEqual(first.stdout.readline().strip(), "READY:FAIL")
        held = self.run_controlled(pin)
        self.assertEqual((held["issue_state"], held["job_id"], held["safe_to_clear_marker"]),
                         ("HOLD", None, False), held)
        self.assertEqual((f.ledger.audit()["calls"], f.ledger.audit()["rows"][0]["state"]), (1, "RESERVED"))
        self.assertEqual(f.cold(pin)["state"], "HOLD")
        out, err = first.communicate("continue\n", timeout=25)
        self.assertEqual((first.returncode, err), (0, ""), (out, err))
        completed = json.loads(out) | {"operation": self.operation(pin)}
        self.assertEqual((completed["state"], completed["issue_state"], completed["admission_order"]),
                         ("ACCEPTED", "COMPLETE", 1), completed)
        before = f.ledger.audit()
        replay = self.run_controlled(pin) | {"operation": self.operation(pin)}
        self.assertEqual((replay["issue_state"], replay["job_id"], replay["safe_to_clear_marker"]),
                         ("REPLAY", completed["job_id"], False), replay)
        self.assertEqual(self.locator(pin, replay), self.locator(pin, completed))
        proof = self.locator(pin, completed)
        self.assertEqual((proof["state"], proof["currently_accepted"], proof["claim_pin"], proof["scope"],
                          proof["ledger_checkpoint"], proof["response_hash"]),
                         ("CURRENT_ADMISSION", True, pin, self.scope, before["checkpoint"],
                          before["rows"][0]["response_hash"]))
        f.publish(pin)
        with open_circuit_audit_workspace(f.db, self.origin) as workspace:
            history = read_issued_history(workspace, f.ledger, f.artifacts, f.indexes, expected_pin=pin,
                                          expected_origin=f.workspace.origin, control_path=f.authority,
                                          include_cut=True)
        self.assertEqual(history["state"], "VERIFIED_HISTORY")
        self.assertEqual((history["trusted_cut"].workspace_pin, history["trusted_cut"].ledger_checkpoint),
                         (pin, before["checkpoint"]))
        self.assertEqual(type(proof["control_epoch"]), int)
        self.assertEqual(proof["control_epoch"], history["trusted_cut"].control_epoch)
        self.assertEqual((f.ledger.audit(), len(f.controller.notices())), (before, 1))

    def test_approved_change_after_real_reserve_only_archives_late_pinned_result(self):
        f = self.f
        old, _ = f.repair("a04-pin-before-late", 2, prior=f.pin)
        proc = self.start_paused(old)
        self.assertEqual(proc.stdout.readline().strip(), "READY:PASS")
        new, _ = f.repair("a04-pin-after-real-reserve", 100, prior=old)
        out, err = proc.communicate("continue\n", timeout=25)
        self.assertEqual((proc.returncode, err), (0, ""), (out, err))
        late = json.loads(out) | {"operation": self.operation(old)}
        self.assertEqual((late["state"], late["issue_state"], late["safe_to_clear_marker"]),
                         ("stale_binding", "COMPLETE", False), late)
        self.assertEqual((f.ledger.audit()["calls"], f.ledger.audit()["rows"][0]["state"]), (1, "RETURNED"))
        proof = self.locator(new, late)
        self.assertEqual((proof["state"], proof["currently_accepted"], proof["observed_pin"], proof["claim_pin"]),
                         ("ARCHIVE", False, new, old), proof)
        self.assertEqual(type(proof["control_epoch"]), int)
        f.publish(new)
        cold = f.cold(new)
        self.assertEqual((cold["state"], cold["open_findings"], cold["closed_findings"]),
                         ("VERIFIED_HISTORY", [], []), cold)
        self.assertEqual(cold["archive"], [dict(job_id=late["job_id"], disposition="stale_binding")])
        self.assertEqual(f.controller.notices(), ())

    def test_real_process_terminated_after_reserve_leaves_read_only_hold_and_no_replay(self):
        f = self.f
        pin, _ = f.repair("a04-before-terminated-reserve", 2, prior=f.pin)
        child = self.start_paused(pin)
        self.assertEqual(child.stdout.readline().strip(), "READY:PASS")
        child.kill()
        child.communicate(timeout=20)
        before = f.ledger.audit()
        self.assertEqual((before["calls"], before["rows"][0]["state"]), (1, "RESERVED"))
        recovered = self.run_controlled(pin)
        self.assertEqual((recovered["issue_state"], recovered["job_id"], recovered["safe_to_clear_marker"]),
                         ("HOLD", None, False), recovered)
        self.assertEqual((f.cold(pin)["state"], f.ledger.audit(), f.controller.notices()), ("HOLD", before, ()))

    def test_pinned_missing_settlement_keeps_known_job_and_disallows_marker_clear(self):
        f = self.f
        pin, _ = f.repair("a04-ready-for-missing-settlement", 2, prior=f.pin)
        result = self.run_controlled(pin, "suppress-settlement")
        self.assertEqual((result["state"], result["issue_state"], result["execution_state"],
                          result["safe_to_clear_marker"], result["admission_locator"]),
                         ("HOLD", "HOLD", "ACCEPTED", False, None), result)
        self.assertIsNotNone(result["job_id"])
        before = f.ledger.audit()
        self.assertEqual((before["calls"], before["rows"][0]["state"]), (1, "RETURNED"))
        self.assertEqual(f.cold(pin)["state"], "HOLD")
        self.assertEqual(self.run_controlled(pin)["issue_state"], "HOLD")
        self.assertEqual((f.ledger.audit(), f.controller.notices()), (before, ()))
