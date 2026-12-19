"""Independent A03 controller: real Workspace, ngspice, durable finish and cold reader."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from dataclasses import asdict, replace
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
from threading import Event
from unittest import TestCase, skipUnless
from unittest.mock import patch

from forgepcb import circuit_execution, circuit_finding_issuer as issuer, circuit_spice
from forgepcb.circuit_execution import CircuitExecution
from forgepcb.circuit_runtime import LocalCircuitRuntime, RuntimeCapability
from forgepcb.project import canonical, digest
from forgepcb.transactions import Workspace
from forgepcb.verification_service import ContinuousVerification

import test_circuit_finding_history as old
import test_circuit_issue_scope as scopes
from test_configuration_cli import ROOT


_COLD = r"""
from contextlib import closing, contextmanager
import json
from pathlib import Path
import sqlite3
import sys
from unittest.mock import patch
from forgepcb import circuit_spice
from forgepcb.circuit_finding_issuer import read_issued_history
from forgepcb.context_ledger import Budget, Ledger
from forgepcb.project import canonical
from forgepcb.transactions import Workspace

db, ledger_path, artifacts, indexes, control, origin, pin, budget = sys.argv[1:]
ledger = Ledger.__new__(Ledger)
ledger.budget = Budget(**json.loads(budget))
ledger._uri = Path(ledger_path).as_uri() + "?mode=ro"
with (closing(sqlite3.connect(Path(db).as_uri() + "?mode=ro", uri=True)) as sql,
      patch.object(circuit_spice, "execute", side_effect=AssertionError("cold executed")) as solve,
      patch.object(Ledger, "_reserve", side_effect=AssertionError("cold reserved")) as reserve,
      patch.object(Ledger, "_finish", side_effect=AssertionError("cold settled")) as finish):
    result = read_issued_history(Workspace(sql, origin), ledger, Path(artifacts), Path(indexes),
                                 control_path=Path(control), expected_origin=origin, expected_pin=pin)
    for forbidden in (solve, reserve, finish):
        forbidden.assert_not_called()
    print(canonical(result))
"""


class _Interrupted(BaseException):
    """Stop at a deterministic real boundary; no platform process-kill claim."""


@skipUnless(os.environ.get("FORGEPCB_NGSPICE"), "explicit trusted local Linux ngspice is required")
class CircuitFindingIssuerTests(TestCase):
    def setUp(self):
        fixture = scopes.CircuitIssueScopeTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.fixture = fixture
        self.workspace = fixture.runner._workspace
        self.artifacts = fixture.runner._artifacts
        self.ledger = fixture.ledger
        self.root = self.artifacts.parent
        self.db, self.ledger_file = self.root / "workspace.sqlite", self.root / "budget.sqlite"
        self.pin = fixture.pin
        self.scope = {job.request.binding.roots[0]: job.request.binding.scope for job in fixture.runner.service.jobs
                      if job.request.binding.check_id == "circuit.early_sim"}
        self.assertEqual(set(self.scope), set(scopes.CASES))
        self.control, self.indexes = self.root / "trusted-controller", self.root / "untrusted-replicas"
        self.control.mkdir()
        self.indexes.mkdir()
        self.authority = self.control / "authority.sqlite"
        self.controller = issuer.CircuitFindingController.create(
            self.authority, self.artifacts, self.indexes, origin=self.workspace.origin, ledger=self.ledger)

    def scoped_run(self, name, pin, root=None, controller=None, *, request_pin=None, request_scope=None,
                   all_scopes=False, capability=None):
        root = scopes.CASES[0] if root is None else root
        scope = self.scope[root]
        existing = self.fixture.runner._runtime
        models = tuple(row.artifact for row in existing._models.values())
        runtime = LocalCircuitRuntime("demo", existing._root, capability or (lambda observed: (
            RuntimeCapability(observed, 1, "available") if all_scopes or observed.scope == scope else None)),
            models=models)
        with closing(sqlite3.connect(self.db)) as conn:
            workspace = Workspace(conn, self.workspace.origin)
            runner = CircuitExecution(workspace, self.ledger, lambda: "fixture:same-RC", runtime=runtime,
                                      solver=self.fixture.runner._solver, artifacts=self.artifacts, expected=pin)
            return (controller or self.controller).run_once(
                runner, operation=name, expected_pin=pin if request_pin is None else request_pin,
                scope=scope if request_scope is None else request_scope)

    def repair(self, label, resistance, *, prior):
        return old.ColdCircuitFindingHistoryTests.repair(self, label, resistance, prior=prior)

    def cold(self, pin, *, control=None):
        evidence = [self.db, self.ledger_file, self.authority, *self.indexes.iterdir(), *self.artifacts.iterdir()]
        before = {p: p.read_bytes() for p in evidence}
        audit = self.ledger.audit()
        child = subprocess.run([sys.executable, "-B", "-c", _COLD, *map(str, (
            self.db, self.ledger_file, self.artifacts, self.indexes, self.authority if control is None else control,
            self.workspace.origin, pin)), canonical(asdict(self.ledger.budget))], cwd=ROOT,
            capture_output=True, encoding="utf-8", timeout=30)
        self.assertEqual((child.returncode, child.stderr), (0, ""), (child.stdout, child.stderr))
        self.assertEqual(self.ledger.audit(), audit)
        self.assertEqual({p: p.read_bytes() for p in evidence}, before)
        answer = json.loads(child.stdout)
        self.assertEqual((answer["verdict"], answer["authorizes_dispatch"], answer["authorizes_engineering_release"]),
                         ("UNKNOWN", False, False))
        return answer

    def publish(self, pin):
        result = self.controller.publish(self.workspace, expected_pin=pin)
        self.assertEqual(result["state"], "PUBLISHED", result)
        return self.indexes / (result["index_sha256"] + ".finding-history.json")

    def test_real_inverse_finish_fresh_pass_explicit_closure_and_idempotence(self):
        a, b = scopes.CASES
        entered, let_a_finish = Event(), Event()
        actual = circuit_spice.execute

        def ordered(prepared, **kwargs):
            result = actual(prepared, **kwargs)
            if "case/" + prepared.case.scope == a:
                entered.set()
                self.assertTrue(let_a_finish.wait(timeout=20), "second genuine job did not finish")
            return result

        with (patch.object(circuit_spice, "execute", side_effect=ordered) as solver,
              ThreadPoolExecutor(max_workers=2) as workers):
            pending = workers.submit(self.scoped_run, "first-dispatch", self.pin, a, all_scopes=True)
            try:
                self.assertTrue(entered.wait(timeout=20), "first real run did not start")
                returned = workers.submit(self.scoped_run, "second-dispatch", self.pin, b, all_scopes=True).result(timeout=20)
                self.assertEqual((returned["state"], returned["admission_order"]), ("ACCEPTED", 1), returned)
                self.assertEqual(self.cold(self.pin)["state"], "HOLD")
                self.assertEqual(self.controller.publish(self.workspace, expected_pin=self.pin)["state"], "HOLD")
            finally:
                let_a_finish.set()
            first = pending.result(timeout=20)
        self.assertEqual((first["state"], first["admission_order"], solver.call_count), ("ACCEPTED", 2, 2), first)

        index = self.publish(self.pin)
        cut = json.loads(index.read_bytes())
        self.assertEqual([row["job_id"] for row in cut["records"]], [returned["job_id"], first["job_id"]])
        audit = self.ledger.audit()
        self.assertEqual([row["operation"] for row in audit["rows"]], [digest(first["job_id"]), digest(returned["job_id"])])
        with closing(sqlite3.connect(self.authority)) as db:
            first_hot, second_hot = [json.loads(hot) for hot, in db.execute("SELECT hot FROM attempts ORDER BY seq")]
        self.assertEqual((first_hot["scope"], second_hot["scope"]), (self.scope[b], self.scope[a]))
        self.assertEqual((first_hot["task_generation"], first_hot["claim_pin"], first_hot["observed_pin"]),
                         (second_hot["task_generation"], self.pin, self.pin))
        self.assertEqual((second_hot["claim_pin"], second_hot["observed_pin"]), (self.pin, self.pin))
        self.assertEqual((first_hot["ledger_row"]["operation"], second_hot["ledger_row"]["operation"]),
                         (digest(returned["job_id"]), digest(first["job_id"])))
        self.assertNotEqual(first_hot["ledger_checkpoint"], second_hot["ledger_checkpoint"])

        start = self.cold(self.pin)
        self.assertEqual((start["state"], len(start["open_findings"])), ("VERIFIED_HISTORY", 2), start)
        by_root = {item["roots"][0]: item for item in start["open_findings"]}
        issue, other = by_root[a], by_root[b]
        self.assertEqual((issue["rule"], issue["mode"], issue["cause"]), (other["rule"], other["mode"], other["cause"]))
        self.assertNotEqual(issue["finding_id"], other["finding_id"])
        self.assertEqual(len(self.controller.notices()), 2)

        provisional, _ = self.repair("a03-provisional", 2, prior=self.pin)
        self.assertEqual(self.cold(provisional)["state"], "HOLD")
        final = {}

        def delayed(prepared, **kwargs):
            raw = actual(prepared, **kwargs)
            self.assertEqual((raw["receipt"].execution, raw["receipt"].verdict), ("COMPLETED", "PASS"))
            final["pin"], final["repair"] = self.repair("a03-repair", 1, prior=provisional)
            return raw

        with (patch.object(circuit_spice, "execute", side_effect=delayed) as solver,
              patch.object(self.ledger, "_finish", wraps=self.ledger._finish) as finish):
            late = self.scoped_run("a03-old-delivery", provisional, a, all_scopes=True)
        solver.assert_called_once()
        finish.assert_called_once()
        self.assertEqual((late["state"], late["admission_order"]), ("stale_binding", 3), late)
        self.publish(final["pin"])
        before_repair = self.cold(final["pin"])
        self.assertEqual(len(before_repair["open_findings"]), 2)
        self.assertEqual(before_repair["archive"], [dict(job_id=late["job_id"], disposition="stale_binding")])

        fresh = self.scoped_run("a03-fresh-recheck", final["pin"], a, all_scopes=True)
        self.assertEqual((fresh["state"], fresh["admission_order"]), ("ACCEPTED", 4), fresh)
        self.publish(final["pin"])
        self.assertEqual(len(self.cold(final["pin"])["open_findings"]), 2)
        grant = issuer.RecheckGrant("a03-disposition", self.workspace.origin, final["pin"], "logical",
                                    issue["check_id"], issue["scope"], (a,), issue["source_job_id"],
                                    issue["finding_id"], final["repair"], fresh["job_id"])
        for wrong in (
            replace(grant, domain="native"),
            replace(grant, scope=other["scope"], roots=(b,), source_job_id=other["source_job_id"],
                    finding_id=other["finding_id"]),
            replace(grant, job_id=late["job_id"]),
            replace(grant, repair_event_id="0" * 64),
        ):
            self.assertEqual(self.controller.authorize_recheck(self.workspace, wrong)["state"], "HOLD")
        self.assertEqual(self.controller.authorize_recheck(self.workspace, grant), {"state": "RECORDED"})
        self.assertEqual(self.cold(final["pin"])["state"], "HOLD")  # dirty trusted cut, no replica inference
        final_index = self.publish(final["pin"])
        cold = self.cold(final["pin"])
        self.assertEqual([item["finding_id"] for item in cold["open_findings"]], [other["finding_id"]])
        closed, = cold["closed_findings"]
        self.assertEqual((closed["source_job_id"], closed["rechecked_by"], closed["repair_event_id"]),
                         (issue["source_job_id"], fresh["job_id"], final["repair"]))
        self.assertEqual(self.controller.authorize_recheck(self.workspace, grant), {"state": "REPLAY"})
        self.assertEqual(self.controller.authorize_recheck(
            self.workspace, replace(grant, operation="a05-duplicate-grant"))["state"], "HOLD")
        with patch.object(circuit_spice, "execute", side_effect=AssertionError("replay executed")) as solver:
            replay = self.scoped_run("a03-fresh-recheck", final["pin"], a, all_scopes=True)
        solver.assert_not_called()
        self.assertEqual(replay, dict(state="REPLAY", job_id=fresh["job_id"], admission_order=4))
        self.assertEqual(self.publish(final["pin"]), final_index)
        self.assertEqual(self.cold(final["pin"]), cold)
        self.assertEqual(self.ledger.audit()["calls"], 4)
        notices = self.controller.notices()
        self.assertEqual([notice["event"] for notice in notices], ["open", "open", "closed"])
        self.assertEqual(len({canonical(notice) for notice in notices}), 3)
        for row in self.ledger.audit()["rows"]:
            original = self.artifacts / (row["operation"] + ".json")
            self.assertEqual(json.loads(original.read_bytes())["queue_receipt"]["rechecked"], [])

    def test_exact_scope_refusals_never_fall_through_or_change_the_trusted_cut(self):
        _, target = sorted(self.scope.values())
        root, = (key for key, scope in self.scope.items() if scope == target)
        other, = (key for key in self.scope if key != root)
        current_index = self.publish(self.pin)
        before = self.ledger.audit(), self.controller.notices(), self.cold(self.pin)
        changed = None
        reads = []

        def capability(scope):
            if scope.scope == target and changed is not None:
                reads.append(changed)
                return RuntimeCapability(scope, 2, changed)
            return RuntimeCapability(scope, 1, "available")

        def change_after_preflight(new):
            def change(*args):
                nonlocal changed
                result = start(*args)
                changed = new
                return result
            return change

        with patch.object(circuit_spice, "execute", side_effect=AssertionError("refusal ran")) as solve:
            self.assertEqual(self.scoped_run("wrong-pin", self.pin, root, all_scopes=True,
                                            request_pin="0" * 64)["state"], "HOLD")
            self.assertEqual(self.scoped_run("missing-scope", self.pin, root, all_scopes=True,
                                            request_scope="no-exact-match")["state"], "HOLD")
            self.assertEqual(self.scoped_run("missing-runtime", self.pin, other,
                                            request_scope=target)["state"], "HOLD")
            start = self.controller._start
            for new in ("revoked", "available"):
                changed = None
                with patch.object(self.controller, "_start", side_effect=change_after_preflight(new)):
                    self.assertEqual(self.scoped_run("changed-runtime-" + new, self.pin, root,
                                                    capability=capability)["state"], "HOLD")
        solve.assert_not_called()
        self.assertEqual(set(reads), {"revoked", "available"})
        self.assertEqual((self.ledger.audit(), self.controller.notices(), self.cold(self.pin)), before)
        with closing(sqlite3.connect(self.authority)) as sql:
            self.assertEqual(sql.execute("SELECT count(*) FROM attempts").fetchone(), (0,))
        self.assertEqual(self.publish(self.pin), current_index)

        # A real eligible peer was present in every negative; dispatching it
        # explicitly only now proves the negative did not consume or cancel it.
        success = self.scoped_run("real-other", self.pin, other, all_scopes=True)
        self.assertEqual(success["state"], "ACCEPTED", success)
        self.publish(self.pin)
        issue, = self.cold(self.pin)["open_findings"]
        self.assertEqual((issue["scope"], issue["source_job_id"]), (self.scope[other], success["job_id"]))
        self.assertEqual((self.ledger.audit()["calls"], len(self.controller.notices())), (1, 1))

    def test_runtime_revocation_on_entry_to_real_fixed_pin_guard_never_reserves(self):
        peer, selected = sorted(self.scope, key=self.scope.__getitem__)
        target = self.scope[selected]
        entered = revoked = False
        in_guard_reads = []
        guard = Workspace._claim_guard
        runtime = self.fixture.runner._runtime
        registered = runtime._root / runtime._models["r"].artifact.path
        moved = registered.with_suffix(".missing")

        def capability(scope):
            if entered:
                in_guard_reads.append(scope.scope)
            if scope.scope == target and revoked:
                return RuntimeCapability(scope, 2, "revoked")
            return RuntimeCapability(scope, 1, "available")

        def transition_on_guard_entry(loss):
            @contextmanager
            def guarded(workspace, pin, generation, *, fixed_pin=False):
                nonlocal entered, revoked
                with guard(workspace, pin, generation, fixed_pin=fixed_pin):
                    self.assertTrue(fixed_pin)
                    self.assertEqual(pin, self.pin)
                    entered = True
                    if loss == "capability":
                        revoked = True
                    else:
                        registered.rename(moved)
                    try:
                        yield
                    finally:
                        entered = False
            return guarded

        replica = self.publish(self.pin)
        before = self.ledger.audit(), self.controller.notices(), self.cold(self.pin)
        for loss in ("capability", "model_original"):
            with self.subTest(loss=loss):
                revoked = False
                in_guard_reads.clear()
                try:
                    with (patch.object(Workspace, "_claim_guard", transition_on_guard_entry(loss)),
                          patch.object(self.ledger, "_reserve", wraps=self.ledger._reserve) as reserve,
                          patch.object(self.ledger, "_finish", wraps=self.ledger._finish) as finish,
                          patch.object(circuit_spice, "execute", wraps=circuit_spice.execute) as solve):
                        result = self.scoped_run("loss-inside-guard-" + loss, self.pin, selected,
                                                 capability=capability)
                finally:
                    if moved.exists():
                        moved.rename(registered)
                reserve.assert_not_called()
                finish.assert_not_called()
                solve.assert_not_called()
                self.assertEqual((result["state"], in_guard_reads), ("HOLD", [target]))
                self.assertEqual((self.ledger.audit(), self.controller.notices(), self.cold(self.pin)), before)
                with closing(sqlite3.connect(self.authority)) as db:
                    self.assertEqual(db.execute("SELECT count(*) FROM attempts").fetchone(), (0,))
                self.assertEqual(self.publish(self.pin), replica)

        revoked = True
        success = self.scoped_run("claim-peer-explicitly", self.pin, peer, capability=capability)
        self.assertEqual(success["state"], "ACCEPTED", success)
        self.publish(self.pin)
        issue, = self.cold(self.pin)["open_findings"]
        self.assertEqual((issue["scope"], self.ledger.audit()["calls"]), (self.scope[peer], 1))

    def test_new_association_cannot_retroactively_close_using_an_accepted_old_pass(self):
        a = scopes.CASES[0]
        fail = self.scoped_run("a03-original-fail", self.pin, a)
        self.assertEqual(fail["state"], "ACCEPTED", fail)
        self.publish(self.pin)
        issue, = self.cold(self.pin)["open_findings"]
        fast, repair = self.repair("a03-accepted-fast", 2, prior=self.pin)
        accepted = self.scoped_run("a03-accepted-fast-run", fast, a)
        self.assertEqual(accepted["state"], "ACCEPTED", accepted)
        self.publish(fast)
        newer, _ = self.repair("a03-after-accepted", 1, prior=fast)
        self.publish(newer)
        grant = issuer.RecheckGrant(
            "a03-backdated-disposition", self.workspace.origin, newer, "logical", issue["check_id"],
            issue["scope"], (a,), issue["source_job_id"], issue["finding_id"], repair, accepted["job_id"])
        self.assertEqual(self.controller.authorize_recheck(self.workspace, grant)["state"], "HOLD")
        result = self.cold(newer)
        self.assertEqual(([row["finding_id"] for row in result["open_findings"]], result["closed_findings"]),
                         ([issue["finding_id"]], []))
        self.assertEqual((len(self.controller.notices()), self.ledger.audit()["calls"]), (1, 2))

    def test_wrong_pin_and_scope_leave_published_checkpoint_and_later_valid_run_untouched(self):
        a, b = scopes.CASES
        first = self.scoped_run("a03-initial-accepted", self.pin, b)
        self.assertEqual(first["state"], "ACCEPTED", first)
        original_cut = self.publish(self.pin)
        verified = self.cold(self.pin)
        before = self.authority.read_bytes(), self.ledger.audit(), self.controller.notices()
        with patch.object(circuit_spice, "execute", side_effect=AssertionError("rejected preflight executed")) as solve:
            bad_pin = self.scoped_run("a03-wrong-pin", self.pin, a, request_pin="0" * 64)
            bad_scope = self.scoped_run("a03-wrong-scope", self.pin, a, request_scope=self.scope[b])
        solve.assert_not_called()
        self.assertEqual((bad_pin["state"], bad_scope["state"]), ("HOLD", "HOLD"))
        self.assertEqual((self.authority.read_bytes(), self.ledger.audit(), self.controller.notices()), before)
        self.assertEqual(self.cold(self.pin), verified)
        self.assertEqual(self.publish(self.pin), original_cut)
        valid = self.scoped_run("a03-proof-correct-request", self.pin, a)
        self.assertEqual((valid["state"], valid["admission_order"]), ("ACCEPTED", 2), valid)
        self.publish(self.pin)
        self.assertEqual((self.ledger.audit()["calls"], len(self.cold(self.pin)["open_findings"])), (2, 2))

    def test_workspace_move_before_claim_and_inside_guard_refuses_before_reserve(self):
        a = scopes.CASES[0]
        changes = []
        real_claim = ContinuousVerification.claim

        def move_before_service_claim(service, **kwargs):
            self.assertFalse(changes)
            changes.append(self.repair("a03-before-actual-claim", 2, prior=self.pin)[0])
            return real_claim(service, **kwargs)

        with (patch.object(ContinuousVerification, "claim", new=move_before_service_claim),
              patch.object(self.ledger, "_reserve", wraps=self.ledger._reserve) as reserve,
              patch.object(circuit_spice, "execute", side_effect=AssertionError("unauthorized solve")) as solve):
            stale = self.scoped_run("a03-before-claim-race", self.pin, a)
        self.assertEqual(stale["state"], "HOLD", stale)
        reserve.assert_not_called()
        solve.assert_not_called()
        self.assertEqual(self.ledger.audit()["rows"], [])

        latest, = changes
        original_guard = Workspace._claim_guard
        observed = []

        @contextmanager
        def move_right_before_guard(workspace, pin, generation, *, fixed_pin=False):
            observed.append((pin, fixed_pin))
            changes.append(self.repair("a03-under-claim-fence", 1, prior=latest)[0])
            with original_guard(workspace, pin, generation, fixed_pin=fixed_pin):
                yield

        with (patch.object(Workspace, "_claim_guard", new=move_right_before_guard),
              patch.object(self.ledger, "_reserve", wraps=self.ledger._reserve) as reserve,
              patch.object(circuit_spice, "execute", side_effect=AssertionError("unauthorized solve")) as solve):
            stale = self.scoped_run("a03-guard-race", latest, a)
        self.assertEqual(stale["state"], "HOLD")
        self.assertEqual(observed, [(latest, True)])
        reserve.assert_not_called()
        solve.assert_not_called()
        self.assertEqual(self.ledger.audit()["rows"], [])
        with closing(sqlite3.connect(self.authority)) as db:
            self.assertEqual(db.execute("SELECT operation, phase FROM attempts").fetchall(), [])
            self.assertEqual(db.execute("SELECT epoch FROM control").fetchone(), (0,))
        self.assertEqual(self.controller.notices(), ())
        valid = self.scoped_run("a03-new-anchor-is-explicitly-authorized", changes[-1], a)
        self.assertEqual((valid["state"], valid["admission_order"]), ("ACCEPTED", 1), valid)
        self.publish(changes[-1])
        self.assertEqual((self.ledger.audit()["calls"], self.cold(changes[-1])["state"]), (1, "VERIFIED_HISTORY"))

    def test_actual_reservation_then_interruption_is_hold_without_new_solver_or_notice(self):
        actual = circuit_spice.execute

        def stop_after_solver(*args, **kwargs):
            actual(*args, **kwargs)
            raise _Interrupted

        with patch.object(circuit_spice, "execute", side_effect=stop_after_solver) as solver:
            with self.assertRaises(_Interrupted):
                self.scoped_run("a03-interrupted-claim", self.pin)
        solver.assert_called_once()
        audit = self.ledger.audit()
        self.assertEqual((audit["calls"], audit["rows"][0]["state"]), (1, "RESERVED"))
        restarted = issuer.CircuitFindingController(self.authority, self.artifacts, self.indexes,
                                                   origin=self.workspace.origin, ledger=self.ledger)
        with patch.object(circuit_spice, "execute", side_effect=AssertionError("missing original replayed")) as solve:
            for operation in ("a03-interrupted-claim", "replacement"):
                self.assertEqual(self.scoped_run(operation, self.pin, controller=restarted)["state"], "HOLD")
        solve.assert_not_called()
        self.assertEqual(self.ledger.audit(), audit)
        self.assertEqual(self.cold(self.pin)["state"], "HOLD")
        self.assertEqual(self.controller.publish(self.workspace, expected_pin=self.pin)["state"], "HOLD")
        self.assertEqual(self.controller.notices(), ())

    def test_actual_settlement_without_archive_is_hold_after_returned_budget(self):
        real = circuit_execution._publish

        def lose_settlement(folder, job, doc, **options):
            if options.get("suffix") == ".settlement.json":
                raise OSError("controlled missing settlement original")
            return real(folder, job, doc, **options)

        with (patch.object(circuit_execution, "_publish", side_effect=lose_settlement),
              patch.object(circuit_spice, "execute", wraps=circuit_spice.execute) as solve):
            failed = self.scoped_run("a03-settlement-without-file", self.pin)
        solve.assert_called_once()
        self.assertEqual(failed["state"], "HOLD", failed)
        audit = self.ledger.audit()
        self.assertEqual((audit["calls"], audit["rows"][0]["state"]), (1, "RETURNED"))
        self.assertEqual([p.suffix for p in self.artifacts.iterdir()], [".json"])
        self.assertEqual(self.cold(self.pin)["state"], "HOLD")
        self.assertEqual(self.controller.publish(self.workspace, expected_pin=self.pin)["state"], "HOLD")
        self.assertEqual(self.controller.notices(), ())
        with patch.object(circuit_spice, "execute", side_effect=AssertionError("missing settlement redispatched")) as solve:
            self.assertEqual(self.scoped_run("a03-settlement-without-file", self.pin)["state"], "HOLD")
        solve.assert_not_called()
        self.assertEqual(self.ledger.audit(), audit)

    def test_exact_replica_hardlink_alias_is_rejected_not_equal_bytes(self):
        run = self.scoped_run("a04-hardlink-negative", self.pin)
        self.assertEqual(run["state"], "ACCEPTED", run)
        sealed = self.publish(self.pin)
        original = self.root / "replica-independent-byte-copy"
        original.write_bytes(sealed.read_bytes())
        self.assertFalse(sealed.samefile(original))
        sealed.unlink()
        os.link(self.authority, sealed)
        self.assertTrue(self.authority.samefile(sealed))
        self.assertEqual(self.cold(self.pin)["reason"], "issue_history_replica_alias")
        sealed.unlink()
        sealed.write_bytes(original.read_bytes())
        self.assertFalse(original.samefile(sealed))
        self.assertFalse(self.authority.samefile(sealed))
        self.assertEqual(self.cold(self.pin)["state"], "VERIFIED_HISTORY")
        self.assertEqual((self.ledger.audit()["calls"], len(self.controller.notices())), (1, 1))

    def test_exact_replica_symlink_to_external_verified_bytes_is_rejected(self):
        run = self.scoped_run("a04-symlink-negative", self.pin)
        self.assertEqual(run["state"], "ACCEPTED", run)
        sealed = self.publish(self.pin)
        original = self.root / "outside-replica-directory"
        original.write_bytes(sealed.read_bytes())
        sealed.unlink()
        try:
            sealed.symlink_to(original)
        except OSError as error:
            if os.name != "nt":
                raise
            self.skipTest(f"Windows symlink privilege unavailable: {type(error).__name__}")
        self.assertEqual(sealed.read_bytes(), original.read_bytes())
        self.assertEqual(self.cold(self.pin)["reason"], "issue_history_replica_alias")
        self.assertEqual((self.ledger.audit()["calls"], len(self.controller.notices())), (1, 1))

    def test_replica_not_sealed_by_independent_controller_is_not_authority(self):
        run = self.scoped_run("a03-good-archive", self.pin)
        self.assertEqual(run["state"], "ACCEPTED", run)
        write_replica = issuer._write_replica

        def stop_before_trusted_ack(*args):
            write_replica(*args)
            raise _Interrupted

        with patch.object(issuer, "_write_replica", side_effect=stop_before_trusted_ack):
            with self.assertRaises(_Interrupted):
                self.controller.publish(self.workspace, expected_pin=self.pin)
        orphan, = self.indexes.iterdir()
        self.assertEqual((self.cold(self.pin)["reason"], self.controller.notices()),
                         ("issue_history_external_cut_unavailable", ()))
        sealed = self.publish(self.pin)
        self.assertEqual(sealed, orphan)
        self.assertEqual(len(self.cold(self.pin)["open_findings"]), 1)
        self.assertEqual(len(self.controller.notices()), 1)
        record = sealed.read_bytes()
        sealed.write_bytes(record + b" ")
        self.assertEqual(self.cold(self.pin)["state"], "HOLD")
        sealed.write_bytes(record)
        self.assertEqual(self.cold(self.pin, control=self.indexes / "missing-authority.sqlite")["state"], "HOLD")
        self.assertEqual(len(self.cold(self.pin)["open_findings"]), 1)
        self.assertEqual(self.ledger.audit()["calls"], 1)
