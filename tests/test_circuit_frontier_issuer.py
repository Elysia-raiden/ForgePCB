"""A04 isolated producer and cold audit, without adding CLI or production hooks."""
from contextlib import closing
from dataclasses import asdict
from hashlib import sha256
import json
import os
from pathlib import Path
import sqlite3
import select
import subprocess
import sys
from unittest import TestCase, skipUnless
from unittest.mock import patch

from forgepcb import circuit_finding_issuer as finding, circuit_frontier_audit as audit
from forgepcb import circuit_frontier_issuer as issuer, rule_inputs
from forgepcb.circuit_evidence import CHECK_ID
from forgepcb import circuit_session
from forgepcb.circuit_execution import CircuitExecution
from forgepcb.circuit_runtime import LocalModelArtifact
from forgepcb.transaction_inputs import Approval, LogicalDesign, TaskPackage, decode
from forgepcb.configuration_verification import PLAN_REFERENCE, dispatch_inputs
from forgepcb.context_ledger import Budget, Ledger
from forgepcb.project import canonical, digest
from forgepcb.transactions import Workspace
from forgepcb.verification_service import RuntimeScope
import test_circuit_execution as rc
import test_workspace_case_frontier_audit as d1
import test_verification_service as mixed_fixture

open_circuit_audit_workspace = getattr(circuit_session, "open_circuit_audit_workspace", None)


def owner(workspace, ledger, control):
    return issuer.Owner(digest("fixture:independent-frontier-controller"), workspace.origin,
                        ledger.budget.project, ledger._uri.removesuffix("?mode=rw"),
                        digest(asdict(ledger.budget)), str(control.resolve()), None)


def provision_controller(root, workspace, ledger, artifacts=None):
    replicas = root / "d2-replicas"
    replicas.mkdir()
    if artifacts is None:
        artifacts = root / "original-evidence"
        artifacts.mkdir()
    return finding.CircuitFindingController.create(root / "independent-d2.sqlite", artifacts, replicas,
                                                    origin=workspace.origin, ledger=ledger)


def source(test, publisher, ledger, controller):
    response = publisher.read_source_cut(ledger, controller, expected_ledger_checkpoint=ledger.audit()["checkpoint"])
    test.assertEqual(response["state"], "VERIFIED_SOURCE", response)
    return response["source"]


def cold(path):
    return closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True))


class FrontierCommitProducerTests(TestCase):
    def setUp(self):
        self.fixture = d1._Fixture(self)
        self.fixture.setUp()
        self.fixture.confirm()
        self.fixture.register(self.fixture.catalog_document(self.fixture.ws.recover(), "retired-floor"))
        self.start = self.fixture.ws.recover()
        root = self.fixture.db.parent
        self.ledger = Ledger.create(root / "frontier-ledger.sqlite", Budget("demo", "frontier", 4, 100000, 0, 20))
        self.d2 = provision_controller(root, self.fixture.ws, self.ledger)
        self.owner = owner(self.fixture.ws, self.ledger, self.d2.control)
        self.control = root / "independent-frontier.sqlite"
        self.publisher = issuer.FrontierIssuer.create(self.control, owner=self.owner)
        self.initial = issuer.Head(0, "0" * 64)

    def capture(self, pin, head):
        return self.publisher.capture_commit(self.fixture.ws, expected_pin=pin, expected_head=head,
                                             ledger=self.ledger, controller=self.d2,
                                             boundary=source(self, self.publisher, self.ledger, self.d2))

    def seal(self, pin, head):
        return self.publisher.seal_cut(self.fixture.ws, self.ledger, expected_pin=pin, expected_head=head,
                                        controller=self.d2, boundary=source(self, self.publisher, self.ledger, self.d2))

    def first_seal(self):
        opened = self.capture(self.start["pin"], self.initial)
        self.assertEqual(opened["state"], "CAPTURED", opened)
        self.assertEqual(self.seal(self.start["pin"], self.initial)["state"], "HOLD")
        answer = self.seal(self.start["pin"], opened["head"])
        self.assertEqual(answer["state"], "SEALED", answer)
        return answer["seal"]

    def test_real_commit_is_captured_before_independent_full_and_keep_missing_coverage(self):
        first = self.first_seal()
        _, current = self.fixture.caption(self.start)
        # The producer must use the committed stage, never STAGE_FULL/audit.
        with patch.object(rule_inputs, "stage_full", side_effect=AssertionError("producer used full")):
            change = self.capture(current["pin"], first.head)
        self.assertEqual(change["state"], "CAPTURED", change)
        sealed = self.seal(current["pin"], change["head"])
        self.assertEqual(sealed["state"], "SEALED", sealed)
        before = (self.fixture.db.read_bytes(), self.control.read_bytes(), self.ledger.audit())
        with cold(self.fixture.db) as db:
            workspace = Workspace(db, self.start["origin"])
            reviewed = self.publisher.read_evidence(workspace, self.ledger, seal=sealed["seal"])
            result = audit.audit_workspace(workspace, expected_pin=current["pin"], evidence=reviewed["evidence"])
        self.assertEqual((self.fixture.db.read_bytes(), self.control.read_bytes(), self.ledger.audit()), before)
        doc = json.loads(reviewed["evidence"].payload)
        baseline, registered, last = doc["cuts"]
        self.assertEqual((baseline["generation"], registered["generation"], last["generation"]), (3, 4, 5))
        self.assertLess(baseline["through_tick"], registered["tick"])
        self.assertLess(registered["through_tick"], last["tick"])
        self.assertEqual((last["incremental"]["entry"], last["incremental"]["event_id"]),
                         ("COMMITTED", current["events"][-1].event_id))
        self.assertEqual({row["rule_id"] for row in last["incremental"]["activations"] if row["hard"]},
                         {"fresh-floor", "kept-floor"})
        self.assertEqual(last["receipts"], [])
        self.assertEqual((result["status"], result["first_stop"]["generation"]), ("HOLD", 3))
        self.assertEqual(result["verdict"], "UNKNOWN")

    def test_cold_moved_tail_rejects_a_once_valid_seal(self):
        first = self.first_seal()
        _, current = self.fixture.caption(self.start)
        self.assertNotEqual(current["pin"], first.authority.workspace_pin)
        before = self.control.read_bytes()
        with cold(self.fixture.db) as db:
            ws = Workspace(db, self.owner.origin)
            answer = self.publisher.read_evidence(ws, self.ledger, seal=first)
        self.assertEqual((answer["state"], answer["reason"]), ("HOLD", "workspace_cut_moved"))
        self.assertEqual(self.control.read_bytes(), before)

    def test_skip_real_commit_and_wrong_issuer_head_do_not_append(self):
        first = self.first_seal()
        # Real logical event 2 exists but is never captured by this issuer.
        _, skipped = self.fixture.caption(self.start)
        self.fixture.register(self.fixture.catalog_document(skipped, "fresh-floor"),
                              modify_sources=lambda rows: (row for row in rows if row[0].reference != PLAN_REFERENCE))
        later = self.fixture.ws.recover()
        before = self.control.read_bytes()
        wrong = self.capture(later["pin"], self.initial)
        self.assertEqual(wrong["state"], "HOLD")
        missing = self.capture(later["pin"], first.head)
        self.assertEqual((missing["state"], missing["reason"]),
                         ("HOLD", "frontier_event_gap_or_unobserved_task_transition"))
        self.assertEqual(self.control.read_bytes(), before)


class FrontierMixedDomainTests(TestCase):
    def test_stable_real_mixed_workspace_is_not_reported_as_a_moved_tail(self):
        fixture = mixed_fixture.ServiceTests()
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        ws = fixture.workspace()
        state = ws.recover()
        self.assertEqual(set(state["inputs"]), {"logical", "native"})
        d2 = provision_controller(fixture.path, ws, fixture.ledger)
        binding = owner(ws, fixture.ledger, d2.control)
        control = fixture.path / "frontier-mixed.sqlite"
        publisher = issuer.FrontierIssuer.create(control, owner=binding)
        first = issuer.Head(0, "0" * 64)
        before = control.read_bytes()
        with cold(fixture.db) as db:
            reopened = Workspace(db, ws.origin)
            answer = publisher.capture_commit(reopened, expected_pin=state["pin"], expected_head=first,
                                              ledger=fixture.ledger, controller=d2,
                                              boundary=source(self, publisher, fixture.ledger, d2))
            self.assertEqual(reopened.recover(expected=state["pin"])["pin"], state["pin"])
        self.assertEqual((answer["state"], answer["reason"]),
                         ("HOLD", "mixed_domain_history_unsupported"))
        self.assertEqual(control.read_bytes(), before)


# Observe only the real worker launch. The hook does not replace the solver,
# alter inputs, or manufacture either a reservation or a settlement.
_LATE_WORKER = r"""
from pathlib import Path
import sys
from forgepcb.circuit_execution import CircuitExecution
from forgepcb.circuit_finding_issuer import CircuitFindingController
from forgepcb.circuit_session import load_local, open_circuit_audit_workspace, open_session
from forgepcb.project import canonical

db, origin, local, ledger, artifacts, control, replicas, pin, operation, scope = sys.argv[1:]
local = load_local(Path(local))
worker_seen = False
def gate(event, args):
    global worker_seen
    if event == "subprocess.Popen" and any(
            isinstance(arg, str) and Path(arg).name == "_circuit_spice_worker.py" for arg in args[1]):
        if worker_seen:
            raise RuntimeError("a second solver was unexpectedly started")
        worker_seen = True
        print("REAL_WORKER_BOUNDARY", flush=True)
        if sys.stdin.readline().strip() != "run-real-worker":
            raise RuntimeError("missing fixture release")
sys.addaudithook(gate)
with (open_session(Path(db), Path(origin), pin, local, Path(ledger), write=True) as session,
      open_circuit_audit_workspace(Path(db), Path(origin)) as readonly):
    controller = CircuitFindingController(Path(control), Path(artifacts), Path(replicas),
                                          origin=session.workspace.origin, ledger=session.ledger)
    runner = CircuitExecution(session.workspace, session.ledger, session.observe_scene,
                              runtime=session.runtime, solver=session.solver, artifacts=Path(artifacts), expected=pin)
    result = controller.run_once(runner, operation=operation, expected_pin=pin, scope=scope,
                                 audit_workspace=readonly, include_run=True)
    if not worker_seen:
        raise RuntimeError("the actual native worker did not start")
    print(canonical(result), flush=True)
"""


@skipUnless(os.environ.get("FORGEPCB_NGSPICE") and hasattr(finding, "read_complete_admission")
            and open_circuit_audit_workspace is not None,
            "fixed real ngspice and the A04 D2 readback are required")
class FrontierRealAdmissionTests(TestCase):
    def setUp(self):
        f = self.fixture = rc.CircuitExecutionTests()
        self.addCleanup(f.doCleanups)
        f.setUp()
        models = rc.prepare_rc_bundle(f.inputs, execution="AUTO")
        bundle = rc._read(f.inputs / "bundle.json")
        for item in bundle["task"]["sources"]:
            entry, text = item
            if entry["reference"] == "forgepcb.configuration-policy":
                policy = json.loads(text)
                policy["checks"][CHECK_ID]["required"] = True
                strict = canonical(policy)
                entry["sha256"] = sha256(strict.encode()).hexdigest()
                item[1] = strict
                break
        else:
            self.fail("independent original policy not found")
        rc._write(f.inputs / "bundle.json", bundle)
        f.task_original = f.inputs / "task.json"
        rc._write(f.task_original, bundle["task"])
        base = f.invoke("init", "--bundle", f.inputs / "bundle.json")
        draft = f.inputs / "ready.json"
        preview = f.invoke("preview", "--draft", draft)
        f.invoke("confirm", "--draft", draft, "--pin", base["pin"], "--preview-digest",
                 preview["preview_digest"], "--operation-id", "a04-rc-confirm", "--actor", "synthetic-operator")
        f.store = f.open_workspace()
        f.ledger_path = f.root / "shared.sqlite"
        f.ledger = Ledger.create(f.ledger_path, Budget("demo", "a04-independent", 4, 100_000, 0, 40))
        registered = []
        for model in models:
            name = Path(model.id + ".original")
            (f.runtime_root / name).write_bytes(model.source.reference.encode())
            registered.append(LocalModelArtifact(model.id, model.source.reference, model.source.revision, name))

        self.registered = tuple(registered)
        self.d2 = provision_controller(f.root, f.store, f.ledger, f.outputs)
        self.owner = owner(f.store, f.ledger, self.d2.control)
        self.path = f.root / "frontier.sqlite"
        self.publisher = issuer.FrontierIssuer.create(self.path, owner=self.owner)
        self.zero = issuer.Head(0, "0" * 64)

    def edit(self, label, resistance):
        f = self.fixture
        prior = f.invoke("show")
        shown = f.root / (label + "-pinned.json")
        rc._write(shown, f.invoke("show", "--pin", prior["pin"], "--include-logical"))
        directory = f.root / label
        _, template = rc.prepare_review(f.task_original, shown, directory, operation=label, resistance=resistance)
        f.task_original = directory / "task.json"
        task = rc._read(f.task_original)
        for item in task["sources"]:
            entry, text = item
            if entry["reference"] == PLAN_REFERENCE:
                plan = json.loads(text)
                rule, = (r for r in plan["rules"] if r["validator"] == CHECK_ID)
                rule["hard"], rule["interval"]["lower"] = True, 1500
                plan["catalog_sha256"] = digest([plan["rules"], []])
                strict = canonical(plan)
                entry["sha256"] = sha256(strict.encode()).hexdigest()
                item[1] = strict
                break
        else:
            self.fail("independent original plan not found")
        rc._write(f.task_original, task)
        self.assertEqual(f.store.replace_task(decode(TaskPackage, task), expected=prior["pin"]), {"state": "REBOUND"})
        registration = f.store.recover()
        approval = directory / "approval.json"
        rc.prepare_approval(template, registration["pin"], approval)
        committed = f.store.commit_logical(decode(LogicalDesign, rc._read(directory / "target.json")),
                                           decode(Approval, rc._read(approval)))
        self.assertEqual(committed["state"], "COMMITTED")
        return f.store.recover()["pin"]

    def boundary(self):
        return source(self, self.publisher, self.fixture.ledger, self.d2)

    def capture(self, pin, head):
        f = self.fixture
        with open_circuit_audit_workspace(f.db, f.origin) as ws:
            return self.publisher.capture_commit(ws, expected_pin=pin, expected_head=head, ledger=f.ledger,
                                                 controller=self.d2, boundary=self.boundary())

    def seal(self, pin, head):
        f = self.fixture
        with open_circuit_audit_workspace(f.db, f.origin) as ws:
            return self.publisher.seal_cut(ws, f.ledger, controller=self.d2, expected_pin=pin,
                                          expected_head=head, boundary=self.boundary())

    def local_inputs(self, pin):
        f = self.fixture
        with open_circuit_audit_workspace(f.db, f.origin) as audit_workspace:
            state = audit_workspace.recover(expected=pin)
        report, catalog, _ = dispatch_inputs(state)
        self.assertEqual(report["status"], "PLANNED", report)
        rc_scope, = (item["scope"] for item in rule_inputs.precheck(state["inputs"]["logical"], catalog)["activations"]
                     if item["check_id"] == CHECK_ID and item["applicability"] == "APPLICABLE")
        cap = RuntimeScope("demo", "logical", "run", CHECK_ID, rc_scope, "r09a:1",
                           "fixture-owner", ("c", "d", "r"))
        local = f.root / ("independent-local-" + pin + ".json")
        rc._write(local, dict(
            format="forgepcb.circuit-local/1", scene="independent:synthetic-RC-scene",
            model_root=str(f.runtime_root),
            models=[asdict(row) | {"path": str(row.path)} for row in self.registered],
            capability=asdict(cap) | {"serial": 1, "state": "available"},
            solver=dict(library=str(f.solver.library), sha256=f.solver.sha256, max_points=f.solver.max_points),
            budget=asdict(f.ledger.budget)))
        return rc_scope, local

    def run_current(self, pin):
        f = self.fixture
        scope, local = self.local_inputs(pin)
        operation = digest([self.owner.origin, pin, scope])
        with (circuit_session.open_session(f.db, f.origin, pin, circuit_session.load_local(local),
                                           f.ledger_path, write=True) as session,
              open_circuit_audit_workspace(f.db, f.origin) as workspace):
            controller = finding.CircuitFindingController(self.d2.control, f.outputs, self.d2.replicas,
                                                          origin=workspace.origin, ledger=session.ledger)
            runner = CircuitExecution(session.workspace, session.ledger, session.observe_scene,
                                      runtime=session.runtime, solver=session.solver, artifacts=f.outputs, expected=pin)
            run = controller.run_once(runner, operation=operation, expected_pin=pin, scope=scope,
                                      audit_workspace=workspace, include_run=True)
        self.assertEqual((run["state"], run["issue_state"]), ("ACCEPTED", "COMPLETE"), run)
        boundary = self.boundary()
        return run, issuer.Admission(boundary.d2_epoch, boundary.ledger_checkpoint, operation, run["job_id"])

    def admit(self, pin, head, anchor):
        f = self.fixture
        with open_circuit_audit_workspace(f.db, f.origin) as ws:
            return self.publisher.capture_admission(ws, f.ledger, self.d2, expected_pin=pin,
                                                   expected_head=head, admission=anchor)

    def execute_at(self, pin, head):
        run, anchor = self.run_current(pin)
        unresolved = self.seal(pin, head)
        self.assertEqual(unresolved["reason"], "frontier_ledger_inventory_unreconciled")
        observed = self.admit(pin, head, anchor)
        self.assertEqual(observed["state"], "CAPTURED", observed)
        return run, observed["head"], anchor

    def test_actual_dispatch_finish_and_cold_full_preserve_fail_and_missing_timing(self):
        ws, ledger = self.fixture.store, self.fixture.ledger
        one = self.edit("a04-fast", 1)
        opened = self.capture(one, self.zero)
        fast, head, _ = self.execute_at(one, opened["head"])
        closed = self.seal(one, head)
        first = closed["seal"]
        two = self.edit("a04-slow", 100)
        opened = self.capture(two, first.head)
        slow, head, anchor = self.execute_at(two, opened["head"])
        self.assertNotEqual(fast["job_id"], slow["job_id"])
        closed = self.seal(two, head)
        self.assertEqual(closed["state"], "SEALED", closed)
        seal = closed["seal"]
        before = ledger.audit()
        with open_circuit_audit_workspace(self.fixture.db, self.fixture.origin) as workspace:
            history = self.publisher.read_evidence(workspace, ledger, seal=seal)
            historical = audit.audit_workspace(workspace, expected_pin=two, evidence=history["evidence"])
            current = self.publisher.read_current_receipts(workspace, ledger, self.d2, seal=seal,
                                                            expected_d2_epoch=anchor.d2_epoch)
            self.assertEqual(current["state"], "VERIFIED_INPUT", current)
            receipt, = current["receipts"]
            self.assertEqual((receipt.verdict, current["sources"][0]["job_id"]), ("FAIL", slow["job_id"]))
            source = workspace.recover(expected=two)
            report, catalog, _ = dispatch_inputs(source)
            self.assertEqual(report["status"], "PLANNED")
            full = rule_inputs.stage_full(source["inputs"]["logical"], catalog, receipts=current["receipts"])
            self.assertEqual(full["gate"], "BLOCKED")
            self.assertEqual({(row["check_id"], row["reason"]) for row in full["gaps"]},
                             {(CHECK_ID, "receipt_fail"), ("timing", "missing_receipt")})
            wrong_epoch = self.publisher.read_current_receipts(
                workspace, ledger, self.d2, seal=seal, expected_d2_epoch=anchor.d2_epoch + 1)
            self.assertEqual(wrong_epoch["state"], "HOLD")
            raw_file = self.fixture.outputs / (digest(slow["job_id"]) + ".json")
            replaced = raw_file.with_suffix(".hidden-for-test")
            raw_file.rename(replaced)
            try:
                unavailable = self.publisher.read_current_receipts(
                    workspace, ledger, self.d2, seal=seal, expected_d2_epoch=anchor.d2_epoch)
                self.assertEqual((unavailable["state"], unavailable["reason"]),
                                 ("HOLD", "frontier_current_original_unverified"))
            finally:
                replaced.rename(raw_file)
        self.assertEqual((historical["status"], historical["first_stop"]["generation"]), ("HOLD", 4))
        self.assertEqual(ledger.audit(), before)
        self.assertEqual(before["calls"], 2)

    def test_same_pin_completion_before_open_cannot_be_backdated(self):
        f = self.fixture
        pin = self.edit("a04-complete-before-open", 100)
        run, anchor = self.run_current(pin)
        native = rc._read(f.outputs / (digest(run["job_id"]) + ".json"))
        self.assertEqual(native["queue_receipt"]["verdict"], "FAIL")
        opened = self.capture(pin, self.zero)
        self.assertEqual(opened["state"], "CAPTURED", opened)
        before = self.path.read_bytes()
        forbidden = self.admit(pin, opened["head"], anchor)
        self.assertEqual((forbidden["state"], forbidden["reason"]), ("HOLD", "frontier_admission_predates_open"))
        self.assertEqual(self.seal(pin, opened["head"])["reason"], "frontier_ledger_inventory_unreconciled")
        self.assertEqual(self.path.read_bytes(), before)

    @skipUnless(sys.platform.startswith("linux"), "process-select synchronization is exercised on Linux only")
    def test_actual_reserved_cut_remains_a_gap_and_completes_late_after_approved_next_commit(self):
        f = self.fixture
        initial = self.edit("a04-genuine-failed-ancestor", 100)
        initial_open = self.capture(initial, self.zero)
        self.assertEqual(initial_open["state"], "CAPTURED", initial_open)
        bad, issued_head, _ = self.execute_at(initial, initial_open["head"])
        self.assertEqual(rc._read(f.outputs / (digest(bad["job_id"]) + ".json"))["queue_receipt"]["verdict"], "FAIL")
        initial_seal = self.seal(initial, issued_head)
        self.assertEqual(initial_seal["state"], "SEALED", initial_seal)

        old = self.edit("a04-actual-in-flight-old", 1)
        opened = self.capture(old, initial_seal["seal"].head)
        self.assertEqual(opened["state"], "CAPTURED", opened)
        scope, local = self.local_inputs(old)
        operation = digest([self.owner.origin, old, scope])
        args = (f.db, f.origin, local, f.ledger_path, f.outputs, self.d2.control, self.d2.replicas,
                old, operation, scope)
        proc = subprocess.Popen([sys.executable, "-X", "utf8", "-B", "-c", _LATE_WORKER, *map(str, args)],
                                cwd=rc.ROOT, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True)
        try:
            if not select.select([proc.stdout], [], [], 15)[0]:
                self.fail("real child never reached native worker launch")
            line = proc.stdout.readline().strip()
            if not line and proc.poll() is not None:
                self.fail(proc.stderr.read())
            self.assertEqual(line, "REAL_WORKER_BOUNDARY")
            with closing(sqlite3.connect(self.d2.control.as_uri() + "?mode=ro", uri=True)) as db:
                job, = db.execute("SELECT job FROM attempts WHERE operation=? AND phase='CLAIMED'",
                                  (operation,)).fetchone()
            ledger_row, = (row for row in f.ledger.audit()["rows"] if row["operation"] == digest(job))
            self.assertEqual((ledger_row["state"], ledger_row["response_hash"]), ("RESERVED", None))
            forbidden = self.seal(old, opened["head"])
            self.assertEqual(forbidden["reason"], "frontier_ledger_inventory_unreconciled")
            reservation = issuer.PendingAdmission(self.boundary(), operation, job, scope)
            with open_circuit_audit_workspace(f.db, f.origin) as ws:
                pending = self.publisher.seal_pending_cut(ws, f.ledger, self.d2, expected_pin=old,
                                                          expected_head=opened["head"], reservation=reservation)
                self.assertEqual(pending["state"], "SEALED_PENDING", pending)
                old_read = self.publisher.read_evidence(ws, f.ledger, seal=pending["seal"])
                old_archive = json.loads(old_read["evidence"].payload)
                self.assertEqual(old_archive["cuts"][-1]["receipts"], [])
                self.assertEqual(old_read["historical_pending"][0]["job_id"], job)
            current = self.edit("a04-actual-new-repair", 100)
            current_cut = self.capture(current, pending["seal"].head)
            self.assertEqual(current_cut["state"], "CAPTURED", current_cut)
            self.assertEqual(self.seal(current, current_cut["head"])["reason"],
                             "frontier_prior_reservation_unresolved")
            out, err = proc.communicate("run-real-worker\n", timeout=25)
            self.assertEqual(proc.returncode, 0, (out, err))
            late = json.loads(out)
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.communicate()
        self.assertEqual((late["state"], late["issue_state"], late["job_id"]), ("stale_binding", "COMPLETE", job))
        original = rc._read(f.outputs / (digest(job) + ".json"))
        self.assertTrue(original["evidence"]["solver"]["verified"])
        self.assertEqual(original["evidence"]["claim"]["workspace_pin"], old)
        self.assertTrue(original["evidence"]["solver"]["artifact"]["raw"]["time_s"])
        boundary = self.boundary()
        archived = self.admit(current, current_cut["head"],
                              issuer.Admission(boundary.d2_epoch, boundary.ledger_checkpoint, operation, job))
        self.assertEqual(archived["state"], "ARCHIVED", archived)
        live, head, anchor = self.execute_at(current, archived["head"])
        fresh = self.seal(current, head)
        self.assertEqual(fresh["state"], "SEALED", fresh)
        before = f.ledger.audit()
        with open_circuit_audit_workspace(f.db, f.origin) as ws:
            history = self.publisher.read_evidence(ws, f.ledger, seal=fresh["seal"])
            self.assertEqual(history["state"], "VERIFIED_INPUT", history)
            archive = json.loads(history["evidence"].payload)
            earlier, = (cut for cut in archive["cuts"] if cut["workspace_pin"] == old)
            ancestor, = (cut for cut in archive["cuts"] if cut["workspace_pin"] == initial)
            self.assertEqual(earlier, old_archive["cuts"][-1])
            issue, = ancestor["receipts"]
            self.assertEqual(issue["result"]["verdict"], "FAIL")
            self.assertTrue(issue["result"]["findings"])
            self.assertEqual([item["job_id"] for item in history["historical_pending"]], [job])
            self.assertEqual([item["job_id"] for item in history["rejected"]], [job])
            proof = self.publisher.read_current_receipts(ws, f.ledger, self.d2, seal=fresh["seal"],
                                                         expected_d2_epoch=anchor.d2_epoch)
            self.assertEqual(proof["state"], "VERIFIED_INPUT", proof)
            self.assertEqual([item["job_id"] for item in proof["sources"]], [live["job_id"]])
            self.assertNotEqual(live["job_id"], job)
            self.assertEqual([item.verdict for item in proof["receipts"]], ["FAIL"])
        self.assertEqual(before, f.ledger.audit())
        self.assertEqual(before["calls"], 3)
