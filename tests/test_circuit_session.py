"""Local circuit input and bound session checks, without running a solver."""
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import replace
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

from forgepcb.circuit_cli import _attempt_path, _run
from forgepcb.circuit_execution import CircuitExecution, LocalSolver
from forgepcb.circuit_session import load_local, open_session, read_plan
from forgepcb.project import digest
from forgepcb.transactions import WorkspacePinMismatch
from forgepcb.verification_service import ContinuousVerification

from test_circuit_execution import prepare_rc_bundle
from test_configuration_cli import ROOT, _write
from test_logical_cli import CASE, VALIDATOR, prepare_approval, prepare_review


class LocalFiles(TestCase):
    def setUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.local_file = self.root / "本机配置.json"
        self.runtime_root = self.root / "本机原件"
        self.runtime_root.mkdir()
        # State the independent synthetic runner capability, not a scope
        # inferred from the Workspace or from a job produced by the service.
        scope = "rules:" + digest(["early-circuit-plan", "logical", "run", CASE, "case"])
        self.local_doc = {
            "format": "forgepcb.circuit-local/1",
            "scene": "独立合成场景",
            "model_root": str(self.runtime_root),
            "models": [],
            "capability": dict(project="demo", domain="logical", mode="run", check_id=VALIDATOR,
                               scope=scope, checker_version="r09a:1", owner="fixture-owner",
                               model_ids=["c", "d", "r"], serial=1, state="available"),
            "solver": dict(library=str(self.root / "no-solver.dll"), sha256="a" * 64, max_points=400),
            "budget": dict(project="demo", pool="local-RC", max_calls=4, max_bytes=100_000,
                           max_input_tokens=0, max_cost_micros=40),
        }

    def load(self, doc=None):
        value = self.local_doc if doc is None else doc
        self.local_file.write_text(json.dumps(value, ensure_ascii=False), encoding="utf-8")
        return load_local(self.local_file)


class LocalInputTests(LocalFiles):
    def test_independent_paths_and_missing_artifacts_do_not_require_workspace(self):
        self.local_doc["models"] = [
            dict(model_id="c", reference="fixture:c", revision="1", path="电容.original")]
        local = self.load()
        self.assertEqual(local.scene, "独立合成场景")
        self.assertEqual(local.model_root, self.runtime_root)
        self.assertEqual(local.models[0].path, Path("电容.original"))
        self.assertFalse(local.solver.library.exists())
        self.assertEqual(local.budget.max_bytes, 100_000)

    def test_rejects_non_utf8_duplicate_fields_and_non_integer_limits(self):
        invalid = (b"\xff", b'{"budget":{"max_calls":2,"max_calls":3}}',
                   b'{"budget":{"max_calls":NaN}}', b'{"budget":{"max_calls":2.0}}')
        for payload in invalid:
            with self.subTest(payload=payload):
                self.local_file.write_bytes(payload)
                with self.assertRaises(ValueError):
                    load_local(self.local_file)
        self.local_doc["budget"]["max_calls"] = True
        with self.assertRaises(ValueError):
            self.load()

    def test_rejects_unknown_controls_and_ambiguous_model_bindings(self):
        doc = deepcopy(self.local_doc)
        doc["solver"]["program_from_design"] = "wrong"
        with self.assertRaises(ValueError):
            self.load(doc)
        doc = deepcopy(self.local_doc)
        doc["solver"]["library"] = "search-path.dll"
        with self.assertRaises(ValueError):
            self.load(doc)
        source = dict(model_id="c", reference="fixture:c", revision="1", path="../other.original")
        self.local_doc["models"] = [source]
        with self.assertRaises(ValueError):
            self.load()
        self.local_doc["models"] = [source | {"path": "first"}, source | {"path": "second"}]
        with self.assertRaises(ValueError):
            self.load()


class CircuitSessionTests(LocalFiles):
    def setUp(self):
        super().setUp()
        self.db = self.root / "project.sqlite"
        self.origin = self.root / "origin.txt"
        self.ledger = self.root / "local-RC.sqlite"
        self.originals = self.root / "originals"

    def config(self, action, *args):
        result = subprocess.run(
            [sys.executable, "-X", "utf8", "-B", "-m", "forgepcb", "config", action,
             "--db", str(self.db), "--origin", str(self.origin), *map(str, args)],
            cwd=ROOT, capture_output=True, encoding="utf-8", timeout=25)
        self.assertEqual(result.returncode, 0, (result.stdout, result.stderr))
        return json.loads(result.stdout)

    def configured(self, execution="AUTO", *, missing=(), approved=True):
        models = prepare_rc_bundle(self.originals, execution=execution)
        for model in models:
            name = model.id + ".original"
            self.local_doc["models"].append(
                dict(model_id=model.id, reference=model.source.reference, revision=model.source.revision, path=name))
            if model.id not in missing:
                (self.runtime_root / name).write_bytes(model.source.reference.encode("utf-8"))
        base = self.config("init", "--bundle", self.originals / "bundle.json")
        draft = self.originals / "ready.json"
        preview = self.config("preview", "--draft", draft)
        self.config("confirm", "--draft", draft, "--pin", base["pin"],
                    "--preview-digest", preview["preview_digest"], "--operation-id", "si1-config",
                    "--actor", "synthetic-fixture")
        self.pin = self.config("show")["pin"]
        if not approved:
            self.local = self.load()
            return
        self.review = self.root / "review"
        shown = self.root / "shown.json"
        _write(shown, self.config("show", "--pin", self.pin, "--include-logical"))
        _, template = prepare_review(self.originals / "task.json", shown, self.review,
                                     operation="first-edit", resistance=1)
        self.rebind(self.pin)
        rebound = self.config("show")
        approval = self.review / "approval.json"
        prepare_approval(template, rebound["pin"], approval)
        self.config("commit-logical", "--target", self.review / "target.json", "--approval", approval,
                    "--pin", rebound["pin"])
        self.old_pin, self.pin = self.pin, self.config("show")["pin"]
        self.local = self.load()

    def rebind(self, pin):
        self.config("replace-task", "--task", self.review / "task.json", "--pin", pin)

    def session(self, *, pin=None, **kwargs):
        return open_session(self.db, self.origin, self.pin if pin is None else pin, self.local,
                            self.ledger, **kwargs)

    def service(self, session):
        return ContinuousVerification.from_configuration(
            session.workspace, session.ledger, session.observe_scene,
            observe_runtime=session.runtime, expected=self.pin)

    def test_missing_runtime_original_waits_despite_registered_project_source(self):
        self.configured(missing=("c",))
        with self.session(write=True, create_ledger=True) as session:
            service = self.service(session)
            job, = service.jobs
            self.assertEqual(job.state, "WAITING")
            self.assertEqual(job.request.runtime_gaps, (("model/c", "runtime_missing"),))
            self.assertIsNone(service.claim())
            self.assertEqual(session.ledger.audit()["rows"], [])
        # The independent runtime file, not the declaration, resolves the wait.
        model = next(v for v in self.local.models if v.model_id == "c")
        (self.runtime_root / model.path).write_bytes(model.reference.encode("utf-8"))
        with self.session() as session:
            job, = self.service(session).jobs
            self.assertEqual(job.state, "QUEUED")
            self.assertEqual(session.ledger.audit()["rows"], [])

    def test_budget_limit_waits_without_spending_or_reinitializing(self):
        self.local_doc["budget"]["max_cost_micros"] = 3
        self.configured()
        with self.session(write=True, create_ledger=True) as session:
            service = self.service(session)
            job, = service.jobs
            self.assertEqual((job.state, job.reason), ("WAITING", "budget_reservation_denied"))
            self.assertIsNone(service.claim())
            saved = session.ledger.audit()
            self.assertEqual(saved["rows"], [])
        self.local_doc["budget"]["max_cost_micros"] = 40
        self.local = self.load()
        with self.assertRaises(ValueError), self.session(write=True, create_ledger=True):
            self.fail("existing budget was replaced")
        self.local_doc["budget"]["max_cost_micros"] = 3
        self.local = self.load()
        with self.session() as session:
            self.assertEqual(session.ledger.audit(), saved)

    def test_disabled_no_queue_or_reservation_and_cold_audit_needs_no_originals(self):
        self.configured("DISABLED")
        with self.session(write=True, create_ledger=True) as session:
            service = self.service(session)
            self.assertEqual(service.jobs, ())
            self.assertIsNone(service.claim())
            self.assertEqual(session.ledger.audit()["rows"], [])
        self.runtime_root.rename(self.root / "retired-models")
        before = {
            file.name: (file.read_bytes(), file.stat().st_mtime_ns)
            for file in (self.db, self.origin, self.ledger)
        }
        with self.session(audit_only=True) as session:
            self.assertIsNone(session.runtime)
            self.assertEqual(session.ledger_path, self.ledger.resolve())
            self.assertFalse(session.solver.library.exists())
            self.assertEqual(session.ledger.audit()["rows"], [])
        self.assertEqual(before, {
            file.name: (file.read_bytes(), file.stat().st_mtime_ns)
            for file in (self.db, self.origin, self.ledger)
        })

    def test_stale_pin_rejects_before_ledger_creation_and_stays_pinned_after_open(self):
        self.configured()
        with self.assertRaises(ValueError), self.session(pin=self.old_pin, write=True, create_ledger=True):
            self.fail("old workspace pin was accepted")
        self.assertFalse(self.ledger.exists())
        with self.session(write=True, create_ledger=True) as session:
            service = self.service(session)
            self.assertEqual(session.workspace.recover()["pin"], self.pin)
            self.review = self.root / "next-review"
            shown = self.root / "next-shown.json"
            _write(shown, self.config("show", "--pin", self.pin, "--include-logical"))
            prepare_review(self.root / "review" / "task.json", shown, self.review,
                           operation="next-edit", resistance=100)
            self.rebind(self.pin)
            other = self.config("show")["pin"]
            self.assertNotEqual(other, self.pin)
            with self.assertRaises(ValueError):
                session.workspace.recover(expected=other)
            with self.assertRaises(ValueError):
                service.claim()
            self.assertEqual(session.ledger.audit()["rows"], [])

    def test_configuration_confirmation_is_not_a_logical_approval(self):
        self.configured(approved=False)
        with self.assertRaisesRegex(ValueError, "current_approved_logical_revision_required"):
            with self.session(write=True, create_ledger=True):
                self.fail("configuration-only head was admitted")
        self.assertFalse(self.ledger.exists())

    def test_new_configuration_does_not_inherit_prior_revision_approval(self):
        self.configured()
        prior = self.pin
        task = self.root / "new-config-task.json"
        data = json.loads((self.review / "task.json").read_text(encoding="utf8"))
        data["generation"] = self.config("show")["generation"] + 1
        data["rules"].append(["logical", "configuration"])
        _write(task, data)
        self.config("replace-task", "--task", task, "--pin", prior)
        parent = self.config("show")["pin"]
        draft = self.root / "new-config-draft.json"
        data = json.loads((self.originals / "ready.json").read_text(encoding="utf8"))
        data["checks"][VALIDATOR] = "DISABLED"
        _write(draft, data)
        preview = self.config("preview", "--draft", draft)
        self.config("confirm", "--draft", draft, "--pin", parent,
                    "--preview-digest", preview["preview_digest"],
                    "--operation-id", "new-config", "--actor", "synthetic-fixture")
        self.pin = self.config("show")["pin"]
        with self.assertRaisesRegex(ValueError, "current_approved_logical_revision_required"):
            with self.session(write=True, create_ledger=True):
                self.fail("a fresh confirmation reused the old approval")
        self.assertFalse(self.ledger.exists())

    def test_same_project_label_with_wrong_independent_origin_does_not_open_ledger(self):
        self.configured()
        wrong = self.root / "wrong-origin.txt"
        right = self.origin.read_text(encoding="ascii").strip()
        wrong.write_text(("1" if right.startswith("0") else "0") + right[1:], encoding="ascii")
        with self.assertRaises(ValueError):
            with open_session(self.db, wrong, self.pin, self.local, self.ledger,
                              write=True, create_ledger=True):
                self.fail("wrong independent origin was admitted")
        self.assertFalse(self.ledger.exists())

    def test_approved_current_head_reserves_once_and_cold_scope_is_readonly(self):
        self.configured()
        before = self.db.read_bytes()
        with self.session(write=True, create_ledger=True) as session:
            service = self.service(session)
            (job,) = service.jobs
            self.assertEqual(job.state, "QUEUED")
            job_id, wire = service.claim()
            self.assertEqual(json.loads(wire)["workspace_pin"], self.pin)
            self.assertEqual(session.ledger.audit()["rows"][0]["operation"], digest(job_id))
            self.assertIsNone(service.claim())
        self.assertEqual(self.db.read_bytes(), before)
        self.runtime_root.rename(self.root / "offline-runtime")
        before = {p: (p.read_bytes(), p.stat().st_mtime_ns)
                  for p in (self.db, self.origin, self.ledger)}
        with patch("forgepcb.circuit_session.LocalCircuitRuntime", side_effect=AssertionError("cold read")):
            with self.session(audit_only=True) as session:
                self.assertEqual(session.ledger.audit()["calls"], 1)
                self.assertIsNone(session.ledger.claim_pool)
                with self.assertRaises(sqlite3.OperationalError):
                    with session.ledger._transaction(write=True) as (db, _, _):
                        db.execute("UPDATE seal SET checkpoint=checkpoint")
                with self.assertRaises(sqlite3.OperationalError):
                    with session.workspace._claim_guard(self.pin, session.state["task"].generation):
                        self.fail("audit obtained write intent")
        self.assertEqual({p: (p.read_bytes(), p.stat().st_mtime_ns) for p in before}, before)

    def test_uncertain_claim_keeps_attempt_after_a_lost_reservation_ack(self):
        self.configured()
        with self.session(write=True, create_ledger=True) as session:
            service = self.service(session)
            (job,) = service.jobs
            jobs = [dict(state=job.state, scope=job.request.key[1], check_id=job.request.key[0])]
            marker = _attempt_path(session, session.state["inputs"]["logical"].revision, jobs[0])
            reserve = session.ledger._reserve

            def lost_ack(rows):
                reserve(rows)
                raise sqlite3.OperationalError("synthetic lost reservation ACK")

            def run_one():
                self.assertIsNone(service.claim())
                return dict(state="NO_CLAIM", verdict="UNKNOWN", job_id=None)

            # Keep the real Workspace and ledger; this test stops at handoff and
            # supplies no fake solver verdict or evidence.
            session = replace(session, solver=SimpleNamespace(current=lambda: True))
            runner = SimpleNamespace(service=service, run_one=run_one)
            with patch.object(session.ledger, "_reserve", side_effect=lost_ack) as attempt:
                result = _run(session, runner, service.sync(), jobs, marker, self.root)
                replay = _run(None, None, None, None, marker, self.root)
            self.assertEqual(result["state"], "INCOMPLETE")
            self.assertEqual(replay["state"], "ALREADY_ATTEMPTED")
            self.assertEqual(marker.read_bytes(), b"")
            self.assertEqual(attempt.call_count, 1)
            row, = session.ledger.audit()["rows"]
            self.assertEqual(row["state"], "UNCERTAIN")
            self.assertIsNone(row["actual"])

    def prepare_rebind(self):
        self.review, previous = self.root / "advanced-review", self.review
        shown = self.root / "advanced-shown.json"
        _write(shown, self.config("show", "--pin", self.pin, "--include-logical"))
        prepare_review(previous / "task.json", shown, self.review,
                       operation="advanced-edit", resistance=100)

    def test_read_only_audit_cannot_return_after_task_only_advance(self):
        self.configured()
        self.prepare_rebind()
        with self.session(write=True, create_ledger=True):
            pass
        before = self.ledger.read_bytes()
        initial = self.config("show")
        with self.assertRaises(WorkspacePinMismatch), self.session(audit_only=True) as audit:
            self.assertEqual(audit.state["pin"], self.pin)
            self.rebind(self.pin)
        latest = self.config("show")
        self.assertNotEqual(initial["pin"], latest["pin"])
        self.assertEqual(initial["event_checkpoint"], latest["event_checkpoint"])
        self.assertEqual(initial["revision"], latest["revision"])
        self.assertEqual(before, self.ledger.read_bytes())

    def test_status_refuses_task_change_during_final_anchor_read(self):
        from forgepcb import circuit_session
        from forgepcb.circuit_cli import command

        self.configured()
        self.prepare_rebind()
        read = circuit_session._anchor
        seen = []

        def observe(path):
            value = read(path)
            seen.append(value)
            if len(seen) == 2:
                self.rebind(self.pin)
            return value

        args = SimpleNamespace(circuit_action="status", db=self.db, origin=self.origin, pin=self.pin,
                               local=self.local_file, ledger=self.ledger, artifacts=self.root)
        with patch.object(circuit_session, "_anchor", observe), self.assertRaises(WorkspacePinMismatch):
            command(args)
        self.assertEqual(len(seen), 2)
        self.assertFalse(self.ledger.exists())

    def test_read_only_session_rejects_other_anchor_at_unchanged_pin(self):
        self.configured()
        with self.assertRaises(WorkspacePinMismatch), self.session(allow_missing_ledger=True):
            self.origin.write_text("0" * 64 + "\n", encoding="ascii")
        self.assertFalse(self.ledger.exists())

    def test_head_changes_after_plan_but_before_first_ledger_create(self):
        self.configured()
        self.prepare_rebind()

        def advance_after_plan(state):
            plan = read_plan(state)
            self.assertEqual(plan["status"], "PLANNED")
            self.rebind(state["pin"])
            return plan

        with patch("forgepcb.circuit_session.read_plan", side_effect=advance_after_plan) as gate:
            with self.assertRaises(WorkspacePinMismatch):
                with self.session(write=True, create_ledger=True):
                    self.fail("the earlier plan created a ledger after its parent moved")
        self.assertEqual(gate.call_count, 1)
        self.assertNotEqual(self.config("show")["pin"], self.pin)
        self.assertFalse(self.ledger.exists())

    def test_head_changes_after_claim_sync_but_before_budget_reservation(self):
        self.configured()
        self.prepare_rebind()
        with self.session(write=True, create_ledger=True) as session:
            runner = CircuitExecution(session.workspace, session.ledger, session.observe_scene,
                                      runtime=session.runtime, solver=session.solver,
                                      artifacts=self.root, expected=self.pin)
            report = runner.service.sync()
            (job,) = report["jobs"]
            jobs = [dict(state=job.state, scope=job.request.key[1], check_id=job.request.key[0])]
            self.assertEqual(job.state, "QUEUED")
            marker = _attempt_path(session, session.state["inputs"]["logical"].revision, jobs[0])
            original_guard = session.workspace._claim_guard

            def advance_after_sync(pin, generation):
                self.assertTrue(marker.is_file())
                self.rebind(pin)
                return original_guard(pin, generation)

            with (patch.object(session.workspace, "_claim_guard", side_effect=advance_after_sync) as guard,
                  patch.object(LocalSolver, "current", return_value=True),
                  patch("forgepcb.circuit_execution.circuit_spice.execute",
                        side_effect=AssertionError("stale claim reached solver")) as solver):
                with self.assertRaises(WorkspacePinMismatch):
                    _run(session, runner, report, jobs, marker, self.root)
            self.assertEqual(guard.call_count, 1)
            solver.assert_not_called()
            self.assertEqual(session.ledger.audit()["rows"], [])
            self.assertFalse(marker.exists())

    def test_uncertain_claim_is_not_proven_stale_after_reservation(self):
        self.configured()
        with self.session(write=True, create_ledger=True) as session:
            service = self.service(session)
            (job,) = service.jobs
            jobs = [dict(state=job.state, scope=job.request.key[1], check_id=job.request.key[0])]
            marker = _attempt_path(session, session.state["inputs"]["logical"].revision, jobs[0])
            original_guard = session.workspace._claim_guard

            @contextmanager
            def fail_after_reservation(pin, generation):
                with original_guard(pin, generation):
                    yield
                    self.assertEqual(session.ledger.audit()["calls"], 1)
                    raise WorkspacePinMismatch("synthetic boundary error after budget hold")

            def run_one():
                self.assertIsNone(service.claim())
                return dict(state="NO_CLAIM", verdict="UNKNOWN", job_id=None)

            session = replace(session, solver=SimpleNamespace(current=lambda: True))
            runner = SimpleNamespace(service=service, run_one=run_one)
            with patch.object(session.workspace, "_claim_guard", side_effect=fail_after_reservation):
                result = _run(session, runner, service.sync(), jobs, marker, self.root)
            self.assertEqual(result["state"], "INCOMPLETE")
            self.assertTrue(marker.is_file())
            self.assertEqual(session.ledger.audit()["rows"][0]["state"], "UNCERTAIN")

    def test_ordinary_query_and_run_do_not_create_missing_ledger(self):
        self.configured()
        for flags in ({}, {"write": True}):
            with self.assertRaises(FileNotFoundError), self.session(**flags):
                self.fail("missing ledger was implicitly created")
            self.assertFalse(self.ledger.exists())
        with self.session(allow_missing_ledger=True) as session:
            self.assertIsNone(session.ledger)
            self.assertEqual(session.ledger_path, self.ledger.resolve())
        self.assertFalse(self.ledger.exists())
