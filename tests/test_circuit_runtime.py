"""Scoped, local originals and a synthetic runner; no circuit solver or EDA."""

from dataclasses import replace
from hashlib import sha256
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from forgepcb.circuit_runtime import LocalCircuitRuntime, LocalModelArtifact, RuntimeCapability
from forgepcb.transactions import Workspace
from forgepcb.verification_service import RuntimeScope
import test_verification_service as protocol


MODEL = LocalModelArtifact("r", "r", "1", Path("resistor.original"))
UNRELATED = LocalModelArtifact("unused", "unused", "1", Path("unused.original"))
SCOPE = RuntimeScope("demo", "logical", "run", "resistance", "part/test/load", "1", "local", ("r",))


class SyntheticRunner:
    """Independent test input for one local checker, not a solver or a task source."""

    def __init__(self):
        self.serial = 1
        self.state = "available"

    def __call__(self, scope):
        supported = (scope.project, scope.domain, scope.mode, scope.check_id,
                     scope.checker_version, scope.owner, scope.model_ids)
        if supported != ("demo", "logical", "run", "resistance", "1", "local", ("r",)):
            return None
        return RuntimeCapability(scope, self.serial, self.state)

    def publish(self, state):
        if self.state != state:
            self.serial += 1
            self.state = state


class CircuitRuntimeTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory(dir=Path.cwd())
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.folder = self.base / "runtime"
        self.folder.mkdir()
        self.original = self.folder / MODEL.path
        self.runner = SyntheticRunner()
        self.runtime = LocalCircuitRuntime("demo", self.folder, self.runner, models=(MODEL, UNRELATED))

    def read(self, runtime=None, scope=SCOPE):
        return (self.runtime if runtime is None else runtime)(scope, scope.model_ids)

    def test_fresh_disk_read_distinguishes_missing_bytes_from_published_source(self):
        absent = self.read()
        self.assertEqual((absent.state, absent.models[0].state, absent.models[0].source),
                         ("available", "missing", None))

        raw = b"resistance\x00\xff\r\n"
        self.original.write_bytes(raw)
        ready = self.read()
        row, = ready.models
        self.assertEqual((row.model_id, row.state, row.source.reference, row.source.revision,
                          row.source.sha256), ("r", "available", "r", "1", sha256(raw).hexdigest()))
        self.assertGreater(ready.serial, absent.serial)
        self.runtime.register(MODEL)
        self.assertEqual(self.read(), ready)

        self.original.write_bytes(b"")
        empty = self.read()
        self.assertGreater(empty.serial, ready.serial)
        self.assertEqual((empty.models[0].state, empty.models[0].source), ("unknown", None))
        self.original.write_bytes(b"changed")
        drift = self.read()
        self.assertGreater(drift.serial, empty.serial)
        self.assertEqual(drift.models[0].source.sha256, sha256(b"changed").hexdigest())
        self.original.unlink()
        deleted = self.read()
        self.assertGreater(deleted.serial, drift.serial)
        self.assertEqual(deleted.models[0].state, "missing")

    def test_model_generation_revocation_and_unseen_aba(self):
        self.original.write_bytes(b"r")
        initial = self.read()
        self.runtime.withdraw("r")
        with patch.object(Path, "open", side_effect=AssertionError("revoked original read")):
            revoked = self.read()
            self.runtime.withdraw("r")
            self.assertEqual(self.read(), revoked)
        self.assertEqual((revoked.models[0].state, revoked.models[0].source), ("revoked", None))
        self.runtime.register(MODEL)
        restored = self.read()
        self.assertGreater(restored.serial, revoked.serial)
        self.assertEqual(restored.models, initial.models)

        self.runtime.withdraw("r")
        self.runtime.register(MODEL)
        aba = self.read()
        self.assertGreater(aba.serial, restored.serial)
        self.assertEqual(aba.models, initial.models)
        self.assertEqual(self.original.read_bytes(), b"r")

    def test_unrelated_registration_and_file_changes_do_not_change_scope(self):
        self.original.write_bytes(b"r")
        baseline = self.read()
        unrelated = self.folder / UNRELATED.path
        unrelated.write_bytes(b"unrelated")
        original_open = Path.open

        def tracked(path, *args, **kwargs):
            self.assertEqual(path, self.original)
            return original_open(path, *args, **kwargs)

        with patch.object(Path, "open", tracked):
            self.runtime.withdraw("unused")
            self.assertEqual(self.read(), baseline)
            self.runtime.register(replace(UNRELATED, revision="2"))
            self.assertEqual(self.read(), baseline)
            self.assertIsNone(self.runtime(SCOPE, ("r", "unused")))
            self.assertIsNone(self.read(scope=replace(SCOPE, project="other")))

    def test_capability_is_live_exact_and_independent_of_a_readable_model(self):
        self.original.write_bytes(b"r")
        ready = self.read()
        self.runner.publish("missing")
        with patch.object(Path, "open", side_effect=AssertionError("unsupported runner read model")):
            missing = self.read()
            self.assertEqual((missing.state, missing.models), ("missing", ()))
            unsupported = self.read(scope=replace(SCOPE, checker_version="2"))
            self.assertEqual((unsupported.state, unsupported.models), ("unknown", ()))
            wrong = LocalCircuitRuntime("demo", self.folder,
                                        lambda _: RuntimeCapability(replace(SCOPE, scope="elsewhere"),
                                                                    8, "available"), models=(MODEL,))
            self.assertEqual(self.read(wrong).state, "unknown")
        self.runner.publish("available")
        restored = self.read()
        self.assertGreater(restored.serial, missing.serial)
        self.assertEqual(restored.models, ready.models)
        self.runner.publish("revoked")
        self.runner.publish("available")
        self.assertGreater(self.read().serial, restored.serial)

    def test_integration_real_workspace_service_and_ledger_consume_readback(self):
        conn = sqlite3.connect(self.base / "ws.db")
        self.addCleanup(conn.close)
        ledger = protocol.Ledger.create(self.base / "budget.db", protocol.BUDGET)
        task = replace(protocol.TASK, sources=protocol.SOURCES, rules=(
            ("logical", protocol.LOAD), ("logical", "model/r"), ("native", protocol.WIRE[0]),
        ))
        _, physical, _ = protocol.native_root()
        workspace = Workspace.create(conn, task, logical=protocol.design(), native=physical)
        before = workspace.recover()
        service = protocol.start(workspace, ledger, runtime=self.runtime)

        logic, native = service.sync()["jobs"]
        self.assertEqual((logic.state, logic.request.runtime_gaps),
                         ("WAITING", (("model/r", "runtime_missing"),)))
        self.assertEqual(native.state, "QUEUED")
        self.assertEqual(ledger.audit()["calls"], 0)
        self.assertEqual(service.run_one(protocol.check), "ACCEPTED")
        native_only = ledger.audit()
        self.assertIsNone(service.claim())
        self.assertEqual(ledger.audit(), native_only)

        self.original.write_bytes(b"r")
        self.runtime.register(replace(MODEL, revision="2"))
        self.assertEqual(service.sync()["jobs"][0].request.runtime_gaps,
                         (("model/r", "runtime_wrong_version"),))
        self.runtime.register(MODEL)
        self.original.write_bytes(b"different model")
        self.assertEqual(service.sync()["jobs"][0].request.runtime_gaps,
                         (("model/r", "runtime_wrong_source"),))
        self.assertIsNone(service.claim())
        self.assertEqual(ledger.audit(), native_only)

        self.original.write_bytes(b"r")
        self.runner.publish("revoked")
        self.assertEqual(service.sync()["jobs"][0].request.runtime_gaps,
                         (("model/r", "runtime_capability_revoked"),))
        self.runner.publish("available")
        ready, _ = service.sync()["jobs"]
        self.assertEqual(ready.state, "QUEUED")
        self.assertEqual(service.sync()["jobs"][0], ready)
        self.assertEqual(service.run_one(protocol.check), "ACCEPTED")
        self.assertEqual(service.barrier()["state"], "READY_FOR_REVIEW")
        self.assertEqual(ledger.audit()["calls"], 2)

        self.runtime.withdraw("r")
        self.runtime.register(MODEL)
        self.assertEqual(service.barrier()["state"], "BLOCKED")
        retry, _ = service.sync()["jobs"]
        self.assertEqual(retry.state, "QUEUED")
        self.assertEqual(retry.request.input_hash, ready.request.input_hash)
        self.assertNotEqual(retry.job_id, ready.job_id)
        self.assertGreater(retry.request.runtime_epoch, ready.request.runtime_epoch)
        self.assertEqual(ledger.audit()["calls"], 2)
        after = workspace.recover()
        self.assertEqual((after["pin"], after["events"]), (before["pin"], before["events"]))
