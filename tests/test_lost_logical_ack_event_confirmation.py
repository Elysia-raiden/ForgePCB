import sqlite3
from dataclasses import asdict, replace
from hashlib import sha256
from pathlib import Path
import tempfile
import unittest

from forgepcb.circuit_evidence import Circuit, Model, Part
from forgepcb.event_inputs import LogicalDesign
from forgepcb.lost_logical_ack_event_confirmation import (
    LogicalAckRequest,
    confirm,
)
from forgepcb.project import canonical
from forgepcb.rules import Interval
from forgepcb.source_checks import PinTable, Source
from forgepcb.stackup import Layer, Mask, Scope, Stackup
from forgepcb.transaction_inputs import (
    Approval,
    TaskPackage,
    input_digest,
    review_text,
)
from forgepcb.transactions import Workspace


class LostLogicalAckConfirmationTests(unittest.TestCase):
    project_id = "synthetic-project"
    scope = ("circuit/C1", "drawing", "part/C1/R1")

    @staticmethod
    def _source(reference, revision, text):
        return Source(reference, revision, sha256(text.encode()).hexdigest())

    def _logical(self, revision, value):
        material = self.material
        scope = Scope(self.project_id, revision, "channel-1", "region", "nominal",
                      "L1", ("L3",), "single", 1000)
        layers = (
            Layer("L1", "copper", Interval(1, 1), material),
            Layer("L2", "dielectric", Interval(100, 100), material, Interval(3, 3)),
            Layer("L3", "copper", Interval(1, 1), material),
        )
        stackup = Stackup(scope, material, layers,
                          Mask(material, True, Interval(10, 10), Interval(3, 3), material))
        part = Part("R1", "resistor-model", value, "ohm", (("1", "N1"), ("2", "GND")))
        circuit = Circuit("C1", "U1", (part,), material, "/circuit", True)
        model = Model("resistor-model", "resistor", ("N1", "GND"), 1, 1000,
                      ("nominal",), material, "/model")
        library = PinTable(material, "resistor-model", "v1", "/pins", ("lineage",),
                           "resistor-model", "pkg", (("1", "A"), ("2", "B")), True)
        return LogicalDesign(self.project_id, revision, "synthetic", (circuit,),
                             (model,), (), (library,), stackup)

    def _task(self, before, target, generation, operation_id):
        placeholder = Source("review-" + operation_id, "v1", "0" * 64)
        seed = TaskPackage(
            self.project_id,
            generation,
            (("req/change", "change resistor"),),
            (),
            ((self.material, "material"), (placeholder, "review")),
            "test-tool",
            "nominal",
            tuple(("logical", key) for key in self.scope),
        )
        text = review_text(seed, before, target, operation_id=operation_id,
                           requirement_id="req/change", rationale="synthetic change",
                           whitelist=self.scope)
        evidence = self._source("review-" + operation_id, "v1", text)
        return replace(seed, sources=((self.material, "material"), (evidence, text))), evidence

    def setUp(self):
        self.material = self._source("synthetic-material", "v1", "material")
        self.base = self._logical("r1", 100)
        self.first_target = self._logical("r2", 101)
        self.second_target = self._logical("r3", 102)

    def _workspace(self):
        task, evidence = self._task(self.base, self.first_target, 1, "op-1")
        second_task, second_evidence = self._task(self.first_target, self.second_target, 2, "op-2")
        task = replace(task, sources=task.sources + (second_task.sources[1],))
        self.second_evidence = second_evidence
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        path = Path(folder.name) / "workspace.db"
        db = sqlite3.connect(path)
        self.addCleanup(db.close)
        store = Workspace.create(db, task, logical=self.base)
        return store, evidence

    def _configuration_workspace(self):
        task, _ = self._task(self.base, self.first_target, 1, "op-config-source")
        library = {
            "device": "synthetic-chip",
            "package": "synthetic-package",
            "source": {
                "url": "https://example.invalid/synthetic-pinout",
                "revision": "v1",
                "sha256": "a" * 64,
                "pinout": "synthetic-pinout",
            },
            "supply_mv": [3000, 3300],
            "pads": {"P1": ["GPIO1"]},
            "functions": {"I2C1": {"sda": ["GPIO1", 1, "in"]}},
        }
        library_text = canonical(library)
        library_source = self._source("synthetic-library", "v1", library_text)
        policy = {
            "library": asdict(library_source),
            "locks": {},
            "checks": {},
        }
        policy_text = canonical(policy)
        policy_source = self._source("forgepcb.configuration-policy", "v1", policy_text)
        task = replace(
            task,
            sources=task.sources + ((policy_source, policy_text),
                                    (library_source, library_text)),
            rules=task.rules + (("logical", "configuration"),),
        )
        draft = {
            "requirements": {
                "device": "synthetic-chip",
                "package": "synthetic-package",
                "supply_mv": 3300,
                "fixed": {},
                "ports": {
                    "i2c": {
                        "instances": ["I2C1"],
                        "signals": {"sda": "SDA"},
                        "peer": {"sda": "out"},
                    },
                },
                "modes": {"default": ["i2c"]},
                "pullups": {},
            },
            "library": asdict(library_source),
            "checks": {},
        }
        from forgepcb.configuration_workflow import evaluate
        preview = evaluate(task, self.base, draft)
        self.assertEqual(preview["status"], "READY")

        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        path = Path(folder.name) / "configuration-workspace.db"
        db = sqlite3.connect(path)
        self.addCleanup(db.close)
        store = Workspace.create(db, task, logical=self.base)
        state = store.recover()
        store.confirm_configuration(
            draft,
            pin=state["pin"],
            operation_id="op-config",
            actor="trusted-caller",
            preview_digest=preview["preview_digest"],
        )
        return store, store.recover()

    @staticmethod
    def _transaction_count(store):
        return store._db.execute("SELECT count(*) FROM forge_transactions").fetchone()[0]

    def _commit_first(self, store, evidence):
        recovered = store.recover()
        approval = Approval(recovered["pin"], input_digest(self.first_target), "op-1",
                            "req/change", "synthetic change", evidence, self.scope)
        # The return value is intentionally discarded to model the lost reply.
        store.commit_logical(self.first_target, approval)
        return store.recover()

    def test_lost_reply_is_confirmed_as_current_without_new_transaction(self):
        store, evidence = self._workspace()
        recovered = self._commit_first(store, evidence)
        event = recovered["events"][0]
        before_count = self._transaction_count(store)
        request = LogicalAckRequest(
            self.project_id,
            recovered["pin"],
            "op-1",
            input_digest(self.first_target),
            self.scope,
        )

        result = confirm(store, request)

        self.assertTrue(result["submitted"])
        self.assertEqual(result["position"], "CURRENT")
        self.assertEqual(result["event_id"], event.event_id)
        self.assertEqual(result["parent_revision"], self.base.revision)
        self.assertEqual(result["revision"], self.first_target.revision)
        self.assertEqual(result["before_input_digest"], input_digest(self.base))
        self.assertEqual(result["target_input_digest"], input_digest(self.first_target))
        self.assertEqual(self._transaction_count(store), before_count)

    def test_later_logical_commit_moves_the_original_to_history(self):
        store, evidence = self._workspace()
        self._commit_first(store, evidence)
        current = store.recover()
        store.commit_logical(
            self.second_target,
            Approval(current["pin"], input_digest(self.second_target), "op-2", "req/change",
                     "synthetic change", self.second_evidence, self.scope),
        )
        current = store.recover()
        first_event = current["events"][0]
        before_count = self._transaction_count(store)

        result = confirm(store, LogicalAckRequest(
            self.project_id,
            current["pin"],
            "op-1",
            input_digest(self.first_target),
            self.scope,
        ))

        self.assertTrue(result["submitted"])
        self.assertEqual(result["position"], "HISTORICAL")
        self.assertEqual(result["event_id"], first_event.event_id)
        self.assertEqual(result["parent_revision"], "r1")
        self.assertEqual(result["revision"], "r2")
        self.assertEqual(result["current_input_digest"], input_digest(self.second_target))
        self.assertEqual(result["event_checkpoint"], current["checkpoint"])
        self.assertEqual(self._transaction_count(store), before_count)

    def test_same_operation_id_with_different_full_target_is_not_found(self):
        store, evidence = self._workspace()
        recovered = self._commit_first(store, evidence)
        before_count = self._transaction_count(store)

        result = confirm(store, LogicalAckRequest(
            self.project_id,
            recovered["pin"],
            "op-1",
            input_digest(self.second_target),
            self.scope,
        ))

        self.assertEqual(result, {"submitted": False, "position": None})
        self.assertEqual(self._transaction_count(store), before_count)

    def test_approval_scope_without_permission_is_not_found(self):
        store, evidence = self._workspace()
        recovered = self._commit_first(store, evidence)
        before_count = self._transaction_count(store)

        result = confirm(store, LogicalAckRequest(
            self.project_id,
            recovered["pin"],
            "op-1",
            input_digest(self.first_target),
            self.scope + ("unapproved/object",),
        ))

        self.assertEqual(result, {"submitted": False, "position": None})
        self.assertEqual(self._transaction_count(store), before_count)

    def test_configuration_commit_cannot_masquerade_as_logical_commit(self):
        store, recovered = self._configuration_workspace()
        before_count = self._transaction_count(store)

        result = confirm(store, LogicalAckRequest(
            self.project_id,
            recovered["pin"],
            "op-config",
            input_digest(recovered["inputs"]["logical"]),
            ("configuration",),
        ))

        self.assertEqual(result, {"submitted": False, "position": None})
        self.assertEqual(self._transaction_count(store), before_count)

    def test_operation_id_keeps_the_exact_committed_spelling(self):
        operation = " op-1"
        task, evidence = self._task(self.base, self.first_target, 1, operation)
        with tempfile.TemporaryDirectory() as folder:
            db = sqlite3.connect(Path(folder)/"work.db")
            try:
                store = Workspace.create(db, task, logical=self.base)
                approval = Approval(store.recover()["pin"], input_digest(self.first_target), operation,
                                    "req/change", "synthetic change", evidence, self.scope)
                store.commit_logical(self.first_target, approval)
                current = store.recover()
                original = LogicalAckRequest(self.project_id, current["pin"], operation,
                                             approval.target, self.scope)
                self.assertTrue(confirm(store, original)["submitted"])
                self.assertFalse(confirm(store, replace(original, operation_id=operation.strip()))["submitted"])
            finally:
                db.close()

    def test_unregistered_operation_is_not_found(self):
        store, evidence = self._workspace()
        recovered = self._commit_first(store, evidence)
        before_count = self._transaction_count(store)

        result = confirm(store, LogicalAckRequest(
            self.project_id,
            recovered["pin"],
            "unregistered-operation",
            input_digest(self.first_target),
            self.scope,
        ))

        self.assertEqual(result, {"submitted": False, "position": None})
        self.assertEqual(self._transaction_count(store), before_count)


if __name__ == "__main__":
    unittest.main()
