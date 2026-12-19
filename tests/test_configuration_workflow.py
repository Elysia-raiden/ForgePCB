"""SI1 read-only policy and resource checks, using the existing control example."""

from copy import deepcopy
from dataclasses import asdict, replace
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from forgepcb import oscillator, resources, timer
from forgepcb.configuration_workflow import POLICY_REFERENCE, evaluate
from forgepcb.context_ledger import Budget, Ledger
from forgepcb.events import Binding
from forgepcb.project import canonical
from forgepcb.source_checks import Source
from forgepcb.transaction_inputs import TaskPackage
from forgepcb.verification_queue import Request, VerificationQueue
from test_event_inputs import design, source


DATA = Path(__file__).resolve().parents[1] / "examples" / "control"


def original(reference, revision, text):
    return Source(reference, revision, sha256(text.encode("utf-8")).hexdigest()), text


def reordered(value):
    if type(value) is dict:
        return {k: reordered(value[k]) for k in reversed(value)}
    if type(value) is list:
        return [reordered(item) for item in value]
    return value


class ConfigurationWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.logical = design()
        self.library = original("pinmux:STM32G030F6P6", "library-v3",
                                (DATA / "stm32g030f6p6.json").read_bytes().decode("utf-8"))
        self.logic_sources = tuple((source(k), k) for k in
                                   ("logic", "v", "r", "lib", "expect", "stack", "core", "copper", "mask"))
        self.policy = dict(library=asdict(self.library[0]), locks={"console": "USART2"},
                           checks={"timing": {"required": True, "default": "MANUAL"},
                                   "sim/dc~1": {"required": False, "default": "AUTO"}})
        self.draft = dict(requirements=json.loads((DATA / "board.json").read_bytes()),
                          library=asdict(self.library[0]), checks={"sim/dc~1": "DISABLED"})

    def task(self, *, policy=None, policy_text=None, extra=()):
        content = canonical(self.policy if policy is None else policy) if policy_text is None else policy_text
        return TaskPackage("demo", 3, (("D1", "Keep the fixture interfaces and verify timing"),), (),
                           (*self.logic_sources, self.library, original(POLICY_REFERENCE, "cfg-9", content),
                            *extra), "test-tool", "run", ())

    def test_ready_is_only_configuration_readiness_and_preview_is_pure(self):
        task, draft_before = self.task(), deepcopy(self.draft)
        result = evaluate(task, self.logical, self.draft)
        self.assertEqual(result["status"], "READY")
        self.assertEqual(result["configuration"]["assignment"]["status"], "FEASIBLE")
        self.assertEqual(result["configuration"]["assignment"]["firmware_status"], "UNKNOWN")
        self.assertEqual(result["configuration"]["assignment"]["assignments"]["console"]["instance"], "USART2")
        self.assertEqual(result["configuration"]["effective_requirements"]["ports"]["console"]["instances"],
                         ["USART2"])
        self.assertEqual(result["verification"]["gate"], "BLOCKED")
        timing, = result["verification"]["obligations"]
        self.assertEqual((timing["check_id"], timing["reason"], timing["evidence_status"]),
                         ("timing", "manual_evidence_missing", "UNKNOWN"))
        optional = result["configuration"]["checks"]["sim/dc~1"]
        self.assertEqual(optional["state"], "DISABLED")
        self.assertEqual(optional["source"]["locator"], "/checks/sim~1dc~01")
        for projection in (optional, result["verification"]):
            self.assertTrue(all(projection[k] == 0 for k in
                                ("jobs", "candidates", "calls", "reservations", "spend_micros")))
        self.assertEqual(self.draft, draft_before)
        self.assertEqual(result, json.loads(json.dumps(result, allow_nan=False)))
        self.assertEqual(result, evaluate(task, self.logical, self.draft))

    def test_two_locked_candidates_reach_solver_and_report_both_exact_sources(self):
        task = self.task(policy=self.policy | {"locks": {"console": "USART1", "sensor": "I2C1"}})
        self.assertEqual(resources.solve(self.draft["requirements"], json.loads(self.library[1]))["status"],
                         "PASS")
        with patch.object(resources, "solve", wraps=resources.solve) as solve:
            result = evaluate(task, self.logical, self.draft)
        self.assertEqual(result["status"], "CONFLICT")
        self.assertEqual(result["configuration"]["assignment"]["status"], "INFEASIBLE")
        solve.assert_called_once()
        self.assertEqual(solve.call_args.args[0]["ports"]["console"]["instances"], ["USART1"])
        self.assertEqual(solve.call_args.args[0]["ports"]["sensor"]["instances"], ["I2C1"])
        pad20 = next(row for row in result["conflicts"] if row["code"] == "pad" and row["resource"] == "20")
        console, sensor = sorted(pad20["sides"], key=lambda row: row["port"])
        policy_pin = asdict(task.sources[-1][0])
        for side, port, instance, role in ((console, "console", "USART1", "TX"),
                                           (sensor, "sensor", "I2C1", "SCL")):
            self.assertEqual(side["lock_source"], policy_pin | {"locator": f"/locks/{port}"})
            self.assertEqual(side["pin_source"], self.draft["library"] |
                             {"locator": f"/functions/{instance}/{role}"})
            self.assertEqual(side["pad_source"], self.draft["library"] | {"locator": "/pads/20"})

    def test_locked_instance_cannot_be_removed_and_mandatory_check_cannot_disappear(self):
        altered_draft = deepcopy(self.draft)
        del altered_draft["requirements"]["ports"]["console"]
        altered_draft["requirements"]["modes"]["run"].remove("console")
        result = evaluate(self.task(), self.logical, altered_draft)
        self.assertEqual(result["status"], "CONFLICT")
        fault = result["conflicts"][0]
        self.assertEqual((fault["code"], fault["source"]["locator"]),
                         ("locked_instance_excluded", "/locks/console"))
        alternate_draft = deepcopy(self.draft)
        alternate_draft["requirements"]["ports"]["console"]["instances"] = ["USART1"]
        result = evaluate(self.task(), self.logical, alternate_draft)
        self.assertEqual(result["status"], "CONFLICT")
        self.assertEqual(result["conflicts"][0]["instance"], "USART2")
        disabled = evaluate(self.task(), self.logical, self.draft | {"checks": {"timing": "DISABLED"}})
        self.assertEqual(disabled["status"], "READY")
        self.assertEqual(disabled["verification"]["gate"], "BLOCKED")
        self.assertTrue(disabled["configuration"]["checks"]["timing"]["required"])
        self.assertEqual(disabled["verification"]["obligations"][0]["evidence_status"], "UNKNOWN")

    def test_policy_or_library_absence_and_byte_mismatch_fail_closed(self):
        task = self.task()
        version = original(self.library[0].reference, "library-v4", self.library[1])
        self.assertEqual(evaluate(replace(task, sources=task.sources[:-1]), self.logical,
                                  self.draft)["conflicts"][0]["code"], "policy_source_missing_or_ambiguous")
        without_exact_library = replace(task, sources=(*self.logic_sources, version, task.sources[-1]))
        lost = evaluate(without_exact_library, self.logical, self.draft)
        self.assertEqual(lost["status"], "UNKNOWN")
        self.assertEqual(lost["conflicts"][0]["code"], "library_source_not_in_task")
        override = evaluate(replace(task, sources=(*task.sources, version)), self.logical,
                            self.draft | {"library": asdict(version[0])})
        self.assertEqual(override["status"], "CONFLICT")
        self.assertEqual(override["conflicts"][0]["source"]["locator"], "/library")
        mutated = replace(task, sources=(*self.logic_sources, (self.library[0], self.library[1] + " "),
                                         task.sources[-1]))
        self.assertEqual(evaluate(mutated, self.logical, self.draft)["status"], "UNKNOWN")
        ambiguous = self.task(extra=(original(POLICY_REFERENCE, "cfg-10", task.sources[-1][1]),))
        self.assertEqual(evaluate(ambiguous, self.logical, self.draft)["status"], "UNKNOWN")

    def test_strict_source_and_draft_shapes_reject_non_authoritative_evidence_and_duplicate_fields(self):
        content = canonical(self.policy)
        for broken in ('{"locks":{},' + content[1:],
                       content.replace('"required":true', '"required":1'),
                       content.replace('"required":true', '"required":NaN'),
                       content.replace('"default":"MANUAL"', '"default":[]')):
            with self.subTest(broken=broken):
                result = evaluate(self.task(policy_text=broken), self.logical, self.draft)
                self.assertEqual((result["status"], result["conflicts"][0]["code"]),
                                 ("UNKNOWN", "invalid_policy_source"))
        for extra in ({"receipt": "PASS"}, {"checks": {"timing": {"required": False}}}):
            with self.subTest(extra=extra):
                result = evaluate(self.task(), self.logical, self.draft | extra)
                self.assertEqual((result["status"], result["conflicts"][0]["code"]),
                                 ("UNKNOWN", "invalid_draft"))
        unregistered = evaluate(self.task(), self.logical, self.draft | {"checks": {"invented": "AUTO"}})
        self.assertEqual(unregistered["conflicts"][0]["code"], "check_not_declared_by_policy")
        bad = deepcopy(self.draft)
        bad["requirements"]["ports"]["console"]["instances"].append("UNSUPPORTED")
        self.assertEqual(evaluate(self.task(), self.logical, bad)["status"], "UNKNOWN")

    def test_preview_anchors_parent_generation_sources_and_intent_not_key_order(self):
        task = self.task()
        primary = evaluate(task, self.logical, self.draft)
        same = evaluate(replace(task, sources=tuple(reversed(task.sources))), self.logical,
                        reordered(self.draft))
        self.assertEqual(same, primary)
        revised = replace(self.logical, revision="2", stackup=replace(
            self.logical.stackup, scope=replace(self.logical.stackup.scope, revision="2")))
        results = [
            evaluate(replace(task, generation=4), self.logical, self.draft),
            evaluate(task, revised, self.draft),
            evaluate(task, replace(self.logical, title="new logical contents"), self.draft),
            evaluate(self.task(extra=(original("source:unrelated", "v1", "extra"),)), self.logical, self.draft),
            evaluate(task, self.logical, self.draft | {"checks": {}}),
        ]
        for observed in results:
            self.assertEqual(observed["status"], "READY")
            self.assertNotEqual(observed["preview_digest"], primary["preview_digest"])
        self.assertEqual(results[1]["configuration"], primary["configuration"])

    def test_explicit_search_priority_is_not_canonicalized_away(self):
        draft = deepcopy(self.draft)
        draft["requirements"]["port_priority"] = ["sensor", "debug", "console"]
        result = evaluate(self.task(), self.logical, draft)
        self.assertEqual(result["status"], "READY")
        self.assertEqual(result["configuration"]["assignment"]["execution"]["port_priority"],
                         ["sensor", "debug", "console"])
        self.assertNotEqual(result["preview_digest"],
                            evaluate(self.task(), self.logical, self.draft)["preview_digest"])

    def test_preview_does_not_enter_queue_ledger_or_simulation(self):
        task, snapshot = self.task(), self.logical.snapshot()
        with TemporaryDirectory() as temp:
            ledger = Ledger.create(Path(temp) / "observer.db", Budget("demo", "pool", 3, 300, 30, 30))
            queue = VerificationQueue(snapshot, "scene", generation=task.generation)
            binding = Binding(snapshot, "sim/dc~1", "run", "sim:1", ("title",), task.generation)
            budget_row = dict(operation="positive_control", role="design", target_hash="target",
                              input_hash="input", page_hash="page", policy_hash="policy",
                              wire_bytes=1, input_tokens=1, upper_bound=3)
            with (patch.object(VerificationQueue, "request", autospec=True,
                               side_effect=VerificationQueue.request) as requests,
                  patch.object(Ledger, "_reserve", autospec=True, side_effect=Ledger._reserve) as reserves,
                  patch.object(oscillator, "simulate", wraps=oscillator.simulate) as simulation):
                # Positive control invokes real entry points in disposable state;
                # the simulator returns at the missing-model guard, no ngspice.
                self.assertEqual(queue.request(Request(binding, 0, 3, 1, "test", "test")).state, "QUEUED")
                ledger._reserve([budget_row])
                control = timer.design(timer.Spec(5, 2, [50, 30], 12))
                self.assertEqual(oscillator.simulate(control, None, None, Path(temp))["status"], "UNKNOWN")
                self.assertEqual([observer.call_count for observer in (requests, reserves, simulation)], [1, 1, 1])
                ledger_before, queue_before = ledger.audit(), queue.archive
                self.assertEqual(ledger_before["held_micros"], 3)
                # Both disabled and auto are policy projections in SI1.
                for draft in (self.draft, self.draft | {"checks": {}}):
                    self.assertEqual(evaluate(task, self.logical, draft)["status"], "READY")
                self.assertEqual([observer.call_count for observer in (requests, reserves, simulation)], [1, 1, 1])
                self.assertEqual(ledger.audit(), ledger_before)
                self.assertEqual(queue.archive, queue_before)
