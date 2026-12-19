"""Actual Workspace, service claim and Ledger; only synthetic circuits/runtime."""
from dataclasses import asdict, replace
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from forgepcb import circuit_evidence as evidence, rules
from forgepcb.circuit_handoff import prepare_claim
from forgepcb.configuration_verification import PLAN_FORMAT, PLAN_REFERENCE, dispatch_inputs, read_plan
from forgepcb.configuration_workflow import evaluate
from forgepcb.context_ledger import Ledger
from forgepcb.project import canonical, digest
from forgepcb.source_checks import Source
from forgepcb.transaction_inputs import TaskPackage, decode
from forgepcb.transactions import Workspace
from forgepcb.verification_service import ContinuousVerification
from test_configuration_cli import prepare_fixture
from test_event_inputs import design
from test_transaction_workspace import SOURCES, TASK
from test_verification_service import BUDGET, NATIVE, local_inventory, native_root, start


ROOT = "case/test/dc"
RULE = rules.Rule("case-sim", "1", "synthetic:case", rules.Selector(roles=("circuit_case",), objects=(ROOT,)),
                  ("run",), "logical", "rise_time", "us", rules.Interval(None, 500),
                  evidence.CHECK_ID, evidence.VERSION, hard=False)
TIMING = rules.Rule("manual-timing", "1", "synthetic:timing", rules.Selector(objects=("channel/link",)),
                    ("run",), "logical", "width", "nm", rules.Interval(170, None),
                    "timing", "1", required_inputs=("stackup",))
CONTROLS = dict(owner="test:local", priority=3, budget_micros=10, estimate_micros=5)


def original(reference, revision, value):
    raw = canonical(value)
    return Source(reference, revision, sha256(raw.encode("utf-8")).hexdigest()), raw


class CircuitHandoffTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name)
        self.db = self.path / "workspace.sqlite"
        self.ledger = Ledger.create(self.path / "calls.sqlite", BUDGET)

    def open(self, path):
        db = sqlite3.connect(path)
        self.addCleanup(db.close)
        return db

    def setup_legacy(self, logical=None, *, rule=RULE, scene=lambda: "scene",
                     runtime=local_inventory, native=None):
        task = replace(TASK, sources=SOURCES, locks=(), rules=())
        self.store = Workspace.create(self.open(self.db), task, logical=logical or design(),
                                      native=native)
        self.service = start(self.store, self.ledger, (rule,), observe=scene, runtime=runtime)
        self.pin = self.service.sync()["pin"]
        return self.service

    def setup_service(self, logical=None, *, rule=RULE, scene=lambda: "scene", runtime=local_inventory,
                      execution="AUTO", planning=True, confirm=True, start_service=True):
        inputs = self.path / "inputs"
        old_policy, _ = prepare_fixture(inputs)
        task = decode(TaskPackage, json.loads((inputs / "bundle.json").read_text(encoding="utf-8"))["task"])
        policy = json.loads(dict(task.sources)[old_policy])
        policy["checks"][evidence.CHECK_ID] = policy["checks"].pop("spice")
        policy_source, text = original(old_policy.reference, "handoff-policy", policy)
        sources = tuple(row for row in task.sources if row[0] != old_policy) + ((policy_source, text),)
        catalog = list(map(asdict, (rule, TIMING)))
        registered = dict(format=PLAN_FORMAT, project_id=task.project_id, mode="run", domain="logical",
                          generation=2, policy=asdict(policy_source), rules=catalog,
                          catalog_sha256=digest([sorted(catalog, key=lambda r: r["rule_id"]), []]),
                          execution={evidence.CHECK_ID: CONTROLS, "timing": CONTROLS},
                          budget=dict(max_calls=2, max_cost_micros=15))
        if planning:
            sources += (original(PLAN_REFERENCE, "handoff-original", registered),)
        task = replace(task, sources=sources)
        logical = logical or design()
        self.store = Workspace.create(self.open(self.db), task, logical=logical)
        if confirm:
            state = self.store.recover()
            draft = json.loads((inputs / "ready.json").read_text(encoding="utf-8"))
            draft["checks"] = {evidence.CHECK_ID: execution}
            result = evaluate(task, logical, draft)
            self.store.confirm_configuration(draft, pin=state["pin"], operation_id="confirm", actor="fixture",
                                             preview_digest=result["preview_digest"])
        if not start_service:
            return None
        self.service = self.configured(scene, runtime)
        self.pin = self.service.sync()["pin"]
        return self.service

    def configured(self, scene=lambda: "scene", runtime=local_inventory):
        return ContinuousVerification.from_configuration(self.store, self.ledger, scene, observe_runtime=runtime)

    def handoff(self, ticket, **changes):
        # New DB connection reads persisted bytes, not the service's cached objects.
        cold = Workspace(self.open(self.db), self.store.origin)
        args = dict(expected_pin=self.pin, solver_version="offline-fixture", max_points=51)
        return prepare_claim(cold, self.service, self.ledger, ticket, **(args | changes))

    def test_real_claim_binds_case_without_relabelling_hashes_or_mutation(self):
        service = self.setup_service()
        claim = service.claim()
        wire = json.loads(claim[1])
        frozen = self.ledger.audit()
        reviewed = self.handoff(claim)
        self.assertTrue(reviewed.configuration_bound)
        self.assertEqual((reviewed.job_id, reviewed.workspace_pin), (claim[0], self.pin))
        self.assertEqual((wire["workspace_pin"], wire["task_generation"]), (self.pin, 2))
        self.assertEqual(service.claim_boundary(claim[0]), (self.pin, 2))
        self.assertEqual((reviewed.queue_scope, reviewed.queue_generation),
                         (wire["scope"], wire["generation"]))
        self.assertTrue(reviewed.queue_scope.startswith("rules:"))
        self.assertEqual(reviewed.queue_input_hash, wire["input_hash"])
        self.assertEqual(reviewed.case_root, ROOT)
        self.assertEqual(reviewed.prepared.request.binding.scope, "test/dc")
        self.assertEqual(reviewed.prepared.request.binding.generation, wire["generation"])
        self.assertEqual(reviewed.prepared.descriptor["units"], {"time": "us", "voltage": "mV"})
        self.assertEqual({part["id"]: part["value"] for part in reviewed.prepared.descriptor["parts"]},
                         {"src": 30, "load": 50})
        self.assertEqual({model["id"] for model in reviewed.prepared.descriptor["models"]}, {"v", "r"})
        raw = evidence.observe(reviewed.prepared, None)["receipt"]
        self.assertEqual((raw.verdict, raw.scope, raw.input_hash),
                         ("UNKNOWN", "test/dc", reviewed.preparation_input_hash))
        self.assertNotEqual(reviewed.preparation_input_hash, reviewed.queue_input_hash)
        self.assertNotEqual(self.handoff(claim, max_points=101).preparation_input_hash, raw.input_hash)
        self.assertEqual((self.store.recover()["pin"], self.ledger.audit()), (self.pin, frozen))
        self.assertEqual(service.get(claim[0]).state, "RUNNING")

    def test_unclaimed_altered_cancelled_and_foreign_tickets_are_not_prepared(self):
        service = self.setup_service()
        job = service.jobs[0]
        with self.assertRaisesRegex(ValueError, "claim_not_current_running"):
            self.handoff((job.job_id, "{}"))
        ticket = service.claim()
        envelope = json.loads(ticket[1])
        changes = (dict(scope="look-alike"), dict(runtime_epoch=99), dict(facts={}), dict(parts={"x": 1}),
                   dict(workspace_pin="0" * 64), dict(task_generation=True))
        for changeset in changes:
            with self.subTest(changeset=changeset), self.assertRaisesRegex(
                    ValueError, "claim_payload_not_reserved"):
                self.handoff((ticket[0], canonical(envelope | changeset)))
        with self.assertRaisesRegex(ValueError, "claim_not_current_running"):
            self.handoff(("foreign-job", ticket[1]))
        service.cancel(ticket[0])
        with self.assertRaisesRegex(ValueError, "claim_not_current_running"):
            self.handoff(ticket)

    def test_formal_original_job_boundary_cannot_be_filled_from_the_matching_wire(self):
        service = self.setup_service()
        ticket = service.claim()
        frozen = self.ledger.audit()
        self.assertTrue(self.handoff(ticket).configuration_bound)
        # Inject faults at the controller readback, leaving real ticket and reservation intact.
        for observed in ((self.pin, 1), ("0" * 64, 2)):
            with self.subTest(observed=observed), patch.object(service, "claim_boundary", return_value=observed):
                with self.assertRaisesRegex(ValueError, "configured_claim_boundary_mismatch"):
                    self.handoff(ticket)
        with patch.object(service, "claim_boundary", side_effect=KeyError(ticket[0])):
            with self.assertRaisesRegex(ValueError, "configured_claim_boundary_missing"):
                self.handoff(ticket)
        self.assertEqual(self.ledger.audit(), frozen)

    def test_old_task_pin_and_cold_controller_not_accepted(self):
        service = self.setup_service()
        ticket = service.claim()
        task = self.store.recover()["task"]
        self.store.replace_task(replace(task, generation=task.generation + 1), expected=self.pin)
        with self.assertRaises(ValueError):
            self.handoff(ticket)
        current = self.store.recover()
        with self.assertRaisesRegex(ValueError, "configured_claim_boundary_mismatch"):
            self.handoff(ticket, expected_pin=current["pin"])
        self.pin = service.sync()["pin"]
        with self.assertRaisesRegex(ValueError, "claim_not_current_running"):
            self.handoff(ticket)
        self.assertIsNone(service.claim())
        self.service = self.configured()
        with self.assertRaisesRegex(ValueError, "claim_not_current_running"):
            self.handoff(ticket)

    def test_workspace_and_queue_generations_are_not_interchangeable(self):
        scenes = ["scene"]
        service = self.setup_service(scene=lambda: scenes[0])
        old = service.claim()
        scenes[0] = "new-scene"
        sync = service.sync()
        self.assertEqual(sync["pin"], self.pin)
        current = service.claim()
        review = self.handoff(current)
        self.assertEqual(review.task_generation, 2)
        self.assertEqual(json.loads(old[1])["task_generation"], review.task_generation)
        self.assertGreater(review.queue_generation, json.loads(old[1])["generation"])
        self.assertEqual(review.prepared.request.binding.generation, review.queue_generation)
        with self.assertRaisesRegex(ValueError, "claim_not_current_running"):
            self.handoff(old)

    def test_multiple_cases_are_not_resolved_by_name_or_order(self):
        base = design()
        other = replace(base.cases[0], id="alternate", locator="B")
        rule = replace(RULE, required_inputs=(ROOT, "case/test/alternate"))
        service = self.setup_service(replace(base, cases=(other, *base.cases)), rule=rule)
        planned, = read_plan(self.store.recover())["auto_candidates"]
        self.assertEqual(set(planned["roots"]), {ROOT, "case/test/alternate"})
        self.assertIsNone(service.claim())
        self.assertEqual(self.ledger.audit()["calls"], 0)

    def test_extra_explicit_roots_do_not_replace_the_case_root(self):
        rule = replace(RULE, required_inputs=(ROOT, "title", "model/r"))
        service = self.setup_service(rule=rule)
        claim = service.claim()
        self.assertIn("title", json.loads(claim[1])["facts"])
        self.assertEqual(self.handoff(claim).case_root, ROOT)

    def test_pure_parent_rejects_an_incomplete_persisted_model_registry(self):
        base = design()
        # Unlike a missing runtime observation, an absent declaration on this
        # parent does not survive the real Workspace input codec.
        with self.assertRaises(ValueError):
            self.setup_service(replace(base, models=base.models[:1]))
        self.assertEqual(self.ledger.audit()["calls"], 0)

    def test_non_case_selector_does_not_select_a_default_case(self):
        rule = replace(RULE, selector=rules.Selector(objects=("channel/link",)), required_inputs=("model/r",))
        service = self.setup_service(rule=rule)
        self.assertIsNone(service.claim())
        self.assertEqual(self.ledger.audit()["calls"], 0)

    def test_unobserved_models_are_not_replaced_by_workspace_sources(self):
        service = self.setup_service(runtime=None)
        self.assertEqual(service.jobs[0].state, "WAITING")
        self.assertIsNone(service.claim())
        self.assertEqual(self.ledger.audit()["calls"], 0)

    def test_case_mode_not_inferred_from_matching_rule_mode(self):
        base = design()
        service = self.setup_service(replace(base, cases=(replace(base.cases[0], mode="other"),)))
        self.assertIsNone(service.claim())
        self.assertEqual(self.ledger.audit()["calls"], 0)

    def test_preparation_topology_and_sampling_gaps_do_not_yield_a_handoff(self):
        base = design()
        case = base.cases[0]
        endpoints = tuple((part, pin, "out" if (part, pin) == ("load", "p") else net)
                          for part, pin, net in case.connections)
        service = self.setup_service(replace(base, cases=(replace(case, connections=endpoints),)))
        claim = service.claim()
        self.assertIsNotNone(claim)
        with self.assertRaisesRegex(ValueError, "circuit_preparation_has_gaps"):
            self.handoff(claim)
        self.assertEqual(service.get(claim[0]).state, "RUNNING")
        self.assertEqual(self.ledger.audit()["rows"][0]["state"], "RESERVED")

    def test_insufficient_sample_limit_does_not_yield_a_handoff(self):
        service = self.setup_service()
        claim = service.claim()
        with self.assertRaisesRegex(ValueError, "circuit_preparation_has_gaps"):
            self.handoff(claim, max_points=50)

    def test_wrong_checker_version_never_issues_a_formal_claim(self):
        service = self.setup_service(rule=replace(RULE, validator_version="r09a:2"))
        self.assertIsNone(service.claim())
        self.assertEqual(self.ledger.audit()["calls"], 0)

    def test_native_claim_does_not_go_to_circuit_preparation(self):
        _, native, _ = native_root()
        service = self.setup_legacy(rule=NATIVE, native=native)
        claim = service.claim()
        self.assertEqual(json.loads(claim[1])["domain"], "native")
        with self.assertRaisesRegex(ValueError, "unsupported_claim_checker"):
            self.handoff(claim)

    def test_unconfigured_legacy_handoff_is_explicitly_not_formal(self):
        service = self.setup_legacy()
        ticket = service.claim()
        self.assertIsNotNone(ticket)
        self.assertNotIn("workspace_pin", json.loads(ticket[1]))
        self.assertFalse(self.handoff(ticket).configuration_bound)

    def test_legacy_controller_cannot_upgrade_a_configured_parent(self):
        self.setup_service()
        self.service = start(self.store, self.ledger, (RULE,), observe=lambda: "scene")
        ticket = self.service.claim()
        self.assertIsNotNone(ticket)
        with self.assertRaisesRegex(ValueError, "configured_workspace_requires_bound_claim"):
            self.handoff(ticket)

    def test_dispatch_inputs_exposes_exact_planned_catalog_and_raw_controls(self):
        self.setup_service(execution="DISABLED", start_service=False)
        state = self.store.recover()
        before = self.ledger.audit()
        shown, catalog, execution = dispatch_inputs(state)
        self.assertEqual(shown, read_plan(state))
        self.assertEqual(shown["status"], "PLANNED")
        self.assertEqual(shown["auto_candidates"], [])
        self.assertEqual(catalog, (RULE, TIMING))
        self.assertEqual(execution, {evidence.CHECK_ID: CONTROLS, "timing": CONTROLS})
        self.assertFalse(shown["authorizes_dispatch"])
        self.assertEqual(self.ledger.audit(), before)

    def test_dispatch_inputs_does_not_treat_an_original_as_confirmation(self):
        self.setup_service(confirm=False, start_service=False)
        state = self.store.recover()
        report, catalog, execution = dispatch_inputs(state)
        self.assertEqual(report, read_plan(state))
        self.assertEqual((report["status"], report["reason"], catalog, execution),
                         ("UNKNOWN", "configuration_not_confirmed", (), {}))

    def test_dispatch_inputs_cannot_supply_default_controls_without_original(self):
        service = self.setup_service(planning=False)
        state = self.store.recover()
        shown, catalog, execution = dispatch_inputs(state)
        self.assertEqual(shown, read_plan(state))
        self.assertEqual((shown["status"], shown["reason"]), ("UNKNOWN", "planning_source_missing"))
        self.assertEqual((catalog, execution), ((), {}))
        self.assertIsNone(service.claim())
        self.assertEqual(self.ledger.audit()["calls"], 0)


if __name__ == "__main__":
    unittest.main()
