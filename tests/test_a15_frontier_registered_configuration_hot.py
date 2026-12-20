"""Real adjacent configuration confirmations through the independent hot issuer."""

from copy import deepcopy
from dataclasses import replace
import json
from unittest import TestCase

from forgepcb import circuit_frontier_issuer as issuer
from forgepcb.configuration_service import ConfigurationService
from forgepcb.configuration_verification import PLAN_REFERENCE, dispatch_inputs
from forgepcb.context_ledger import Budget, Ledger
from forgepcb.project import canonical
from forgepcb.transactions import Workspace
import test_circuit_frontier_issuer as prior_issuer
from test_circuit_frontier_issuer import cold, owner, provision_controller
from test_configuration_rebinding import original
from test_workspace_case_frontier_audit import _Fixture


class RegisteredConfigurationIssuerTests(TestCase):
    capture = prior_issuer.FrontierCommitProducerTests.capture
    seal = prior_issuer.FrontierCommitProducerTests.seal
    first_seal = prior_issuer.FrontierCommitProducerTests.first_seal

    def setUp(self):
        self.fixture = _Fixture(self)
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

    def _register(self, state):
        # An independent new original is registered for the not-yet-confirmed
        # next configuration. It cannot produce a plan at the middle cut.
        task = state["task"]
        prior = next(row for row in task.sources if row[0].reference == PLAN_REFERENCE)
        next_plan = self.fixture.catalog_document(state, "fresh-floor", generation=task.generation + 2)
        for key in ("revision", "confirmation_event", "configuration_sha256", "library", "locks"):
            del next_plan[key]
        plan = original(PLAN_REFERENCE, "independent-preconfirmation-plan", canonical(next_plan))
        reg = replace(task, generation=task.generation + 1,
                      sources=tuple(plan if row == prior else row for row in task.sources))
        self.assertEqual(self.fixture.ws.replace_task(reg, expected=state["pin"]), {"state": "REBOUND"})
        return self.fixture.ws.recover()

    def _confirm(self, parent):
        service = ConfigurationService.open(self.fixture.db, self.fixture.anchor, expected_pin=parent["pin"])
        draft = deepcopy(self.fixture.draft)
        draft["requirements"]["ports"]["sensor"]["instances"] = ["I2C1"]
        preview = service.preview(draft, expected_pin=parent["pin"])
        self.assertEqual(preview["status"], "READY")
        receipt = service.confirm(draft, expected_pin=parent["pin"], preview_digest=preview["preview_digest"],
                                  actor="independent-configuration-owner", operation_id="a15-directed-config")
        self.assertEqual((receipt["state"], receipt["event"]["changed_ids"]), ("COMMITTED", ["configuration"]))
        current = self.fixture.ws.recover()
        self.assertEqual(current["task"].generation, parent["task"].generation + 1)
        return current, receipt

    def test_actual_adjacent_registration_and_configuration_capture_then_seal_without_receipts(self):
        first = self.first_seal()
        registration = self._register(self.start)
        self.assertEqual(dispatch_inputs(registration)[0]["status"], "UNKNOWN")
        current, receipt = self._confirm(registration)
        report = dispatch_inputs(current)[0]
        self.assertEqual(report["status"], "PLANNED")
        self.assertNotIn("plan_registered_generation", report["binding"])
        old_workspace, old_ledger, old_notices = (self.fixture.db.read_bytes(), self.ledger.audit(), self.d2.notices())

        opened = self.capture(current["pin"], first.head)
        self.assertEqual(opened["state"], "CAPTURED", opened)
        sealed = self.seal(current["pin"], opened["head"])
        self.assertEqual(sealed["state"], "SEALED", sealed)
        with cold(self.fixture.db) as db:
            reopened = Workspace(db, self.owner.origin)
            evidence = self.publisher.read_evidence(reopened, self.ledger, seal=sealed["seal"])
        self.assertEqual(evidence["state"], "VERIFIED_INPUT", evidence)
        archive = json.loads(evidence["evidence"].payload)
        baseline, middle, committed = archive["cuts"]
        self.assertEqual([r["workspace_pin"] for r in (baseline, middle, committed)],
                         [self.start["pin"], registration["pin"], current["pin"]])
        self.assertEqual((middle["sequence"], middle["catalog_sha256"], middle["receipts"], middle["incremental"]),
                         (baseline["sequence"], None, [], None))
        self.assertEqual((committed["incremental"]["entry"], committed["incremental"]["event_id"],
                          committed["receipts"]), ("COMMITTED", receipt["event"]["event_id"], []))
        self.assertEqual((self.fixture.db.read_bytes(), self.ledger.audit(), self.d2.notices()),
                         (old_workspace, old_ledger, old_notices))
        self.assertEqual(old_ledger["calls"], 0)

    def test_real_confirmation_without_new_plan_registration_holds_without_write(self):
        first = self.first_seal()
        current, _ = self._confirm(self.start)
        self.assertEqual(dispatch_inputs(current)[0]["status"], "UNKNOWN")
        before = (self.control.read_bytes(), self.ledger.audit())
        result = self.capture(current["pin"], first.head)
        self.assertEqual((result["state"], result["reason"], result["authorizes_dispatch"]),
                         ("HOLD", "same_generation_catalog_unavailable", False))
        self.assertEqual((self.control.read_bytes(), self.ledger.audit()), before)

    def test_extra_ordinary_task_transition_does_not_qualify_or_write(self):
        first = self.first_seal()
        old = self.start["task"]
        self.assertEqual(self.fixture.ws.replace_task(replace(old, generation=old.generation + 1),
                                                     expected=self.start["pin"]), {"state": "REBOUND"})
        registration = self._register(self.fixture.ws.recover())
        current, _ = self._confirm(registration)
        self.assertEqual(dispatch_inputs(current)[0]["status"], "PLANNED")
        before = (self.control.read_bytes(), self.ledger.audit())
        result = self.capture(current["pin"], first.head)
        self.assertEqual((result["state"], result["reason"]),
                         ("HOLD", "frontier_event_gap_or_unobserved_task_transition"))
        self.assertEqual((self.control.read_bytes(), self.ledger.audit()), before)
