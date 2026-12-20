"""Producer originals, live seal, and independent cold reads of one ordinary chain."""
from dataclasses import replace
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase, skipUnless

from forgepcb import circuit_frontier_audit as audit
from forgepcb.configuration_service import ConfigurationService
from forgepcb.project import canonical
from forgepcb.transaction_inputs import encode
from a07_product_replay_fixture import A07Replay, PLAN, RC, scope, source, wire


@skipUnless(os.environ.get("FORGEPCB_NGSPICE") and os.environ.get("FORGEPCB_NGSPICE_SHA256"),
            "independently pinned solver required for historical originals")
class A15RealRegistrationEndToEndTests(TestCase):
    def test_real_current_seal_cold_replays_the_registration_without_new_execution(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        fixture = A07Replay(self, Path(directory.name))
        original = fixture.boot()
        previous, files = fixture.approve(original, fixture.original["complete_phases"][0],
                                           retain_configuration=True)
        fixture.open(previous)
        fixture.issue_timing(previous, files, "PASS")
        historical_jobs = {case: fixture.run(previous, case, "FAIL")["job_id"] for case in fixture.cases}
        fixture.publish(previous)
        old_seal = fixture.seal(previous)
        old_ledger, old_notices = fixture.ledger.audit(), fixture.controller.notices()

        with fixture.read() as workspace:
            prior = workspace.recover(expected=previous["pin"])
        old_task = prior["task"]
        original_source, old_text = next(pair for pair in old_task.sources if pair[0].reference == PLAN)
        plan = json.loads(old_text)
        for historical_field in ("revision", "confirmation_event", "configuration_sha256", "library", "locks"):
            del plan[historical_field]
        plan["generation"] = old_task.generation + 2
        next_original = source(PLAN, canonical(plan), "a15-confirmation-plan")
        middle_task = replace(old_task, generation=old_task.generation + 1, sources=tuple(
            next_original if basis == original_source else (basis, body) for basis, body in old_task.sources))
        original_paths = fixture.authored / "a15-registered-task.json"
        wire(original_paths, encode(middle_task))
        made = fixture.cli("config", "replace-task", "--pin", previous["pin"], "--task", original_paths)
        self.assertEqual(made["state"], "REBOUND")
        middle = fixture.cli("config", "show")
        self.assertEqual(middle["verification_plan"]["status"], "UNKNOWN")
        with fixture.read() as workspace:
            retained = workspace.recover(expected=middle["pin"])
        self.assertEqual((retained["inputs"], retained["checkpoint"], retained["task"]),
                         (prior["inputs"], prior["checkpoint"], middle_task))

        draft = json.loads((fixture.authored / "ready.json").read_bytes())
        draft["requirements"]["ports"]["console"]["instances"] = ["USART2"]
        draft["locks"] = {"debug": "SWD"}
        service = ConfigurationService.open(fixture.db, fixture.origin_file, expected_pin=middle["pin"])
        preview = service.preview(draft, expected_pin=middle["pin"])
        self.assertEqual(preview["status"], "READY")
        result = service.confirm(draft, expected_pin=middle["pin"], preview_digest=preview["preview_digest"],
                                 actor="independent-a15-configuration-owner", operation_id="a15-registered-confirm")
        self.assertEqual((result["state"], result["event"]["changed_ids"]), ("COMMITTED", ["configuration"]))
        current = service.show()
        self.assertEqual((current["configuration_status"], current["verification_plan"]["status"]),
                         ("CONFIRMED_CURRENT", "PLANNED"))
        self.assertNotIn("plan_registered_generation", current["verification_plan"]["binding"])
        fixture.open(current)
        current_seal = fixture.seal(current)
        self.assertNotEqual(current_seal.head, old_seal.head)

        before_read = (fixture.storage(), fixture.ledger.audit(), fixture.controller.notices())
        case = fixture.cases[0]
        refused = fixture.circuit("run", current, case, "--scope", scope(case), "--authorize-run", code=2)
        self.assertEqual(refused["reason"], "current_approved_logical_revision_required")
        with fixture.read() as workspace:
            stale = fixture.issuer.read_evidence(workspace, fixture.ledger, seal=old_seal, timing=fixture._time())
            self.assertEqual((stale["state"], stale["reason"]), ("HOLD", "workspace_cut_moved"))
            self.assertNotIn("historical_evidence", stale)
            self.assertNotIn("evidence", stale)
            result = fixture.issuer.read_evidence(workspace, fixture.ledger,
                                                   seal=current_seal, timing=fixture._time())
            self.assertEqual(result["state"], "HOLD")  # No new manual or electrical receipts.
            self.assertIn("historical_evidence", result)
            evidence = result["historical_evidence"]
            archived = json.loads(evidence.payload)
            self.assertEqual([row["workspace_pin"] for row in archived["cuts"]],
                             [previous["pin"], middle["pin"], current["pin"]])
            registered = archived["cuts"][1]
            self.assertEqual((registered["catalog_sha256"], registered["incremental"], registered["receipts"]),
                             (None, None, []))
            self.assertEqual(audit.audit_workspace(workspace, expected_pin=current["pin"])["reason"], "archive_missing")
            cold = audit.audit_workspace(workspace, expected_pin=current["pin"], evidence=evidence)
        self.assertEqual((fixture.storage(), fixture.ledger.audit(), fixture.controller.notices()), before_read)
        self.assertEqual((fixture.ledger.audit(), fixture.controller.notices()), (old_ledger, old_notices))
        self.assertEqual((cold["status"], cold["authorizes_dispatch"], cold["authorizes_release"]),
                         ("HOLD", False, False))
        prior_rc = {(row["scope"], row["job_id"]) for row in cold["verified_failures"] if row["check_id"] == RC}
        self.assertEqual(prior_rc, {(scope(case), job) for case, job in historical_jobs.items()})
        self.assertEqual(cold["first_evidence_gap"]["generation"], current["generation"])
        middle_cut, = [row for row in cold["cuts"] if row["workspace_pin"] == middle["pin"]]
        self.assertEqual((middle_cut["status"], middle_cut["covered"], middle_cut["required"]),
                         ("REGISTERED_NOT_CHECKED", [], None))
        compared = cold["review_inventory"]
        self.assertEqual(compared["state"], "VERIFIED", compared.get("first_difference"))
        registration, = [row for row in compared["not_compared"] if row["workspace_pin"] == middle["pin"]]
        self.assertEqual((registration["next_commit_pin"], registration["next_commit_event_id"]),
                         (current["pin"], current["last_confirmation"]["event"]["event_id"]))
