"""The exact admitted history survives an unrelated later configuration confirmation."""
from dataclasses import asdict, replace
import json
import os
import subprocess
import sys
import unittest

from forgepcb import circuit_finding_history as history_reader, circuit_finding_issuer as issuer
from forgepcb.configuration_service import ConfigurationService
from forgepcb.project import canonical, digest
from forgepcb.transaction_inputs import encode

from a04_mixed_workspace_fixture import CASE
from circuit_cli_fixture import read_json, write_input
from test_configuration_cli import ROOT
import test_circuit_recheck_gate as existing


_COLD = """
from dataclasses import asdict
import json
from pathlib import Path
import sys
from unittest.mock import patch
from forgepcb import circuit_spice
from forgepcb.circuit_finding_issuer import read_issued_history
from forgepcb.circuit_session import _open_ledger, open_circuit_audit_workspace
from forgepcb.context_ledger import Budget, Ledger
from forgepcb.project import canonical
db, anchor, budget_path, artifacts, indexes, control, origin, pin, budget = sys.argv[1:]
ledger, _ = _open_ledger(Path(budget_path), Budget(**json.loads(budget)), write=False, create=False, allow_missing=False)
with (open_circuit_audit_workspace(Path(db), Path(anchor)) as ws,
      patch.object(circuit_spice, "execute", side_effect=AssertionError("read solved")) as solve,
      patch.object(Ledger, "_reserve", side_effect=AssertionError("read reserved")) as reserve,
      patch.object(Ledger, "_finish", side_effect=AssertionError("read settled")) as settle):
    result = read_issued_history(ws, ledger, Path(artifacts), Path(indexes), control_path=Path(control),
        expected_origin=origin, expected_pin=pin, include_cut=True, include_recheck_proof=True)
    for guard in (solve, reserve, settle):
        guard.assert_not_called()
    print(canonical(dict(
        state=result["state"], verdict=result["verdict"], authorizes_dispatch=result["authorizes_dispatch"],
        failures=[asdict(item) for item in result.get("_review_rc_failures", ())])))
"""


@unittest.skipUnless(os.environ.get("FORGEPCB_NGSPICE"), "independently pinned native ngspice not supplied")
class A12HistoricalConfirmationTests(unittest.TestCase):
    def test_two_original_failures_survive_new_confirmation_and_cold_restart_without_current_admission(self):
        rail = existing.ReviewClosureTests("test_exact_recheck_cannot_discharge_a_second_actual_failure_with_the_same_finding")
        self.addCleanup(rail.doCleanups)
        example = rail.real_fixture(dual=False)
        prior, _, _, _, originals = rail.stages(example, dual=False, repeated=True)
        f = example.fixture
        # Real accepted hard FAIL iterations at different cuts, not a repeated
        # read, second case, or a post-hoc label on one receipt.
        a, b = (row.original for row in originals)
        self.assertEqual((a.object_id, b.object_id, a.scope, a.mode, a.check_id),
                         (CASE, CASE, b.scope, b.mode, b.check_id))
        self.assertEqual(originals[0].finding_id, originals[1].finding_id)
        self.assertNotEqual(a.job_id, b.job_id)
        self.assertNotEqual(a.result_sha256, b.result_sha256)
        self.assertNotEqual(a.workspace_pin, b.workspace_pin)
        self.assertLess(a.acceptance_order, b.acceptance_order)
        self.assertLess(a.generation, b.generation)
        ledger_at_start = f.ledger.audit()
        self.assertEqual(ledger_at_start["calls"], 3)  # two FAILs and unrelated subsequent PASS
        self.assertTrue(all(row["state"] == "RETURNED" for row in ledger_at_start["rows"]))
        with example.workspace() as ws:
            self.assertEqual(f.controller.publish(ws, expected_pin=prior["pin"])["state"], "PUBLISHED")
            earlier = rail.history(f, ws, prior["pin"])
            historical = ws.recover(expected=prior["pin"])
        self.assertEqual(earlier["state"], "VERIFIED_HISTORY", earlier)
        self.assertEqual(earlier["_review_rc_failures"], originals)
        notices_before = f.controller.notices()

        # Truly commit a new configuration on the same live SQLite Workspace.
        package = replace(historical["task"], generation=prior["generation"] + 1,
            requirements=(("configuration", "confirm new debug lock"),), rules=(("logical", "configuration"),))
        input_path = f.fx.root / "a12-register-configuration.json"
        write_input(input_path, encode(package))
        f.fx.config("replace-task", "--pin", prior["pin"], "--task", input_path)
        authored = f.fx.config("show")
        service = ConfigurationService.open(f.fx.db, f.fx.origin, expected_pin=authored["pin"])
        draft = read_json(f.fx.inputs / "ready.json")
        draft["checks"] = {"circuit.early_sim": "AUTO", "power.timing": "MANUAL"}
        draft["locks"] = {"debug": "SWD"}
        preview = service.preview(draft, expected_pin=authored["pin"])
        receipt = dict(expected_pin=authored["pin"], preview_digest=preview["preview_digest"],
                       actor="a12-independent-human", operation_id="a12-confirm-new-config")
        confirmed = service.confirm(draft, **receipt)
        self.assertEqual(confirmed["state"], "COMMITTED")
        live = service.show()
        self.assertEqual(service.confirm(draft, **receipt), confirmed)  # exact retry, no another event or budget
        self.assertEqual(service.show(), live)
        self.assertEqual(live["configuration_status"], "CONFIRMED_CURRENT")
        self.assertNotEqual(live["pin"], prior["pin"])
        self.assertNotEqual(confirmed["event"], historical["configuration_confirmation"]["event"])

        archived_files = {p: p.read_bytes() for p in f.fx.artifacts.iterdir()}
        with example.workspace() as ws:
            now = ws.recover(expected=live["pin"])
            self.assertTrue(all(now["versions"][old.generation - 1]["event"].event_id !=
                                confirmed["event"]["event_id"] for old in (a, b)))
            no_current_cut = rail.history(f, ws, live["pin"])
            self.assertEqual((no_current_cut["state"], no_current_cut["reason"]),
                             ("HOLD", "issue_history_external_cut_mismatch"), no_current_cut)
            fresh = f.controller.publish(ws, expected_pin=live["pin"])
            self.assertEqual(fresh["state"], "PUBLISHED", fresh)

            # The accepted originals retain the confirmation and the
            # exact transaction prefix at their own claim pins.
            contexts = history_reader._context_index(now)
            first = contexts[a.workspace_pin]
            for old in (a, b):
                point = contexts[old.workspace_pin]
                self.assertEqual(point.confirmation, historical["configuration_confirmation"])
                self.assertNotIn(confirmed["event"]["event_id"],
                    {entry["result"]["event"]["event_id"] for entry in now["evidence"][:point.evidence_end]
                     if entry.get("action") == "configuration"})
                history_reader._plan(now, point)
            for wrong in (None, now["configuration_confirmation"]):
                with self.subTest(confirmation="missing" if wrong is None else "future"):
                    with self.assertRaisesRegex(ValueError, "historical confirmed rule plan unavailable"):
                        history_reader._plan(now, replace(first, confirmation=wrong))
            cut_before_any_confirmation = next(iter(contexts.values()))
            self.assertIsNone(cut_before_any_confirmation.confirmation)
            with self.assertRaisesRegex(ValueError, "historical confirmed rule plan unavailable"):
                history_reader._plan(now, cut_before_any_confirmation)

            # Failed integrity probes use copies of a real recovered view;
            # no SQLite or historical artifact is modified or re-signed.
            evidence = now["evidence"]
            old_id = historical["configuration_confirmation"]["event"]["event_id"]
            old_confirmation, = [entry for entry in evidence if entry.get("action") == "configuration"
                                 and entry["result"]["event"]["event_id"] == old_id]
            versions = now["versions"]
            for label, malformed in (
                ("missing_original_transaction", now | {"evidence": [x for x in evidence if x != old_confirmation]}),
                ("wrong_confirmed_cut", now | {"configuration_confirmation": historical["configuration_confirmation"]}),
                ("duplicate_original_confirmation", now | {"evidence": [*evidence, old_confirmation]}),
                ("ambiguous_version_tail", now | {"versions": (*versions[:-1], versions[-1] |
                                                         {"parent_pin": versions[-2]["parent_pin"]})}),
            ):
                with self.subTest(prefix=label):
                    with self.assertRaisesRegex(ValueError, "workspace history"):
                        history_reader._context_index(malformed)
            current = rail.history(f, ws, live["pin"])
            self.assertEqual((current["state"], current["verdict"], current["authorizes_dispatch"]),
                             ("VERIFIED_HISTORY", "UNKNOWN", False), current)
            self.assertEqual(current["_review_rc_failures"], originals)
            self.assertEqual(current["trusted_cut"].workspace_pin, live["pin"])
            self.assertNotEqual(current["trusted_cut"].index_sha256, earlier["trusted_cut"].index_sha256)
            for old in (a, b):
                operation, _ = example.native_jobs[(old.workspace_pin, old.scope)]
                observation = issuer.read_complete_admission(ws, f.ledger, f.fx.artifacts, f.indexes,
                    control_path=f.control, expected_origin=f.origin, expected_pin=live["pin"],
                    operation=operation, job_id=old.job_id)
                self.assertEqual((observation["state"], observation["currently_accepted"],
                                  observation["claim_pin"], observation["observed_pin"]),
                                 ("ARCHIVE", False, old.workspace_pin, old.workspace_pin), observation)
            self.assertEqual(rail.history(f, ws, prior["pin"])["state"], "HOLD")

        self.assertEqual(archived_files, {p: p.read_bytes() for p in f.fx.artifacts.iterdir()})
        self.assertEqual(f.ledger.audit(), ledger_at_start)
        self.assertEqual(f.controller.notices(), notices_before)
        protected = (f.fx.db, f.fx.ledger, f.control, *f.fx.artifacts.iterdir(), *f.indexes.iterdir())
        before = {p: p.read_bytes() for p in protected}
        child = subprocess.run([sys.executable, "-X", "utf8", "-B", "-c", _COLD, *map(str, (
            f.fx.db, f.fx.origin, f.fx.ledger, f.fx.artifacts, f.indexes, f.control,
            f.origin, live["pin"], canonical(asdict(f.ledger.budget))))],
            cwd=ROOT, capture_output=True, encoding="utf-8", timeout=40)
        self.assertEqual((child.returncode, child.stderr), (0, ""), child)
        self.assertEqual(json.loads(child.stdout), json.loads(canonical(dict(
            state="VERIFIED_HISTORY", verdict="UNKNOWN", authorizes_dispatch=False,
            failures=[asdict(item) for item in originals]))))
        self.assertEqual({p: p.read_bytes() for p in protected}, before)
